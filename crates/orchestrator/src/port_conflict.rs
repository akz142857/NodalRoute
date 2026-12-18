//! A ticket authorizes one attempt against an observed listener, never a caller-supplied PID.
use super::*;
use core_model::error::PortConflict;
use local_net::port_owner::{self, Owner};
use std::time::{Duration, Instant};

pub(super) struct Ticket {
    id: String,
    request: String,
    issued: Instant,
    owner: Owner,
    tcp: bool,
    force: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Available,
    Busy,
    Unknown,
    Protected,
    Changed,
    Force,
    Failed,
}

#[derive(Debug, Serialize)]
pub struct Inspection {
    pub tcp: bool,
    pub status: Status,
    pub owners: Vec<Owner>,
    pub ticket: Option<String>,
}

fn stale() -> RouteError {
    RouteError::new(FailureStage::NetProbe, "端口或启动请求已变化，请重新启动。")
}

impl OrchestratorData {
    fn conflict(&self, request: &str) -> RouteResult<&PortConflict> {
        let settings = &self.state.settings;
        self.snapshot
            .last_error
            .as_ref()
            .and_then(|e| e.port_conflict.as_deref())
            .filter(|c| {
                c.id == request
                    && c.port == settings.mixed_port
                    && c.allow_lan == settings.allow_lan
                    && c.profile_id
                        .as_deref()
                        .is_some_and(|id| self.profile(id).is_ok())
                    && (!c.tun || self.state.active_profile_id == c.profile_id)
            })
            .ok_or_else(stale)
    }

    fn protected_listeners(&self) -> Vec<u32> {
        let mut protected = vec![];
        if let KernelState::Running { pid, .. } = self.snapshot.kernel {
            protected.push(pid);
        }
        if let TunState::Active { pid: Some(pid), .. } = self.snapshot.tun {
            protected.push(pid);
        }
        protected
    }

    fn issue_ticket(&mut self, request: &str, mut view: Inspection, force: bool) -> Inspection {
        self.port_ticket = None;
        if let [owner] = view.owners.as_slice() {
            if !owner.releasable(&self.protected_listeners()) {
                view.status = Status::Protected;
            } else if matches!(view.status, Status::Busy) {
                let id = uuid::Uuid::new_v4().to_string();
                self.port_ticket = Some(Ticket {
                    id: id.clone(),
                    request: request.to_owned(),
                    owner: owner.clone(),
                    tcp: view.tcp,
                    issued: Instant::now(),
                    force,
                });
                view.ticket = Some(id);
                if force {
                    view.status = Status::Force;
                }
            }
        }
        view
    }
}

fn inspect(c: &PortConflict) -> RouteResult<Inspection> {
    let mut view = Inspection {
        tcp: c.tcp,
        status: Status::Available,
        owners: vec![],
        ticket: None,
    };
    if let Err(err) = check_mixed_port(c.port, c.allow_lan) {
        let Some(current) = err.port_conflict else {
            return Err(err);
        };
        view.tcp = current.tcp;
        view.owners = port_owner::listeners(c.port, current.tcp, c.allow_lan);
        view.status = match view.owners.len() {
            0 => Status::Unknown,
            1 => Status::Busy,
            _ => Status::Protected,
        };
    }
    Ok(view)
}

impl Orchestrator {
    pub async fn inspect_port_conflict(&self, request: String) -> RouteResult<Inspection> {
        let _op = self.op_lock.lock().await;
        let conflict = self.data.read().await.conflict(&request)?.clone();
        let view = tokio::task::spawn_blocking(move || inspect(&conflict))
            .await
            .map_err(|_| stale())??;
        let mut data = self.data.write().await;
        data.conflict(&request)?;
        Ok(data.issue_ticket(&request, view, false))
    }

    pub async fn release_port_conflict(
        &self,
        request: String,
        ticket: String,
        force: bool,
    ) -> RouteResult<Inspection> {
        let _op = self.op_lock.lock().await;
        let (conflict, owner, tcp, protected) = {
            let mut data = self.data.write().await;
            let conflict = data.conflict(&request)?.clone();
            let auth = data
                .port_ticket
                .take()
                .filter(|v| {
                    v.id == ticket
                        && v.request == request
                        && v.force == force
                        && v.issued.elapsed() < Duration::from_secs(60)
                })
                .ok_or_else(stale)?;
            (conflict, auth.owner, auth.tcp, data.protected_listeners())
        };
        let (view, escalate) = tokio::task::spawn_blocking(move || {
            let mut view = inspect(&conflict)?;
            if matches!(view.status, Status::Available) {
                return Ok((view, false));
            }
            if view.tcp != tcp || view.owners.as_slice() != std::slice::from_ref(&owner) {
                view.status = Status::Changed;
                return Ok((view, false));
            }
            if !port_owner::stop(&owner, &protected, force) {
                view.status = Status::Failed;
                return Ok((view, false));
            }
            // A supervisor may immediately reopen the port with a different process.
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(100));
                if check_mixed_port(conflict.port, conflict.allow_lan).is_ok() {
                    break;
                }
            }
            let mut view = inspect(&conflict)?;
            if matches!(view.status, Status::Available) {
                return Ok((view, false));
            }
            if view.tcp != tcp || view.owners.as_slice() != std::slice::from_ref(&owner) {
                view.status = Status::Changed;
            } else if force {
                view.status = Status::Failed;
            } else {
                return Ok((view, true));
            }
            Ok((view, false))
        })
        .await
        .map_err(|_| stale())??;
        let mut data = self.data.write().await;
        data.local_cache.invalidate();
        data.conflict(&request)?;
        Ok(data.issue_ticket(&request, view, escalate))
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::process::{Child, Command};

    #[test]
    fn listener_fixture() {
        let Ok(path) = std::env::var("NODAL_PORT_TEST_READY") else {
            return;
        };
        let address = std::env::var("NODAL_PORT_TEST_ADDR").unwrap();
        let listener = std::net::TcpListener::bind(address).unwrap();
        if std::env::var_os("NODAL_PORT_TEST_STUBBORN").is_some() {
            // Only this disposable test subprocess ignores a graceful request.
            use nix::sys::signal::{SigHandler, Signal, signal};
            unsafe { signal(Signal::SIGTERM, SigHandler::SigIgn).unwrap() };
        }
        std::fs::write(path, listener.local_addr().unwrap().port().to_string()).unwrap();
        std::thread::sleep(Duration::from_secs(20));
    }

    struct Fixture(Child, u16);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn listener(port: u16, stubborn: bool) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let ready = tmp.path().join("port");
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "port_conflict::tests::listener_fixture"])
            .env("NODAL_PORT_TEST_ADDR", format!("127.0.0.1:{port}"))
            .env("NODAL_PORT_TEST_READY", &ready);
        if stubborn {
            cmd.env("NODAL_PORT_TEST_STUBBORN", "1");
        }
        let mut child = Fixture(cmd.spawn().unwrap(), 0);
        for _ in 0..150 {
            if let Some(port) = std::fs::read_to_string(&ready)
                .ok()
                .and_then(|s| s.parse().ok())
            {
                child.1 = port;
                return child;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("fixture failed to start")
    }

    #[tokio::test]
    async fn release_checks_owner_and_requires_a_new_ticket_before_force() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let raw = serde_json::json!({"outbounds":[{"type":"direct","tag":"direct"}]});
        let p = app
            .import_profile_text("test".into(), raw.to_string(), None)
            .await
            .unwrap();
        let first = listener(0, false);
        let port = first.1;
        let mut err = check_mixed_port(port, false).unwrap_err();
        let conflict = err.port_conflict.as_mut().unwrap();
        conflict.profile_id = Some(p.id);
        let id = conflict.id.clone();
        {
            let mut data = app.data.write().await;
            data.state.settings.mixed_port = port;
            data.snapshot.last_error = Some(err);
        }
        let inspect = || app.inspect_port_conflict(id.clone());
        let release = |ticket, force| app.release_port_conflict(id.clone(), ticket, force);
        let initial = inspect().await.unwrap();
        assert_eq!(initial.owners[0].pid, first.0.id());
        assert!(!initial.owners[0].releasable(&[first.0.id()]));
        let ticket = initial.ticket.unwrap();
        assert!(release(ticket, true).await.is_err());
        let ticket = inspect().await.unwrap().ticket.unwrap();
        drop(first);
        let second = listener(port, false);
        assert!(matches!(
            release(ticket, false).await.unwrap().status,
            Status::Changed
        ));
        let second_view = inspect().await.unwrap();
        assert_eq!(second_view.owners[0].pid, second.0.id());
        let ticket = second_view.ticket.unwrap();
        assert!(matches!(
            release(ticket.clone(), false).await.unwrap().status,
            Status::Available
        ));
        assert!(release(ticket, false).await.is_err());
        drop(second);
        let third = listener(port, true);
        let third_view = inspect().await.unwrap();
        assert_eq!(third_view.owners[0].pid, third.0.id());
        let ticket = third_view.ticket.unwrap();
        let still_busy = release(ticket, false).await.unwrap();
        assert!(matches!(still_busy.status, Status::Force));
        assert!(matches!(
            release(still_busy.ticket.unwrap(), true)
                .await
                .unwrap()
                .status,
            Status::Available
        ));
    }
}
