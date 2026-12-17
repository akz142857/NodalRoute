//! A normal quit records intent separately from the crash recovery ledger.
//! Never persist a Tailscale override, a port, or another app's proxy settings.
use super::*;

#[derive(Serialize, Deserialize)]
pub(super) struct Session {
    pub(super) profile_id: String,
    tun: bool,
    service_ids: Vec<String>,
}

fn enabled(data: &OrchestratorData) -> bool {
    let settings = &data.state.settings;
    settings.auto_start_kernel && settings.resume_traffic_on_launch
}

pub(super) fn save_session(data: &OrchestratorData) -> RouteResult<()> {
    let path = data.paths.root.join("launch-session.json");
    let snap = &data.snapshot;
    let Some(profile_id) = snap.active_profile_id.clone().filter(|_| enabled(data)) else {
        return Ok(());
    };
    let tun = matches!(snap.tun, TunState::Active { .. })
        && snap.tun_issue.is_none()
        && snap.tun_proxy_ready;
    let mut service_ids = Vec::new();
    if let SystemProxyState::Active {
        services,
        mixed_port,
        ..
    } = &snap.system_proxy
        && data.proxy_port() == Some(*mixed_port)
        && let Some(ledger) = macos_net::ledger::load_ledger(&data.paths.recovery_ledger)?
    {
        for name in services {
            let Some(record) = ledger.services.iter().find(|r| &r.service_name == name) else {
                service_ids.clear();
                break;
            };
            service_ids.push(record.service_id.clone());
        }
    }
    vault::save_json_atomic(
        &path,
        &Session {
            profile_id,
            tun,
            service_ids,
        },
    )
}

pub(super) fn take_session(data: &OrchestratorData) -> Option<Session> {
    let path = data.paths.root.join("launch-session.json");
    let saved = vault::load_json_or_default::<Option<Session>>(&path);
    // Consume even if disabled, invalid, or a previous TUN is still running.
    std::fs::remove_file(path).ok()?;
    saved.ok().flatten().filter(|_| enabled(data))
}

impl Orchestrator {
    pub(super) async fn resume_traffic_locked(&self, session: Session) -> RuntimeSnapshot {
        // Restore the ordinary proxy first. It remains available if the user
        // cancels the administrator prompt or the Tailscale check fails.
        let result = async {
            if !session.service_ids.is_empty() {
                self.enable_system_proxy_locked(session.service_ids, true)
                    .await?;
            }
            if session.tun && cfg!(target_os = "macos") {
                self.enable_tun_locked(false).await?;
            }
            Ok::<_, RouteError>(())
        }
        .await;
        if let Err(error) = result {
            let mut data = self.data.write().await;
            data.snapshot.last_error = Some(error);
            return self.publish_locked(&mut data);
        }
        self.get_snapshot().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_explicit_opt_in_resumes_a_healthy_tun_once() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let mut data = app.data.write().await;
        data.snapshot.active_profile_id = Some("selected".into());
        data.snapshot.tun = TunState::Active {
            pid: Some(1),
            interface_name: "utun-test".into(),
            provider: "test".into(),
            stack: "mixed".into(),
            mixed_port: Some(7890),
            profile_id: Some("selected".into()),
        };
        data.snapshot.tun_proxy_ready = true;
        data.state.settings.auto_start_kernel = true;
        save_session(&data).unwrap();
        assert!(take_session(&data).is_none());
        data.state.settings.resume_traffic_on_launch = true;
        save_session(&data).unwrap();
        let session = take_session(&data).unwrap();
        assert!(session.tun && session.service_ids.is_empty());
        assert_eq!(session.profile_id, "selected");
        assert!(take_session(&data).is_none());
        data.snapshot.tun_issue = Some(TunIssue::Interface);
        save_session(&data).unwrap();
        assert!(!take_session(&data).unwrap().tun);
        save_session(&data).unwrap();
        data.state.settings.auto_start_kernel = false;
        assert!(take_session(&data).is_none());
    }
}
