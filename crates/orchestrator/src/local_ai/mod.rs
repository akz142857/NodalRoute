//! Local AI access. The two wire protocols have no path to desktop consent.
use super::*;
use serde_json::json;
use std::time::{Duration, Instant};
use uuid::Uuid;
mod http;
mod ipc;
mod mcp;
mod probe;
mod repair;
mod tools;
pub use mcp::stdio;
type Result<T> = std::result::Result<T, &'static str>;
fn id() -> String {
    Uuid::new_v4().simple().to_string()
}
fn digest(input: impl Serialize) -> String {
    hex::encode(Sha256::digest(
        serde_json::to_vec(&input).expect("serializable AI identifier"),
    ))
}
#[derive(Default, Serialize, Deserialize, Clone)]
struct Preferences {
    disabled: bool,
    clients: Vec<Client>,
}
#[derive(Serialize, Deserialize, Clone)]
struct Client {
    id: String,
    name: String,
    executable: Option<String>,
    checks: bool,
    proposals: bool,
}
#[derive(Clone)]
struct Grant {
    owner: String,
    checks: bool,
    proposals: bool,
    until: Option<Instant>,
}
impl Grant {
    // Use the same revocation ID before and after the HTTP credential exchange.
    // Neither the request token nor the bearer token belongs in the desktop view.
    fn desktop_session(&self, deadline: Instant, awaiting_exchange: bool) -> Value {
        json!({
            "id": self.owner, "checks": self.checks, "proposals": self.proposals,
            "seconds": deadline.saturating_duration_since(Instant::now()).as_secs(),
            "awaiting_exchange": awaiting_exchange,
        })
    }
}
struct Pair {
    credential: String,
    code: String,
    id: String,
    approved: Option<Grant>,
    until: Instant,
}
struct Binding {
    id: String,
    client: String,
    exe: String,
    until: Instant,
}
struct RequestKey {
    id: String,
    payload: String,
}
struct Job {
    owner: String,
    display_name: String,
    id: String,
    requests: HashMap<String, String>,
    created: Instant,
    status: &'static str,
    result: Value,
    plan: Option<repair::Plan>,
    baseline: Option<probe::Baseline>,
}
impl Job {
    fn json(&self) -> Value {
        json!({"job_id":self.id,"status":self.status,"result":self.result})
    }
    fn live(&self) -> bool {
        matches!(
            self.status,
            "review"
                | "proposed"
                | "check_review"
                | "checking"
                | "applying"
                | "verifying"
                | "retry"
        )
    }
}
#[derive(Default)]
struct State {
    prefs: Preferences,
    http: Option<(String, tokio::task::JoinHandle<()>)>,
    ipc: Option<tokio::task::JoinHandle<()>>,
    pair_until: Option<Instant>,
    pair: Option<Pair>,
    binding: Option<Binding>,
    grants: HashMap<String, Grant>,
    jobs: Vec<Job>,
    last_check: Option<Instant>,
    last_compile: Option<Instant>,
    rate: Option<(Instant, u32)>,
    unauth_rate: Option<(Instant, u32)>,
    failure: Option<&'static str>,
}
impl State {
    fn prune(&mut self) {
        let now = Instant::now();
        if self.pair.as_ref().is_some_and(|p| p.until <= now) {
            self.pair = None;
        }
        if self.binding.as_ref().is_some_and(|b| b.until <= now) {
            self.binding = None;
        }
        self.grants.retain(|_, g| g.until.is_none_or(|t| t > now));
        let active = |owner: &str| {
            self.grants.values().any(|g| g.owner == owner)
                || self
                    .prefs
                    .clients
                    .iter()
                    .any(|c| c.id == owner && c.executable.is_some())
        };
        for j in &mut self.jobs {
            if matches!(j.status, "proposed" | "review" | "check_review")
                && (j.created.elapsed() >= Duration::from_secs(120) || !active(&j.owner))
            {
                j.status = "expired";
                j.plan = None;
            }
        }
        self.jobs
            .retain(|j| j.live() || j.created.elapsed() < Duration::from_secs(900));
    }
    fn replay(&self, owner: &str, key: &RequestKey) -> Result<Option<Value>> {
        for job in self.jobs.iter().filter(|job| job.owner == owner) {
            if let Some(payload) = job.requests.get(&key.id) {
                return if payload == &key.payload {
                    Ok(Some(job.json()))
                } else {
                    Err("request_conflict")
                };
            }
        }
        Ok(None)
    }
    fn reserve(
        &mut self,
        owner: &str,
        key: RequestKey,
        status: &'static str,
        result: Value,
        plan: Option<repair::Plan>,
    ) -> Result<Value> {
        self.prune();
        if !self.authorized(owner) {
            return Err("unauthorized");
        }
        // A proposal may have been prepared outside the state lock.
        if let Some(old) = self.replay(owner, &key)? {
            return Ok(old);
        }
        if self.jobs.len() >= 64
            || self
                .jobs
                .iter()
                .filter(|j| j.live() && j.owner == owner)
                .count()
                >= 3
        {
            return Err("busy");
        }
        // A revoked MCP client's already-running repair still belongs to that
        // client. Keep its desktop label locally, outside the protocol response.
        let display_name = self
            .prefs
            .clients
            .iter()
            .find(|c| c.id == owner)
            .map(|c| c.name.clone())
            .unwrap_or_else(|| format!("HTTP · {}", owner.get(..6).unwrap_or("…")));
        let job = Job {
            owner: owner.into(),
            display_name,
            id: id(),
            requests: HashMap::from([(key.id, key.payload)]),
            created: Instant::now(),
            status,
            result,
            plan,
            baseline: None,
        };
        let out = job.json();
        self.jobs.push(job);
        Ok(out)
    }
    fn authorized(&self, owner: &str) -> bool {
        !self.prefs.disabled
            && (self
                .grants
                .values()
                .any(|g| g.owner == owner && g.until.is_none_or(|t| t > Instant::now()))
                || self
                    .prefs
                    .clients
                    .iter()
                    .any(|c| c.id == owner && c.executable.is_some()))
    }
    fn rate(&mut self) -> Result<()> {
        let r = self.rate.get_or_insert((Instant::now(), 0));
        if r.0.elapsed() >= Duration::from_secs(10) {
            *r = (Instant::now(), 0)
        }
        r.1 += 1;
        if r.1 > 60 {
            return Err("rate_limited");
        }
        Ok(())
    }
    fn unauth_rate(&mut self) -> Result<()> {
        let r = self.unauth_rate.get_or_insert((Instant::now(), 0));
        if r.0.elapsed() >= Duration::from_secs(10) {
            *r = (Instant::now(), 0)
        }
        r.1 += 1;
        if r.1 > 60 {
            return Err("rate_limited");
        }
        Ok(())
    }
}
struct Inner {
    orch: Orchestrator,
    paths: VaultPaths,
    state: Mutex<State>,
    notify: Box<dyn Fn() + Send + Sync>,
    compile: Mutex<()>,
    execution: Mutex<()>,
    exit: tokio::sync::Notify,
    #[cfg(test)]
    cert: Option<reqwest::Certificate>,
    #[cfg(test)]
    fixture_connections: Mutex<Option<Vec<core_model::ConnectionRecord>>>,
    salt: String,
}
#[derive(Clone)]
pub struct Access(Arc<Inner>);

impl Access {
    pub fn new(
        orch: Orchestrator,
        paths: VaultPaths,
        notify: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        let prefs = vault::load_json_or_default(&paths.root.join("ai-access.json")).unwrap_or(
            Preferences {
                disabled: true,
                ..Default::default()
            },
        );
        Self(Arc::new(Inner {
            orch,
            paths,
            state: Mutex::new(State {
                prefs,
                ..Default::default()
            }),
            notify: Box::new(notify),
            compile: Mutex::new(()),
            execution: Mutex::new(()),
            exit: tokio::sync::Notify::new(),
            #[cfg(test)]
            cert: None,
            #[cfg(test)]
            fixture_connections: Mutex::new(None),
            salt: id(),
        }))
    }
    fn save(&self, state: &mut State, prefs: Preferences) -> Result<()> {
        // Registration binds before writing so we never save an unreachable
        // client. On failure retain the previous permissions and listener set.
        let saved = vault::save_json_atomic(&self.0.paths.root.join("ai-access.json"), &prefs);
        if saved.is_ok() {
            state.prefs = prefs;
        }
        if state.prefs.clients.is_empty()
            && let Some(listener) = state.ipc.take()
        {
            listener.abort();
        }
        saved.map_err(|_| "storage")
    }
    /// Withdrawn access ends now. A failed write is still reported, because
    /// the old permission would return after a restart.
    fn withdraw(&self, state: &mut State, prefs: Preferences) -> Result<()> {
        state.prefs = prefs.clone();
        self.save(state, prefs)
    }
    fn notify(&self) {
        (self.0.notify)()
    }
    /// Interrupt only the selector's network wait. The existing transaction
    /// still checks ownership before rolling back. A kernel reload cannot be
    /// bounded to the quit budget, so leave its journal for startup.
    pub async fn prepare_exit(&self) {
        let verifying_node = self.0.state.try_lock().is_ok_and(|s| {
            s.jobs
                .iter()
                .any(|j| j.status == "verifying" && j.result["action"] == "select_node")
        });
        if verifying_node {
            self.0.exit.notify_waiters();
            let _ = tokio::time::timeout(Duration::from_millis(300), self.0.execution.lock()).await;
        }
    }
    pub async fn resume(&self) {
        let mut s = self.0.state.lock().await;
        if !s.prefs.disabled && !s.prefs.clients.is_empty() && self.listen_ipc(&mut s).is_err() {
            s.failure = Some("ipc_unavailable")
        }
    }
    pub async fn desktop(
        &self,
        action: &str,
        item: &str,
        checks: bool,
        proposals: bool,
    ) -> Result<Value> {
        let mut s = self.0.state.lock().await;
        s.prune();
        let mut prefs = s.prefs.clone();
        match action {
            "status" => (),
            "enable" | "prepare_copy" | "copy" => {
                if action != "enable" {
                    if prefs.disabled {
                        return Err("disabled");
                    }
                    if s.pair.is_some() {
                        return Err("pair_pending");
                    }
                    if s.grants.len() >= 8 {
                        return Err("session_limit");
                    }
                }
                // Only commit after the clipboard write, and only for the listener
                // whose address was copied. A late reply must never restart it.
                if action == "copy" {
                    if s.http.as_ref().is_none_or(|(url, _)| url != item) {
                        return Err("address_changed");
                    }
                    s.pair_until = Some(Instant::now() + Duration::from_secs(300));
                } else if s.http.is_none() {
                    let listener = self.listen_http().await?;
                    if prefs.disabled {
                        prefs.disabled = false;
                        if let Err(e) = self.save(&mut s, prefs) {
                            listener.1.abort();
                            return Err(e);
                        }
                    }
                    s.http = Some(listener);
                }
            }
            "disable" => {
                let prefs = Preferences {
                    disabled: true,
                    ..Default::default()
                };
                if let Some((_, h)) = s.http.take() {
                    h.abort()
                }
                s.grants.clear();
                s.pair = None;
                s.pair_until = None;
                s.binding = None;
                s.failure = None;
                self.withdraw(&mut s, prefs)?;
            }
            "register" => {
                if prefs.disabled {
                    return Err("disabled");
                }
                if prefs.clients.len() >= 12 || item.trim().is_empty() || item.len() > 96 {
                    return Err("invalid_client");
                }
                self.listen_ipc(&mut s)?;
                prefs.clients.push(Client {
                    id: id(),
                    name: item.trim().into(),
                    executable: None,
                    checks,
                    proposals,
                });
                self.save(&mut s, prefs)?;
                s.failure = None;
            }
            "revoke" => {
                if s.pair
                    .as_ref()
                    .and_then(|p| p.approved.as_ref())
                    .is_some_and(|g| g.owner == item)
                {
                    s.pair = None;
                    s.pair_until = None;
                }
                if s.binding.as_ref().is_some_and(|b| b.client == item) {
                    s.binding = None;
                }
                s.grants.retain(|_, g| g.owner != item);
                if prefs.clients.iter().any(|c| c.id == item) {
                    prefs.clients.retain(|c| c.id != item);
                    self.withdraw(&mut s, prefs)?;
                }
            }
            "allow" | "deny" => {
                let yes = action == "allow";
                if s.pair
                    .as_ref()
                    .is_some_and(|p| p.id == item && p.approved.is_none())
                {
                    s.pair_until = None;
                    if yes {
                        s.pair.as_mut().unwrap().approved = Some(Grant {
                            owner: id(),
                            checks,
                            proposals,
                            until: None,
                        });
                    } else {
                        s.pair = None;
                    }
                } else if let Some(b) = s.binding.as_ref().filter(|b| b.id == item) {
                    if yes {
                        let c = prefs
                            .clients
                            .iter_mut()
                            .find(|c| c.id == b.client)
                            .ok_or("expired")?;
                        c.executable = Some(b.exe.clone());
                    } else {
                        prefs.clients.retain(|c| c.id != b.client);
                    }
                    self.save(&mut s, prefs)?;
                    s.binding = None;
                } else {
                    let j = s
                        .jobs
                        .iter_mut()
                        .find(|j| j.id == item && matches!(j.status, "review" | "check_review"))
                        .ok_or("expired")?;
                    if !yes {
                        j.status = "denied";
                        j.plan = None;
                    } else {
                        let plan = j.plan.take();
                        let jid = j.id.clone();
                        let spec = j.result.clone();
                        j.status = if plan.is_some() {
                            "applying"
                        } else {
                            "checking"
                        };
                        let this = self.clone();
                        let task = async move {
                            let permit = this.0.execution.try_lock();
                            let outcome = if permit.is_ok() {
                                if let Some(plan) = plan {
                                    this.execute(&jid, plan).await
                                } else {
                                    this.run_check(&jid, &spec).await
                                }
                            } else {
                                Err("busy")
                            };
                            if matches!(outcome, Err("recovery_pending")) {
                                repair::require_review(&this.0.paths);
                            }
                            drop(permit);
                            let mut s = this.0.state.lock().await;
                            if let Some(job) = s.jobs.iter_mut().find(|j| j.id == jid) {
                                match outcome {
                                    Ok((status, result)) => {
                                        job.status = status;
                                        job.result = result;
                                    }
                                    Err(code) => {
                                        job.status = "failed";
                                        job.result = json!({"error":code});
                                    }
                                }
                            }
                            drop(s);
                            this.notify();
                        };
                        #[cfg(all(test, target_os = "macos"))]
                        if let Ok(flag) = repair::FIXTURE_PF.try_with(|v| *v) {
                            tokio::spawn(repair::FIXTURE_PF.scope(flag, task));
                        } else {
                            tokio::spawn(task);
                        }
                        #[cfg(not(all(test, target_os = "macos")))]
                        tokio::spawn(task);
                    }
                }
            }
            "acknowledge" => {
                if s.jobs
                    .iter()
                    .any(|j| matches!(j.status, "applying" | "verifying" | "retry"))
                {
                    return Err("busy");
                }
                let _permit = self.0.execution.try_lock().map_err(|_| "busy")?;
                std::fs::remove_file(repair::journal(&self.0.paths)).map_err(|_| "storage")?;
            }
            _ => return Err("bad_request"),
        }
        s.prune();
        let mut pending = vec![];
        if let Some(p) = &s.pair
            && p.approved.is_none()
        {
            pending.push(json!({"kind":"pair","id":p.id,"code":p.code}))
        }
        if let Some(b) = &s.binding
            && let Some(c) = s.prefs.clients.iter().find(|c| c.id == b.client)
        {
            pending.push(json!({"kind":"bind","id":b.id,"name":c.name,"exe":b.exe,"checks":c.checks,"proposals":c.proposals}));
        }
        let mut recent = vec![];
        for j in &s.jobs {
            let name = &j.display_name;
            if matches!(j.status, "review" | "check_review") {
                pending.push(json!({"kind":j.status,"id":j.id,"name":name,"info":j.result,"diff":j.plan.as_ref().map(|p|p.diff())}));
            } else if j.status != "proposed" {
                recent.push(json!({"id":j.id,"name":name,"status":j.status,"result":j.result}));
            }
        }
        let clients=s.prefs.clients.iter().map(|c|json!({"id":c.id,"name":c.name,"bound":c.executable.is_some(),"checks":c.checks,"proposals":c.proposals})).collect::<Vec<_>>();
        let mut sessions = s
            .grants
            .values()
            .filter_map(|g| g.until.map(|t| g.desktop_session(t, false)))
            .collect::<Vec<_>>();
        if let Some(p) = &s.pair
            && let Some(grant) = &p.approved
        {
            sessions.push(grant.desktop_session(p.until, true));
        }
        let result = json!({"disabled":s.prefs.disabled,"url":s.http.as_ref().map(|h|&h.0),"clients":clients,"sessions":sessions,"pending":pending,"recent":recent,
            "executable":std::env::current_exe().ok(),"failure":s.failure,
            "recovery":repair::pending(&self.0.paths)&&!s.jobs.iter().any(|j|matches!(j.status,"verifying"|"applying"|"retry"))});
        drop(s);
        if action != "status" {
            self.notify();
        }
        Ok(result)
    }
    async fn progress(&self, jid: &str, status: &'static str) {
        if let Some(j) = self
            .0
            .state
            .lock()
            .await
            .jobs
            .iter_mut()
            .find(|j| j.id == jid)
        {
            j.status = status;
            if status == "retry" {
                j.result["retry_until"] = json!(Utc::now() + chrono::Duration::seconds(45));
            }
        }
        self.notify();
    }
}
pub(crate) use repair::{AppReload, pending, reconcile};

#[cfg(test)]
mod tests;
