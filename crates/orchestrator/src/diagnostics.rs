//! Local evidence only. Browsing the lab or the doctor never contacts a destination.
mod network;
use super::*;
use chrono::DateTime;
use core_model::{ConnectionRecord, RecoveryLedger};
use macos_net::{doctor, ledger};
use std::time::{Duration, Instant};

#[derive(Serialize)]
pub struct PathReport {
    #[serde(flatten)]
    trace: RuleLabTrace,
    evidence: PathEvidence,
}

#[derive(Serialize)]
struct PathEvidence {
    mode: RoutingMode,
    epoch: u64,
    observed_at: DateTime<Utc>,
    // Hash just the routing and DNS programs. Never include credentials or a runtime path.
    preview: Option<String>,
    applied: Option<String>,
    managed_digest: Option<String>,
    status: &'static str,
    started_at: Option<DateTime<Utc>>,
    chains: Vec<String>,
}

fn fingerprint(route: &Value, dns: Option<&Value>) -> Option<String> {
    let fields = (route, dns);
    Some(hex::encode(Sha256::digest(
        serde_json::to_vec(&fields).ok()?,
    )))
}

pub(super) fn unique_connection<'a>(
    input: &RuleLabInput,
    connections: &'a [ConnectionRecord],
    boundary: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(&'a ConnectionRecord, DateTime<Utc>), &'static str> {
    let port = input.port.ok_or("port_required")?;
    let name = input.target.trim().trim_end_matches('.');
    let literal = name
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .ok();
    let mut found = None;
    let mut unavailable = false;
    for record in connections {
        if !record.network.eq_ignore_ascii_case(&input.network)
            || record.destination_port.parse().ok() != Some(port)
            || !match literal {
                Some(ip) => {
                    record.host.is_empty() && record.destination_ip.parse().ok() == Some(ip)
                        || record.host.parse().ok() == Some(ip)
                }
                None => {
                    !name.is_empty() && record.host.trim_end_matches('.').eq_ignore_ascii_case(name)
                }
            }
        {
            continue;
        }
        if let Some(process) = input.process_name.as_deref() {
            let Some(actual) = record.process.as_deref() else {
                unavailable = true;
                continue;
            };
            if actual != process && actual.rsplit('/').next() != Some(process) {
                continue;
            }
        }
        let Ok(start) = DateTime::parse_from_rfc3339(&record.start) else {
            unavailable = true;
            continue;
        };
        let start = start.with_timezone(&Utc);
        if start < boundary
            || start > now
            || now - start > chrono::Duration::minutes(5)
            || record.chains.is_empty()
        {
            unavailable = true;
            continue;
        }
        if found.is_some() {
            return Err("ambiguous");
        }
        found = Some((record, start));
    }
    if unavailable {
        return Err("uncertain");
    }
    found.ok_or("absent")
}

impl Orchestrator {
    pub async fn inspect_path(
        &self,
        profile_id: &str,
        input: RuleLabInput,
    ) -> RouteResult<PathReport> {
        let (epoch, mode, client, config, boundary, paths, initial_status) = {
            let g = self.data.read().await;
            g.profile(profile_id)?;
            let (client, config, boundary, status) = match (&g.snapshot.tun, &g.snapshot.kernel) {
                (
                    TunState::Active {
                        profile_id: Some(id),
                        ..
                    },
                    _,
                ) if id == profile_id && g.snapshot.tun_proxy_ready => (
                    g.exit.tun_client.clone(),
                    Some(g.paths.run_dir.join(format!("{id}.tun.json"))),
                    g.route_changed_at,
                    "unavailable",
                ),
                (TunState::Active { .. }, _) => (None, None, g.route_changed_at, "unavailable"),
                (
                    _,
                    KernelState::Running {
                        profile_id: id,
                        started_at,
                        ..
                    },
                ) if id == profile_id => (
                    g.active_kernel.as_ref().map(|k| k.api_client.clone()),
                    g.active_kernel.as_ref().map(|k| k.config_path.clone()),
                    g.route_changed_at.max(*started_at),
                    "unavailable",
                ),
                (_, KernelState::Running { .. }) => {
                    (None, None, g.route_changed_at, "other_profile")
                }
                _ => (None, None, g.route_changed_at, "offline"),
            };
            (
                g.eval_route,
                g.snapshot.routing_mode,
                client,
                config,
                boundary,
                g.paths.clone(),
                status,
            )
        };
        let compiled = self.preview_compile_cached(profile_id).await?;
        let id = profile_id.to_owned();
        let file_task = tokio::task::spawn_blocking(move || {
            let trace = compiled.simulate(&input, mode);
            let compiled = compiled.output();
            let doc = &compiled.compiled_json;
            let mut runtime = config.as_ref().and_then(|p| {
                vault::load_json_or_default::<Option<Value>>(p)
                    .ok()
                    .flatten()
            });
            if let Some(runtime) = &mut runtime {
                rule_seeds::normalize(&paths.run_dir, runtime, doc);
            }
            let applied = runtime
                .as_ref()
                .and_then(|v| fingerprint(v.get("route")?, v.get("dns")));
            let (preview, managed) =
                match managed_rules::preview_route(&paths, &id, doc, runtime.as_ref()) {
                    Ok(Some((route, sha))) => (fingerprint(&route, doc.get("dns")), Some(sha)),
                    Ok(None) => (
                        doc.get("route")
                            .and_then(|r| fingerprint(r, doc.get("dns"))),
                        None,
                    ),
                    Err(_) => (None, None),
                };
            (trace, preview, applied, managed)
        });
        let snapshot = match client {
            Some(client) => tokio::time::timeout(Duration::from_secs(2), client.get_connections())
                .await
                .ok()
                .and_then(Result::ok),
            None => None,
        };
        let (trace, preview, applied, managed_digest) = file_task
            .await
            .map_err(|_| RouteError::new(FailureStage::ApiProbe, "Path evaluation failed"))?;
        let observed_at = Utc::now();
        if self.data.read().await.eval_route != epoch {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                "Network changed during comparison. Run again.",
            ));
        }
        let mut evidence = PathEvidence {
            mode,
            epoch,
            observed_at,
            preview,
            applied,
            managed_digest,
            status: initial_status,
            started_at: None,
            chains: vec![],
        };
        if let Some(snapshot) = snapshot {
            match unique_connection(&trace.query, &snapshot.connections, boundary, observed_at) {
                Ok((record, start)) => {
                    evidence.status = "observed";
                    evidence.started_at = Some(start);
                    // Clash lists the leaf first. Present the same order as the simulator.
                    evidence.chains = record.chains.iter().rev().cloned().collect();
                }
                Err(reason) => evidence.status = reason,
            }
        }
        Ok(PathReport { trace, evidence })
    }
}

#[derive(Serialize)]
pub struct Diagnosis {
    #[serde(flatten)]
    pub(super) report: DoctorReport,
    repair: Option<RepairPlan>,
}

#[derive(Serialize)]
struct RepairPlan {
    id: String,
    services: usize,
    expires_at: DateTime<Utc>,
}

pub(super) struct PendingRepair {
    id: String,
    epoch: u64,
    issued: Instant,
    expires_at: DateTime<Utc>,
    ledger: RecoveryLedger,
    baseline: Vec<NetworkServiceProxy>,
}

fn inactive(s: &RuntimeSnapshot) -> bool {
    matches!(s.kernel, KernelState::Stopped | KernelState::Error { .. })
        && matches!(s.tun, TunState::Disabled)
        && matches!(
            s.system_proxy,
            SystemProxyState::Disabled
                | SystemProxyState::Error { .. }
                | SystemProxyState::Active { .. }
        )
}

fn eligible(ledger: &RecoveryLedger, live: &[NetworkServiceProxy]) -> bool {
    // Another running instance must never lose its lease. Older sessions use the
    // existing startup reconciliation path, not this interactive retry.
    if ledger.owner_pid != std::process::id() || !doctor::owned(ledger, live) {
        return false;
    }
    let mut ports = std::collections::HashSet::new();
    for r in &ledger.services {
        let Some(port) = r.written.http_port.filter(|p| *p > 0) else {
            return false;
        };
        let target = macos_net::sysproxy::build_managed_proxy_target(
            &r.written,
            port,
            &r.written.bypass_domains,
        );
        if r.written.service_id != r.service_id
            || r.original.service_id != r.service_id
            || r.written.service_name != r.service_name
            || r.written != target
        {
            return false;
        }
        ports.insert(port);
    }
    ports
        .into_iter()
        .all(|p| doctor::listener_state(p) == Some(false))
}

fn expired() -> RouteError {
    RouteError::new(
        FailureStage::SystemProxyRestore,
        "Recovery conditions changed. Run diagnostics again.",
    )
}

impl PendingRepair {
    fn valid(&self, id: &str, epoch: u64) -> bool {
        self.id == id
            && self.epoch == epoch
            && self.issued.elapsed() < Duration::from_secs(60)
            && Utc::now() < self.expires_at
    }
}

fn advisory(
    report: &mut DoctorReport,
    id: &str,
    title: &str,
    expected: &str,
    actual: &str,
    hint: &str,
) {
    use core_model::CheckStatus;
    if report.overall == CheckStatus::Ok {
        report.overall = CheckStatus::Warning;
    }
    report.checks.push(core_model::DoctorCheckItem {
        id: id.into(),
        title: title.into(),
        status: CheckStatus::Warning,
        expected: expected.into(),
        actual: actual.into(),
        fix_hint: Some(hint.into()),
    });
}

fn include_recent_observations(data: &OrchestratorData, report: &mut DoctorReport) {
    if data.state.settings.tailscale.enabled
        && let Some((when, ts)) = &data.local_cache.tailscale
        && when.elapsed() < LOCAL_CACHE_TTL
        && (!ts.running || !ts.coexistence_ready)
    {
        advisory(
            report,
            "private",
            "Tailscale 私网",
            "组网在线且没有已知冲突",
            if ts.running {
                "兼容性尚未确认"
            } else {
                "无法确认私网在线"
            },
            "在本地网络中检查路由、出口节点和 MagicDNS。",
        );
    }
    let Some(ai) = &data.cached_ai_report else {
        return;
    };
    let Ok(t) = DateTime::parse_from_rfc3339(&ai.generated_at) else {
        return;
    };
    let age = Utc::now() - t.with_timezone(&Utc);
    if !(chrono::Duration::zero()..=chrono::Duration::minutes(5)).contains(&age)
        || t < data.route_changed_at
    {
        return;
    }
    for service in &ai.services {
        let title = match service.id.as_str() {
            "openai" => "GPT · Codex",
            "claude" => "Claude",
            "gemini" => "Gemini",
            "antigravity" => "Antigravity",
            _ => continue,
        };
        if service.cf_challenged
            || service
                .endpoints
                .iter()
                .any(|p| p.geo_blocked || matches!(p.status_code, Some(403 | 429)))
        {
            advisory(
                report,
                &format!("service-{}", service.id),
                title,
                "近期探测未发现访问限制",
                "近期出现验证、地区限制或限流",
                "在网络检测中单独复测此服务，无需重置系统网络。",
            );
        }
    }
}

impl Orchestrator {
    pub async fn doctor_with_plan(&self) -> RouteResult<Diagnosis> {
        self.diagnose(true).await
    }

    pub(super) async fn diagnose(&self, offer: bool) -> RouteResult<Diagnosis> {
        let (snap, epoch, paths, mut evidence) = {
            let g = self.data.read().await;
            let tun = matches!(g.snapshot.tun, TunState::Active { .. });
            let (runtime, since) = match (&g.snapshot.tun, &g.snapshot.kernel) {
                (
                    TunState::Active {
                        profile_id: Some(id),
                        ..
                    },
                    _,
                ) => (
                    Some(g.paths.run_dir.join(format!("{id}.tun.json"))),
                    g.route_changed_at,
                ),
                (_, KernelState::Running { started_at, .. }) if !tun => (
                    g.active_kernel.as_ref().map(|k| k.config_path.clone()),
                    g.route_changed_at.max(*started_at),
                ),
                _ => (None, g.route_changed_at),
            };
            let evidence = network::Evidence {
                runtime,
                tun,
                since,
                ring: if tun {
                    vec![]
                } else {
                    g.active_kernel
                        .as_ref()
                        .map(|k| k.recent_logs())
                        .unwrap_or_default()
                },
                owners: vec![],
            };
            (g.snapshot.clone(), g.eval_route, g.paths.clone(), evidence)
        };
        evidence.owners = self.traffic.recent_owners();
        let revision = snap.revision;
        let (mut report, material) = tokio::task::spawn_blocking(move || {
            let system = NativeSystemProxyBackend
                .list_services()
                .and_then(|l| ledger::load_ledger(&paths.recovery_ledger).map(|r| (l, r)));
            let mut report = match &system {
                Ok((live, ledger)) => doctor::inspect(&snap, Some(live), ledger.as_ref()),
                Err(_) => doctor::inspect(&snap, None, None),
            };
            // Only the interactive doctor receives local hostnames and process
            // names. CLI exports and the AI tools get counts without identifiers.
            evidence.check(&paths.run_dir, &mut report, offer);
            let Ok((live, ledger)) = system else {
                return (report, None);
            };
            if let KernelState::Running { profile_id, .. } = &snap.kernel
                && vault::load_json_or_default::<Option<Value>>(
                    &paths.profile_runtime_path(profile_id),
                )
                .and_then(|doc| {
                    managed_rules::verify_rollback(&paths, profile_id, &doc.ok_or_else(expired)?)
                })
                .is_err()
            {
                advisory(
                    &mut report,
                    "rules",
                    "托管规则",
                    "文件摘要和运行配置一致",
                    "无法核实托管规则版本",
                    "在分流覆写中检查来源、重新验证或回退。",
                );
            }
            let material = ledger
                .filter(|l| offer && inactive(&snap) && eligible(l, &live))
                .map(|l| (l, live));
            (report, material)
        })
        .await
        .map_err(|_| RouteError::new(FailureStage::SystemProxyRead, "Diagnostics failed"))?;
        if !offer {
            return Ok(Diagnosis {
                report,
                repair: None,
            });
        }
        let mut g = self.data.write().await;
        if g.eval_route != epoch || g.snapshot.revision != revision {
            return Err(expired());
        }
        include_recent_observations(&g, &mut report);
        let repair = material.map(|(ledger, baseline)| {
            let id = uuid::Uuid::new_v4().to_string();
            let expires_at = Utc::now() + chrono::Duration::seconds(60);
            let services = ledger.services.len();
            g.pending_repair = Some(PendingRepair {
                id: id.clone(),
                issued: Instant::now(),
                epoch,
                expires_at,
                ledger,
                baseline,
            });
            RepairPlan {
                id,
                services,
                expires_at,
            }
        });
        if repair.is_none() {
            g.pending_repair = None;
        }
        Ok(Diagnosis { report, repair })
    }

    pub async fn apply_doctor_repair(&self, id: String) -> RouteResult<()> {
        let _op = self.op_lock.lock().await;
        let (plan, path) = {
            let mut g = self.data.write().await;
            let plan = g
                .pending_repair
                .take_if(|p| p.id == id)
                .ok_or_else(expired)?;
            if !plan.valid(&id, g.eval_route) || !inactive(&g.snapshot) || g.active_kernel.is_some()
            {
                return Err(expired());
            }
            (plan, g.paths.recovery_ledger.clone())
        };
        let count = plan.ledger.services.len();
        let start = Instant::now();
        let data = self.data.clone();
        let result = tokio::task::spawn_blocking(move || {
            let backend = NativeSystemProxyBackend;
            let live = backend.list_services()?;
            if live != plan.baseline
                || !eligible(&plan.ledger, &live)
                || !plan.valid(&id, data.blocking_read().eval_route)
            {
                return Err(expired());
            }
            SystemProxyController::new(backend).restore_if_unchanged(
                &path,
                &plan.ledger,
                &plan.baseline,
            )
        })
        .await
        .map_err(|_| expired())?;
        let mut g = self.data.write().await;
        let verified = match result {
            Ok(r)
                if r.conflicts.is_empty()
                    && r.restored_services.len() == count
                    && r.remaining_ledger.is_none() =>
            {
                g.snapshot.system_proxy = SystemProxyState::Disabled;
                Ok(())
            }
            Ok(r) => {
                g.snapshot.system_proxy = SystemProxyState::Conflict {
                    conflicts: r.conflicts,
                };
                Err(expired())
            }
            Err(e) => Err(e),
        };
        tracing::info!(
            services = count,
            elapsed_ms = start.elapsed().as_millis(),
            verified = verified.is_ok(),
            "Doctor proxy restore"
        );
        self.publish_locked(&mut g);
        verified
    }
}

fn check_failure() -> RouteError {
    RouteError::new(
        FailureStage::KernelPreflight,
        "Kernel integrity or isolated check failed",
    )
}

/// Hash the private copy and execute exactly those bytes. The registered path
/// can be replaced by a concurrent update. Never read an unbounded binary.
pub(super) async fn isolated_kernel(
    kernel: KernelVersionRecord,
) -> RouteResult<(tempfile::TempDir, PathBuf)> {
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        const MAX: u64 = 256 * 1024 * 1024;
        let mut builder = tempfile::Builder::new();
        builder.prefix("nr-check-");
        #[cfg(unix)]
        builder.permissions(std::fs::Permissions::from_mode(0o700));
        let dir = builder.tempdir()
            .map_err(|_| check_failure())?;
        let executable = dir.path().join(singbox_manager::kernel_registry::KERNEL_FILENAME);
        let mut options = std::fs::File::options();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(nix::libc::O_NONBLOCK);
        }
        let file = options.read(true).open(kernel.path)
            .map_err(|_| check_failure())?;
        if !file.metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX) {
            return Err(check_failure());
        }
        let mut output = std::fs::File::create_new(&executable).map_err(|_| check_failure())?;
        let len =
            std::io::copy(&mut file.take(MAX + 1), &mut output).map_err(|_| check_failure())?;
        if len == 0 || len > MAX {
            return Err(check_failure());
        }
        let mut digest = Sha256::new();
        let mut copy = std::fs::File::open(&executable).map_err(|_| check_failure())?;
        std::io::copy(&mut copy, &mut digest).map_err(|_| check_failure())?;
        if hex::encode(digest.finalize()) != kernel.sha256 {
            return Err(check_failure());
        }
        #[cfg(unix)]
        output
            .set_permissions(std::fs::Permissions::from_mode(0o500))
            .map_err(|_| check_failure())?;
        Ok((dir, executable))
    })
    .await
    .map_err(|_| check_failure())?
}

#[derive(Serialize)]
pub struct EmbeddedCheck {
    version: String,
    pub accepted: bool,
}

impl Orchestrator {
    /// Check syntax in an isolated temporary directory. No "run", no new identity,
    /// no credentials, no login URL, no external control server or network interface.
    pub async fn check_embedded_support(&self) -> RouteResult<EmbeddedCheck> {
        let _check = self
            .embedded_check
            .try_lock()
            .map_err(|_| check_failure())?;
        let kernel = {
            let g = self.data.read().await;
            g.state
                .kernels
                .iter()
                .find(|k| Some(&k.id) == g.state.active_kernel_id.as_ref())
                .cloned()
                .ok_or_else(|| {
                    RouteError::new(
                        FailureStage::KernelPreflight,
                        "No sing-box kernel configured",
                    )
                })?
        };
        let version = kernel.version.clone();
        let (dir, executable) = isolated_kernel(kernel.clone()).await?;
        let config = serde_json::json!({"endpoints":[{
            "type":"tailscale", "tag":"embedded-check", "state_directory":dir.path().join("identity"),
            "control_url":"https://127.0.0.1:1", "system_interface":false, "hostname":"nodalroute-check"
        }]});
        for (name, body) in [
            ("base.json", "{}".to_string()),
            ("trial.json", config.to_string()),
            (
                "negative.json",
                r#"{"endpoints":[{"type":"invalid-negative-control"}]}"#.into(),
            ),
        ] {
            std::fs::write(dir.path().join(name), body).map_err(|_| check_failure())?;
        }
        let check = |name: &str| {
            let mut cmd = singbox_manager::process_guard::kernel_command(&executable);
            cmd.kill_on_drop(true)
                .current_dir(dir.path())
                .env_clear()
                .env("HOME", dir.path())
                .args(["check", "--disable-color", "-c", name])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            async move {
                tokio::time::timeout(Duration::from_secs(8), cmd.status())
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .and_then(|s| s.code())
                    .ok_or_else(|| {
                        RouteError::new(FailureStage::KernelPreflight, "Isolated check failed")
                    })
            }
        };
        if check("base.json").await? != 0 || check("negative.json").await? == 0 {
            return Err(RouteError::new(
                FailureStage::KernelPreflight,
                "Inconclusive kernel check",
            ));
        }
        let accepted = check("trial.json").await? == 0;
        let g = self.data.read().await;
        if g.state.active_kernel_id.as_ref() != Some(&kernel.id)
            || !g
                .state
                .kernels
                .iter()
                .any(|k| k.id == kernel.id && k.sha256 == kernel.sha256)
        {
            return Err(check_failure());
        }
        Ok(EmbeddedCheck { version, accepted })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn evidence_needs_one_fresh_exact_match() {
        let now = Utc::now();
        let input = RuleLabInput {
            target: "Example.org.".into(),
            port: Some(443),
            network: "tcp".into(),
            process_name: Some("App".into()),
        };
        let mut c = ConnectionRecord {
            host: "example.org".into(),
            source_ip: "".into(),
            source_port: "".into(),
            network: "tcp".into(),
            destination_port: "443".into(),
            start: now.to_rfc3339(),
            process: Some("/Applications/App".into()),
            chains: vec!["Tokyo".into()],
            rule: "".into(),
            id: "1".into(),
            rule_payload: "".into(),
            destination_ip: "".into(),
            upload: 0,
            download: 0,
        };
        let inspect =
            |conns: &[ConnectionRecord]| unique_connection(&input, conns, now, now).map(|_| ());
        assert!(inspect(&[c.clone()]).is_ok());
        assert_eq!(inspect(&[c.clone(), c.clone()]), Err("ambiguous"));
        c.network = "udp".into();
        assert_eq!(inspect(&[c.clone()]), Err("absent"));
        c.network = "tcp".into();
        c.start = (now - chrono::Duration::seconds(1)).to_rfc3339();
        assert_eq!(inspect(&[c.clone()]), Err("uncertain"));
        c.host = "foo.example.org".into();
        assert_eq!(inspect(&[c]), Err("absent"));
    }

    #[tokio::test]
    async fn repair_is_single_use_and_epoch_bound() {
        let dir = tempfile::tempdir().unwrap();
        let orch = Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().into()).unwrap())
            .unwrap();
        let mut pending = PendingRepair {
            id: "a".into(),
            epoch: 5,
            issued: Instant::now(),
            expires_at: Utc::now() + chrono::Duration::minutes(1),
            ledger: ledger::new_ledger(vec![]),
            baseline: vec![],
        };
        assert!(pending.valid("a", 5));
        assert!(!pending.valid("a", 6));
        assert!(!pending.valid("a", 7));
        assert!(!pending.valid("b", 5));
        pending.issued -= Duration::from_secs(61);
        assert!(!pending.valid("a", 5));
        orch.data.write().await.pending_repair = Some(pending);
        assert!(orch.apply_doctor_repair("old".into()).await.is_err());
        assert!(orch.data.read().await.pending_repair.is_some());
        for _ in 0..2 {
            assert!(orch.apply_doctor_repair("a".into()).await.is_err());
            assert!(orch.data.read().await.pending_repair.is_none());
        }
    }

    #[tokio::test]
    #[ignore = "requires a trusted NODAL_ROUTE_TEST_SING_BOX with Tailscale support"]
    async fn embedded_syntax_only() {
        let dir = tempfile::tempdir().unwrap();
        let orch = Orchestrator::open_with_paths(VaultPaths::from_root(dir.path().into()).unwrap())
            .unwrap();
        let path = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
        orch.register_kernel("trial".into(), path, KernelSource::CustomBinary)
            .await
            .unwrap();
        let first = orch.embedded_check.lock().await;
        assert!(orch.check_embedded_support().await.is_err());
        drop(first);
        assert!(orch.check_embedded_support().await.unwrap().accepted);
        orch.data.write().await.state.kernels[0].sha256.clear();
        assert!(orch.check_embedded_support().await.is_err());
    }
}
