//! Offline mock tests for self-hosted sing-box management.
//! Never spawns real OpenSSH, never touches network, and never reads user home/keys.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use core_model::{
    FailureStage, HardeningOutcomeStatus, RouteError, RouteResult, SelfHostedProtocol,
    SshTargetConfig, validate_backup_id,
};
use serde_json::{Value, json};

use crate::Orchestrator;
use crate::pinning::LeafHandshakeVerification;
use crate::vault::VaultPaths;

use super::SelfHostedRuntime;
use super::scripts::{
    DIAGNOSE_SCRIPT, HARDENING_DISARM_SCRIPT, HARDENING_ROLLBACK_SCRIPT, MONITOR_SCRIPT,
    build_hardening_apply_script,
};
use super::ssh::{
    SshCommandOutput, SshCommandRequest, SshExecFuture, SshExecutor, build_openssh_args,
    classify_ssh_failure, sanitize_ssh_message, validate_remote_command,
};

struct MockSshExecutor {
    responses: Mutex<VecDeque<RouteResult<SshCommandOutput>>>,
    recorded: Mutex<Vec<SshCommandRequest>>,
}

impl MockSshExecutor {
    fn new(responses: Vec<RouteResult<SshCommandOutput>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn commands(&self) -> Vec<String> {
        self.recorded
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.remote_command.clone())
            .collect()
    }
}

impl SshExecutor for MockSshExecutor {
    fn execute<'a>(&'a self, request: SshCommandRequest) -> SshExecFuture<'a> {
        let request_id = request.remote_command.split_whitespace().nth(4).map(str::to_owned);
        self.recorded.lock().unwrap().push(request);
        let mut next = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(RouteError::new(FailureStage::NetProbe, "unexpected ssh call")));
        if let (Ok(reply), Some(id)) = (&mut next, request_id) {
            reply.stdout = reply.stdout.replace("$REQUEST_ID", &id);
        }
        Box::pin(async move { next })
    }
}

fn ok_out(stdout: Value) -> RouteResult<SshCommandOutput> {
    Ok(SshCommandOutput {
        exit_code: 0,
        stdout: stdout.to_string(),
        stderr: String::new(),
        truncated: false,
    })
}

fn sample_profile_json() -> String {
    json!({
        "outbounds": [
            {"type": "selector", "tag": "Proxy", "outbounds": ["Self-HY2", "Self-SS"]},
            {
                "type": "hysteria2",
                "tag": "Self-HY2",
                "server": "198.51.100.20",
                "server_port": 24443,
                "password": "fixture-hy2-password-0001",
                "obfs": {"type": "salamander", "password": "fixture-salamander-0001"},
                "tls": {"enabled": true, "server_name": "cdn.example.com", "insecure": true}
            },
            {
                "type": "shadowsocks",
                "tag": "Self-SS",
                "server": "198.51.100.20",
                "server_port": 8080,
                "method": "2022-blake3-aes-128-gcm",
                "password": "Zml4dHVyZS1zcy1rZXktMTY="
            },
            {"type": "direct", "tag": "direct"}
        ],
        "route": {"final": "Proxy"}
    })
    .to_string()
}

fn mock_audit_payload(
    proto: &str,
    port: u16,
    hardened: bool,
    extra_units: Vec<&str>,
    cert_path: Option<&str>,
) -> Value {
    let is_hy2 = proto == "hysteria2";
    let mut perms = vec![json!({
        "role": "config",
        "path": "/etc/sing-box/config.json",
        "exists": true,
        "mode_octal": "0640",
        "owner": "root",
        "group": "sing-box",
        "world_readable": false,
        "world_writable": false,
        "group_writable": false
    })];
    if is_hy2 {
        let cp = cert_path.unwrap_or("/etc/sing-box/certs/cert.pem");
        perms.push(json!({
            "role": "tls_certificate",
            "path": cp,
            "exists": true,
            "mode_octal": "0644",
            "owner": "root",
            "group": "sing-box",
            "world_readable": true,
            "world_writable": false,
            "group_writable": false
        }));
        perms.push(json!({
            "role": "tls_private_key",
            "path": "/etc/sing-box/certs/key.pem",
            "exists": true,
            "mode_octal": "0640",
            "owner": "root",
            "group": "sing-box",
            "world_readable": false,
            "world_writable": false,
            "group_writable": false
        }));
    }
    json!({
        "deployment": {
            "os_id": "debian",
            "os_pretty": "Debian GNU/Linux 13 (trixie)",
            "is_debian": true,
            "systemd_available": true,
            "unit_name": "sing-box.service",
            "unit_load_state": "loaded",
            "unit_active_state": "active",
            "unit_sub_state": "running",
            "unit_fragment_path": "/usr/lib/systemd/system/sing-box.service",
            "unit_dropins": if hardened {
                vec!["/etc/systemd/system/sing-box.service.d/90-nodalroute-hardening.conf"]
            } else {
                vec![]
            },
            "dropin_details": [],
            "config_path": "/etc/sing-box/config.json",
            "config_exists": true,
            "config_mode": "single_file",
            "has_state_dir_flag": false,
            "config_dir_extra_json": [],
            "single_file_deployment": true,
            "other_singbox_units": extra_units,
            "exec_start_summary": "{ path=/usr/bin/sing-box ; argv[]=/usr/bin/sing-box run -c /etc/sing-box/config.json }",
            "state_digest": "c".repeat(64),
            "recovery_digest": "d".repeat(64),
            "can_privilege_escalate": true
        },
        "version": {
            "sing_box_version": "sing-box version 1.14.9",
            "binary_path": "/usr/bin/sing-box"
        },
        "isolation": {
            "service_user": "sing-box",
            "service_group": "sing-box",
            "runs_as_root": false,
            "no_new_privileges": hardened,
            "protect_system": if hardened { "strict" } else { "no" },
            "protect_home": if hardened { "yes" } else { "no" },
            "private_tmp": hardened,
            "private_devices": hardened,
            "protect_kernel_tunables": hardened,
            "protect_kernel_modules": hardened,
            "protect_kernel_logs": hardened,
            "protect_control_groups": hardened,
            "restrict_suid_sgid": hardened,
            "lock_personality": hardened,
            "restrict_namespaces": hardened,
            "system_call_architectures": if hardened { Some("native") } else { None },
            "umask": if hardened { Some("0077") } else { Some("0022") },
            "capability_bounding_set": "",
            "nodalroute_dropin_present": hardened,
            "nodalroute_backup_count": if hardened { 1 } else { 0 },
            "latest_backup_restored": false,
            "latest_backup_id": if hardened { Some("nr_20261218010101_abcd1234") } else { None },
            "restorable_backup_id": if hardened { Some("nr_20261218010101_abcd1234") } else { None }
        },
        "permissions": perms,
        "firewall": {
            "backend": "ufw",
            "active": true,
            "default_incoming": "deny",
            "note": null
        },
        "listeners": {
            "matched_inbound": {
                "inbound_type": proto,
                "tag": if is_hy2 { "hy2-in" } else { "ss-in" },
                "listen": "::",
                "listen_port": port,
                "protocol_family": if is_hy2 { "udp" } else { "tcp" },
                "ss_method": if is_hy2 { Value::Null } else { json!("2022-blake3-aes-128-gcm") },
                "is_ss_2022": if is_hy2 { Value::Null } else { json!(true) },
                "has_salamander_obfs": if is_hy2 { json!(true) } else { Value::Null },
                "has_masquerade": if is_hy2 { json!(true) } else { Value::Null }
            },
            "all_inbounds": [
                {"inbound_type": "shadowsocks", "tag": "ss-in", "listen_port": 8080, "protocol_family": "tcp"},
                {"inbound_type": "hysteria2", "tag": "hy2-in", "listen_port": 24443, "protocol_family": "udp"}
            ],
            "listening_ports": [{
                "proto": if is_hy2 { "udp" } else { "tcp" },
                "bind_addr": "::",
                "port": port,
                "is_loopback": false,
                "process_matches_singbox": true
            }],
            "clash_api_enabled": false,
            "clash_api_listen": null,
            "clash_api_has_secret": null,
            "clash_api_exposed_externally": false
        },
        "tls": {
            "applicable": is_hy2,
            "enabled": if is_hy2 { json!(true) } else { Value::Null },
            "cert_path": if is_hy2 { json!(cert_path.unwrap_or("/etc/sing-box/certs/cert.pem")) } else { Value::Null },
            "key_path_configured": is_hy2,
            "leaf_sha256": if is_hy2 { json!("a".repeat(64)) } else { Value::Null },
            "spki_sha256_b64": if is_hy2 { json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") } else { Value::Null },
            "subject_cn": if is_hy2 { json!("cdn.example.com") } else { Value::Null },
            "san_dns_names": if is_hy2 { json!(["cdn.example.com"]) } else { json!([]) },
            "not_before": if is_hy2 { json!("Dec 01 00:00:00 2026 GMT") } else { Value::Null },
            "not_after": if is_hy2 { json!("Dec 01 00:00:00 2027 GMT") } else { Value::Null },
            "days_until_expiry": if is_hy2 { json!(340) } else { Value::Null },
            "self_signed": if is_hy2 { json!(true) } else { Value::Null },
            "is_ca": if is_hy2 { json!(false) } else { Value::Null }
        },
        "auth": {
            "protocol": proto,
            "ss_method": if is_hy2 { Value::Null } else { json!("2022-blake3-aes-128-gcm") },
            "ss_2022_enabled": if is_hy2 { Value::Null } else { json!(true) },
            "user_count": 1,
            "salamander_enabled": if is_hy2 { json!(true) } else { Value::Null },
            "password_present": true,
            "password_length_ok": true,
            "weak_findings": []
        }
    })
}

/// Exact Debian 13 real-scenario fixture:
/// `/usr/bin/sing-box -D /var/lib/sing-box -C /etc/sing-box run`, sole `config.json` + cert subdir,
/// existing `20-sg-edison-hardening.conf` with empty `CapabilityBoundingSet=`, non-root `sing-box`,
/// `0640 root:sing-box`, dual inbounds SS2022 TCP 8080 + HY2 UDP 24443 Salamander.
fn mock_debian13_edison_audit(
    proto: &str,
    port: u16,
    after_nodalroute_dropin: bool,
    extra_json: Vec<&str>,
    dropin_compatible: bool,
    include_dropin_detail: bool,
) -> Value {
    let mut v = mock_audit_payload(proto, port, after_nodalroute_dropin, vec![], None);
    let mut dropins = vec!["/etc/systemd/system/sing-box.service.d/20-sg-edison-hardening.conf"];
    if after_nodalroute_dropin {
        dropins.push("/etc/systemd/system/sing-box.service.d/90-nodalroute-hardening.conf");
    }
    v["deployment"]["config_mode"] = json!("config_dir_single_json");
    v["deployment"]["has_state_dir_flag"] = json!(true);
    v["deployment"]["config_dir_extra_json"] = json!(extra_json);
    v["deployment"]["single_file_deployment"] = json!(extra_json.is_empty());
    v["deployment"]["exec_start_summary"] = json!(
        "{ path=/usr/bin/sing-box ; argv[]=/usr/bin/sing-box -D /var/lib/sing-box -C /etc/sing-box run }"
    );
    v["deployment"]["unit_dropins"] = json!(dropins);
    v["deployment"]["dropin_details"] = if include_dropin_detail {
        json!([{
            "path": "/etc/systemd/system/sing-box.service.d/20-sg-edison-hardening.conf",
            "compatible_pure_hardening": dropin_compatible,
            "directives": [
                "CapabilityBoundingSet=",
                "NoNewPrivileges=yes",
                "ProtectSystem=strict",
                "ProtectHome=yes",
                "PrivateTmp=yes",
                "PrivateDevices=yes"
            ],
            "rejected_reason": if dropin_compatible { Value::Null } else { json!("non_hardening_directive:ExecStart") }
        }])
    } else {
        json!([])
    };
    // 20-sg-edison-hardening.conf ALREADY enforces these 6 even BEFORE 90-nodalroute-hardening.conf:
    v["isolation"]["no_new_privileges"] = json!(true);
    v["isolation"]["protect_system"] = json!("strict");
    v["isolation"]["protect_home"] = json!("yes");
    v["isolation"]["private_tmp"] = json!(true);
    v["isolation"]["private_devices"] = json!(true);
    v["isolation"]["capability_bounding_set"] = json!("");
    v
}

fn ssh_cfg() -> SshTargetConfig {
    SshTargetConfig {
        direct_management: false,
        user: "admin".into(),
        host: "198.51.100.20".into(),
        port: 2222,
    }
}

#[test]
fn ssh_direct_management_is_opt_in_and_endpoint_scoped() {
    let mut target: SshTargetConfig = serde_json::from_value(json!({
        "user":"admin", "host":"198.51.100.20", "port":22
    })).unwrap();
    assert!(!target.direct_management);
    assert!(serde_json::to_value(&target).unwrap().get("direct_management").is_none());
    assert!(!build_openssh_args(&target, "sh -s -- audit hysteria2 24443").unwrap().iter().any(|s| s == "-B"));
    let ep = core_model::SelfHostedEndpoint::new(SelfHostedProtocol::Hysteria2, &target.host, 24443, None);
    target.direct_management = true;
    assert!(super::ensure_ssh_scope(&target, &ep).is_ok());
    target.host = "198.51.100.21".into();
    assert!(super::ensure_ssh_scope(&target, &ep).is_err());
    target.host = "other.example.com".into();
    assert!(target.normalized().is_err());
}

#[test]
fn openssh_args_enforce_hardening_and_reject_injection() {
    let args = build_openssh_args(&ssh_cfg(), "sh -s -- audit hysteria2 24443").unwrap();
    let pairs: Vec<(&str, &str)> = args
        .windows(2)
        .map(|w| (w[0].as_str(), w[1].as_str()))
        .collect();
    assert!(pairs.contains(&("-F", "none")));
    assert!(pairs.contains(&("-o", "BatchMode=yes")));
    assert!(pairs.contains(&("-o", "StrictHostKeyChecking=yes")));
    assert!(pairs.contains(&("-o", "ForwardAgent=no")));
    assert!(pairs.contains(&("-o", "ForwardX11=no")));
    assert!(pairs.contains(&("-o", "ClearAllForwardings=yes")));
    assert!(pairs.contains(&("-o", "PermitLocalCommand=no")));
    assert!(pairs.contains(&("-o", "ProxyCommand=none")));
    assert!(pairs.contains(&("-o", "ProxyJump=none")));
    assert!(pairs.contains(&("-o", "ControlMaster=no")));
    assert!(pairs.contains(&("-o", "Tunnel=no")));
    assert!(pairs.contains(&("-p", "2222")));
    assert!(pairs.contains(&("-l", "admin")));
    assert!(pairs.contains(&("--", "198.51.100.20")));

    for bad in [
        SshTargetConfig { direct_management: false, user: "-oProxyCommand=id".into(), host: "198.51.100.20".into(), port: 22 },
        SshTargetConfig { direct_management: false, user: "root;id".into(), host: "198.51.100.20".into(), port: 22 },
        SshTargetConfig { direct_management: false, user: "root".into(), host: "-oProxyCommand=id".into(), port: 22 },
        SshTargetConfig { direct_management: false, user: "root".into(), host: "127.0.0.1".into(), port: 22 },
        SshTargetConfig { direct_management: false, user: "root".into(), host: "localhost".into(), port: 22 },
        SshTargetConfig { direct_management: false, user: "root".into(), host: "198.51.100.20".into(), port: 0 },
    ] {
        assert!(build_openssh_args(&bad, "sh -s -- audit hysteria2 24443").is_err());
    }

    assert!(validate_remote_command("rm -rf /").is_err());
    assert!(validate_remote_command("sh -s -- audit hysteria2 24443; id").is_err());
    assert!(validate_remote_command("sh -s -- audit $(id)").is_err());
    assert!(validate_backup_id("../etc").is_err());
    assert!(validate_backup_id("nr_20261218_abcd1234").is_ok());
}

#[test]
fn ssh_error_redaction_strips_private_keys_and_secrets() {
    let raw = "password=supersecret token=abc123\n-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETKEYDATA\n-----END OPENSSH PRIVATE KEY-----\nhttps://user:pass@example.com/sub";
    let clean = sanitize_ssh_message(raw, 500);
    assert!(!clean.contains("supersecret"));
    assert!(!clean.contains("SECRETKEYDATA"));
    assert!(!clean.contains("user:pass"));
    assert!(clean.contains("[REDACTED-PRIVATE-KEY]"));

    let hk_err = classify_ssh_failure(255, "Host key verification failed.");
    assert!(hk_err.message.contains("StrictHostKeyChecking=yes"));
    let auth_err = classify_ssh_failure(255, "Permission denied (publickey).");
    assert!(auth_err.message.contains("BatchMode=yes"));
}

#[test]
fn apply_and_rollback_scripts_enforce_step_checks_locking_and_no_active_rollback_kill() {
    let dropin = "# Managed by NodalRoute (minimal reversible security drop-in for sing-box.service)\n[Service]\nProtectKernelTunables=yes\nUMask=0077\n";
    let apply_script = build_hardening_apply_script(dropin);
    assert!(!apply_script.contains("if ! apply_and_verify"));
    assert!(apply_script.contains("flock -n 9"));
    assert!(apply_script.contains("ACTUAL_DIGEST"));
    assert!(apply_script.contains(r#"systemctl is-active --quiet "${ROLLBACK_UNIT}.timer""#));
    assert!(apply_script.contains(r#""$SB_BIN" -D "$STATE_DIR" -C "$CFG_DIR" check"#));
    assert!(!apply_script.contains("chmod \"$CFG_CHMOD\""));

    assert!(HARDENING_DISARM_SCRIPT.contains("flock -w 15 9"));
    assert!(HARDENING_DISARM_SCRIPT.contains("commit_deadline_expired"));
    assert!(HARDENING_DISARM_SCRIPT.contains("already_rolled_back"));

    assert!(HARDENING_ROLLBACK_SCRIPT.contains("flock -w 20 9"));
    assert!(HARDENING_ROLLBACK_SCRIPT.contains("stale_backup_rejected"));
    // Rollback must NEVER stop an already-running rollback service!
    assert!(!HARDENING_ROLLBACK_SCRIPT.contains(r#"${ROLLBACK_UNIT}.service"#));
}

#[tokio::test]
async fn debian13_config_dir_and_existing_pure_hardening_dropin_scenario() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let ssh = Arc::new(MockSshExecutor::new(vec![
        ok_out(mock_debian13_edison_audit("hysteria2", 24443, false, vec![], true, true)),
        ok_out(json!({"ok":true,"rolled_back":false,"backup_id":"$REQUEST_ID","timer_unit":"nodalroute-rollback-$REQUEST_ID.timer"})),
        ok_out(mock_debian13_edison_audit("hysteria2", 24443, true, vec![], true, true)),
        ok_out(json!({"ok":true,"disarmed":true,"backup_id":"$REQUEST_ID"})),
    ]));
    let fwd = Arc::new(|tag: &str| {
        assert_eq!(tag, "Self-HY2");
        Ok(41u64)
    });
    let orch = Orchestrator::open_with_paths(paths)
        .unwrap()
        .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh.clone(), None, Some(fwd)));
    let profile = orch
        .import_profile_text("deb13".into(), sample_profile_json(), None)
        .await
        .unwrap();
    orch.mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh_cfg()))
        .await
        .unwrap();

    let audit = orch.audit_self_hosted_node(&profile.id, "Self-HY2").await.unwrap();
    assert!(audit.hardening_eligible, "blockers: {:?}", audit.hardening_blockers);
    assert_eq!(audit.deployment.config_mode, "config_dir_single_json");
    assert!(audit.deployment.has_state_dir_flag);
    assert_eq!(audit.listeners.all_inbounds.len(), 2);

    // A previous rollback marker, a changed file or an inactive unit cannot
    // authorize switching back after a lost management session.
    let mut recovery = audit.clone();
    let id = Some("nr_current");
    let digest = audit.deployment.recovery_digest.as_deref().unwrap();
    recovery.deployment.state_digest = Some("e".repeat(64));
    recovery.isolation.latest_backup_id = id.map(str::to_owned);
    recovery.isolation.latest_backup_restored = Some(true);
    assert!(super::maintenance::restored(&recovery, id, digest));
    assert!(!super::maintenance::restored(&recovery, Some("nr_old"), digest));
    recovery.isolation.restored_backup_ids = vec!["nr_current".into(), "nr_old".into()];
    assert!(super::maintenance::restored(&recovery, Some("nr_old"), digest));
    recovery.isolation.restored_backup_ids.clear();
    assert!(!super::maintenance::restored(&recovery, id, "different"));
    recovery.isolation.latest_backup_restored = None;
    assert!(!super::maintenance::restored(&recovery, id, digest));
    recovery.isolation.latest_backup_restored = Some(true);
    recovery.deployment.unit_active_state = "inactive".into();
    assert!(!super::maintenance::restored(&recovery, id, digest));

    let preview = orch
        .preview_self_hosted_hardening(&profile.id, "Self-HY2", Some(90))
        .await
        .unwrap();
    assert!(preview.eligible);
    // Must NEVER expand permissions or touch config.json permissions or duplicate already-set directives!
    assert!(!preview.dropin_content.contains("CapabilityBoundingSet"));
    assert!(!preview.dropin_content.contains("ReadWritePaths"));
    assert!(!preview.dropin_content.contains("NoNewPrivileges=yes"));
    assert!(!preview.dropin_content.contains("ProtectSystem=strict"));
    assert!(preview.dropin_content.contains("ProtectKernelTunables=yes"));
    assert!(preview.dropin_content.contains("ProtectKernelModules=yes"));
    assert!(preview.dropin_content.contains("RestrictNamespaces=yes"));
    assert!(preview.dropin_content.contains("UMask=0077"));
    assert!(!preview.actions.iter().any(|a| a.kind == "chmod"));
    let notice = preview.restart_impact_notice.as_deref().unwrap_or("");
    assert!(notice.contains("8080") && notice.contains("24443"));

    let applied = orch.apply_self_hosted_hardening(&preview.plan_id, true).await.unwrap();
    assert_eq!(applied.status, HardeningOutcomeStatus::AppliedVerified);
    let cmds = ssh.commands();
    // Apply must pass actual `dir_d` mode and the 64-char state_digest!
    assert!(cmds[1].contains(" dir_d "));
    assert!(cmds[1].contains(&"c".repeat(64)));
}

#[tokio::test]
async fn refuses_extra_json_and_untrusted_dropin_content_regardless_of_filename() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let ssh = Arc::new(MockSshExecutor::new(vec![
        // 1) Extra json in /etc/sing-box -> must refuse
        ok_out(mock_debian13_edison_audit("shadowsocks", 8080, false, vec!["/etc/sing-box/extra.json"], true, true)),
        // 2) Same filename 20-sg-edison-hardening.conf but non-hardening content -> must refuse
        ok_out(mock_debian13_edison_audit("shadowsocks", 8080, false, vec![], false, true)),
        // 3) Same filename 20-sg-edison-hardening.conf without content inspection detail -> must refuse
        ok_out(mock_debian13_edison_audit("shadowsocks", 8080, false, vec![], true, false)),
    ]));
    let fwd = Arc::new(|_tag: &str| Ok(30u64));
    let orch = Orchestrator::open_with_paths(paths)
        .unwrap()
        .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh, None, Some(fwd)));
    let profile = orch
        .import_profile_text("deb13-guard".into(), sample_profile_json(), None)
        .await
        .unwrap();
    orch.mark_self_hosted_node(&profile.id, "Self-SS", Some(ssh_cfg()))
        .await
        .unwrap();

    let a1 = orch.audit_self_hosted_node(&profile.id, "Self-SS").await.unwrap();
    assert!(!a1.hardening_eligible);
    assert!(a1.hardening_blockers.iter().any(|b| b.contains("extra.json")));

    let a2 = orch.audit_self_hosted_node(&profile.id, "Self-SS").await.unwrap();
    assert!(!a2.hardening_eligible);
    assert!(a2.hardening_blockers.iter().any(|b| b.contains("非纯加固项")));

    let a3 = orch.audit_self_hosted_node(&profile.id, "Self-SS").await.unwrap();
    assert!(!a3.hardening_eligible);
    assert!(a3.hardening_blockers.iter().any(|b| b.contains("拒绝按文件名放行")));
}

#[tokio::test]
async fn binding_persists_by_local_profile_and_real_endpoint_and_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let orch = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let p1 = orch
        .import_profile_text("self-1".into(), sample_profile_json(), None)
        .await
        .unwrap();
    let p2 = orch
        .import_profile_text("self-2".into(), sample_profile_json(), None)
        .await
        .unwrap();

    let marked = orch
        .mark_self_hosted_node(&p1.id, "Self-HY2", Some(ssh_cfg()))
        .await
        .unwrap();
    assert!(marked.binding.is_some());
    assert_eq!(marked.endpoint.as_ref().unwrap().protocol, SelfHostedProtocol::Hysteria2);

    let p2_status = orch.get_self_hosted_node_status(&p2.id, "Self-HY2").await.unwrap();
    assert!(p2_status.binding.is_none());

    drop(orch);
    let reopened = Orchestrator::open_with_paths(paths).unwrap();
    let restored = reopened.get_self_hosted_node_status(&p1.id, "Self-HY2").await.unwrap();
    assert_eq!(restored.binding.as_ref().unwrap().ssh, Some(ssh_cfg()));

    let changed_raw = sample_profile_json().replace("24443", "8443");
    let version = reopened.profile_source(&p1.id).await.unwrap().version;
    reopened.save_profile_raw(&p1.id, changed_raw, &version).await.unwrap();
    let after_change = reopened.get_self_hosted_node_status(&p1.id, "Self-HY2").await.unwrap();
    assert!(after_change.binding.is_none());
    let old = restored.binding.unwrap();
    let replacement = reopened.mark_self_hosted_node(&p1.id, "Self-HY2", Some(ssh_cfg()))
        .await.unwrap().binding.unwrap();
    assert!(reopened.forget_missing_self_hosted_node(&replacement.id).await.is_err());
    reopened.forget_missing_self_hosted_node(&old.id).await.unwrap();
    assert_eq!(reopened.list_self_hosted_nodes(&p1.id).await.unwrap(), vec![replacement]);
}

#[tokio::test]
async fn readonly_audit_supports_ss2022_and_rejects_tls_pin_on_ss() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let ssh = Arc::new(MockSshExecutor::new(vec![ok_out(mock_audit_payload(
        "shadowsocks",
        8080,
        false,
        vec![],
        None,
    ))]));
    let runtime = SelfHostedRuntime::with_mocks(ssh.clone(), None, None);
    let orch = Orchestrator::open_with_paths(paths)
        .unwrap()
        .with_self_hosted_runtime(runtime);
    let profile = orch
        .import_profile_text("ss-prof".into(), sample_profile_json(), None)
        .await
        .unwrap();
    orch.mark_self_hosted_node(&profile.id, "Self-SS", Some(ssh_cfg()))
        .await
        .unwrap();

    let report = orch.audit_self_hosted_node(&profile.id, "Self-SS").await.unwrap();
    assert!(!report.tls.applicable);
    assert_eq!(report.auth.ss_2022_enabled, Some(true));
    assert!(report.hardening_eligible);
    assert_eq!(ssh.commands(), vec!["sh -s -- audit shadowsocks 8080"]);

    let err = orch
        .verify_self_hosted_cert_pin(&profile.id, "Self-SS")
        .await
        .unwrap_err();
    assert_eq!(err.stage, FailureStage::SchemaGuard);
}

#[tokio::test]
async fn trusted_cert_pin_requires_match_confirm_preserves_salamander_detects_drift_and_revokes() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let fp1 = "a".repeat(64);
    let fp2 = "b".repeat(64);
    let ssh = Arc::new(MockSshExecutor::new(vec![
        ok_out(json!({"cert_path":"/etc/sing-box/certs/cert.pem","leaf_sha256":fp1,"subject_cn":"cdn.example.com"})),
        ok_out(json!({"cert_path":"/etc/sing-box/certs/cert.pem","leaf_sha256":fp1,"subject_cn":"cdn.example.com"})),
        ok_out(json!({"cert_path":"/etc/sing-box/certs/cert.pem","leaf_sha256":fp2,"subject_cn":"cdn.example.com"})),
    ]));
    let calls = Arc::new(Mutex::new(0usize));
    let calls_cl = calls.clone();
    let saw_salamander = Arc::new(Mutex::new(false));
    let sal_cl = saw_salamander.clone();
    let handshake_hook = Arc::new(move |ob: &Value, _sha: &str| {
        if ob["obfs"]["type"] == "salamander" && ob["obfs"]["password"] == "fixture-salamander-0001" {
            *sal_cl.lock().unwrap() = true;
        }
        let mut n = calls_cl.lock().unwrap();
        *n += 1;
        if *n == 1 {
            Err(RouteError::new(
                FailureStage::KernelPreflight,
                "证书指纹与订阅不符，请更新订阅或联系服务商。",
            ))
        } else {
            Ok(LeafHandshakeVerification {
                name_matched: false,
                pin_only: true,
            })
        }
    });
    let runtime = SelfHostedRuntime::with_mocks(ssh, Some(handshake_hook), None);
    let orch = Orchestrator::open_with_paths(paths)
        .unwrap()
        .with_self_hosted_runtime(runtime);
    let profile = orch
        .import_profile_text("hy2-prof".into(), sample_profile_json(), None)
        .await
        .unwrap();
    orch.mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh_cfg()))
        .await
        .unwrap();

    assert!(orch.verify_self_hosted_cert_pin(&profile.id, "Self-HY2").await.is_err());

    let verified = orch.verify_self_hosted_cert_pin(&profile.id, "Self-HY2").await.unwrap();
    assert!(*saw_salamander.lock().unwrap(), "handshake must preserve Salamander obfs");
    assert!(verified.handshake_matched);
    assert!(verified.pin_only);
    assert!(!verified.drift_detected);
    assert!(
        orch.apply_self_hosted_cert_pin(&verified.verification_token, false, false)
            .await
            .is_err()
    );
    let applied = orch
        .apply_self_hosted_cert_pin(&verified.verification_token, true, false)
        .await
        .unwrap();
    assert_eq!(
        applied.binding.trusted_cert_pin.as_ref().unwrap().leaf_sha256,
        fp1
    );

    let compiled = orch.preview_compile(&profile.id).await.unwrap();
    let hy2 = compiled.compiled_json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "Self-HY2")
        .unwrap();
    assert_eq!(
        singbox_compiler::source::pending_pin(hy2),
        Some(format!("leaf-spki:{fp1}").as_str())
    );
    assert!(hy2["tls"].get("insecure").is_none());

    let drifted = orch.verify_self_hosted_cert_pin(&profile.id, "Self-HY2").await.unwrap();
    assert!(drifted.drift_detected);
    assert_eq!(drifted.existing_pin_sha256.as_deref(), Some(fp1.as_str()));
    let current = orch.get_self_hosted_node_status(&profile.id, "Self-HY2").await.unwrap();
    assert_eq!(
        current.binding.unwrap().trusted_cert_pin.unwrap().leaf_sha256,
        fp1
    );

    let revoked = orch
        .revoke_self_hosted_cert_pin(&profile.id, "Self-HY2", false)
        .await
        .unwrap();
    assert!(!revoked.reloaded);
    assert!(revoked.status.binding.unwrap().trusted_cert_pin.is_none());
    let recompiled = orch.preview_compile(&profile.id).await.unwrap();
    let hy2_after = recompiled.compiled_json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "Self-HY2")
        .unwrap();
    assert_eq!(singbox_compiler::source::pending_pin(hy2_after), None);
}

#[tokio::test]
async fn hardening_refuses_multi_instance_and_home_cert_paths() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let ssh = Arc::new(MockSshExecutor::new(vec![
        ok_out(mock_audit_payload("hysteria2", 24443, false, vec!["sing-box@alt.service"], None)),
        ok_out(mock_audit_payload("hysteria2", 24443, false, vec![], Some("/root/cert.pem"))),
    ]));
    let fwd = Arc::new(|_tag: &str| Ok(42u64));
    let orch = Orchestrator::open_with_paths(paths)
        .unwrap()
        .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh, None, Some(fwd)));
    let profile = orch
        .import_profile_text("guard-prof".into(), sample_profile_json(), None)
        .await
        .unwrap();
    orch.mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh_cfg()))
        .await
        .unwrap();

    assert!(orch.preview_self_hosted_hardening(&profile.id, "Self-HY2", None).await.is_err());

    let a1 = orch.audit_self_hosted_node(&profile.id, "Self-HY2").await.unwrap();
    assert!(!a1.hardening_eligible);
    let p1 = orch.preview_self_hosted_hardening(&profile.id, "Self-HY2", None).await.unwrap();
    assert!(!p1.eligible);
    assert!(p1.blockers.iter().any(|b| b.contains("其他 sing-box")));

    let a2 = orch.audit_self_hosted_node(&profile.id, "Self-HY2").await.unwrap();
    assert!(!a2.hardening_eligible);
    let p2 = orch.preview_self_hosted_hardening(&profile.id, "Self-HY2", None).await.unwrap();
    assert!(!p2.eligible);
    assert!(p2.blockers.iter().any(|b| b.contains("用户目录")));
}

#[tokio::test]
async fn hardening_handles_drift_abort_expired_disarm_forwarding_failure_and_stale_rollback() {
    // Case A: Remote state changed between audit and apply -> AbortedBeforeChange
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
        let ssh = Arc::new(MockSshExecutor::new(vec![
            ok_out(mock_audit_payload("hysteria2", 24443, false, vec![], None)),
            ok_out(json!({"ok":false,"rolled_back":false,"error":"remote_state_changed"})),
        ]));
        let fwd = Arc::new(|_tag: &str| Ok(40u64));
        let orch = Orchestrator::open_with_paths(paths)
            .unwrap()
            .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh, None, Some(fwd)));
        let profile = orch
            .import_profile_text("h-drift".into(), sample_profile_json(), None)
            .await
            .unwrap();
        orch.mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh_cfg()))
            .await
            .unwrap();
        orch.audit_self_hosted_node(&profile.id, "Self-HY2").await.unwrap();
        let preview = orch
            .preview_self_hosted_hardening(&profile.id, "Self-HY2", Some(90))
            .await
            .unwrap();
        let res = orch.apply_self_hosted_hardening(&preview.plan_id, true).await.unwrap();
        assert_eq!(res.status, HardeningOutcomeStatus::AbortedBeforeChange);
        assert!(res.backup_id.is_none());
    }

    // Case B: Disarm rejected because timer already rolled back -> NEVER report AppliedVerified
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
        let ssh = Arc::new(MockSshExecutor::new(vec![
            ok_out(mock_audit_payload("hysteria2", 24443, false, vec![], None)),
            ok_out(json!({"ok":true,"rolled_back":false,"backup_id":"$REQUEST_ID"})),
            ok_out(mock_audit_payload("hysteria2", 24443, true, vec![], None)),
            ok_out(json!({"ok":false,"disarmed":false,"error":"already_rolled_back"})),
        ]));
        let fwd = Arc::new(|_tag: &str| Ok(48u64));
        let orch = Orchestrator::open_with_paths(paths)
            .unwrap()
            .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh, None, Some(fwd)));
        let profile = orch
            .import_profile_text("h-expired".into(), sample_profile_json(), None)
            .await
            .unwrap();
        orch.mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh_cfg()))
            .await
            .unwrap();
        orch.audit_self_hosted_node(&profile.id, "Self-HY2").await.unwrap();
        let preview = orch
            .preview_self_hosted_hardening(&profile.id, "Self-HY2", Some(60))
            .await
            .unwrap();
        let res = orch.apply_self_hosted_hardening(&preview.plan_id, true).await.unwrap();
        assert_eq!(res.status, HardeningOutcomeStatus::RolledBackAfterFailure);
        assert!(!res.disarmed_auto_rollback);
    }

    // Case C: Forwarding retest fails -> immediate rollback via SSH (post_fail mode)
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
        let ssh = Arc::new(MockSshExecutor::new(vec![
            ok_out(mock_audit_payload("hysteria2", 24443, false, vec![], None)),
            ok_out(json!({"ok":true,"rolled_back":false,"backup_id":"$REQUEST_ID"})),
            ok_out(mock_audit_payload("hysteria2", 24443, true, vec![], None)),
            ok_out(json!({"ok":true,"restored":true,"backup_id":"$REQUEST_ID"})),
            ok_out(mock_audit_payload("hysteria2", 24443, false, vec![], None)),
        ]));
        let fwd = Arc::new(|_tag: &str| Err(RouteError::new(FailureStage::ApiProbe, "timeout")));
        let orch = Orchestrator::open_with_paths(paths)
            .unwrap()
            .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh.clone(), None, Some(fwd)));
        let profile = orch
            .import_profile_text("h-fail".into(), sample_profile_json(), None)
            .await
            .unwrap();
        orch.mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh_cfg()))
            .await
            .unwrap();
        orch.audit_self_hosted_node(&profile.id, "Self-HY2").await.unwrap();
        let preview = orch
            .preview_self_hosted_hardening(&profile.id, "Self-HY2", Some(90))
            .await
            .unwrap();
        let stages = std::sync::Mutex::new(Vec::new());
        let result = orch.apply_hardening_with_progress(&preview.plan_id, true, |stage| {
            stages.lock().unwrap().push(stage);
        }).await.unwrap();
        #[cfg(not(target_os="macos"))]
        assert_eq!(*stages.lock().unwrap(), ["apply", "ssh", "forward", "rollback"]);
        #[cfg(target_os="macos")]
        assert_eq!(*stages.lock().unwrap(), ["protect", "apply", "ssh", "forward", "rollback"]);
        assert_eq!(result.status, HardeningOutcomeStatus::RolledBackAfterFailure);
        assert!(result.ssh_verified && !result.forwarding_verified);
        assert!(
            ssh.commands()
                .iter()
                .any(|c| c.starts_with("sh -s -- rollback ") && c.ends_with(" post_fail"))
        );
    }

    // Case D: SSH disconnect during apply -> pending server auto-rollback + stale manual rollback rejected
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
        let mut restored = mock_audit_payload("shadowsocks", 8080, false, vec![], None);
        restored["isolation"]["latest_backup_id"] = json!("nr_20261218010101_abcd1234");
        restored["isolation"]["latest_backup_restored"] = json!(true);
        let ssh = Arc::new(MockSshExecutor::new(vec![
            ok_out(mock_audit_payload("shadowsocks", 8080, false, vec![], None)),
            Err(RouteError::new(FailureStage::NetProbe, "SSH 连接超时")),
            ok_out(mock_audit_payload("shadowsocks", 8080, true, vec![], None)),
            ok_out(json!({"ok":false,"restored":false,"error":"stale_backup_rejected"})),
            ok_out(mock_audit_payload("shadowsocks", 8080, true, vec![], None)),
            ok_out(json!({"ok":true,"restored":true,"backup_id":"$REQUEST_ID"})),
            ok_out(restored),
        ]));
        let fwd = Arc::new(|_tag: &str| Ok(35u64));
        let orch = Orchestrator::open_with_paths(paths)
            .unwrap()
            .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh, None, Some(fwd)));
        let profile = orch
            .import_profile_text("h-drop".into(), sample_profile_json(), None)
            .await
            .unwrap();
        orch.mark_self_hosted_node(&profile.id, "Self-SS", Some(ssh_cfg()))
            .await
            .unwrap();
        orch.audit_self_hosted_node(&profile.id, "Self-SS").await.unwrap();
        let preview = orch
            .preview_self_hosted_hardening(&profile.id, "Self-SS", Some(75))
            .await
            .unwrap();
        let res = orch.apply_self_hosted_hardening(&preview.plan_id, true).await.unwrap();
        assert_eq!(res.status, HardeningOutcomeStatus::PendingServerAutoRollback);
        assert!(!res.disarmed_auto_rollback);
        assert!(res.backup_id.is_some());

        let audit = orch.audit_self_hosted_node(&profile.id, "Self-SS").await.unwrap();
        let latest = audit.isolation.latest_backup_id.unwrap();
        // Local mismatches must not consume the mock SSH response.
        assert!(orch.rollback_self_hosted_hardening(&profile.id, "Self-SS", latest.clone(), "stale").await.is_err());
        assert!(orch.rollback_self_hosted_hardening(&profile.id, "Self-SS", "nr_old_00000001".into(), &audit.audit_id).await.is_err());
        assert!(
            orch.rollback_self_hosted_hardening(&profile.id, "Self-SS", latest.clone(), &audit.audit_id)
                .await
                .is_err()
        );

        let fresh = orch.audit_self_hosted_node(&profile.id, "Self-SS").await.unwrap();
        let manual = orch
            .rollback_self_hosted_hardening(&profile.id, "Self-SS", latest, &fresh.audit_id)
            .await
            .unwrap();
        assert!(manual.restored);
        assert!(manual.ssh_verified);
        assert_eq!(manual.forwarding_verified, Some(true));
    }
}

// ===========================================================================
// P1 Offline Tests: Read-Only Server Monitor & LLM Joint Diagnostics
// ===========================================================================

#[test]
fn p1_readonly_ssh_commands_and_embedded_scripts_enforce_strict_safety_boundaries() {
    assert!(validate_remote_command("sh -s -- monitor shadowsocks 8080").is_ok());
    assert!(validate_remote_command("sh -s -- monitor hysteria2 24443").is_ok());
    assert!(validate_remote_command("sh -s -- diagnose shadowsocks 8080").is_ok());
    assert!(validate_remote_command("sh -s -- diagnose hysteria2 24443").is_ok());
    assert!(validate_remote_command("sh -s -- diagnose https://evil.example 443").is_err());
    assert!(validate_remote_command("sh -s -- monitor hysteria2 24443 | cat").is_err());

    // Both P1 scripts MUST be strictly read-only, never read config.json/keys, never write files.
    for script in [MONITOR_SCRIPT, DIAGNOSE_SCRIPT] {
        assert!(!script.contains("/etc/sing-box/config.json"));
        assert!(!script.contains("certificate_path"));
        assert!(!script.contains("key_path"));
        assert!(!script.contains("systemctl restart"));
        assert!(!script.contains("systemctl reload"));
        assert!(!script.contains("open(") || !script.contains("\"w\""));
        assert!(!script.contains("apt-get"));
        assert!(!script.contains("curl "));
        assert!(!script.contains("wget "));
    }

    // Diagnose script must probe ONLY the 8 fixed official HTTPS endpoints and disable env proxies.
    for ep in super::diagnose::FIXED_LLM_ENDPOINTS {
        assert!(
            DIAGNOSE_SCRIPT.contains(ep.url),
            "DIAGNOSE_SCRIPT missing fixed endpoint {}",
            ep.url
        );
    }
    assert!(DIAGNOSE_SCRIPT.contains("NoRedirect"));
    assert!(DIAGNOSE_SCRIPT.contains("ProxyHandler({})"));
    assert!(DIAGNOSE_SCRIPT.contains("ssl.create_default_context()"));
    assert!(!MONITOR_SCRIPT.contains("sysctl"));
    assert!(!DIAGNOSE_SCRIPT.contains("sysctl"));
    // Monitor script must query ALL TCP+UDP sockets in one `ss -H -a -tunp` call and verify
    // PID visibility empirically (`users:((`) so non-root never reports false 0 process socket counts.
    assert!(MONITOR_SCRIPT.contains("\"ss\", \"-H\", \"-a\", \"-tunp\""));
    assert!(MONITOR_SCRIPT.contains("\"users:((\""));
}

#[test]
fn p1_monitor_counter_deltas_handle_baseline_normal_reset_pid_change_iface_change_and_missing() {
    use chrono::Utc;
    use core_model::{MonitorSamplingState, SelfHostedEndpoint};
    use super::monitor::evaluate_monitor_sample;

    let ep_hy2 = SelfHostedEndpoint::new(SelfHostedProtocol::Hysteria2, "198.51.100.20", 24443, None);
    let ep_ss = SelfHostedEndpoint::new(SelfHostedProtocol::Shadowsocks, "198.51.100.20", 8080, None);
    let target = ssh_cfg();
    let now = Utc::now();

    let s1_json = json!({
        "mono_ns": 100_000_000_000u64,
        "host_uptime_secs": 3600,
        "unit_name": "sing-box.service",
        "active_state": "active",
        "sub_state": "running",
        "main_pid": 500,
        "process_uptime_secs": 1200,
        "restart_count": 1,
        "inbound_port_listening": true,
        "inbound_protocol_family": "udp",
        "host_cpu_total_jiffies": 10_000,
        "host_cpu_idle_jiffies": 8_000,
        "host_cpu_cores": 2,
        "load_avg_1m": 0.25,
        "load_avg_5m": 0.20,
        "load_avg_15m": 0.15,
        "process_cpu_ns": 2_000_000_000u64,
        "host_mem_total_bytes": 2_000_000_000u64,
        "host_mem_available_bytes": 1_500_000_000u64,
        "process_rss_bytes": 50_000_000u64,
        "process_memory_current_bytes": u64::MAX,
        "net_interface": "ens3",
        "net_rx_bytes": 1_000_000u64,
        "net_tx_bytes": 2_000_000u64,
        "inbound_tcp_established": null,
        "inbound_udp_sockets": 1,
        "process_tcp_connections": 6,
        "process_udp_sockets": 2,
        "host_tcp_established": 14,
        "host_udp_sockets": 5
    })
    .to_string();

    // 1) First sample: baseline only -> rates & CPU% MUST be None, MemoryCurrent=u64::MAX -> None.
    let (s1, b1) =
        evaluate_monitor_sample(&s1_json, None, "b1", "p1", "Self-HY2", &ep_hy2, &target, now)
            .unwrap();
    assert_eq!(s1.sampling_state, MonitorSamplingState::BaselineOnly);
    assert!(s1.resources.host_cpu_percent.is_none());
    assert!(s1.resources.process_cpu_percent.is_none());
    assert!(s1.resources.process_memory_current_bytes.is_none());
    assert_eq!(s1.resources.host_mem_used_bytes, Some(500_000_000));
    assert_eq!(s1.resources.host_mem_used_percent, Some(25.0));
    assert!(s1.network.rx_bytes_per_sec.is_none());
    assert!(s1.network.tx_bytes_per_sec.is_none());
    assert_eq!(s1.network.scope, "host_nic");
    assert_eq!(s1.connections.inbound_udp_sockets, Some(1));
    assert!(s1.connections.inbound_tcp_established.is_none());
    assert!(s1.connections.udp_metric_note.is_some());

    // 2) Normal 5-second delta: 400 total jiffies (300 idle -> 25% busy), 500ms proc CPU -> 10%,
    //    500KB RX -> 100KB/s, 1000KB TX -> 200KB/s.
    let s2_json = json!({
        "mono_ns": 105_000_000_000u64,
        "host_uptime_secs": 3605,
        "active_state": "active",
        "sub_state": "running",
        "main_pid": 500,
        "process_uptime_secs": 1205,
        "inbound_port_listening": true,
        "inbound_protocol_family": "udp",
        "host_cpu_total_jiffies": 10_400,
        "host_cpu_idle_jiffies": 8_300,
        "host_cpu_cores": 2,
        "process_cpu_ns": 2_500_000_000u64,
        "host_mem_total_bytes": 2_000_000_000u64,
        "host_mem_available_bytes": 1_400_000_000u64,
        "net_interface": "ens3",
        "net_rx_bytes": 1_500_000u64,
        "net_tx_bytes": 3_000_000u64,
        "inbound_udp_sockets": 1
    })
    .to_string();
    let (s2, b2) = evaluate_monitor_sample(
        &s2_json,
        b1.as_ref(),
        "b1",
        "p1",
        "Self-HY2",
        &ep_hy2,
        &target,
        now,
    )
    .unwrap();
    assert_eq!(s2.sampling_state, MonitorSamplingState::Computed);
    assert_eq!(s2.delta_window_secs, Some(5.0));
    assert_eq!(s2.resources.host_cpu_percent, Some(25.0));
    assert_eq!(s2.resources.process_cpu_percent, Some(10.0));
    assert_eq!(s2.network.rx_bytes_per_sec, Some(100_000.0));
    assert_eq!(s2.network.tx_bytes_per_sec, Some(200_000.0));

    // 3) Counter reset / PID restart / interface change -> affected deltas MUST become None.
    let s3_json = json!({
        "mono_ns": 110_000_000_000u64,
        "active_state": "active",
        "sub_state": "running",
        "main_pid": 999,
        "host_cpu_total_jiffies": 10_900,
        "host_cpu_idle_jiffies": 8_550,
        "host_cpu_cores": 2,
        "process_cpu_ns": 100_000_000u64,
        "net_interface": "eth0",
        "net_rx_bytes": 100u64,
        "net_tx_bytes": 200u64
    })
    .to_string();
    let (s3, _) = evaluate_monitor_sample(
        &s3_json,
        b2.as_ref(),
        "b1",
        "p1",
        "Self-HY2",
        &ep_hy2,
        &target,
        now,
    )
    .unwrap();
    assert_eq!(s3.resources.host_cpu_percent, Some(50.0));
    assert!(s3.resources.process_cpu_percent.is_none());
    assert!(s3.network.rx_bytes_per_sec.is_none());
    assert!(s3.network.tx_bytes_per_sec.is_none());

    // 4) Reboot (monotonic backwards) + empty/missing fields -> unknown (None), never panic or 0.
    let s4_json = json!({
        "mono_ns": 5_000_000_000u64,
        "active_state": "inactive",
        "sub_state": "dead",
        "host_mem_total_bytes": 1_000_000u64,
        "host_mem_available_bytes": 2_000_000u64
    })
    .to_string();
    let (s4, _) = evaluate_monitor_sample(
        &s4_json,
        b2.as_ref(),
        "b1",
        "p1",
        "Self-SS",
        &ep_ss,
        &target,
        now,
    )
    .unwrap();
    assert_eq!(s4.sampling_state, MonitorSamplingState::BaselineOnly);
    assert!(s4.resources.host_cpu_percent.is_none());
    assert!(s4.resources.host_mem_used_bytes.is_none());
    assert!(s4.process.process_uptime_secs.is_none());
    assert_eq!(s4.connections.inbound_protocol_family, "tcp");
    assert!(s4.connections.udp_metric_note.is_none());
}

#[test]
fn p1_http_classification_and_verdict_engine_cover_all_scenarios_without_false_outages() {
    use chrono::Utc;
    use core_model::{
        DiagnosisLocalContext, DiagnosisServerSummary, DiagnosisVerdict, EndpointProbeObservation,
        ExternalServiceStatus, LlmServiceId, LocalProbeAttribution, LocalServiceProbeSnapshot,
        OfficialServiceSnapshot, ProbeEndpointOutcome, ServerServiceProbeSnapshot,
        ServiceIncidentItem, ServiceStatusBoardReport,
    };
    use super::diagnose::{
        classify_http_outcome, evaluate_service_diagnosis, map_official_status,
        redact_diagnosis_text,
    };

    let now = Utc::now();

    // 401/plain-403/400/404/405/429/WAF/Geo MUST be accurately distinguished and consistent across Web/API.
    for is_api in [false, true] {
        assert_eq!(classify_http_outcome(is_api, 200, None, false), ProbeEndpointOutcome::Ok);
        assert_eq!(classify_http_outcome(is_api, 400, None, false), ProbeEndpointOutcome::BadRequest);
        assert_eq!(classify_http_outcome(is_api, 401, None, false), ProbeEndpointOutcome::AuthRequired);
        assert_eq!(classify_http_outcome(is_api, 403, None, false), ProbeEndpointOutcome::AccessRestricted);
        assert_eq!(classify_http_outcome(is_api, 404, None, false), ProbeEndpointOutcome::NotFound);
        assert_eq!(classify_http_outcome(is_api, 405, None, false), ProbeEndpointOutcome::MethodNotAllowed);
        assert_eq!(classify_http_outcome(is_api, 429, None, false), ProbeEndpointOutcome::RateLimited);
        assert_eq!(classify_http_outcome(is_api, 403, Some("challenge"), false), ProbeEndpointOutcome::WafChallenge);
        assert_eq!(classify_http_outcome(is_api, 403, None, true), ProbeEndpointOutcome::GeoBlocked);
        assert_eq!(classify_http_outcome(is_api, 503, None, false), ProbeEndpointOutcome::ServerError5xx);
    }

    // Google status feed coverage caveats MUST be preserved for Gemini & Antigravity.
    let board = ServiceStatusBoardReport {
        via_proxy: true,
        degraded_count: 1,
        generated_at: now.to_rfc3339(),
        services: vec![
            ExternalServiceStatus {
                id: "openai".into(),
                name: "OpenAI / ChatGPT".into(),
                category: "AI".into(),
                indicator: "major".into(),
                description: "Partial System Outage".into(),
                status_url: "https://status.openai.com".into(),
                latency_ms: Some(120),
                active_incidents: vec![ServiceIncidentItem {
                    name: "Elevated API errors".into(),
                    status: "investigating".into(),
                    impact: "major".into(),
                    updated_at: now.to_rfc3339(),
                }],
                affected_components: vec!["API".into()],
            },
            ExternalServiceStatus {
                id: "gemini".into(),
                name: "Gemini · Workspace".into(),
                category: "AI".into(),
                indicator: "none".into(),
                description: "暂无进行中的官方事件".into(),
                status_url: "https://www.google.com/appsstatus/dashboard/products/npdyhgECDJ6tB66MxXyo/history".into(),
                latency_ms: Some(90),
                active_incidents: vec![],
                affected_components: vec![],
            },
            ExternalServiceStatus {
                id: "antigravity".into(),
                name: "Antigravity · Enterprise".into(),
                category: "AI".into(),
                indicator: "none".into(),
                description: "暂无进行中的官方事件".into(),
                status_url: "https://status.cloud.google.com/products/hZpxrZf6wIdajCN6y30V/history".into(),
                latency_ms: Some(95),
                active_incidents: vec![],
                affected_components: vec![],
            },
        ],
    };
    let gem_off = map_official_status(LlmServiceId::Gemini, Some(&board), now);
    assert!(gem_off.coverage_note.as_deref().unwrap_or("").contains("AI Studio"));
    let agy_off = map_official_status(LlmServiceId::Antigravity, Some(&board), now);
    assert!(agy_off.coverage_note.as_deref().unwrap_or("").contains("Enterprise"));

    let ep = |id: &str, host: &str, is_api: bool, status: Option<u16>, outcome: ProbeEndpointOutcome| {
        EndpointProbeObservation {
            endpoint_id: id.into(),
            label: id.into(),
            host: host.into(),
            is_api,
            reachable: status.is_some(),
            http_status: status,
            latency_ms: status.map(|_| 80),
            outcome,
            error_kind: None,
            checked_at: now,
        }
    };
    let healthy_server = DiagnosisServerSummary {
        ssh_reachable: true,
        ssh_error: None,
        unit_active_state: Some("active".into()),
        unit_sub_state: Some("running".into()),
        inbound_port_listening: Some(true),
        inbound_protocol_family: "udp".into(),
        host_cpu_percent: Some(15.0),
        host_cpu_cores: Some(2),
        load_avg_1m: Some(0.2),
        host_mem_used_percent: Some(30.0),
        process_rss_bytes: Some(40_000_000),
        process_uptime_secs: Some(3600),
        resource_pressure: false,
    };
    let local_ctx = DiagnosisLocalContext {
        kernel_ready: true,
        active_profile_matches: true,
        routing_mode: "rule".into(),
        via_tun: false,
        node_isolated: false,
        exit_protection_mode: "notify".into(),
        exit_protection_uncertain: false,
        selected_in_groups: vec!["Proxy".into()],
    };
    let official_none = OfficialServiceSnapshot {
        source_ids: vec!["claude".into()],
        indicator: "none".into(),
        description: "All Systems Operational".into(),
        active_incidents: vec![],
        affected_components: vec![],
        coverage_note: None,
        checked_at: now,
    };
    let srv_ok = ServerServiceProbeSnapshot {
        ssh_reachable: true,
        endpoints: vec![
            ep("claude_web", "claude.ai", false, Some(200), ProbeEndpointOutcome::Ok),
            ep("claude_api", "api.anthropic.com", true, Some(401), ProbeEndpointOutcome::AuthRequired),
        ],
        note: None,
        checked_at: now,
    };
    let loc_ok = LocalServiceProbeSnapshot {
        attribution: LocalProbeAttribution::SelectedNodeVerified,
        expected_node_tag: "Self-HY2".into(),
        observed_chain: vec!["Proxy".into(), "Self-HY2".into()],
        routing_mode: "rule".into(),
        via_tun: false,
        exit_protection_mode: "notify".into(),
        exit_protection_path: Some("proxy".into()),
        endpoints: vec![
            ep("claude_web", "claude.ai", false, Some(200), ProbeEndpointOutcome::Ok),
            ep("claude_api", "api.anthropic.com", true, Some(401), ProbeEndpointOutcome::AuthRequired),
        ],
        note: None,
        checked_at: now,
    };

    // Case 1: Healthy (200 web + 401 auth_required API) -> Healthy, NOT outage!
    let d_ok = evaluate_service_diagnosis(
        LlmServiceId::Claude,
        &healthy_server,
        &official_none,
        &srv_ok,
        &loc_ok,
        &local_ctx,
        now,
    );
    assert_eq!(d_ok.verdict, DiagnosisVerdict::Healthy);

    // Case 2: Official Incident -> OfficialIncident
    let openai_off = map_official_status(LlmServiceId::Openai, Some(&board), now);
    let d_off = evaluate_service_diagnosis(
        LlmServiceId::Openai,
        &healthy_server,
        &openai_off,
        &srv_ok,
        &loc_ok,
        &local_ctx,
        now,
    );
    assert_eq!(d_off.verdict, DiagnosisVerdict::OfficialIncident);

    // Case 3: Server Egress (429 rate-limited or WAF challenge or geo-block -> ServerEgress, NOT outage)
    let srv_429 = ServerServiceProbeSnapshot {
        ssh_reachable: true,
        endpoints: vec![
            ep("claude_web", "claude.ai", false, Some(403), ProbeEndpointOutcome::WafChallenge),
            ep("claude_api", "api.anthropic.com", true, Some(429), ProbeEndpointOutcome::RateLimited),
        ],
        note: None,
        checked_at: now,
    };
    let d_egress = evaluate_service_diagnosis(
        LlmServiceId::Claude,
        &healthy_server,
        &official_none,
        &srv_429,
        &loc_ok,
        &local_ctx,
        now,
    );
    assert_eq!(d_egress.verdict, DiagnosisVerdict::ServerEgress);
    assert!(d_egress.summary.contains("并非官方宕机"));

    // Case 4: Node Link (server OK, local probe verified targeting THIS node timed out)
    let loc_timeout = LocalServiceProbeSnapshot {
        attribution: LocalProbeAttribution::SelectedNodeVerified,
        endpoints: vec![
            ep("claude_web", "claude.ai", false, None, ProbeEndpointOutcome::Timeout),
            ep("claude_api", "api.anthropic.com", true, None, ProbeEndpointOutcome::Timeout),
        ],
        ..loc_ok.clone()
    };
    let d_link = evaluate_service_diagnosis(
        LlmServiceId::Claude,
        &healthy_server,
        &official_none,
        &srv_ok,
        &loc_timeout,
        &local_ctx,
        now,
    );
    assert_eq!(d_link.verdict, DiagnosisVerdict::NodeLink);

    // Case 5: Node Link (sing-box.service inactive on server)
    let down_server = DiagnosisServerSummary {
        unit_active_state: Some("inactive".into()),
        inbound_port_listening: Some(false),
        ..healthy_server.clone()
    };
    let d_down = evaluate_service_diagnosis(
        LlmServiceId::Claude,
        &down_server,
        &official_none,
        &srv_ok,
        &loc_ok,
        &local_ctx,
        now,
    );
    assert_eq!(d_down.verdict, DiagnosisVerdict::NodeLink);

    // Case 6: Local Issue (routed to OTHER node -> NEVER attribute other node's result to Self-HY2!)
    let loc_other = LocalServiceProbeSnapshot {
        attribution: LocalProbeAttribution::RoutedToOtherOutbound,
        observed_chain: vec!["Proxy".into(), "Other-Node".into()],
        endpoints: super::diagnose::untested_endpoints(LlmServiceId::Claude, now),
        ..loc_ok.clone()
    };
    let d_local = evaluate_service_diagnosis(
        LlmServiceId::Claude,
        &healthy_server,
        &official_none,
        &srv_ok,
        &loc_other,
        &local_ctx,
        now,
    );
    assert_eq!(d_local.verdict, DiagnosisVerdict::LocalIssue);
    assert!(d_local.possible_causes.iter().any(|c| c.contains("Other-Node")));

    // Case 7: Uncertain (SSH unreachable or local chain unverified)
    let loc_unverified = LocalServiceProbeSnapshot {
        attribution: LocalProbeAttribution::Unverified,
        endpoints: super::diagnose::untested_endpoints(LlmServiceId::Claude, now),
        ..loc_ok.clone()
    };
    let d_unc = evaluate_service_diagnosis(
        LlmServiceId::Claude,
        &healthy_server,
        &official_none,
        &srv_ok,
        &loc_unverified,
        &local_ctx,
        now,
    );
    assert_eq!(d_unc.verdict, DiagnosisVerdict::Uncertain);

    // Redaction: must strip server IP, SSH host, and bearer/secret tokens.
    let redacted = redact_diagnosis_text(
        "connect 198.51.100.20:2222 token=sk-secret1234567890abcdef failed for vps.example.net",
        &["vps.example.net", "198.51.100.20"],
        200,
    );
    assert!(!redacted.contains("198.51.100.20"));
    assert!(!redacted.contains("vps.example.net"));
    assert!(!redacted.contains("sk-secret"));
}

#[tokio::test]
async fn p1_orchestrator_monitor_and_diagnose_work_offline_for_ss2022_and_hysteria2() {
    use chrono::Utc;
    use core_model::{
        DiagnosisLocalContext, DiagnosisVerdict, EndpointProbeObservation, ExternalServiceStatus,
        LlmServiceId, LocalProbeAttribution, LocalServiceProbeSnapshot, MonitorSamplingState,
        ProbeEndpointOutcome, ServiceStatusBoardReport,
    };
    use std::collections::HashMap;

    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let ssh = Arc::new(MockSshExecutor::new(vec![
        // 1) Monitor SS2022 baseline
        ok_out(json!({
            "mono_ns": 10_000_000_000u64,
            "active_state": "active",
            "sub_state": "running",
            "main_pid": 401,
            "inbound_port_listening": true,
            "inbound_protocol_family": "tcp",
            "host_cpu_total_jiffies": 1000,
            "host_cpu_idle_jiffies": 900,
            "host_cpu_cores": 2,
            "net_interface": "ens3",
            "net_rx_bytes": 5000,
            "net_tx_bytes": 8000,
            "inbound_tcp_established": 3,
            "host_tcp_established": 10
        })),
        // 2) Monitor SS2022 second tick (+5s)
        ok_out(json!({
            "mono_ns": 15_000_000_000u64,
            "active_state": "active",
            "sub_state": "running",
            "main_pid": 401,
            "inbound_port_listening": true,
            "inbound_protocol_family": "tcp",
            "host_cpu_total_jiffies": 1200,
            "host_cpu_idle_jiffies": 1050,
            "host_cpu_cores": 2,
            "net_interface": "ens3",
            "net_rx_bytes": 15000,
            "net_tx_bytes": 28000,
            "inbound_tcp_established": 4,
            "host_tcp_established": 12
        })),
        // 3) Diagnose Hysteria2 remote payload
        ok_out(json!({
            "server": {
                "unit_active_state": "active",
                "unit_sub_state": "running",
                "inbound_port_listening": true,
                "inbound_protocol_family": "udp",
                "host_cpu_percent": 12.5,
                "host_cpu_cores": 2,
                "load_avg_1m": 0.15,
                "host_mem_used_percent": 28.0,
                "process_rss_bytes": 32000000,
                "process_uptime_secs": 900
            },
            "probes": [
                {"endpoint_id":"openai_web","http_status":200,"latency_ms":90,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"openai_api","http_status":401,"latency_ms":85,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"claude_web","http_status":403,"latency_ms":70,"cf_mitigated":"challenge","geo_blocked":false,"error_kind":null},
                {"endpoint_id":"claude_api","http_status":401,"latency_ms":75,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"gemini_web","http_status":200,"latency_ms":60,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"gemini_api","http_status":403,"latency_ms":65,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"antigravity_web","http_status":200,"latency_ms":60,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"antigravity_api","http_status":401,"latency_ms":62,"cf_mitigated":null,"geo_blocked":false,"error_kind":null}
            ]
        })),
    ]));

    let status_hook = Arc::new(|| {
        Ok(ServiceStatusBoardReport {
            via_proxy: true,
            degraded_count: 0,
            generated_at: Utc::now().to_rfc3339(),
            services: ["openai", "claude", "gemini", "vertex-gemini", "antigravity"]
                .into_iter()
                .map(|id| ExternalServiceStatus {
                    id: id.into(),
                    name: id.into(),
                    category: "AI".into(),
                    indicator: "none".into(),
                    description: "Operational".into(),
                    status_url: "https://status.example.com".into(),
                    latency_ms: Some(50),
                    active_incidents: vec![],
                    affected_components: vec![],
                })
                .collect(),
        })
    });

    let local_hook = Arc::new(|tag: &str| {
        let now = Utc::now();
        let ctx = DiagnosisLocalContext {
            kernel_ready: true,
            active_profile_matches: true,
            routing_mode: "rule".into(),
            via_tun: false,
            node_isolated: false,
            exit_protection_mode: "block".into(),
            exit_protection_uncertain: false,
            selected_in_groups: vec!["Proxy".into()],
        };
        let mut map = HashMap::new();
        for svc in LlmServiceId::ALL {
            let eps: Vec<EndpointProbeObservation> = super::diagnose::endpoints_for(svc)
                .map(|def| EndpointProbeObservation {
                    endpoint_id: def.endpoint_id.into(),
                    label: def.label.into(),
                    host: def.host.into(),
                    is_api: def.is_api,
                    reachable: true,
                    http_status: Some(if def.is_api { 401 } else { 200 }),
                    latency_ms: Some(110),
                    outcome: if def.is_api {
                        ProbeEndpointOutcome::AuthRequired
                    } else {
                        ProbeEndpointOutcome::Ok
                    },
                    error_kind: None,
                    checked_at: now,
                })
                .collect();
            let snap = if svc == LlmServiceId::Antigravity {
                LocalServiceProbeSnapshot {
                    attribution: LocalProbeAttribution::ExitProtectionBlocked,
                    expected_node_tag: tag.to_string(),
                    observed_chain: vec![],
                    routing_mode: "rule".into(),
                    via_tun: false,
                    exit_protection_mode: "block".into(),
                    exit_protection_path: Some("rejected".into()),
                    endpoints: super::diagnose::untested_endpoints(svc, now),
                    note: Some("出口保护已拦截".into()),
                    checked_at: now,
                }
            } else {
                LocalServiceProbeSnapshot {
                    attribution: LocalProbeAttribution::SelectedNodeVerified,
                    expected_node_tag: tag.to_string(),
                    observed_chain: vec!["Proxy".into(), tag.to_string()],
                    routing_mode: "rule".into(),
                    via_tun: false,
                    exit_protection_mode: "block".into(),
                    exit_protection_path: Some("proxy".into()),
                    endpoints: eps,
                    note: None,
                    checked_at: now,
                }
            };
            map.insert(svc, snap);
        }
        (ctx, map)
    });

    let runtime = SelfHostedRuntime::with_mocks(ssh.clone(), None, None)
        .with_diagnosis_mocks(Some(status_hook), Some(local_hook));
    let orch = Orchestrator::open_with_paths(paths)
        .unwrap()
        .with_self_hosted_runtime(runtime);
    let profile = orch
        .import_profile_text("p1-prof".into(), sample_profile_json(), None)
        .await
        .unwrap();
    orch.mark_self_hosted_node(&profile.id, "Self-SS", Some(ssh_cfg()))
        .await
        .unwrap();
    orch.mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh_cfg()))
        .await
        .unwrap();

    // Monitor SS2022 TCP (2 ticks)
    let m1 = orch
        .monitor_self_hosted_node(&profile.id, "Self-SS", false)
        .await
        .unwrap();
    assert_eq!(m1.sampling_state, MonitorSamplingState::BaselineOnly);
    assert_eq!(m1.connections.inbound_tcp_established, Some(3));

    let m2 = orch
        .monitor_self_hosted_node(&profile.id, "Self-SS", false)
        .await
        .unwrap();
    assert_eq!(m2.sampling_state, MonitorSamplingState::Computed);
    assert_eq!(m2.resources.host_cpu_percent, Some(25.0));
    assert_eq!(m2.network.rx_bytes_per_sec, Some(2000.0));
    assert_eq!(m2.network.tx_bytes_per_sec, Some(4000.0));

    // Diagnose Hysteria2 UDP
    let diag = orch
        .diagnose_self_hosted_llm(&profile.id, "Self-HY2")
        .await
        .unwrap();
    assert_eq!(diag.services.len(), 4);
    assert_eq!(
        diag.services.iter().find(|s| s.service_id == LlmServiceId::Openai).unwrap().verdict,
        DiagnosisVerdict::Healthy
    );
    assert_eq!(
        diag.services.iter().find(|s| s.service_id == LlmServiceId::Claude).unwrap().verdict,
        DiagnosisVerdict::ServerEgress
    );
    let gemini = diag
        .services
        .iter()
        .find(|s| s.service_id == LlmServiceId::Gemini)
        .unwrap();
    // Plain HTTP 403 on gemini_api without WAF/geo evidence has uncertain cause (credentials/permissions vs policy).
    assert_eq!(gemini.verdict, DiagnosisVerdict::Uncertain);
    assert_eq!(
        gemini
            .server_probe
            .endpoints
            .iter()
            .find(|e| e.endpoint_id == "gemini_api")
            .unwrap()
            .outcome,
        ProbeEndpointOutcome::AccessRestricted
    );
    assert_eq!(
        diag.services.iter().find(|s| s.service_id == LlmServiceId::Antigravity).unwrap().verdict,
        DiagnosisVerdict::LocalIssue
    );

    assert_eq!(
        ssh.commands(),
        vec![
            "sh -s -- monitor shadowsocks 8080",
            "sh -s -- monitor shadowsocks 8080",
            "sh -s -- diagnose hysteria2 24443",
        ]
    );
}

#[test]
fn p1_per_endpoint_routing_running_config_check_and_strict_attribution() {
    use chrono::Utc;
    use core_model::{
        DiagnosisLocalContext, DiagnosisServerSummary, DiagnosisVerdict, EndpointProbeObservation,
        LlmServiceId, LocalProbeAttribution, OfficialServiceSnapshot, ProbeEndpointOutcome,
        RoutingMode, SelfHostedEndpoint, ServerServiceProbeSnapshot,
    };
    use std::collections::HashMap;
    use super::diagnose::{
        LiveLocalProbeOutcome, LocalSnapshotContext, PlannedEndpointRoute,
        assemble_local_service_snapshot, evaluate_service_diagnosis, plan_endpoint_routes,
        running_config_matches_endpoint,
    };

    let now = Utc::now();
    let bound_ep = SelfHostedEndpoint::new(SelfHostedProtocol::Hysteria2, "198.51.100.20", 24443, None);
    let wrong_port_ep = SelfHostedEndpoint::new(SelfHostedProtocol::Hysteria2, "198.51.100.20", 443, None);
    let wrong_host_ep = SelfHostedEndpoint::new(SelfHostedProtocol::Hysteria2, "203.0.113.5", 24443, None);

    let running_doc = json!({
        "outbounds": [
            {"type": "selector", "tag": "Proxy", "outbounds": ["Self-HY2", "Other-Node"]},
            {"type": "selector", "tag": "API-Group", "outbounds": ["Other-Node", "Self-HY2"]},
            {"type": "selector", "tag": "Chain-Group", "outbounds": ["Landing-US"]},
            {"type": "selector", "tag": "Unresolved-Group", "outbounds": ["Self-HY2"]},
            {
                "type": "hysteria2",
                "tag": "Self-HY2",
                "server": "198.51.100.20",
                "server_port": 24443,
                "password": "fixture-password"
            },
            {
                "type": "shadowsocks",
                "tag": "Other-Node",
                "server": "203.0.113.10",
                "server_port": 8080,
                "method": "2022-blake3-aes-128-gcm",
                "password": "Zml4dHVyZS1zcy1rZXktMTY="
            },
            {
                "type": "socks",
                "tag": "Landing-US",
                "server": "203.0.113.50",
                "server_port": 1080,
                "detour": "Self-HY2"
            },
            {"type": "direct", "tag": "direct"}
        ],
        "route": {
            "rules": [
                {"domain": ["chatgpt.com"], "outbound": "Proxy"},
                {"domain": ["api.openai.com"], "outbound": "API-Group"},
                {"domain": ["claude.ai", "api.anthropic.com"], "outbound": "Chain-Group"},
                {"domain": ["antigravity.google"], "outbound": "Unresolved-Group"},
                {"domain": ["cloudcode-pa.googleapis.com"], "outbound": "Proxy"},
                {"ip_cidr": ["192.0.2.0/24"], "outbound": "direct"},
                {"domain": ["gemini.google.com", "generativelanguage.googleapis.com"], "outbound": "Proxy"}
            ],
            "final": "Proxy"
        }
    });

    // 1) Running config endpoint check: MUST verify real endpoint, not tag alone.
    assert!(running_config_matches_endpoint(&running_doc, "Self-HY2", &bound_ep));
    assert!(!running_config_matches_endpoint(&running_doc, "Self-HY2", &wrong_port_ep));
    assert!(!running_config_matches_endpoint(&running_doc, "Self-HY2", &wrong_host_ep));
    assert!(!running_config_matches_endpoint(&running_doc, "Proxy", &bound_ep));

    // 2) Per-endpoint route planning across all 8 hosts.
    let mut now_map = HashMap::new();
    now_map.insert("Proxy".to_string(), "Self-HY2".to_string());
    now_map.insert("API-Group".to_string(), "Other-Node".to_string());
    now_map.insert("Chain-Group".to_string(), "Landing-US".to_string());
    // Intentionally omit "Unresolved-Group" from now_map.

    let plan = plan_endpoint_routes(&running_doc, RoutingMode::Rule, &now_map, "Self-HY2", &[]);

    // OpenAI split routing: Web -> Self-HY2 (eligible), API -> Other-Node (NOT probed!)
    assert_eq!(
        plan.get("openai_web"),
        Some(&PlannedEndpointRoute::TargetNode {
            chain: vec!["Proxy".into(), "Self-HY2".into()]
        })
    );
    assert_eq!(
        plan.get("openai_api"),
        Some(&PlannedEndpointRoute::OtherOutbound {
            chain: vec!["API-Group".into(), "Other-Node".into()]
        })
    );

    // Claude uses Landing-US whose `detour` is Self-HY2: Self-HY2 is ONLY transit -> OtherOutbound!
    assert_eq!(
        plan.get("claude_web"),
        Some(&PlannedEndpointRoute::OtherOutbound {
            chain: vec!["Chain-Group".into(), "Landing-US".into()]
        })
    );
    assert_eq!(
        plan.get("claude_api"),
        Some(&PlannedEndpointRoute::OtherOutbound {
            chain: vec!["Chain-Group".into(), "Landing-US".into()]
        })
    );

    // Gemini sits behind runtime-only `ip_cidr` rule -> Unknown (NOT probed!)
    assert_eq!(plan.get("gemini_web"), Some(&PlannedEndpointRoute::Unknown));
    assert_eq!(plan.get("gemini_api"), Some(&PlannedEndpointRoute::Unknown));

    // Antigravity Web selector missing from now_map -> Unknown; API -> TargetNode
    assert_eq!(plan.get("antigravity_web"), Some(&PlannedEndpointRoute::Unknown));
    assert_eq!(
        plan.get("antigravity_api"),
        Some(&PlannedEndpointRoute::TargetNode {
            chain: vec!["Proxy".into(), "Self-HY2".into()]
        })
    );

    // 2b) Standard LAN/Tailscale private IP bypass & non-TCP/non-443/same-target IP rules
    //     MUST NOT disable probing of public official LLM endpoints!
    let standard_compiled_doc = json!({
        "outbounds": [
            {"type": "selector", "tag": "Proxy", "outbounds": ["Self-HY2"]},
            {
                "type": "hysteria2",
                "tag": "Self-HY2",
                "server": "198.51.100.20",
                "server_port": 24443,
                "password": "fixture-password"
            },
            {"type": "direct", "tag": "direct"}
        ],
        "route": {
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"ip_is_private": true, "outbound": "direct"},
                {"ip_cidr": ["100.64.0.0/10", "fd7a:115c:a1e0::/48"], "action": "route", "outbound": "direct"},
                {"ip_cidr": ["192.0.2.0/24"], "network": "udp", "outbound": "direct"},
                {"ip_cidr": ["192.0.2.0/24"], "port": 80, "outbound": "direct"},
                {"ip_cidr": ["192.0.2.0/24"], "outbound": "Proxy"}
            ],
            "final": "Proxy"
        }
    });
    let standard_plan = plan_endpoint_routes(
        &standard_compiled_doc,
        RoutingMode::Rule,
        &now_map,
        "Self-HY2",
        &[],
    );
    for ep in super::diagnose::FIXED_LLM_ENDPOINTS {
        assert_eq!(
            standard_plan.get(ep.endpoint_id),
            Some(&PlannedEndpointRoute::TargetNode {
                chain: vec!["Proxy".into(), "Self-HY2".into()]
            }),
            "standard private/non-matching preamble rules must not disable {}",
            ep.endpoint_id
        );
    }

    // 2c) Compiled global_lan + stale_fakeip rules under Exit Protection Block and Confirm modes
    //     must never be misclassified as public runtime-IP rules in either Rule or Global mode.
    let compiled_input = serde_json::json!({
        "dns": {"servers": [{"type": "local", "tag": "local-dns"}]},
        "outbounds": [
            {"type": "selector", "tag": "Proxy", "outbounds": ["Self-HY2"]},
            {
                "type": "hysteria2",
                "tag": "Self-HY2",
                "server": "198.51.100.20",
                "server_port": 24443,
                "password": "fixture-password"
            },
            {"type": "direct", "tag": "direct"}
        ],
        "route": {
            "rules": [{"ip_is_private": true, "outbound": "direct"}],
            "final": "Proxy"
        }
    });
    let compiled = singbox_compiler::compile_profile(
        "self-hosted-diag",
        &compiled_input.to_string(),
        core_model::SourceKind::SingBoxJson,
        &[],
        &core_model::AppSettings::default(),
        None,
        None,
    )
    .unwrap();
    for (ep_mode, nonce) in [
        (singbox_compiler::exit_protection::Mode::Block, None),
        (singbox_compiler::exit_protection::Mode::Confirm, Some("diagnonce")),
    ] {
        let mut guarded_doc = compiled.compiled_json.clone();
        let policy = singbox_compiler::exit_protection::Policy {
            mode: ep_mode,
            ..Default::default()
        };
        singbox_compiler::exit_protection::install(&mut guarded_doc, &policy, nonce).unwrap();
        for routing_mode in [RoutingMode::Rule, RoutingMode::Global] {
            let plan = plan_endpoint_routes(&guarded_doc, routing_mode, &now_map, "Self-HY2", &[]);
            for ep in super::diagnose::FIXED_LLM_ENDPOINTS {
                assert_eq!(
                    plan.get(ep.endpoint_id),
                    Some(&PlannedEndpointRoute::TargetNode {
                        chain: vec!["Proxy".into(), "Self-HY2".into()]
                    }),
                    "exit_protection {ep_mode:?} in {routing_mode:?} must preserve {}",
                    ep.endpoint_id
                );
            }
        }
    }

    let mk_obs = |id: &str, host: &str, is_api: bool, status: Option<u16>, outcome: ProbeEndpointOutcome| {
        EndpointProbeObservation {
            endpoint_id: id.into(),
            label: id.into(),
            host: host.into(),
            is_api,
            reachable: status.is_some(),
            http_status: status,
            latency_ms: status.map(|_| 50),
            outcome,
            error_kind: None,
            checked_at: now,
        }
    };
    let snap_ctx = LocalSnapshotContext {
        node_tag: "Self-HY2",
        routing_mode: "rule",
        via_tun: false,
        exit_protection_mode: "notify",
        exit_protection_path: Some("proxy".into()),
        checked_at: now,
    };

    // 3a) OpenAI split routing: even if openai_web is verified on Self-HY2, openai_api is OtherOutbound
    //     -> MUST NOT report SelectedNodeVerified; MUST report RoutedToOtherOutbound with api Untested.
    let mut live_split = HashMap::new();
    live_split.insert(
        "openai_web",
        LiveLocalProbeOutcome {
            observation: mk_obs("openai_web", "chatgpt.com", false, Some(200), ProbeEndpointOutcome::Ok),
            observed_chain: Some(vec!["Proxy".into(), "Self-HY2".into()]),
        },
    );
    let openai_snap = assemble_local_service_snapshot(LlmServiceId::Openai, &plan, &live_split, &snap_ctx);
    assert_eq!(openai_snap.attribution, LocalProbeAttribution::RoutedToOtherOutbound);
    assert_eq!(
        openai_snap.endpoints.iter().find(|e| e.endpoint_id == "openai_api").unwrap().outcome,
        ProbeEndpointOutcome::Untested
    );

    // 3b) Antigravity partial unknown: API verified on Self-HY2, Web Unknown -> MUST stay Unverified!
    let mut live_agy = HashMap::new();
    live_agy.insert(
        "antigravity_api",
        LiveLocalProbeOutcome {
            observation: mk_obs("antigravity_api", "cloudcode-pa.googleapis.com", true, Some(401), ProbeEndpointOutcome::AuthRequired),
            observed_chain: Some(vec!["Proxy".into(), "Self-HY2".into()]),
        },
    );
    let agy_snap = assemble_local_service_snapshot(LlmServiceId::Antigravity, &plan, &live_agy, &snap_ctx);
    assert_eq!(agy_snap.attribution, LocalProbeAttribution::Unverified);

    // 3c) Live `/connections` chain has Self-HY2 only as a non-final transit hop -> RoutedToOtherOutbound!
    let mut target_both = HashMap::new();
    target_both.insert(
        "openai_web",
        PlannedEndpointRoute::TargetNode {
            chain: vec!["Proxy".into(), "Self-HY2".into()],
        },
    );
    target_both.insert(
        "openai_api",
        PlannedEndpointRoute::TargetNode {
            chain: vec!["Proxy".into(), "Self-HY2".into()],
        },
    );
    let mut live_transit = HashMap::new();
    live_transit.insert(
        "openai_web",
        LiveLocalProbeOutcome {
            observation: mk_obs("openai_web", "chatgpt.com", false, Some(200), ProbeEndpointOutcome::Ok),
            observed_chain: Some(vec!["Proxy".into(), "Self-HY2".into(), "Landing-US".into()]),
        },
    );
    live_transit.insert(
        "openai_api",
        LiveLocalProbeOutcome {
            observation: mk_obs("openai_api", "api.openai.com", true, Some(401), ProbeEndpointOutcome::AuthRequired),
            observed_chain: Some(vec!["Proxy".into(), "Self-HY2".into()]),
        },
    );
    let transit_snap =
        assemble_local_service_snapshot(LlmServiceId::Openai, &target_both, &live_transit, &snap_ctx);
    assert_eq!(transit_snap.attribution, LocalProbeAttribution::RoutedToOtherOutbound);
    assert_eq!(
        transit_snap.endpoints.iter().find(|e| e.endpoint_id == "openai_web").unwrap().outcome,
        ProbeEndpointOutcome::Untested
    );

    // 3d) Transport failure without `/connections` chain proof -> MUST stay Unverified and NEVER
    //     assert DiagnosisVerdict::NodeLink!
    let mut live_unverified_fail = HashMap::new();
    live_unverified_fail.insert(
        "openai_web",
        LiveLocalProbeOutcome {
            observation: mk_obs("openai_web", "chatgpt.com", false, None, ProbeEndpointOutcome::Timeout),
            observed_chain: None,
        },
    );
    live_unverified_fail.insert(
        "openai_api",
        LiveLocalProbeOutcome {
            observation: mk_obs("openai_api", "api.openai.com", true, None, ProbeEndpointOutcome::ConnectError),
            observed_chain: None,
        },
    );
    let fail_snap = assemble_local_service_snapshot(
        LlmServiceId::Openai,
        &target_both,
        &live_unverified_fail,
        &snap_ctx,
    );
    assert_eq!(fail_snap.attribution, LocalProbeAttribution::Unverified);

    let healthy_server = DiagnosisServerSummary {
        ssh_reachable: true,
        ssh_error: None,
        unit_active_state: Some("active".into()),
        unit_sub_state: Some("running".into()),
        inbound_port_listening: Some(true),
        inbound_protocol_family: "udp".into(),
        host_cpu_percent: Some(10.0),
        host_cpu_cores: Some(2),
        load_avg_1m: Some(0.1),
        host_mem_used_percent: Some(25.0),
        process_rss_bytes: Some(30_000_000),
        process_uptime_secs: Some(600),
        resource_pressure: false,
    };
    let srv_ok = ServerServiceProbeSnapshot {
        ssh_reachable: true,
        endpoints: vec![
            mk_obs("openai_web", "chatgpt.com", false, Some(200), ProbeEndpointOutcome::Ok),
            mk_obs("openai_api", "api.openai.com", true, Some(401), ProbeEndpointOutcome::AuthRequired),
        ],
        note: None,
        checked_at: now,
    };
    let official_none = OfficialServiceSnapshot {
        source_ids: vec!["openai".into()],
        indicator: "none".into(),
        description: "Operational".into(),
        active_incidents: vec![],
        affected_components: vec![],
        coverage_note: None,
        checked_at: now,
    };
    let diag_ctx = DiagnosisLocalContext {
        kernel_ready: true,
        active_profile_matches: true,
        routing_mode: "rule".into(),
        via_tun: false,
        node_isolated: false,
        exit_protection_mode: "notify".into(),
        exit_protection_uncertain: false,
        selected_in_groups: vec!["Proxy".into()],
    };
    let verdict = evaluate_service_diagnosis(
        LlmServiceId::Openai,
        &healthy_server,
        &official_none,
        &srv_ok,
        &fail_snap,
        &diag_ctx,
        now,
    );
    assert_eq!(verdict.verdict, DiagnosisVerdict::Uncertain);

    // 3e) Both endpoints verified with real final outbound == Self-HY2 -> SelectedNodeVerified.
    let mut live_both_ok = HashMap::new();
    live_both_ok.insert(
        "openai_web",
        LiveLocalProbeOutcome {
            observation: mk_obs("openai_web", "chatgpt.com", false, Some(200), ProbeEndpointOutcome::Ok),
            observed_chain: Some(vec!["Proxy".into(), "Self-HY2".into()]),
        },
    );
    live_both_ok.insert(
        "openai_api",
        LiveLocalProbeOutcome {
            observation: mk_obs("openai_api", "api.openai.com", true, Some(401), ProbeEndpointOutcome::AuthRequired),
            observed_chain: Some(vec!["Proxy".into(), "Self-HY2".into()]),
        },
    );
    let ok_snap =
        assemble_local_service_snapshot(LlmServiceId::Openai, &target_both, &live_both_ok, &snap_ctx);
    assert_eq!(ok_snap.attribution, LocalProbeAttribution::SelectedNodeVerified);
}

#[tokio::test]
async fn p1_monitor_and_diagnose_abort_or_discard_on_ssh_target_or_eval_route_change() {
    use chrono::Utc;
    use core_model::{
        DiagnosisLocalContext, DiagnosisVerdict, EndpointProbeObservation, ExternalServiceStatus,
        LlmServiceId, LocalProbeAttribution, LocalServiceProbeSnapshot, ProbeEndpointOutcome,
        ServiceStatusBoardReport,
    };
    use std::collections::HashMap;
    use tokio::sync::Notify;

    struct GatedSshExecutor {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        responses: Mutex<VecDeque<RouteResult<SshCommandOutput>>>,
        targets: Mutex<Vec<SshTargetConfig>>,
    }

    impl SshExecutor for GatedSshExecutor {
        fn execute<'a>(&'a self, request: SshCommandRequest) -> SshExecFuture<'a> {
            self.targets.lock().unwrap().push(request.target);
            let next = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(RouteError::new(FailureStage::NetProbe, "unexpected ssh call")));
            let entered = self.entered.clone();
            let release = self.release.clone();
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                next
            })
        }
    }

    // Case A: Monitor queued behind binding_lock MUST NOT execute old SSH target after SSH changes,
    //         and in-flight monitor MUST discard stale result & NOT write baseline.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let ssh = Arc::new(GatedSshExecutor {
            entered: entered.clone(),
            release: release.clone(),
            responses: Mutex::new(VecDeque::from([
                ok_out(json!({
                    "mono_ns": 10_000_000_000u64,
                    "active_state": "active",
                    "sub_state": "running",
                    "main_pid": 401,
                    "inbound_port_listening": true,
                    "inbound_protocol_family": "tcp"
                })),
                ok_out(json!({
                    "mono_ns": 15_000_000_000u64,
                    "active_state": "active",
                    "sub_state": "running",
                    "main_pid": 401
                })),
            ])),
            targets: Mutex::new(Vec::new()),
        });
        let orch = Arc::new(
            Orchestrator::open_with_paths(paths)
                .unwrap()
                .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh.clone(), None, None)),
        );
        let profile = orch
            .import_profile_text("mon-drift".into(), sample_profile_json(), None)
            .await
            .unwrap();
        orch.mark_self_hosted_node(&profile.id, "Self-SS", Some(ssh_cfg()))
            .await
            .unwrap();

        let o1 = orch.clone();
        let pid1 = profile.id.clone();
        let t1 = tokio::spawn(async move { o1.monitor_self_hosted_node(&pid1, "Self-SS", false).await });
        entered.notified().await;

        // Spawn t2 while t1 holds `binding_lock`; t2 captures OLD ssh_target then waits on lock.
        let o2 = orch.clone();
        let pid2 = profile.id.clone();
        let t2 = tokio::spawn(async move { o2.monitor_self_hosted_node(&pid2, "Self-SS", false).await });
        let lock_arc = {
            let locks = orch.self_hosted.monitor_locks.lock().await;
            locks.values().next().cloned().expect("t1 holds binding lock")
        };
        for _ in 0..100 {
            // map + lock_arc + t1 + t2 => strong_count >= 4
            if Arc::strong_count(&lock_arc) >= 4 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        drop(lock_arc);
        tokio::task::yield_now().await;

        // Change SSH host while t1 is mid-SSH and t2 is waiting for lock.
        let new_ssh = SshTargetConfig {
            direct_management: false,
            user: "admin".into(),
            host: "203.0.113.99".into(),
            port: 2222,
        };
        orch.mark_self_hosted_node(&profile.id, "Self-SS", Some(new_ssh))
            .await
            .unwrap();

        release.notify_waiters();
        let r1 = t1.await.unwrap();
        let r2 = t2.await.unwrap();
        assert!(r1.is_err(), "in-flight monitor must discard stale sample on SSH change");
        assert!(r2.is_err(), "queued monitor must abort after lock wait when SSH changed");
        assert_eq!(
            ssh.targets.lock().unwrap().len(),
            1,
            "queued monitor must NOT execute old SSH target"
        );
        assert!(
            orch.self_hosted.monitor_baselines.lock().await.is_empty(),
            "stale monitor sample must NOT populate baseline"
        );
    }

    // Case B & C: Diagnose discards entire report on binding/SSH change, and discards stale local
    //             evidence when `eval_route` changes before the whole task finishes.
    {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let diag_payload = json!({
            "server": {
                "unit_active_state": "active",
                "unit_sub_state": "running",
                "inbound_port_listening": true,
                "inbound_protocol_family": "udp",
                "host_cpu_percent": 10.0,
                "host_cpu_cores": 2,
                "load_avg_1m": 0.1,
                "host_mem_used_percent": 20.0
            },
            "probes": [
                {"endpoint_id":"openai_web","http_status":200,"latency_ms":50,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"openai_api","http_status":401,"latency_ms":50,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"claude_web","http_status":200,"latency_ms":50,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"claude_api","http_status":401,"latency_ms":50,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"gemini_web","http_status":200,"latency_ms":50,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"gemini_api","http_status":403,"latency_ms":50,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"antigravity_web","http_status":200,"latency_ms":50,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
                {"endpoint_id":"antigravity_api","http_status":401,"latency_ms":50,"cf_mitigated":null,"geo_blocked":false,"error_kind":null}
            ]
        });
        let ssh = Arc::new(GatedSshExecutor {
            entered: entered.clone(),
            release: release.clone(),
            responses: Mutex::new(VecDeque::from([ok_out(diag_payload.clone()), ok_out(diag_payload)])),
            targets: Mutex::new(Vec::new()),
        });
        let status_hook = Arc::new(|| {
            Ok(ServiceStatusBoardReport {
                via_proxy: true,
                degraded_count: 0,
                generated_at: Utc::now().to_rfc3339(),
                services: ["openai", "claude", "gemini", "vertex-gemini", "antigravity"]
                    .into_iter()
                    .map(|id| ExternalServiceStatus {
                        id: id.into(),
                        name: id.into(),
                        category: "AI".into(),
                        indicator: "none".into(),
                        description: "Operational".into(),
                        status_url: "https://status.example.com".into(),
                        latency_ms: Some(40),
                        active_incidents: vec![],
                        affected_components: vec![],
                    })
                    .collect(),
            })
        });
        let local_hook = Arc::new(|tag: &str| {
            let now = Utc::now();
            let ctx = DiagnosisLocalContext {
                kernel_ready: true,
                active_profile_matches: true,
                routing_mode: "rule".into(),
                via_tun: false,
                node_isolated: false,
                exit_protection_mode: "notify".into(),
                exit_protection_uncertain: false,
                selected_in_groups: vec!["Proxy".into()],
            };
            let mut map = HashMap::new();
            for svc in LlmServiceId::ALL {
                let eps = super::diagnose::endpoints_for(svc)
                    .map(|def| EndpointProbeObservation {
                        endpoint_id: def.endpoint_id.into(),
                        label: def.label.into(),
                        host: def.host.into(),
                        is_api: def.is_api,
                        reachable: true,
                        http_status: Some(if def.is_api { 401 } else { 200 }),
                        latency_ms: Some(80),
                        outcome: if def.is_api {
                            ProbeEndpointOutcome::AuthRequired
                        } else {
                            ProbeEndpointOutcome::Ok
                        },
                        error_kind: None,
                        checked_at: now,
                    })
                    .collect();
                map.insert(
                    svc,
                    LocalServiceProbeSnapshot {
                        attribution: LocalProbeAttribution::SelectedNodeVerified,
                        expected_node_tag: tag.to_string(),
                        observed_chain: vec!["Proxy".into(), tag.to_string()],
                        routing_mode: "rule".into(),
                        via_tun: false,
                        exit_protection_mode: "notify".into(),
                        exit_protection_path: Some("proxy".into()),
                        endpoints: eps,
                        note: None,
                        checked_at: now,
                    },
                );
            }
            (ctx, map)
        });

        let runtime = SelfHostedRuntime::with_mocks(ssh, None, None)
            .with_diagnosis_mocks(Some(status_hook), Some(local_hook));
        let orch = Arc::new(
            Orchestrator::open_with_paths(paths)
                .unwrap()
                .with_self_hosted_runtime(runtime),
        );
        let profile = orch
            .import_profile_text("diag-drift".into(), sample_profile_json(), None)
            .await
            .unwrap();
        orch.mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh_cfg()))
            .await
            .unwrap();

        // Case C: `eval_route` changes while SSH is still running -> stale local observations MUST be discarded!
        let o_route = orch.clone();
        let pid_route = profile.id.clone();
        let t_route = tokio::spawn(async move {
            o_route.diagnose_self_hosted_llm(&pid_route, "Self-HY2").await
        });
        entered.notified().await;
        {
            let mut data = orch.data.write().await;
            data.eval_route = data.eval_route.wrapping_add(1);
        }
        release.notify_one();
        let report = t_route.await.unwrap().unwrap();
        for svc in &report.services {
            assert_eq!(svc.local_probe.attribution, LocalProbeAttribution::Unverified);
            assert_eq!(svc.verdict, DiagnosisVerdict::Uncertain);
            assert!(svc.local_probe.endpoints.iter().all(|e| e.outcome == ProbeEndpointOutcome::Untested));
        }

        // Case B: SSH target changes while diagnosis is running -> entire stale report MUST be discarded!
        let o_bind = orch.clone();
        let pid_bind = profile.id.clone();
        let t_bind = tokio::spawn(async move {
            o_bind.diagnose_self_hosted_llm(&pid_bind, "Self-HY2").await
        });
        entered.notified().await;
        orch.mark_self_hosted_node(
            &profile.id,
            "Self-HY2",
            Some(SshTargetConfig {
                direct_management: false,
                user: "admin".into(),
                host: "203.0.113.88".into(),
                port: 2222,
            }),
        )
        .await
        .unwrap();
        release.notify_one();
        assert!(
            t_bind.await.unwrap().is_err(),
            "stale diagnosis report must be discarded when SSH target changed mid-flight"
        );
    }
}

// =========================================================================
// P2 Tests: Fleet Overview, Periodic Read-Only Patrol (Scheduling, Dedup,
//           Binding Changes, Race Safety, Persistence), & Upgrade Assessment
// =========================================================================

fn mock_monitor_ok_payload(proto: &str, listening: bool, mem_pct_used: bool) -> Value {
    let total_mem: u64 = 1_000_000_000;
    let avail_mem: u64 = if mem_pct_used { 40_000_000 } else { 600_000_000 };
    json!({
        "mono_ns": 1_000_000_000_000u64,
        "host_uptime_secs": 86400,
        "unit_name": "sing-box.service",
        "active_state": "active",
        "sub_state": "running",
        "main_pid": 4321,
        "process_uptime_secs": 3600,
        "restart_count": 0,
        "inbound_port_listening": listening,
        "inbound_protocol_family": if proto == "hysteria2" { "udp" } else { "tcp" },
        "host_cpu_total_jiffies": 10000,
        "host_cpu_idle_jiffies": 8000,
        "host_cpu_cores": 2,
        "load_avg_1m": if mem_pct_used { 6.0 } else { 0.2 },
        "load_avg_5m": 0.2,
        "load_avg_15m": 0.1,
        "process_cpu_ns": 5_000_000_000u64,
        "host_mem_total_bytes": total_mem,
        "host_mem_available_bytes": avail_mem,
        "process_rss_bytes": 32_000_000u64,
        "process_memory_current_bytes": 40_000_000u64,
        "net_interface": "eth0",
        "net_rx_bytes": 1_000_000u64,
        "net_tx_bytes": 2_000_000u64,
        "inbound_tcp_established": if proto == "shadowsocks" { json!(2) } else { Value::Null },
        "inbound_udp_sockets": if proto == "hysteria2" { json!(1) } else { Value::Null },
        "process_tcp_connections": 4,
        "process_udp_sockets": 2,
        "host_tcp_established": 10,
        "host_udp_sockets": 5
    })
}

#[test]
fn p2_patrol_scheduler_validates_intervals_and_skips_missed_cycles() {
    use super::patrol::{
        ScheduleDecision, SelfHostedPatrolStore, StoredPatrolRecord, evaluate_schedule_slot,
        normalize_store_on_load, validate_patrol_interval_mins,
    };
    use chrono::{TimeZone, Utc};
    use core_model::{SelfHostedEndpoint, SelfHostedNodeRecord, SelfHostedPatrolPolicy};

    assert!(validate_patrol_interval_mins(15).is_ok());
    assert!(validate_patrol_interval_mins(60).is_ok());
    assert!(validate_patrol_interval_mins(1440).is_ok());
    assert!(validate_patrol_interval_mins(0).is_err());
    assert!(validate_patrol_interval_mins(5).is_err());
    assert!(validate_patrol_interval_mins(2880).is_err());

    let base = Utc.with_ymd_and_hms(2026, 12, 18, 10, 0, 0).unwrap();
    let due = base + chrono::Duration::minutes(30);

    // Before due -> NotDue
    assert_eq!(
        evaluate_schedule_slot(Some(due), 30, base + chrono::Duration::minutes(20)),
        ScheduleDecision::NotDue
    );

    // Normal wakeup within grace window (due + 20s) -> RunNow, schedules next at now + 30m
    let normal_now = due + chrono::Duration::seconds(20);
    assert_eq!(
        evaluate_schedule_slot(Some(due), 30, normal_now),
        ScheduleDecision::RunNow {
            next_after: normal_now + chrono::Duration::minutes(30),
        }
    );

    // Laptop slept for 5 hours -> SkipMissed strictly into the future without catch-up burst!
    let woke_now = due + chrono::Duration::hours(5) + chrono::Duration::minutes(7);
    match evaluate_schedule_slot(Some(due), 30, woke_now) {
        ScheduleDecision::SkipMissed { rescheduled_to } => {
            assert!(rescheduled_to > woke_now);
            assert!(rescheduled_to <= woke_now + chrono::Duration::minutes(30));
        }
        other => panic!("expected SkipMissed after long sleep, got {other:?}"),
    }

    // Startup normalization skips overdue next_check_at from prior session.
    let ep = SelfHostedEndpoint::new(SelfHostedProtocol::Hysteria2, "198.51.100.20", 24443, None);
    let rec = SelfHostedNodeRecord {
        id: "sh-1".into(),
        profile_id: "p1".into(),
        last_node_tag: "Self-HY2".into(),
        endpoint: ep.clone(),
        ssh: Some(ssh_cfg()),
        trusted_cert_pin: None,
        last_backup_id: None,
        marked_at: base,
        updated_at: base,
    };
    let mut store = SelfHostedPatrolStore::default();
    store.entries.insert(
        "sh-1".into(),
        StoredPatrolRecord {
            policy: SelfHostedPatrolPolicy {
                enabled: true,
                interval_mins: 60,
                disabled_reason: None,
                bound_node_tag: Some("Self-HY2".into()),
                bound_endpoint: Some(ep),
                bound_ssh: Some(ssh_cfg()),
                updated_at: Some(base),
                revision: 1,
            },
            state: core_model::SelfHostedPatrolNodeState {
                in_progress: true, // stale transient flag from crash
                next_check_at: Some(base - chrono::Duration::hours(3)),
                ..Default::default()
            },
        },
    );
    let changed = normalize_store_on_load(&mut store, &[rec], base);
    assert!(changed);
    let entry = &store.entries["sh-1"];
    assert!(!entry.state.in_progress);
    assert!(entry.state.next_check_at.unwrap() > base);
}

#[test]
fn p2_patrol_alert_deduplication_and_recovery_transitions() {
    use super::patrol::evaluate_alert_transition;
    use chrono::Utc;
    use core_model::{
        AuditSeverity, PatrolAlertState, PatrolAnomalyKind, PatrolAnomalySummary,
        SelfHostedPatrolAlertKind,
    };

    let t0 = Utc::now();
    let warn_cert = PatrolAnomalySummary {
        key: "cert_expiring_soon".into(),
        kind: PatrolAnomalyKind::CertExpiringSoon,
        severity: AuditSeverity::Warn,
        title: "证书即将到期".into(),
        detail: "剩余 10 天".into(),
    };
    let crit_cert = PatrolAnomalySummary {
        key: "cert_expired".into(),
        kind: PatrolAnomalyKind::CertExpired,
        severity: AuditSeverity::Critical,
        title: "证书已过期".into(),
        detail: "剩余 0 天".into(),
    };

    // 1) Healthy -> Healthy: no alert
    let (st0, ev0) = evaluate_alert_transition(&PatrolAlertState::default(), &[], t0);
    assert!(ev0.is_none());
    assert!(!st0.in_alert_state);

    // 2) Healthy -> Anomaly: AnomalyDetected
    let (st1, ev1) = evaluate_alert_transition(&st0, std::slice::from_ref(&warn_cert), t0);
    assert_eq!(ev1, Some(SelfHostedPatrolAlertKind::AnomalyDetected));
    assert!(st1.in_alert_state);

    // 3) Same Anomaly again (even with different detail text like 9 days vs 10 days): SUPPRESSED!
    let mut warn_cert_next_day = warn_cert.clone();
    warn_cert_next_day.detail = "剩余 9 天".into();
    let (st2, ev2) = evaluate_alert_transition(
        &st1,
        std::slice::from_ref(&warn_cert_next_day),
        t0 + chrono::Duration::hours(1),
    );
    assert!(ev2.is_none(), "identical active anomaly signature must not spam");
    assert!(st2.in_alert_state);

    // 4) Escalated / new anomaly (expiring -> expired): AnomalyChanged!
    let (st3, ev3) = evaluate_alert_transition(
        &st2,
        std::slice::from_ref(&crit_cert),
        t0 + chrono::Duration::hours(2),
    );
    assert_eq!(ev3, Some(SelfHostedPatrolAlertKind::AnomalyChanged));

    // 5) Anomaly -> Healthy: Recovered!
    let (st4, ev4) = evaluate_alert_transition(&st3, &[], t0 + chrono::Duration::hours(3));
    assert_eq!(ev4, Some(SelfHostedPatrolAlertKind::Recovered));
    assert!(!st4.in_alert_state);

    // 6) Healthy -> Healthy after recovery: silent!
    let (_, ev5) = evaluate_alert_transition(&st4, &[], t0 + chrono::Duration::hours(4));
    assert!(ev5.is_none());
}

#[test]
fn p2_upgrade_assessment_compares_versions_and_enforces_readonly_non_execution() {
    use super::audit::parse_and_evaluate_audit;
    use super::upgrade_plan::{
        build_remote_upgrade_assessment, compare_version_to_baseline, parse_singbox_semver,
    };
    use chrono::Utc;
    use core_model::{
        PROJECT_LOCKED_SINGBOX_VERSION, RemoteVersionComparison, SelfHostedEndpoint,
        SelfHostedNodeRecord, UpgradePlanReadiness,
    };

    assert_eq!(PROJECT_LOCKED_SINGBOX_VERSION, "1.14.9");
    assert_eq!(
        parse_singbox_semver("sing-box version 1.14.9").unwrap().canonical_string(),
        "1.14.9"
    );
    assert_eq!(
        compare_version_to_baseline(Some("sing-box version 1.13.14"), "1.14.9").1,
        RemoteVersionComparison::BehindBaseline
    );
    assert_eq!(
        compare_version_to_baseline(Some("sing-box version 1.14.9"), "1.14.9").1,
        RemoteVersionComparison::MatchesBaseline
    );
    assert_eq!(
        compare_version_to_baseline(Some("sing-box version 1.15.0"), "1.14.9").1,
        RemoteVersionComparison::AheadOfBaseline
    );
    assert_eq!(
        compare_version_to_baseline(Some("sing-box version 1.14.9-rc.1"), "1.14.9").1,
        RemoteVersionComparison::PrereleaseOrCustom
    );
    assert_eq!(
        compare_version_to_baseline(Some("unknown-build"), "1.14.9").1,
        RemoteVersionComparison::Unknown
    );

    let now = Utc::now();
    let ep = SelfHostedEndpoint::new(SelfHostedProtocol::Hysteria2, "198.51.100.20", 24443, None);
    let binding = SelfHostedNodeRecord {
        id: "sh-upg".into(),
        profile_id: "p1".into(),
        last_node_tag: "Self-HY2".into(),
        endpoint: ep.clone(),
        ssh: Some(ssh_cfg()),
        trusted_cert_pin: None,
        last_backup_id: Some("nr_20261218010101_abcd1234".into()),
        marked_at: now,
        updated_at: now,
    };

    // Without audit -> AuditRequired, never claims execution supported
    let no_audit = build_remote_upgrade_assessment(&binding, "Self-HY2", None, None, None, 2, now);
    assert!(!no_audit.execution_supported);
    assert_eq!(no_audit.readiness, UpgradePlanReadiness::AuditRequired);
    assert_eq!(no_audit.project_locked_version, "1.14.9");
    assert!(!no_audit.unverified_items.is_empty());
    assert!(no_audit.baseline_is_not_latest_note.contains("1.14.9"));

    // Behind baseline (1.13.14) with valid Debian audit -> ReadyForManualPlan, co-hosted scope accurate
    let mut old_ver_payload = mock_audit_payload("hysteria2", 24443, true, vec![], None);
    old_ver_payload["version"]["sing_box_version"] = json!("sing-box version 1.13.14");
    let audit_old =
        parse_and_evaluate_audit(&old_ver_payload.to_string(), "sh-upg", "p1", "Self-HY2", &ep)
            .unwrap();
    let plan_old =
        build_remote_upgrade_assessment(&binding, "Self-HY2", Some(&audit_old), None, None, 2, now);
    assert!(!plan_old.execution_supported);
    assert_eq!(plan_old.readiness, UpgradePlanReadiness::ReadyForManualPlan);
    assert_eq!(plan_old.version_comparison, RemoteVersionComparison::BehindBaseline);
    assert_eq!(plan_old.impact_scope.co_hosted_inbounds.len(), 2);
    assert_eq!(plan_old.impact_scope.co_hosted_bindings_count, 2);
    assert!(!plan_old.backup_preparation.is_empty());
    assert!(!plan_old.rollback_preparation.is_empty());
    assert!(!plan_old.verification_steps.is_empty());
    assert!(!plan_old.unverified_items.is_empty());

    // Ahead of baseline (1.15.0) -> DowngradeWarning blocker!
    let mut ahead_payload = mock_audit_payload("hysteria2", 24443, true, vec![], None);
    ahead_payload["version"]["sing_box_version"] = json!("sing-box version 1.15.0");
    let audit_ahead =
        parse_and_evaluate_audit(&ahead_payload.to_string(), "sh-upg", "p1", "Self-HY2", &ep)
            .unwrap();
    let plan_ahead = build_remote_upgrade_assessment(
        &binding,
        "Self-HY2",
        Some(&audit_ahead),
        None,
        None,
        1,
        now,
    );
    assert!(!plan_ahead.execution_supported);
    assert_eq!(plan_ahead.readiness, UpgradePlanReadiness::DowngradeWarning);
    assert!(!plan_ahead.blockers.is_empty());

    // Non-Debian + extra units -> Blocked!
    let mut blocked_payload =
        mock_audit_payload("hysteria2", 24443, true, vec!["sing-box@alt.service"], None);
    blocked_payload["deployment"]["is_debian"] = json!(false);
    blocked_payload["version"]["sing_box_version"] = json!("sing-box version 1.13.14");
    let audit_blocked = parse_and_evaluate_audit(
        &blocked_payload.to_string(),
        "sh-upg",
        "p1",
        "Self-HY2",
        &ep,
    )
    .unwrap();
    let plan_blocked = build_remote_upgrade_assessment(
        &binding,
        "Self-HY2",
        Some(&audit_blocked),
        None,
        None,
        1,
        now,
    );
    assert_eq!(plan_blocked.readiness, UpgradePlanReadiness::Blocked);
    assert!(plan_blocked.blockers.len() >= 2);
}

#[tokio::test]
async fn p2_patrol_lifecycle_binding_changes_partial_failure_and_local_persistence() {
    use std::collections::HashMap;
    use core_model::{PatrolBatchItemOutcome, PatrolHealthStatus, SelfHostedPatrolAlertKind};

    // Host-routed mock guarantees deterministic responses even when `patrol_all` runs
    // distinct SSH servers concurrently.
    struct HostRoutedMockSsh {
        by_host: Mutex<HashMap<String, VecDeque<RouteResult<SshCommandOutput>>>>,
        recorded: Mutex<Vec<SshCommandRequest>>,
    }

    impl HostRoutedMockSsh {
        fn new(entries: Vec<(&str, Vec<RouteResult<SshCommandOutput>>)>) -> Self {
            let mut map = HashMap::new();
            for (host, resps) in entries {
                map.insert(host.to_string(), VecDeque::from(resps));
            }
            Self {
                by_host: Mutex::new(map),
                recorded: Mutex::new(Vec::new()),
            }
        }

        fn commands(&self) -> Vec<String> {
            self.recorded
                .lock()
                .unwrap()
                .iter()
                .map(|r| r.remote_command.clone())
                .collect()
        }
    }

    impl SshExecutor for HostRoutedMockSsh {
        fn execute<'a>(&'a self, request: SshCommandRequest) -> SshExecFuture<'a> {
            let host = request.target.host.clone();
            self.recorded.lock().unwrap().push(request);
            let next = self
                .by_host
                .lock()
                .unwrap()
                .get_mut(&host)
                .and_then(|q| q.pop_front())
                .unwrap_or_else(|| Err(RouteError::new(FailureStage::NetProbe, "unexpected ssh call")));
            Box::pin(async move { next })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();

    let ssh = Arc::new(HostRoutedMockSsh::new(vec![
        (
            "198.51.100.20",
            vec![
                // Patrol #1 on Self-HY2 (Clash API exposed -> Critical -> emits AnomalyDetected)
                ok_out({
                    let mut v = mock_audit_payload("hysteria2", 24443, true, vec![], None);
                    v["listeners"]["clash_api_enabled"] = json!(true);
                    v["listeners"]["clash_api_listen"] = json!("0.0.0.0:9090");
                    v["listeners"]["clash_api_exposed_externally"] = json!(true);
                    v
                }),
                ok_out(mock_monitor_ok_payload("hysteria2", true, false)),
                // Patrol #2 on Self-HY2 (same Critical risk -> deduplicated, NO alert!)
                ok_out({
                    let mut v = mock_audit_payload("hysteria2", 24443, true, vec![], None);
                    v["listeners"]["clash_api_enabled"] = json!(true);
                    v["listeners"]["clash_api_listen"] = json!("0.0.0.0:9090");
                    v["listeners"]["clash_api_exposed_externally"] = json!(true);
                    v
                }),
                ok_out(mock_monitor_ok_payload("hysteria2", true, false)),
                // Patrol #3 on Self-HY2 (fixed -> Healthy -> emits Recovered!)
                ok_out(mock_audit_payload("hysteria2", 24443, true, vec![], None)),
                ok_out(mock_monitor_ok_payload("hysteria2", true, false)),
                // Patrol All on Self-HY2 -> Healthy
                ok_out(mock_audit_payload("hysteria2", 24443, true, vec![], None)),
                ok_out(mock_monitor_ok_payload("hysteria2", true, false)),
                // Scheduled tick on Self-HY2 -> Healthy
                ok_out(mock_audit_payload("hysteria2", 24443, true, vec![], None)),
                ok_out(mock_monitor_ok_payload("hysteria2", true, false)),
            ],
        ),
        (
            "198.51.100.99",
            vec![
                // Patrol All on Self-SS -> SSH offline (partial failure!)
                Err(RouteError::new(
                    FailureStage::NetProbe,
                    "SSH 连接超时，请检查主机地址、端口与网络连通性。",
                )),
            ],
        ),
    ]));

    let runtime = SelfHostedRuntime::with_mocks(ssh.clone(), None, None);
    let orch = Orchestrator::open_with_paths(paths.clone())
        .unwrap()
        .with_self_hosted_runtime(runtime);

    let profile = orch
        .import_profile_text("fleet-p1".into(), sample_profile_json(), None)
        .await
        .unwrap();
    let st_hy2 = orch
        .mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh_cfg()))
        .await
        .unwrap();
    let bid_hy2 = st_hy2.binding.unwrap().id;
    let st_ss = orch
        .mark_self_hosted_node(
            &profile.id,
            "Self-SS",
            Some(SshTargetConfig {
                direct_management: false,
                user: "admin".into(),
                host: "198.51.100.99".into(),
                port: 2222,
            }),
        )
        .await
        .unwrap();
    let bid_ss = st_ss.binding.unwrap().id;

    // Default patrol policy MUST be OFF!
    let overview0 = orch.get_self_hosted_fleet_overview().await.unwrap();
    assert_eq!(overview0.items.len(), 2);
    assert!(overview0.items.iter().all(|i| !i.patrol_policy.enabled));

    // Explicit opt-in for Self-HY2
    let enabled_item = orch
        .set_self_hosted_patrol_policy(&bid_hy2, true, 30)
        .await
        .unwrap();
    assert!(enabled_item.patrol_policy.enabled);
    assert_eq!(enabled_item.patrol_policy.interval_mins, 30);
    assert!(enabled_item.patrol_state.next_check_at.is_some());

    let mut alert_rx = orch.subscribe_self_hosted_patrol_alerts();

    // Patrol #1 -> Critical + AnomalyDetected
    let p1 = orch.patrol_self_hosted_node(&bid_hy2).await.unwrap();
    assert_eq!(p1.patrol_state.health, PatrolHealthStatus::Critical);
    let evt1 = alert_rx.try_recv().unwrap();
    assert_eq!(evt1.kind, SelfHostedPatrolAlertKind::AnomalyDetected);

    // Patrol #2 -> Same Critical -> Deduplicated (no new event!)
    let p2 = orch.patrol_self_hosted_node(&bid_hy2).await.unwrap();
    assert_eq!(p2.patrol_state.health, PatrolHealthStatus::Critical);
    assert!(alert_rx.try_recv().is_err(), "duplicate anomaly must not emit alert");

    // Patrol #3 -> Healthy + Recovered!
    let p3 = orch.patrol_self_hosted_node(&bid_hy2).await.unwrap();
    assert_eq!(p3.patrol_state.health, PatrolHealthStatus::Healthy);
    let evt3 = alert_rx.try_recv().unwrap();
    assert_eq!(evt3.kind, SelfHostedPatrolAlertKind::Recovered);

    // Patrol All -> partial failure handling (HY2 succeeds, SS offline)
    let batch = orch.patrol_all_self_hosted_nodes().await.unwrap();
    assert_eq!(batch.total, 2);
    assert_eq!(batch.succeeded, 1);
    assert_eq!(batch.failed, 1);
    assert_eq!(batch.skipped, 0);
    assert!(
        batch
            .results
            .iter()
            .any(|r| r.binding_id == bid_ss && r.outcome == PatrolBatchItemOutcome::Failed)
    );

    // Scheduler tick: long sleep skips missed cycle cleanly with ZERO SSH calls!
    let cmds_before_skip = ssh.commands().len();
    let due_at = orch
        .get_self_hosted_fleet_overview()
        .await
        .unwrap()
        .items
        .into_iter()
        .find(|i| i.binding.id == bid_hy2)
        .unwrap()
        .patrol_state
        .next_check_at
        .unwrap();
    let skipped_ran = orch
        .run_scheduled_patrol_tick(due_at + chrono::Duration::hours(4))
        .await;
    assert_eq!(skipped_ran, 0, "missed cycle after long sleep must skip without catch-up burst");
    assert_eq!(ssh.commands().len(), cmds_before_skip);

    // Scheduler tick at rescheduled due time runs exactly once!
    let next_due = orch
        .get_self_hosted_fleet_overview()
        .await
        .unwrap()
        .items
        .into_iter()
        .find(|i| i.binding.id == bid_hy2)
        .unwrap()
        .patrol_state
        .next_check_at
        .unwrap();
    let ran = orch
        .run_scheduled_patrol_tick(next_due + chrono::Duration::seconds(10))
        .await;
    assert_eq!(ran, 1);

    // Verify ONLY read-only audit/monitor commands were ever invoked (zero diagnose/hardening!)
    for cmd in ssh.commands() {
        assert!(
            cmd.starts_with("sh -s -- audit ") || cmd.starts_with("sh -s -- monitor "),
            "patrol must NEVER run non-readonly or LLM diagnose commands: {cmd}"
        );
    }

    // Verify local persistence file exists, contains NO secrets/passwords, and survives restart
    let raw_patrol_json = std::fs::read_to_string(&paths.self_hosted_patrol).unwrap();
    assert!(!raw_patrol_json.contains("fixture-hy2-password-0001"));
    assert!(!raw_patrol_json.contains("fixture-salamander-0001"));
    assert!(!raw_patrol_json.contains("Zml4dHVyZS1zcy1rZXktMTY="));
    drop(orch);

    let reopened = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let after_reopen = reopened.get_self_hosted_fleet_overview().await.unwrap();
    let reopened_hy2 = after_reopen
        .items
        .iter()
        .find(|i| i.binding.id == bid_hy2)
        .unwrap();
    assert!(reopened_hy2.patrol_policy.enabled);
    assert_eq!(reopened_hy2.patrol_state.history.len(), 5);

    // SSH rebind MUST safely auto-disable periodic patrol!
    reopened
        .mark_self_hosted_node(
            &profile.id,
            "Self-HY2",
            Some(SshTargetConfig {
                direct_management: false,
                user: "root".into(),
                host: "203.0.113.55".into(),
                port: 2222,
            }),
        )
        .await
        .unwrap();
    let after_rebind = reopened.get_self_hosted_fleet_overview().await.unwrap();
    let rebound_hy2 = after_rebind
        .items
        .iter()
        .find(|i| i.binding.id == bid_hy2)
        .unwrap();
    assert!(!rebound_hy2.patrol_policy.enabled);
    assert_eq!(
        rebound_hy2.patrol_policy.disabled_reason.as_deref(),
        Some("ssh_rebound")
    );
    assert!(rebound_hy2.patrol_state.next_check_at.is_none());

    // Re-enable patrol, then edit subscription to remove/change endpoint -> MUST auto-disable!
    reopened
        .set_self_hosted_patrol_policy(&bid_hy2, true, 60)
        .await
        .unwrap();
    let changed_profile = json!({
        "outbounds": [
            {"type": "selector", "tag": "Proxy", "outbounds": ["Self-SS"]},
            {
                "type": "shadowsocks",
                "tag": "Self-SS",
                "server": "198.51.100.20",
                "server_port": 8080,
                "method": "2022-blake3-aes-128-gcm",
                "password": "Zml4dHVyZS1zcy1rZXktMTY="
            },
            {"type": "direct", "tag": "direct"}
        ],
        "route": {"final": "Proxy"}
    })
    .to_string();
    let version = reopened.profile_source(&profile.id).await.unwrap().version;
    reopened
        .save_profile_raw(&profile.id, changed_profile, &version)
        .await
        .unwrap();
    let after_sub_edit = reopened.get_self_hosted_fleet_overview().await.unwrap();
    let hy2_missing = after_sub_edit
        .items
        .iter()
        .find(|i| i.binding.id == bid_hy2)
        .unwrap();
    assert!(!hy2_missing.endpoint_present_in_profile);
    assert!(!hy2_missing.patrol_policy.enabled);
    assert_eq!(
        hy2_missing.patrol_policy.disabled_reason.as_deref(),
        Some("subscription_node_changed")
    );

    // Unbind Self-SS removes patrol record completely
    reopened
        .set_self_hosted_patrol_policy(&bid_ss, true, 60)
        .await
        .unwrap();
    reopened
        .unbind_self_hosted_node(&profile.id, "Self-SS")
        .await
        .unwrap();
    let after_unbind = reopened.get_self_hosted_fleet_overview().await.unwrap();
    assert!(after_unbind.items.iter().all(|i| i.binding.id != bid_ss));
}

#[tokio::test]
async fn p2_patrol_blocks_overlap_and_discards_stale_result_on_midflight_rebind() {
    use tokio::sync::Notify;

    struct GatedPatrolSsh {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        responses: Mutex<VecDeque<RouteResult<SshCommandOutput>>>,
        calls: Mutex<usize>,
    }

    impl SshExecutor for GatedPatrolSsh {
        fn execute<'a>(&'a self, _request: SshCommandRequest) -> SshExecFuture<'a> {
            *self.calls.lock().unwrap() += 1;
            let entered = self.entered.clone();
            let release = self.release.clone();
            let next = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(RouteError::new(FailureStage::NetProbe, "no response")));
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                next
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let ssh = Arc::new(GatedPatrolSsh {
        entered: entered.clone(),
        release: release.clone(),
        responses: Mutex::new(VecDeque::from([
            ok_out(mock_audit_payload("hysteria2", 24443, true, vec![], None)),
            ok_out(mock_monitor_ok_payload("hysteria2", true, false)),
        ])),
        calls: Mutex::new(0),
    });
    let runtime = SelfHostedRuntime::with_mocks(ssh.clone(), None, None);
    let orch = Arc::new(
        Orchestrator::open_with_paths(paths)
            .unwrap()
            .with_self_hosted_runtime(runtime),
    );
    let profile = orch
        .import_profile_text("race-p2".into(), sample_profile_json(), None)
        .await
        .unwrap();
    let st = orch
        .mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh_cfg()))
        .await
        .unwrap();
    let bid = st.binding.unwrap().id;
    let mut alert_rx = orch.subscribe_self_hosted_patrol_alerts();

    // Start patrol #1 and pause while audit SSH is in flight
    let o1 = orch.clone();
    let bid1 = bid.clone();
    let t1 = tokio::spawn(async move { o1.patrol_self_hosted_node(&bid1).await });
    entered.notified().await;

    // Overlapping manual patrol #2 on SAME binding MUST be rejected without invoking SSH!
    let overlap_err = orch.patrol_self_hosted_node(&bid).await.unwrap_err();
    assert_eq!(overlap_err.stage, FailureStage::SchemaGuard);
    assert_eq!(*ssh.calls.lock().unwrap(), 1);

    // Now rebind SSH mid-flight -> patrol #1 MUST discard its stale result and skip monitor SSH!
    orch.mark_self_hosted_node(
        &profile.id,
        "Self-HY2",
        Some(SshTargetConfig {
            direct_management: false,
            user: "admin".into(),
            host: "203.0.113.77".into(),
            port: 2222,
        }),
    )
    .await
    .unwrap();
    release.notify_one();

    assert!(
        t1.await.unwrap().is_err(),
        "stale patrol must be discarded when SSH target changed mid-flight"
    );
    assert_eq!(
        *ssh.calls.lock().unwrap(),
        1,
        "monitor SSH must NOT be invoked against the old SSH host after mid-flight rebind"
    );
    assert!(
        alert_rx.try_recv().is_err(),
        "discarded stale patrol must not emit alerts"
    );
    let overview = orch.get_self_hosted_fleet_overview().await.unwrap();
    let item = overview.items.iter().find(|i| i.binding.id == bid).unwrap();
    assert!(item.patrol_state.history.is_empty());
    assert!(!item.patrol_state.in_progress);
}

// =========================================================================
// Real-Host Acceptance Regression Tests (P0 / P1 / P2)
// =========================================================================

#[test]
fn p0_empty_ambient_capabilities_dropin_compatibility_and_strict_rejections() {
    use chrono::Utc;
    use core_model::{
        DropInAuditSummary, SelfHostedEndpoint, SelfHostedNodeRecord, UpgradePlanReadiness,
    };
    use super::audit::{
        generate_hardening_dropin, is_pure_hardening_dropin_compatible,
        is_pure_hardening_dropin_directive, parse_and_evaluate_audit,
    };
    use super::scripts::{AUDIT_SCRIPT, validate_generated_dropin};
    use super::upgrade_plan::build_remote_upgrade_assessment;

    // 1) AUDIT_SCRIPT allows truly empty `AmbientCapabilities=` while keeping `CapabilityBoundingSet` rule.
    assert!(AUDIT_SCRIPT.contains(r#""AmbientCapabilities": {""}"#));
    assert!(AUDIT_SCRIPT.contains(r#""CapabilityBoundingSet": {"", "CAP_NET_BIND_SERVICE"}"#));

    // 2) Generated drop-in allowlist MUST NEVER emit or permit AmbientCapabilities / CapabilityBoundingSet.
    assert!(validate_generated_dropin("[Service]\nAmbientCapabilities=\n").is_err());
    assert!(validate_generated_dropin("[Service]\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n").is_err());
    assert!(validate_generated_dropin("[Service]\nCapabilityBoundingSet=\n").is_err());

    // 3) Directive validator accepts truly empty `AmbientCapabilities=` (including surrounding whitespace)
    //    and rejects ANY non-empty value, `~`, or unknown/dangerous directives.
    assert!(is_pure_hardening_dropin_directive("AmbientCapabilities="));
    assert!(is_pure_hardening_dropin_directive("  AmbientCapabilities =   \t "));
    assert!(is_pure_hardening_dropin_directive("CapabilityBoundingSet="));
    assert!(is_pure_hardening_dropin_directive("CapabilityBoundingSet=CAP_NET_BIND_SERVICE"));
    for rejected in [
        "AmbientCapabilities=CAP_NET_BIND_SERVICE",
        "AmbientCapabilities=CAP_NET_ADMIN",
        "AmbientCapabilities=~",
        "AmbientCapabilities=~CAP_SYS_ADMIN",
        "AmbientCapabilities=none",
        "AmbientCapabilities=\"\"",
        "CapabilityBoundingSet=~",
        "CapabilityBoundingSet=CAP_NET_ADMIN",
        "ExecStart=/usr/bin/sing-box",
        "ReadWritePaths=/etc/sing-box",
        "UnknownDirective=yes",
    ] {
        assert!(
            !is_pure_hardening_dropin_directive(rejected),
            "directive must be rejected: {rejected}"
        );
    }

    // 4) Real-host scenario: existing `[Service]` drop-in has both `AmbientCapabilities=` and
    //    `CapabilityBoundingSet=` empty assignments -> eligible in BOTH P0 audit and P2 upgrade plan!
    let now = Utc::now();
    let ep = SelfHostedEndpoint::new(SelfHostedProtocol::Hysteria2, "198.51.100.20", 24443, None);
    let binding = SelfHostedNodeRecord {
        id: "sh-p0-amb".into(),
        profile_id: "p1".into(),
        last_node_tag: "Self-HY2".into(),
        endpoint: ep.clone(),
        ssh: Some(ssh_cfg()),
        trusted_cert_pin: None,
        last_backup_id: None,
        marked_at: now,
        updated_at: now,
    };

    let mut payload_ok = mock_debian13_edison_audit("hysteria2", 24443, false, vec![], true, true);
    payload_ok["version"]["sing_box_version"] = json!("sing-box version 1.13.14");
    payload_ok["deployment"]["dropin_details"] = json!([{
        "path": "/etc/systemd/system/sing-box.service.d/20-sg-edison-hardening.conf",
        "compatible_pure_hardening": true,
        "directives": [
            "AmbientCapabilities=",
            "CapabilityBoundingSet=",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes"
        ],
        "rejected_reason": null
    }]);
    let audit_ok =
        parse_and_evaluate_audit(&payload_ok.to_string(), "sh-p0-amb", "p1", "Self-HY2", &ep)
            .unwrap();
    assert!(
        audit_ok.hardening_eligible,
        "empty AmbientCapabilities= + CapabilityBoundingSet= must not block hardening: {:?}",
        audit_ok.hardening_blockers
    );
    let generated = generate_hardening_dropin(&audit_ok.isolation).unwrap();
    assert!(!generated.contains("AmbientCapabilities"));
    assert!(!generated.contains("CapabilityBoundingSet"));

    let upg_ok =
        build_remote_upgrade_assessment(&binding, "Self-HY2", Some(&audit_ok), None, None, 2, now);
    assert!(!upg_ok.execution_supported, "upgrade execution must remain disabled");
    assert_eq!(upg_ok.readiness, UpgradePlanReadiness::ReadyForManualPlan);
    assert!(upg_ok.blockers.is_empty(), "unexpected upgrade blockers: {:?}", upg_ok.blockers);

    // 5) Mixing non-empty `AmbientCapabilities=CAP_NET_BIND_SERVICE` or `~` or unknown directive
    //    MUST still block BOTH P0 audit hardening AND P2 upgrade assessment!
    for (bad_dir, reason) in [
        ("AmbientCapabilities=CAP_NET_BIND_SERVICE", Some("disallowed_value:AmbientCapabilities")),
        ("AmbientCapabilities=~", Some("disallowed_value:AmbientCapabilities")),
        ("AmbientCapabilities=CAP_NET_ADMIN", None),
        ("ExecStart=/usr/bin/sing-box run", Some("non_hardening_directive:ExecStart")),
    ] {
        let mut bad_payload = payload_ok.clone();
        bad_payload["deployment"]["dropin_details"] = json!([{
            "path": "/etc/systemd/system/sing-box.service.d/20-sg-edison-hardening.conf",
            "compatible_pure_hardening": reason.is_none(),
            "directives": [
                "AmbientCapabilities=",
                "CapabilityBoundingSet=",
                bad_dir
            ],
            "rejected_reason": reason
        }]);
        let audit_bad =
            parse_and_evaluate_audit(&bad_payload.to_string(), "sh-p0-amb", "p1", "Self-HY2", &ep)
                .unwrap();
        assert!(!audit_bad.hardening_eligible, "audit must block {bad_dir}");

        let upg_bad = build_remote_upgrade_assessment(
            &binding,
            "Self-HY2",
            Some(&audit_bad),
            None,
            None,
            2,
            now,
        );
        assert!(!upg_bad.execution_supported);
        assert_eq!(
            upg_bad.readiness,
            UpgradePlanReadiness::Blocked,
            "upgrade plan must stay consistent and block {bad_dir}"
        );
    }

    assert!(!is_pure_hardening_dropin_compatible(&DropInAuditSummary {
        path: "/etc/systemd/system/sing-box.service.d/20-custom.conf".into(),
        compatible_pure_hardening: true,
        directives: vec!["AmbientCapabilities=~".into()],
        rejected_reason: None,
    }));
}

#[test]
fn p1_real_host_samples_untested_kernel_and_http_semantics_matrix() {
    use chrono::Utc;
    use core_model::{
        DiagnosisConfidence, DiagnosisLocalContext, DiagnosisVerdict, EndpointProbeObservation,
        LlmServiceId, LocalProbeAttribution, LocalServiceProbeSnapshot, OfficialServiceSnapshot,
        ProbeEndpointOutcome, SelfHostedEndpoint,
    };
    use super::diagnose::{
        classify_http_outcome, evaluate_service_diagnosis, parse_remote_diagnose_payload,
        untested_endpoints,
    };

    let now = Utc::now();

    // 1) Explicit WAF & Geo evidence take priority over raw status codes, consistently across Web & API.
    for is_api in [false, true] {
        assert_eq!(
            classify_http_outcome(is_api, 403, Some("challenge"), true),
            ProbeEndpointOutcome::WafChallenge
        );
        assert_eq!(
            classify_http_outcome(is_api, 400, Some("challenge"), false),
            ProbeEndpointOutcome::WafChallenge
        );
        assert_eq!(
            classify_http_outcome(is_api, 400, None, true),
            ProbeEndpointOutcome::GeoBlocked
        );
        assert_eq!(
            classify_http_outcome(is_api, 403, None, true),
            ProbeEndpointOutcome::GeoBlocked
        );
        assert_eq!(
            classify_http_outcome(is_api, 400, None, false),
            ProbeEndpointOutcome::BadRequest
        );
        assert_eq!(
            classify_http_outcome(is_api, 404, None, false),
            ProbeEndpointOutcome::NotFound
        );
        assert_eq!(
            classify_http_outcome(is_api, 405, None, false),
            ProbeEndpointOutcome::MethodNotAllowed
        );
    }

    // 2) Exact real-host sample (local kernel NOT running):
    //    OpenAI:      web 200 / api 401
    //    Claude:      web 403 (cf-mitigated: challenge) / api 405
    //    Gemini:      web 200 / api 403 (plain)
    //    Antigravity: web 200 / api 404
    let remote_json = json!({
        "server": {
            "unit_active_state": "active",
            "unit_sub_state": "running",
            "inbound_port_listening": true,
            "inbound_protocol_family": "udp",
            "host_cpu_percent": 6.5,
            "host_cpu_cores": 2,
            "load_avg_1m": 0.12,
            "host_mem_used_percent": 22.0,
            "process_rss_bytes": 28_000_000,
            "process_uptime_secs": 3600
        },
        "probes": [
            {"endpoint_id":"openai_web","http_status":200,"latency_ms":80,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
            {"endpoint_id":"openai_api","http_status":401,"latency_ms":85,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
            {"endpoint_id":"claude_web","http_status":403,"latency_ms":70,"cf_mitigated":"challenge","geo_blocked":false,"error_kind":null},
            {"endpoint_id":"claude_api","http_status":405,"latency_ms":75,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
            {"endpoint_id":"gemini_web","http_status":200,"latency_ms":60,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
            {"endpoint_id":"gemini_api","http_status":403,"latency_ms":65,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
            {"endpoint_id":"antigravity_web","http_status":200,"latency_ms":55,"cf_mitigated":null,"geo_blocked":false,"error_kind":null},
            {"endpoint_id":"antigravity_api","http_status":404,"latency_ms":58,"cf_mitigated":null,"geo_blocked":false,"error_kind":null}
        ]
    });
    let ep = SelfHostedEndpoint::new(SelfHostedProtocol::Hysteria2, "198.51.100.20", 24443, None);
    let (server_summary, server_map) =
        parse_remote_diagnose_payload(&remote_json.to_string(), &ep, now).unwrap();

    let local_ctx_stopped = DiagnosisLocalContext {
        kernel_ready: false,
        active_profile_matches: false,
        routing_mode: "rule".into(),
        via_tun: false,
        node_isolated: false,
        exit_protection_mode: "notify".into(),
        exit_protection_uncertain: false,
        selected_in_groups: vec![],
    };
    let mk_local_stopped = |svc: LlmServiceId| LocalServiceProbeSnapshot {
        attribution: LocalProbeAttribution::KernelNotRunning,
        expected_node_tag: "Self-HY2".into(),
        observed_chain: vec![],
        routing_mode: "rule".into(),
        via_tun: false,
        exit_protection_mode: "notify".into(),
        exit_protection_path: None,
        endpoints: untested_endpoints(svc, now),
        note: Some("本机内核未运行或代理控制端口未就绪，未发送本地探测。".into()),
        checked_at: now,
    };
    let official_none = |sid: &str| OfficialServiceSnapshot {
        source_ids: vec![sid.into()],
        indicator: "none".into(),
        description: "Operational".into(),
        active_incidents: vec![],
        affected_components: vec![],
        coverage_note: None,
        checked_at: now,
    };

    // OpenAI: web 200 (Ok) + api 401 (AuthRequired), local untested -> Uncertain (Low), NEVER High LocalIssue!
    let d_openai = evaluate_service_diagnosis(
        LlmServiceId::Openai,
        &server_summary,
        &official_none("openai"),
        &server_map[&LlmServiceId::Openai],
        &mk_local_stopped(LlmServiceId::Openai),
        &local_ctx_stopped,
        now,
    );
    assert_eq!(d_openai.verdict, DiagnosisVerdict::Uncertain);
    assert_eq!(d_openai.confidence, DiagnosisConfidence::Low);
    assert_eq!(d_openai.server_probe.endpoints[0].http_status, Some(200));
    assert_eq!(d_openai.server_probe.endpoints[0].outcome, ProbeEndpointOutcome::Ok);
    assert_eq!(d_openai.server_probe.endpoints[1].http_status, Some(401));
    assert_eq!(d_openai.server_probe.endpoints[1].outcome, ProbeEndpointOutcome::AuthRequired);

    // Claude: web 403 cf-mitigated challenge (WafChallenge) + api 405 (MethodNotAllowed, NOT AuthRequired)
    // -> ServerEgress (explicit WAF evidence takes priority), noting single-endpoint restriction != full outage!
    let d_claude = evaluate_service_diagnosis(
        LlmServiceId::Claude,
        &server_summary,
        &official_none("claude"),
        &server_map[&LlmServiceId::Claude],
        &mk_local_stopped(LlmServiceId::Claude),
        &local_ctx_stopped,
        now,
    );
    assert_eq!(d_claude.verdict, DiagnosisVerdict::ServerEgress);
    assert_eq!(d_claude.server_probe.endpoints[0].http_status, Some(403));
    assert_eq!(d_claude.server_probe.endpoints[0].outcome, ProbeEndpointOutcome::WafChallenge);
    assert_eq!(d_claude.server_probe.endpoints[1].http_status, Some(405));
    assert_eq!(d_claude.server_probe.endpoints[1].outcome, ProbeEndpointOutcome::MethodNotAllowed);
    assert!(d_claude.summary.contains("不代表全部服务掉线"));

    // Gemini: web 200 (Ok) + api 403 plain (AccessRestricted, NOT AuthRequired)
    // -> Uncertain (Low), NOT High LocalIssue, NOT ServerEgress, NOT Healthy!
    let d_gemini = evaluate_service_diagnosis(
        LlmServiceId::Gemini,
        &server_summary,
        &official_none("gemini"),
        &server_map[&LlmServiceId::Gemini],
        &mk_local_stopped(LlmServiceId::Gemini),
        &local_ctx_stopped,
        now,
    );
    assert_eq!(d_gemini.verdict, DiagnosisVerdict::Uncertain);
    assert_eq!(d_gemini.confidence, DiagnosisConfidence::Low);
    assert_eq!(d_gemini.server_probe.endpoints[0].http_status, Some(200));
    assert_eq!(d_gemini.server_probe.endpoints[0].outcome, ProbeEndpointOutcome::Ok);
    assert_eq!(d_gemini.server_probe.endpoints[1].http_status, Some(403));
    assert_eq!(d_gemini.server_probe.endpoints[1].outcome, ProbeEndpointOutcome::AccessRestricted);

    // Antigravity: web 200 (Ok) + api 404 (NotFound, NOT AuthRequired)
    // -> Uncertain (Low), NOT Healthy, NOT High LocalIssue, NOT outage!
    let d_agy = evaluate_service_diagnosis(
        LlmServiceId::Antigravity,
        &server_summary,
        &official_none("antigravity"),
        &server_map[&LlmServiceId::Antigravity],
        &mk_local_stopped(LlmServiceId::Antigravity),
        &local_ctx_stopped,
        now,
    );
    assert_eq!(d_agy.verdict, DiagnosisVerdict::Uncertain);
    assert_eq!(d_agy.confidence, DiagnosisConfidence::Low);
    assert_eq!(d_agy.server_probe.endpoints[0].http_status, Some(200));
    assert_eq!(d_agy.server_probe.endpoints[0].outcome, ProbeEndpointOutcome::Ok);
    assert_eq!(d_agy.server_probe.endpoints[1].http_status, Some(404));
    assert_eq!(d_agy.server_probe.endpoints[1].outcome, ProbeEndpointOutcome::NotFound);

    // Even with local kernel running & verified, 404/405/400 MUST NOT claim `Healthy` (not proven usable)!
    let local_ctx_running = DiagnosisLocalContext {
        kernel_ready: true,
        active_profile_matches: true,
        routing_mode: "rule".into(),
        via_tun: false,
        node_isolated: false,
        exit_protection_mode: "notify".into(),
        exit_protection_uncertain: false,
        selected_in_groups: vec!["Proxy".into()],
    };
    let local_agy_verified = LocalServiceProbeSnapshot {
        attribution: LocalProbeAttribution::SelectedNodeVerified,
        expected_node_tag: "Self-HY2".into(),
        observed_chain: vec!["Proxy".into(), "Self-HY2".into()],
        routing_mode: "rule".into(),
        via_tun: false,
        exit_protection_mode: "notify".into(),
        exit_protection_path: Some("proxy".into()),
        endpoints: vec![
            EndpointProbeObservation {
                endpoint_id: "antigravity_web".into(),
                label: "Antigravity Web".into(),
                host: "antigravity.google".into(),
                is_api: false,
                reachable: true,
                http_status: Some(200),
                latency_ms: Some(90),
                outcome: ProbeEndpointOutcome::Ok,
                error_kind: None,
                checked_at: now,
            },
            EndpointProbeObservation {
                endpoint_id: "antigravity_api".into(),
                label: "Cloud Code API".into(),
                host: "cloudcode-pa.googleapis.com".into(),
                is_api: true,
                reachable: true,
                http_status: Some(404),
                latency_ms: Some(95),
                outcome: ProbeEndpointOutcome::NotFound,
                error_kind: None,
                checked_at: now,
            },
        ],
        note: None,
        checked_at: now,
    };
    let d_agy_running = evaluate_service_diagnosis(
        LlmServiceId::Antigravity,
        &server_summary,
        &official_none("antigravity"),
        &server_map[&LlmServiceId::Antigravity],
        &local_agy_verified,
        &local_ctx_running,
        now,
    );
    assert_eq!(d_agy_running.verdict, DiagnosisVerdict::Uncertain);
}

#[tokio::test]
async fn p2_patrol_surfaces_isolation_partial_and_other_warnings_with_dedup_recovery_and_redaction() {
    use core_model::{
        AuditSeverity, PatrolAnomalyKind, PatrolHealthStatus, RemoteVersionComparison,
        SelfHostedPatrolAlertKind,
    };
    use super::patrol::{extract_patrol_anomalies_from_audit, sanitize_patrol_text};

    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().into()).unwrap();

    // Real-host dual-inbound scenario: version 1.13.14 (behind baseline 1.14.9) + `isolation_partial` warning!
    let mut partial_hy2 = mock_debian13_edison_audit("hysteria2", 24443, false, vec![], true, true);
    partial_hy2["version"]["sing_box_version"] = json!("sing-box version 1.13.14");
    let mut partial_ss = mock_debian13_edison_audit("shadowsocks", 8080, false, vec![], true, true);
    partial_ss["version"]["sing_box_version"] = json!("sing-box version 1.13.14");
    // After hardening applied (still version 1.13.14 -> proves version is independent of Warning!)
    let mut hardened_hy2 = mock_debian13_edison_audit("hysteria2", 24443, true, vec![], true, true);
    hardened_hy2["version"]["sing_box_version"] = json!("sing-box version 1.13.14");

    let ssh = Arc::new(MockSshExecutor::new(vec![
        // 1) HY2 Patrol #1 -> Warning (`isolation_partial`) -> emits AnomalyDetected
        ok_out(partial_hy2.clone()),
        ok_out(mock_monitor_ok_payload("hysteria2", true, false)),
        // 2) HY2 Patrol #2 -> same `isolation_partial` -> deduplicated (no spam!)
        ok_out(partial_hy2),
        ok_out(mock_monitor_ok_payload("hysteria2", true, false)),
        // 3) SS Patrol #1 -> Warning (`isolation_partial`)
        ok_out(partial_ss),
        ok_out(mock_monitor_ok_payload("shadowsocks", true, false)),
        // 4) HY2 Patrol #3 -> Hardened (still 1.13.14!) -> Healthy + Recovered!
        ok_out(hardened_hy2),
        ok_out(mock_monitor_ok_payload("hysteria2", true, false)),
    ]));

    let orch = Orchestrator::open_with_paths(paths)
        .unwrap()
        .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh, None, None));
    let profile = orch
        .import_profile_text("p2-warn".into(), sample_profile_json(), None)
        .await
        .unwrap();
    let bid_hy2 = orch
        .mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh_cfg()))
        .await
        .unwrap()
        .binding
        .unwrap()
        .id;
    let bid_ss = orch
        .mark_self_hosted_node(&profile.id, "Self-SS", Some(ssh_cfg()))
        .await
        .unwrap()
        .binding
        .unwrap()
        .id;

    let mut alert_rx = orch.subscribe_self_hosted_patrol_alerts();

    // Patrol #1 (HY2): Warning with warn_count == 1 MUST populate active_anomalies!
    let p1 = orch.patrol_self_hosted_node(&bid_hy2).await.unwrap();
    assert_eq!(p1.patrol_state.health, PatrolHealthStatus::Warning);
    assert_eq!(p1.patrol_state.warn_count, 1);
    assert_eq!(p1.version_comparison, RemoteVersionComparison::BehindBaseline);
    assert_eq!(p1.patrol_state.active_anomalies.len(), 1);
    let an = &p1.patrol_state.active_anomalies[0];
    assert_eq!(an.key, "security_warning:isolation_partial");
    assert_eq!(an.kind, PatrolAnomalyKind::SecurityWarning);
    assert_eq!(an.severity, AuditSeverity::Warn);
    assert!(an.title.contains("systemd 隔离"));
    assert!(!an.detail.contains("198.51.100.20"));
    assert!(!an.detail.contains("/etc/"));
    assert!(p1.patrol_state.history[0].summary.contains("systemd 隔离"));

    let evt1 = alert_rx.try_recv().unwrap();
    assert_eq!(evt1.kind, SelfHostedPatrolAlertKind::AnomalyDetected);
    assert_eq!(evt1.anomaly_keys, vec!["security_warning:isolation_partial"]);
    assert!(evt1.detail.contains("systemd 隔离"));
    assert!(!evt1.detail.contains("198.51.100.20"));
    assert!(!evt1.detail.contains("/etc/"));

    // Patrol #2 (HY2): same `isolation_partial` -> deduplicated!
    let p2 = orch.patrol_self_hosted_node(&bid_hy2).await.unwrap();
    assert_eq!(p2.patrol_state.health, PatrolHealthStatus::Warning);
    assert_eq!(p2.patrol_state.active_anomalies.len(), 1);
    assert!(alert_rx.try_recv().is_err(), "duplicate isolation_partial must be suppressed");

    // Patrol #1 (SS): dual-inbound second entry also surfaces `isolation_partial`!
    let p_ss = orch.patrol_self_hosted_node(&bid_ss).await.unwrap();
    assert_eq!(p_ss.patrol_state.health, PatrolHealthStatus::Warning);
    assert_eq!(p_ss.patrol_state.warn_count, 1);
    assert_eq!(p_ss.patrol_state.active_anomalies.len(), 1);
    assert_eq!(p_ss.patrol_state.active_anomalies[0].key, "security_warning:isolation_partial");
    let _evt_ss = alert_rx.try_recv().unwrap();

    // Patrol #3 (HY2 hardened while STILL on sing-box 1.13.14): Healthy + Recovered!
    let p3 = orch.patrol_self_hosted_node(&bid_hy2).await.unwrap();
    assert_eq!(p3.patrol_state.health, PatrolHealthStatus::Healthy);
    assert_eq!(p3.patrol_state.warn_count, 0);
    assert!(p3.patrol_state.active_anomalies.is_empty());
    assert_eq!(p3.version_comparison, RemoteVersionComparison::BehindBaseline);
    let evt3 = alert_rx.try_recv().unwrap();
    assert_eq!(evt3.kind, SelfHostedPatrolAlertKind::Recovered);

    // Other audit warnings (firewall_inactive, perm_missing, clash_api_exposed, tls_missing, inbound_missing)
    // MUST never be blank, MUST not duplicate dedicated patrol keys, and MUST redact paths & addresses!
    let mut mixed_payload = mock_audit_payload("hysteria2", 24443, true, vec![], None);
    mixed_payload["firewall"]["active"] = json!(false);
    mixed_payload["permissions"][0]["exists"] = json!(false);
    mixed_payload["listeners"]["matched_inbound"] = Value::Null;
    mixed_payload["listeners"]["clash_api_enabled"] = json!(true);
    mixed_payload["listeners"]["clash_api_listen"] = json!("0.0.0.0:9090");
    mixed_payload["listeners"]["clash_api_exposed_externally"] = json!(true);
    mixed_payload["tls"]["leaf_sha256"] = Value::Null;

    let ep_hy2 = core_model::SelfHostedEndpoint::new(
        SelfHostedProtocol::Hysteria2,
        "198.51.100.20",
        24443,
        None,
    );
    let audit_mixed = super::audit::parse_and_evaluate_audit(
        &mixed_payload.to_string(),
        &bid_hy2,
        &profile.id,
        "Self-HY2",
        &ep_hy2,
    )
    .unwrap();
    let rec = core_model::SelfHostedNodeRecord {
        id: bid_hy2,
        profile_id: profile.id,
        last_node_tag: "Self-HY2".into(),
        endpoint: ep_hy2,
        ssh: Some(ssh_cfg()),
        trusted_cert_pin: None,
        last_backup_id: None,
        marked_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    let (h_mixed, anoms_mixed, _) = extract_patrol_anomalies_from_audit(&rec, &audit_mixed, None);
    assert_eq!(h_mixed, PatrolHealthStatus::Critical);
    let keys: Vec<&str> = anoms_mixed.iter().map(|a| a.key.as_str()).collect();
    assert!(keys.contains(&"inbound_not_listening"));
    assert!(!keys.contains(&"security_warning:inbound_missing"), "must not duplicate inbound_not_listening");
    assert!(keys.contains(&"cert_missing"));
    assert!(!keys.contains(&"security_warning:tls_missing"), "must not duplicate cert_missing");
    assert!(keys.contains(&"security_warning:firewall_inactive"));
    assert!(keys.contains(&"security_warning:perm_missing_config"));
    assert!(keys.contains(&"critical_security_risk:clash_api_exposed"));
    for a in &anoms_mixed {
        assert!(!a.title.contains("/etc/"), "path leaked in title: {}", a.title);
        assert!(!a.detail.contains("/etc/"), "path leaked in detail: {}", a.detail);
        assert!(!a.detail.contains("0.0.0.0"), "addr leaked in detail: {}", a.detail);
        assert!(!a.detail.contains("198.51.100.20"), "host leaked in detail: {}", a.detail);
    }

    // Direct sanitizer check preserves normal slashes while redacting paths & addresses.
    let cleaned = sanitize_patrol_text(
        "CPU/内存 正常；失败（/etc/sing-box/config.json）主机 198.51.100.20:2222 cert_path=/root/key.pem",
        &["198.51.100.20"],
        200,
    );
    assert!(cleaned.contains("CPU/内存"));
    assert!(!cleaned.contains("/etc/sing-box"));
    assert!(!cleaned.contains("/root/key.pem"));
    assert!(!cleaned.contains("198.51.100.20"));
}

#[test]
fn s1_cross_endpoint_diagnosis_prevents_false_node_link_and_waf_shadowing() {
    use super::diagnose::evaluate_service_diagnosis;
    use chrono::Utc;
    use core_model::{
        DiagnosisConfidence, DiagnosisLocalContext, DiagnosisServerSummary, DiagnosisVerdict,
        EndpointProbeObservation, LlmServiceId, LocalProbeAttribution, LocalServiceProbeSnapshot,
        OfficialServiceSnapshot, ProbeEndpointOutcome, ServerServiceProbeSnapshot,
    };

    let now = Utc::now();
    let mk_ep = |id: &str, host: &str, is_api: bool, status: Option<u16>, out: ProbeEndpointOutcome| {
        EndpointProbeObservation {
            endpoint_id: id.into(),
            label: id.into(),
            host: host.into(),
            is_api,
            reachable: status.is_some(),
            http_status: status,
            latency_ms: status.map(|_| 40),
            outcome: out,
            error_kind: status.is_none().then(|| "timeout".into()),
            checked_at: now,
        }
    };
    let server = DiagnosisServerSummary {
        ssh_reachable: true,
        unit_active_state: Some("active".into()),
        inbound_port_listening: Some(true),
        inbound_protocol_family: "tcp".into(),
        ..Default::default()
    };
    let official_ok = OfficialServiceSnapshot {
        source_ids: vec!["openai".into()],
        indicator: "none".into(),
        description: "All Systems Operational".into(),
        active_incidents: vec![],
        affected_components: vec![],
        coverage_note: None,
        checked_at: now,
    };
    let local_ctx = DiagnosisLocalContext {
        kernel_ready: true,
        active_profile_matches: true,
        routing_mode: "rule".into(),
        exit_protection_mode: "notify".into(),
        ..Default::default()
    };

    // S1 counterexample: Web=200 on both server & local; API=Timeout on BOTH server & local.
    // Must NOT blame NodeLink!
    let srv_partial = ServerServiceProbeSnapshot {
        ssh_reachable: true,
        endpoints: vec![
            mk_ep("openai_web", "chatgpt.com", false, Some(200), ProbeEndpointOutcome::Ok),
            mk_ep("openai_api", "api.openai.com", true, None, ProbeEndpointOutcome::Timeout),
        ],
        note: None,
        checked_at: now,
    };
    let loc_same_partial = LocalServiceProbeSnapshot {
        attribution: LocalProbeAttribution::SelectedNodeVerified,
        expected_node_tag: "Self-SS".into(),
        observed_chain: vec!["Proxy".into(), "Self-SS".into()],
        routing_mode: "rule".into(),
        via_tun: false,
        exit_protection_mode: "notify".into(),
        exit_protection_path: Some("proxy".into()),
        endpoints: vec![
            mk_ep("openai_web", "chatgpt.com", false, Some(200), ProbeEndpointOutcome::Ok),
            mk_ep("openai_api", "api.openai.com", true, None, ProbeEndpointOutcome::Timeout),
        ],
        note: None,
        checked_at: now,
    };
    let res_same = evaluate_service_diagnosis(
        LlmServiceId::Openai,
        &server,
        &official_ok,
        &srv_partial,
        &loc_same_partial,
        &local_ctx,
        now,
    );
    assert_ne!(
        res_same.verdict,
        DiagnosisVerdict::NodeLink,
        "same endpoint failing on server must not blame NodeLink"
    );

    // True divergence: server reached BOTH Web=WAF and API=401, while ALL local probes timed out.
    // Dead tunnel must NOT be shadowed by partial WAF on Web.
    let srv_waf = ServerServiceProbeSnapshot {
        ssh_reachable: true,
        endpoints: vec![
            mk_ep("openai_web", "chatgpt.com", false, Some(403), ProbeEndpointOutcome::WafChallenge),
            mk_ep("openai_api", "api.openai.com", true, Some(401), ProbeEndpointOutcome::AuthRequired),
        ],
        note: None,
        checked_at: now,
    };
    let loc_all_dead = LocalServiceProbeSnapshot {
        endpoints: vec![
            mk_ep("openai_web", "chatgpt.com", false, None, ProbeEndpointOutcome::Timeout),
            mk_ep("openai_api", "api.openai.com", true, None, ProbeEndpointOutcome::Timeout),
        ],
        ..loc_same_partial
    };
    let res_dead = evaluate_service_diagnosis(
        LlmServiceId::Openai,
        &server,
        &official_ok,
        &srv_waf,
        &loc_all_dead,
        &local_ctx,
        now,
    );
    assert_eq!(res_dead.verdict, DiagnosisVerdict::NodeLink);
    assert_eq!(res_dead.confidence, DiagnosisConfidence::High);
}

#[test]
fn s2_s3_s4_s8_canonical_ssh_validation_ipv6_redaction_grace_cap_and_alert_deescalation() {
    use super::diagnose::redact_diagnosis_text;
    use super::patrol::{
        ScheduleDecision, evaluate_alert_transition, evaluate_schedule_slot, sanitize_patrol_text,
    };
    use chrono::{TimeZone, Utc};
    use core_model::{
        AuditSeverity, PatrolAlertState, PatrolAnomalyKind, PatrolAnomalySummary,
        SelfHostedPatrolAlertKind, validate_ssh_host,
    };

    // S3: IPv4-mapped IPv6 and 0.0.0.0/8 must be rejected.
    assert!(validate_ssh_host("::ffff:127.0.0.1").is_err());
    assert!(validate_ssh_host("::ffff:169.254.169.254").is_err());
    assert!(validate_ssh_host("::ffff:0.0.0.0").is_err());
    assert!(validate_ssh_host("0.1.2.3").is_err());
    assert!(validate_ssh_host("2001:db8::42").is_ok());

    // S2: Bare IPv6, bracketed IPv6:port, comma-delimited IP, and mixed-case forbidden host are redacted.
    let raw = "connect MyVPS.Example.COM failed via 2001:db8::1 and [2001:db8::2]:443 host=203.0.113.10,port=22";
    let diag_redacted = redact_diagnosis_text(raw, &["myvps.example.com"], 240);
    let patrol_redacted = sanitize_patrol_text(raw, &["myvps.example.com"], 240);
    for out in [&diag_redacted, &patrol_redacted] {
        assert!(!out.to_ascii_lowercase().contains("myvps.example.com"), "host leaked: {out}");
        assert!(!out.contains("2001:db8::1"), "bare IPv6 leaked: {out}");
        assert!(!out.contains("2001:db8::2"), "bracketed IPv6 leaked: {out}");
        assert!(!out.contains("203.0.113.10"), "comma-glued IPv4 leaked: {out}");
    }

    // S4: 24h interval late by 3 hours must SkipMissed (never 12h catch-up RunNow!).
    let due = Utc.with_ymd_and_hms(2026, 12, 18, 2, 0, 0).unwrap();
    let woke = due + chrono::Duration::hours(3);
    match evaluate_schedule_slot(Some(due), 1440, woke) {
        ScheduleDecision::SkipMissed { rescheduled_to } => {
            assert!(rescheduled_to > woke);
            assert!(rescheduled_to <= woke + chrono::Duration::minutes(1440));
        }
        other => panic!("expected SkipMissed for 24h slot 3h late, got {other:?}"),
    }

    // S8: Recovering from Critical offline (`ssh_unreachable`) down to a Warning must NOT emit AnomalyChanged.
    let t0 = Utc::now();
    let offline = PatrolAnomalySummary {
        key: "ssh_unreachable".into(),
        kind: PatrolAnomalyKind::SshUnreachable,
        severity: AuditSeverity::Critical,
        title: "offline".into(),
        detail: "timeout".into(),
    };
    let warn = PatrolAnomalySummary {
        key: "security_warning:isolation_partial".into(),
        kind: PatrolAnomalyKind::SecurityWarning,
        severity: AuditSeverity::Warn,
        title: "warn".into(),
        detail: "partial".into(),
    };
    let (st_crit, ev_crit) = evaluate_alert_transition(&PatrolAlertState::default(), &[offline], t0);
    assert_eq!(ev_crit, Some(SelfHostedPatrolAlertKind::AnomalyDetected));
    let (st_warn, ev_warn) =
        evaluate_alert_transition(&st_crit, &[warn], t0 + chrono::Duration::minutes(5));
    assert!(
        ev_warn.is_none(),
        "de-escalating from offline Critical to Warn must not fire AnomalyChanged"
    );
    assert_eq!(st_warn.active_max_severity, Some(AuditSeverity::Warn));
}

#[tokio::test]
async fn s5_ssh_rebind_resets_patrol_health_and_preserves_disabled_reason_on_interval_edit() {
    use core_model::{PatrolHealthStatus, SshTargetConfig};

    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let ssh = Arc::new(MockSshExecutor::new(vec![Err(RouteError::new(
        FailureStage::NetProbe,
        "connect timed out to MyHost.Example.COM",
    ))]));
    let orch = Orchestrator::open_with_paths(paths)
        .unwrap()
        .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh, None, None));
    let mut alert_rx = orch.subscribe_self_hosted_patrol_alerts();

    let profile = orch
        .import_profile_text("s5-rebind".into(), sample_profile_json(), None)
        .await
        .unwrap();
    let ssh1 = SshTargetConfig {
        direct_management: false,
        user: "admin".into(),
        host: "myhost.example.com".into(),
        port: 2222,
    };
    let status = orch
        .mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh1))
        .await
        .unwrap();
    let bid = status.binding.expect("binding").id;
    orch.set_self_hosted_patrol_policy(&bid, true, 60)
        .await
        .unwrap();

    // First patrol fails offline -> sets health=Offline, critical_count=1, broadcasts sanitized alert.
    let failed = orch.patrol_self_hosted_node(&bid).await.unwrap();
    assert_eq!(failed.patrol_state.health, PatrolHealthStatus::Offline);
    assert_eq!(failed.patrol_state.critical_count, 1);
    let evt = alert_rx.try_recv().expect("offline alert emitted");
    assert!(evt.ssh_label.is_empty(), "event bus must not broadcast raw ssh_label");
    assert!(
        !evt.detail.to_ascii_lowercase().contains("myhost.example.com"),
        "alert detail leaked mixed-case host: {}",
        evt.detail
    );

    // Rebind SSH to a new host -> MUST reset health=NeverChecked, counts=0, history=[], disabled_reason=ssh_rebound.
    let ssh2 = SshTargetConfig {
        direct_management: false,
        user: "admin".into(),
        host: "203.0.113.88".into(),
        port: 2222,
    };
    orch.mark_self_hosted_node(&profile.id, "Self-HY2", Some(ssh2))
        .await
        .unwrap();
    let overview = orch.get_self_hosted_fleet_overview().await.unwrap();
    let item = overview.items.iter().find(|i| i.binding.id == bid).unwrap();
    assert_eq!(item.patrol_state.health, PatrolHealthStatus::NeverChecked);
    assert_eq!(item.patrol_state.critical_count, 0);
    assert_eq!(item.patrol_state.warn_count, 0);
    assert!(item.patrol_state.active_anomalies.is_empty());
    assert!(item.patrol_state.history.is_empty());
    assert!(item.patrol_state.last_checked_at.is_none());
    assert!(!item.patrol_policy.enabled);
    assert_eq!(
        item.patrol_policy.disabled_reason.as_deref(),
        Some("ssh_rebound")
    );

    // Changing interval while already auto-disabled MUST preserve disabled_reason.
    let updated = orch
        .set_self_hosted_patrol_policy(&bid, false, 180)
        .await
        .unwrap();
    assert_eq!(updated.patrol_policy.interval_mins, 180);
    assert_eq!(
        updated.patrol_policy.disabled_reason.as_deref(),
        Some("ssh_rebound")
    );
}

#[tokio::test]
async fn connect_validates_before_persisting_and_preserves_good_binding_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let ssh = Arc::new(MockSshExecutor::new(vec![
        Err(RouteError::new(FailureStage::NetProbe, "auth")),
        ok_out(mock_audit_payload("hysteria2", 24443, false, vec![], None)),
        Err(RouteError::new(FailureStage::NetProbe, "auth")),
    ]));
    let orch = Orchestrator::open_with_paths(paths).unwrap()
        .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh.clone(), None, None));
    let p = orch.import_profile_text("new".into(), sample_profile_json(), None).await.unwrap();
    let tag = "Self-HY2";
    let ep = orch.get_self_hosted_node_status(&p.id, tag).await.unwrap().endpoint.unwrap();
    assert!(orch.connect_self_hosted_node(&p.id, tag, ssh_cfg(), ep.clone()).await.is_err());
    assert!(orch.list_self_hosted_nodes(&p.id).await.unwrap().is_empty());
    let status = orch.connect_self_hosted_node(&p.id, tag, ssh_cfg(), ep.clone()).await.unwrap();
    assert_eq!(status.cached_audit.unwrap().binding_id, status.binding.as_ref().unwrap().id);
    let mut other = ssh_cfg();
    other.host = "192.0.2.88".into();
    assert!(orch.connect_self_hosted_node(&p.id, tag, other, ep).await.is_err());
    assert_eq!(orch.get_self_hosted_node_status(&p.id, tag).await.unwrap().binding, status.binding);
    assert_eq!(ssh.commands().len(), 3);
}

#[test]
fn maintenance_replies_are_bound_to_the_requested_backup() {
    let id = "nr_current";
    for response in [
        json!({"ok":true}),
        json!({"ok":true,"backup_id":"nr_other"}),
        json!({"ok":false,"rolled_back":true,"backup_id":"nr_other"}),
        json!({"ok":false,"error":"restart_and_rollback_failed"}),
    ] {
        assert!(super::parse_apply_response(&response.to_string(), id).is_err());
    }
    assert!(super::parse_apply_response(r#"{"ok":false,"error":"config_missing"}"#, id).is_ok());
    for claimed in [None, Some("nr_other"), Some(id)] {
        let reply: super::RemoteRollbackPayload = serde_json::from_value(
            json!({"ok":true,"restored":true,"backup_id":claimed})
        ).unwrap();
        assert_eq!(reply.confirms(id), claimed == Some(id));
    }
}

#[tokio::test]
async fn maintenance_rechecks_audit_and_plan_after_authorization() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let orch = Orchestrator::open_with_paths(paths).unwrap();
    let now = chrono::Utc::now();
    let stale = now - chrono::Duration::seconds(super::AUDIT_FRESHNESS_SECS + 1);
    let valid = now + chrono::Duration::minutes(1);
    for (audit, expiry) in [(stale, None), (stale, Some(valid)), (now, Some(now))] {
        assert!(orch.prepare_maintenance_write(None, audit, expiry).await.is_err());
    }
    for expiry in [None, Some(valid)] {
        assert!(orch.prepare_maintenance_write(None, now, expiry).await.is_ok());
    }
}

#[tokio::test]
async fn hardening_keeps_its_earlier_directives_and_confirms_a_lost_commit_reply() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    // Our drop-in exists, and one directive from another file has disappeared.
    let mut partial = mock_audit_payload("shadowsocks", 8080, true, vec![], None);
    partial["isolation"]["private_tmp"] = json!(false);
    let mut committed = mock_audit_payload("shadowsocks", 8080, true, vec![], None);
    committed["deployment"]["state_digest"] = json!("d".repeat(64));
    let ssh = Arc::new(MockSshExecutor::new(vec![
        ok_out(partial),
        ok_out(json!({"ok":true,"rolled_back":false,"backup_id":"$REQUEST_ID"})),
        ok_out(mock_audit_payload("shadowsocks", 8080, true, vec![], None)),
        Err(RouteError::new(FailureStage::NetProbe, "SSH 连接超时")),
        ok_out(json!({"ok":true,"disarmed":true,"backup_id":"$REQUEST_ID"})),
        ok_out(committed),
    ]));
    let fwd = Arc::new(|_tag: &str| Ok(35u64));
    let orch = Orchestrator::open_with_paths(paths)
        .unwrap()
        .with_self_hosted_runtime(SelfHostedRuntime::with_mocks(ssh.clone(), None, Some(fwd)));
    let profile = orch
        .import_profile_text("h-again".into(), sample_profile_json(), None)
        .await
        .unwrap();
    orch.mark_self_hosted_node(&profile.id, "Self-SS", Some(ssh_cfg())).await.unwrap();
    orch.audit_self_hosted_node(&profile.id, "Self-SS").await.unwrap();
    let preview = orch
        .preview_self_hosted_hardening(&profile.id, "Self-SS", Some(75))
        .await
        .unwrap();
    assert!(preview.eligible, "{:?}", preview.blockers);
    for kept in ["PrivateTmp=yes", "NoNewPrivileges=yes", "ProtectSystem=strict", "UMask=0077"] {
        assert!(preview.dropin_content.contains(kept), "{kept} would be lost");
    }
    let res = orch.apply_self_hosted_hardening(&preview.plan_id, true).await.unwrap();
    assert_eq!(res.status, HardeningOutcomeStatus::AppliedVerified);
    assert_eq!(ssh.commands().iter().filter(|c| c.contains(" disarm ")).count(), 2);
    // The next plan compares against the committed state, not the pending one.
    let report = res.post_audit.unwrap();
    assert_eq!(report.deployment.state_digest, Some("d".repeat(64)));
}

#[tokio::test]
async fn forwarding_retest_requires_the_running_node_to_be_the_maintained_server() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let orch = Orchestrator::open_with_paths(paths).unwrap();
    let profile = orch
        .import_profile_text("h-running".into(), sample_profile_json(), None)
        .await
        .unwrap();
    let endpoint = orch
        .get_self_hosted_node_status(&profile.id, "Self-SS")
        .await
        .unwrap()
        .endpoint
        .unwrap();
    let runtime = {
        let mut guard = orch.data.write().await;
        guard.snapshot.tun_proxy_ready = true;
        guard.snapshot.tun = core_model::TunState::Active {
            interface_name: "utun9".into(),
            pid: Some(7),
            profile_id: Some(profile.id.clone()),
            stack: "system".into(),
            provider: "test".into(),
            mixed_port: Default::default(),
        };
        guard.paths.run_dir.join(format!("{}.tun.json", profile.id))
    };
    assert!(!orch.local_kernel_serves(&profile.id, "Self-SS", &endpoint).await);
    std::fs::write(&runtime, sample_profile_json()).unwrap();
    assert!(orch.local_kernel_serves(&profile.id, "Self-SS", &endpoint).await);
    std::fs::write(&runtime, sample_profile_json().replace("198.51.100.20", "198.51.100.99")).unwrap();
    assert!(!orch.local_kernel_serves(&profile.id, "Self-SS", &endpoint).await);
}

#[tokio::test]
async fn changing_a_pin_reports_when_the_running_kernel_keeps_the_old_one() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let orch = Orchestrator::open_with_paths(paths).unwrap();
    assert_eq!(orch.reload_after_pin_change("p1", "已撤销").await, (false, None));
    orch.data.write().await.snapshot.tun = core_model::TunState::Active {
        interface_name: "utun9".into(),
        pid: Some(7),
        profile_id: Some("p1".into()),
        stack: "system".into(),
        provider: "test".into(),
        mixed_port: Default::default(),
    };
    let (reloaded, note) = orch.reload_after_pin_change("p1", "已撤销").await;
    assert!(!reloaded);
    assert!(note.unwrap().contains("重新开启 TUN"));
    assert_eq!(orch.reload_after_pin_change("p2", "已撤销").await, (false, None));
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and local loopback sockets"]
async fn a_failed_reload_after_a_pin_change_keeps_the_kernel_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().to_path_buf()).unwrap();
    let orch = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let mut settings = orch.get_settings().await;
    settings.mixed_port = singbox_manager::allocate_loopback_port().unwrap();
    orch.update_settings(settings).await.unwrap();
    let source = r#"{"outbounds":[{"tag":"Proxy","type":"selector","outbounds":["a"]},{"tag":"a","type":"socks","server":"127.0.0.1","server_port":9}],"route":{"final":"Proxy"}}"#;
    let id = orch.import_profile_text("p".into(), source.into(), None).await.unwrap().id;
    orch.register_kernel(
        "test".into(),
        std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap(),
        core_model::KernelSource::CustomBinary,
    )
    .await
    .unwrap();
    orch.start_or_reload_profile(&id).await.unwrap();
    assert_eq!(orch.reload_after_pin_change(&id, "已撤销").await, (true, None));
    std::fs::write(paths.profile_raw_path(&id), "{").unwrap();
    let (reloaded, note) = orch.reload_after_pin_change(&id, "已撤销").await;
    assert!(!reloaded);
    assert!(note.unwrap().contains("自动重载运行内核失败"));
    assert!(orch.data.read().await.active_kernel.is_some());
    orch.stop_kernel().await.unwrap();
}
