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
    HARDENING_DISARM_SCRIPT, HARDENING_ROLLBACK_SCRIPT, build_hardening_apply_script,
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
        self.recorded.lock().unwrap().push(request);
        let next = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(RouteError::new(FailureStage::NetProbe, "unexpected ssh call")));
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
            "latest_backup_id": if hardened { Some("nr_20261218010101_abcd1234") } else { None }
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
        user: "admin".into(),
        host: "198.51.100.20".into(),
        port: 2222,
    }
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
        SshTargetConfig { user: "-oProxyCommand=id".into(), host: "198.51.100.20".into(), port: 22 },
        SshTargetConfig { user: "root;id".into(), host: "198.51.100.20".into(), port: 22 },
        SshTargetConfig { user: "root".into(), host: "-oProxyCommand=id".into(), port: 22 },
        SshTargetConfig { user: "root".into(), host: "127.0.0.1".into(), port: 22 },
        SshTargetConfig { user: "root".into(), host: "localhost".into(), port: 22 },
        SshTargetConfig { user: "root".into(), host: "198.51.100.20".into(), port: 0 },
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
        ok_out(json!({"ok":true,"rolled_back":false,"backup_id":"nr_20261218_d1300001","timer_unit":"nodalroute-rollback-nr_20261218_d1300001.timer"})),
        ok_out(mock_debian13_edison_audit("hysteria2", 24443, true, vec![], true, true)),
        ok_out(json!({"ok":true,"disarmed":true,"backup_id":"nr_20261218_d1300001"})),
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
    reopened.save_profile_raw(&p1.id, changed_raw).await.unwrap();
    let after_change = reopened.get_self_hosted_node_status(&p1.id, "Self-HY2").await.unwrap();
    assert!(after_change.binding.is_none());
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
    assert!(revoked.binding.unwrap().trusted_cert_pin.is_none());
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
            ok_out(json!({"ok":true,"rolled_back":false,"backup_id":"nr_20261218_33333333"})),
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
            ok_out(json!({"ok":true,"rolled_back":false,"backup_id":"nr_20261218_22222222"})),
            ok_out(mock_audit_payload("hysteria2", 24443, true, vec![], None)),
            ok_out(json!({"ok":true,"restored":true,"backup_id":"nr_20261218_22222222"})),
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
        let result = orch.apply_self_hosted_hardening(&preview.plan_id, true).await.unwrap();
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
        let ssh = Arc::new(MockSshExecutor::new(vec![
            ok_out(mock_audit_payload("shadowsocks", 8080, false, vec![], None)),
            Err(RouteError::new(FailureStage::NetProbe, "SSH 连接超时")),
            ok_out(json!({"ok":false,"restored":false,"error":"stale_backup_rejected"})),
            ok_out(json!({"ok":true,"restored":true,"backup_id":"nr_manual"})),
            ok_out(mock_audit_payload("shadowsocks", 8080, false, vec![], None)),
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

        // Stale backup MUST fail cleanly, never misreport success!
        assert!(
            orch.rollback_self_hosted_hardening(&profile.id, "Self-SS", Some("nr_old_00000001".into()))
                .await
                .is_err()
        );

        let manual = orch
            .rollback_self_hosted_hardening(&profile.id, "Self-SS", None)
            .await
            .unwrap();
        assert!(manual.restored);
        assert!(manual.ssh_verified);
        assert_eq!(manual.forwarding_verified, Some(true));
    }
}
