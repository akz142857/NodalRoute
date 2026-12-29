use core_model::{
    OverrideKind, OverrideLayer, OverrideScope, RuleLabInput, SourceKind, SystemProxyState,
};
use orchestrator::{Orchestrator, vault::VaultPaths};
use tempfile::TempDir;

const SAMPLE_YAML: &str = r#"
mixed-port: 7890
allow-lan: false
mode: rule
dns:
  enable: true
  direct-nameserver:
    - 223.5.5.5
proxies:
  - name: SG-Node
    type: vless
    server: 198.51.100.42
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: example.com
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - SG-Node
      - DIRECT
rules:
  - DOMAIN,claude.ai,Proxy
  - GEOSITE,cn,DIRECT
  - MATCH,Proxy
"#;

#[tokio::test]
async fn e2e_vault_compile_rulelab_and_redacted_diagnostics() {
    let tmp = TempDir::new().unwrap();
    let paths = VaultPaths::from_root(tmp.path().to_path_buf()).unwrap();
    let orch = Orchestrator::open_with_paths(paths).unwrap();

    let snap = orch.initialize_and_reconcile().await.unwrap();
    assert!(!snap.kernel_ready);
    assert!(!snap.traffic_routed);
    assert!(matches!(snap.system_proxy, SystemProxyState::Disabled));

    let meta = orch
        .import_profile_text("Test-YAML".into(), SAMPLE_YAML.into(), None)
        .await
        .unwrap();
    assert_eq!(meta.source_kind, SourceKind::ClashYaml);

    orch.save_override(OverrideLayer {
        id: "ov-1".into(),
        name: "Prepend Corporate Direct".into(),
        scope: OverrideScope::Global,
        profile_id: None,
        kind: OverrideKind::YamlPatch,
        enabled: true,
        order: 1,
        content:
            "route:\n  +rules:\n    - domain_suffix: [\"corp.local\"]\n      outbound: direct\n"
                .into(),
        remote_url: None,
        updated_at: chrono::Utc::now(),
    })
    .await
    .unwrap();

    let preview = orch.preview_compile(&meta.id).await.unwrap();
    assert_eq!(
        preview.compiled_json["route"]["rules"][0]["domain_suffix"][0],
        "corp.local"
    );

    let trace = orch
        .simulate_rule_lab(
            &meta.id,
            RuleLabInput {
                target: "git.corp.local".into(),
                port: Some(443),
                network: "tcp".into(),
                process_name: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(trace.final_outbound, "direct");

    let bundle = orch.export_redacted_diagnostics().await.unwrap();
    let diag_str = serde_json::to_string(&bundle).unwrap();
    assert!(!diag_str.contains("11111111-2222-3333-4444-555555555555"));

    // Memoized cache hit check: second preview_compile must return identical output effortlessly
    let preview2 = orch.preview_compile(&meta.id).await.unwrap();
    assert_eq!(preview.sha256, preview2.sha256);

    // Wait-free snapshot read
    let snap2 = orch.get_snapshot().await;
    assert_eq!(snap2.active_profile_id.as_deref(), Some(meta.id.as_str()));
}

#[tokio::test]
async fn e2e_clash_party_directory_migration() {
    let tmp = TempDir::new().unwrap();
    let cp_dir = tmp.path().join("clash-party-data");
    std::fs::create_dir_all(cp_dir.join("profiles")).unwrap();
    std::fs::create_dir_all(cp_dir.join("override")).unwrap();

    std::fs::write(cp_dir.join("profiles/work.yaml"), SAMPLE_YAML).unwrap();
    std::fs::write(
        cp_dir.join("override/custom.yaml"),
        "route:\n  rules+:\n    - domain: [\"extra.test\"]\n      outbound: direct\n",
    )
    .unwrap();

    let vault_dir = TempDir::new().unwrap();
    let paths = VaultPaths::from_root(vault_dir.path().to_path_buf()).unwrap();
    let orch = Orchestrator::open_with_paths(paths).unwrap();

    let (p_count, o_count) = orch
        .import_clash_party_dir(cp_dir.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(p_count, 1);
    assert_eq!(o_count, 1);
    assert_eq!(orch.list_profiles().await.len(), 1);
    assert_eq!(orch.list_overrides().await.len(), 1);
}

#[tokio::test]
async fn e2e_update_interval_cache_invalidation_and_unresolved_recovery() {
    let tmp = TempDir::new().unwrap();
    let paths = VaultPaths::from_root(tmp.path().to_path_buf()).unwrap();
    let ledger_path = paths.recovery_ledger.clone();
    let orch = Orchestrator::open_with_paths(paths).unwrap();

    let meta = orch
        .import_profile_text("CacheTest".into(), SAMPLE_YAML.into(), None)
        .await
        .unwrap();

    // Interval below 300s is cleared; >= 300s is persisted
    let m_short = orch
        .set_profile_update_interval(&meta.id, Some(60))
        .await
        .unwrap();
    assert_eq!(m_short.update_interval_secs, None);
    let m_valid = orch
        .set_profile_update_interval(&meta.id, Some(3600))
        .await
        .unwrap();
    assert_eq!(m_valid.update_interval_secs, Some(3600));

    // Changing override scope from Profile (different profile_id) to Global must invalidate cache
    orch.save_override(OverrideLayer {
        id: "ov-scope".into(),
        name: "Scoped Rule".into(),
        scope: OverrideScope::Profile,
        profile_id: Some("other-profile".into()),
        kind: OverrideKind::YamlPatch,
        enabled: true,
        order: 1,
        content:
            "route:\n  +rules:\n    - domain: [\"scope-check.test\"]\n      outbound: direct\n"
                .into(),
        remote_url: None,
        updated_at: chrono::Utc::now(),
    })
    .await
    .unwrap();
    let p1 = orch.preview_compile(&meta.id).await.unwrap();
    assert_ne!(
        p1.compiled_json["route"]["rules"][0]["domain"][0],
        "scope-check.test"
    );

    orch.save_override(OverrideLayer {
        id: "ov-scope".into(),
        name: "Scoped Rule".into(),
        scope: OverrideScope::Global,
        profile_id: None,
        kind: OverrideKind::YamlPatch,
        enabled: true,
        order: 1,
        content:
            "route:\n  +rules:\n    - domain: [\"scope-check.test\"]\n      outbound: direct\n"
                .into(),
        remote_url: None,
        updated_at: chrono::Utc::now(),
    })
    .await
    .unwrap();
    let p2 = orch.preview_compile(&meta.id).await.unwrap();
    assert_eq!(
        p2.compiled_json["route"]["rules"][0]["domain"][0],
        "scope-check.test"
    );

    // A recovery file without a confirmed conflict must never be discarded by the UI.
    std::fs::write(&ledger_path, b"{}").unwrap();
    assert!(orch.abandon_system_proxy_conflict().await.is_err());
    assert_eq!(std::fs::read(&ledger_path).unwrap(), b"{}");
    assert!(orch.reserve_app_update(env!("CARGO_PKG_VERSION")).await.is_none());
}

/// Writes a self-contained mock `sing-box` executable (backed by local Node.js) that implements
/// `version`, `check -c`, and `run -c` with a real loopback HTTP forward proxy + Bearer-protected
/// Clash API (supporting CJK/Emoji percent-encoded paths, /connections, and crash/rollback hooks).
fn create_mock_singbox_binary(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let node_bin = [
        "/opt/homebrew/bin/node",
        "/usr/local/bin/node",
        "/usr/bin/node",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).is_file())
    .map(String::from)
    .or_else(|| {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|d| d.join("node"))
                .find(|p| p.is_file())
                .map(|p| p.to_string_lossy().to_string())
        })
    })
    .expect("node binary required for mock sing-box integration test");

    let script_path = dir.join("mock-sing-box");
    let script = format!(
        r#"#!{node_bin}
const fs = require('fs');
const http = require('http');

const args = process.argv.slice(2);
const cmd = args[0];

if (cmd === 'version') {{
  console.log('sing-box version 1.13.14-mock');
  process.exit(0);
}}

const cfgIdx = args.indexOf('-c');
const cfgPath = cfgIdx >= 0 ? args[cfgIdx + 1] : null;
const cfg = cfgPath ? JSON.parse(fs.readFileSync(cfgPath, 'utf8')) : {{}};

if (cmd === 'check') {{
  if (cfg.fail_check) {{
    console.error('mock check error: invalid config syntax');
    process.exit(1);
  }}
  process.exit(0);
}}

if (cmd === 'run') {{
  if (cfg.fail_spawn) {{
    console.error('mock runtime error: simulated startup failure');
    process.exit(1);
  }}

  const mixed = (cfg.inbounds || []).find(i => i.type === 'mixed') || {{ listen: '127.0.0.1', listen_port: 17890 }};
  const api = (cfg.experimental && cfg.experimental.clash_api) || {{}};
  const [apiHost, apiPortStr] = (api.external_controller || '127.0.0.1:19090').split(':');
  const apiPort = Number(apiPortStr);
  const secret = api.secret || '';

  const groupName = '🚀 节点选择';
  const nodeName = '🇭🇰 香港 / 01';
  let selected = 'direct';
  let connections = [];

  const proxyServer = http.createServer((req, res) => {{
    try {{
      const targetUrl = new URL(req.url);
      connections.push({{
        id: 'conn-' + (connections.length + 1),
        metadata: {{
          host: targetUrl.hostname,
          destinationIP: targetUrl.hostname,
          destinationPort: String(targetUrl.port || 80),
          network: 'tcp',
          processPath: 'integration_e2e'
        }},
        rule: 'DOMAIN',
        rulePayload: targetUrl.hostname,
        chains: [selected, groupName],
        upload: 64,
        download: 128,
        start: new Date().toISOString()
      }});
      const fwd = http.request({{
        hostname: targetUrl.hostname,
        port: targetUrl.port || 80,
        path: targetUrl.pathname + targetUrl.search,
        method: req.method,
        headers: req.headers
      }}, (upRes) => {{
        res.writeHead(upRes.statusCode || 200, upRes.headers);
        upRes.pipe(res);
      }});
      fwd.on('error', (err) => {{
        res.writeHead(502);
        res.end('proxy error: ' + err.message);
      }});
      req.pipe(fwd);
    }} catch (e) {{
      res.writeHead(400);
      res.end('bad proxy request');
    }}
  }});

  const apiServer = http.createServer((req, res) => {{
    if (secret && req.headers['authorization'] !== 'Bearer ' + secret) {{
      res.writeHead(401);
      res.end(JSON.stringify({{ message: 'Unauthorized' }}));
      return;
    }}
    const urlObj = new URL(req.url, 'http://127.0.0.1');
    const path = urlObj.pathname;

    if (req.method === 'GET' && path === '/version') {{
      res.writeHead(200, {{ 'content-type': 'application/json' }});
      res.end(JSON.stringify({{ version: '1.13.14-mock' }}));
      return;
    }}
    if (req.method === 'GET' && path === '/proxies') {{
      res.writeHead(200, {{ 'content-type': 'application/json' }});
      res.end(JSON.stringify({{
        proxies: {{
          GLOBAL: {{ type: 'Fallback', now: groupName, all: [groupName, nodeName] }},
          Auto: {{ type: 'URLTest', now: nodeName, all: [nodeName] }},
          [groupName]: {{ type: 'Selector', now: selected, all: [nodeName, 'direct'] }},
          [nodeName]: {{ type: 'VLESS', udp: true, alive: true, history: [{{ delay: 42 }}] }},
          direct: {{ type: 'Direct', udp: true, alive: true }}
        }}
      }}));
      return;
    }}
    if (req.method === 'PUT' && path.startsWith('/proxies/')) {{
      const decodedGroup = decodeURIComponent(path.slice('/proxies/'.length));
      if (decodedGroup !== groupName) {{
        res.writeHead(404);
        res.end('group not found: ' + decodedGroup);
        return;
      }}
      let body = '';
      req.on('data', c => body += c);
      req.on('end', () => {{
        const parsed = JSON.parse(body || '{{}}');
        selected = parsed.name || selected;
        res.writeHead(204);
        res.end();
      }});
      return;
    }}
    if (req.method === 'GET' && path.startsWith('/proxies/') && path.endsWith('/delay')) {{
      const encoded = path.slice('/proxies/'.length, -'/delay'.length);
      const decodedNode = decodeURIComponent(encoded);
      if (decodedNode !== nodeName) {{
        res.writeHead(404);
        res.end('node not found: ' + decodedNode);
        return;
      }}
      res.writeHead(200, {{ 'content-type': 'application/json' }});
      res.end(JSON.stringify({{ delay: 37 }}));
      return;
    }}
    if (req.method === 'GET' && path === '/connections') {{
      res.writeHead(200, {{ 'content-type': 'application/json' }});
      res.end(JSON.stringify({{ downloadTotal: 128, uploadTotal: 64, connections }}));
      return;
    }}
    if (req.method === 'DELETE' && path === '/connections') {{
      connections = [];
      res.writeHead(204);
      res.end();
      return;
    }}
    if (req.method === 'GET' && path === '/configs') {{
      res.writeHead(200, {{ 'content-type': 'application/json' }});
      res.end(JSON.stringify({{mode:cfg.experimental.clash_api.default_mode}}));
      return;
    }}
    if (req.method === 'PATCH' && path === '/configs') {{
      res.writeHead(cfg.fail_mode ? 500 : 204);
      res.end();
      return;
    }}
    res.writeHead(404);
    res.end('not found');
  }});

  proxyServer.listen(mixed.listen_port, mixed.listen || '127.0.0.1');
  apiServer.listen(apiPort, apiHost || '127.0.0.1');
  process.on('SIGTERM', () => {{
    proxyServer.close();
    apiServer.close();
    process.exit(0);
  }});
}}
"#
    );
    std::fs::write(&script_path, script).unwrap();
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    script_path
}

#[tokio::test]
async fn e2e_kernel_forwarding_cjk_api_rollback_and_crash_watchdog() {
    use core_model::{FailureStage, KernelSource, KernelState};
    let tmp = TempDir::new().unwrap();
    let mock_bin = create_mock_singbox_binary(tmp.path());
    let paths = VaultPaths::from_root(tmp.path().join("vault")).unwrap();
    let orch = Orchestrator::open_with_paths(paths.clone()).unwrap();

    // 1. Register mock sing-box binary
    let kern = orch
        .register_kernel(
            "Mock-SingBox".into(),
            mock_bin.to_string_lossy().to_string(),
            KernelSource::CustomBinary,
        )
        .await
        .unwrap();
    assert_eq!(kern.version, "1.13.14-mock");

    // 2. Import valid sing-box profile and start kernel
    let good_json = serde_json::json!({
        "fail_mode": true,
        "log": { "level": "info" },
        "inbounds": [{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 17890 }],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": { "rules": [], "final": "direct" }
    })
    .to_string();
    let p_good = orch
        .import_profile_text("Good-Profile".into(), good_json, None)
        .await
        .unwrap();

    // A different proxy owns our configured port. Never start on a substitute.
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = busy.local_addr().unwrap().port();
    let mut settings = orch.get_settings().await;
    settings.mixed_port = port;
    orch.update_settings(settings).await.unwrap();
    let err = orch.start_or_reload_profile(&p_good.id).await.unwrap_err();
    // A host with PF protection must reject an ordinary kernel even before
    // checking its port. Verify that freeing the port cannot bypass that gate.
    #[cfg(target_os = "macos")]
    if tun_provider::kill_switch::installed() {
        assert_eq!(err.stage, FailureStage::KernelSpawn);
        assert!(err.message.contains("保护策略"));
        drop(busy);
        let retry = orch.start_or_reload_profile(&p_good.id).await.unwrap_err();
        assert_eq!(retry.stage, err.stage);
        assert_eq!(retry.message, err.message);
        let snapshot = orch.get_snapshot().await;
        assert!(!snapshot.kernel_ready);
        assert_eq!(snapshot.last_error.unwrap().message, err.message);
        assert!(!paths.profile_runtime_path(&p_good.id).exists());
        assert!(!paths.profile_candidate_path(&p_good.id).exists());
        assert!(tun_provider::kill_switch::installed());
        return;
    }
    assert!(err.message.contains(&format!("{port}（TCP）已被占用")));
    let failed = orch.get_snapshot().await;
    assert!(!failed.kernel_ready);
    assert_eq!(failed.last_error.unwrap().message, err.message);
    assert!(!paths.profile_runtime_path(&p_good.id).exists());
    drop(busy);
    let snap = orch.start_or_reload_profile(&p_good.id).await.unwrap();
    assert_eq!(orch.effective_mixed_port().await, port);
    assert!(snap.kernel_ready);
    let live_identity = snap.kernel.clone();
    assert!(orch.delete_profile(&p_good.id).await.is_err());
    assert!(!paths.profile_candidate_path(&p_good.id).exists());
    assert!(snap.revision > 0);
    let (live_port, live_pid) = match snap.kernel {
        KernelState::Running {
            mixed_port, pid, ..
        } => (mixed_port, pid),
        other => panic!("expected Running kernel, got {other:?}"),
    };

    // Invariant I2: persisted compiled.json & last_known_good.json must NOT contain clash_api.secret,
    // and runtime config holding the ephemeral secret must have strict 0600 permissions.
    let compiled_disk = std::fs::read_to_string(paths.profile_compiled_path(&p_good.id)).unwrap();
    let lkg_disk = std::fs::read_to_string(paths.profile_lkg_path(&p_good.id)).unwrap();
    assert!(!compiled_disk.contains("\"secret\""));
    assert!(!lkg_disk.contains("\"secret\""));
    use sha2::Digest;
    assert_eq!(
        orch.list_profiles().await[0].last_known_good_hash,
        Some(hex::encode(sha2::Sha256::digest(lkg_disk.as_bytes())))
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let rt_mode = std::fs::metadata(paths.profile_runtime_path(&p_good.id))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(rt_mode, 0o600, "runtime config must be 0600");
    }

    // 3. Spin up a local loopback HTTP target and forward a real request through mixed_port
    assert_loopback_forwarding(live_port).await;

    // Verify connections recorded & CJK/Emoji Clash API percent-encoding works
    let conns = orch.get_connections().await.unwrap();
    assert_eq!(conns.connections.len(), 1);
    let before = orch.get_snapshot().await;
    // The host PF guard takes precedence even over a same-mode request.
    #[cfg(target_os = "macos")]
    let guarded = tun_provider::kill_switch::installed();
    #[cfg(not(target_os = "macos"))]
    let guarded = false;
    let result = orch.set_routing_mode(before.routing_mode).await;
    if guarded && before.routing_mode != core_model::RoutingMode::Global {
        assert_eq!(result.unwrap_err().stage, FailureStage::TunStart);
    } else {
        assert_eq!(result.unwrap().revision, before.revision);
    }
    assert_eq!(orch.get_snapshot().await.revision, before.revision);
    assert_eq!(orch.get_connections().await.unwrap().connections.len(), 1);
    assert_eq!(orch.get_connection_count().await.unwrap(), 1);
    let choices = orch.get_proxies().await.unwrap();
    let before = orch.get_snapshot().await.revision;
    for (id, group, node) in [
        (choices.controller_id.as_str(), "GLOBAL", "🇭🇰 香港 / 01"),
        (&choices.controller_id, "Auto", "🇭🇰 香港 / 01"),
        (&choices.controller_id, "🚀 节点选择", "unlisted"),
        ("retired-controller", "🚀 节点选择", "direct"),
    ] {
        let error = orch
            .select_proxy_for_controller(id, group, node)
            .await
            .unwrap_err();
        assert_eq!(error.stage, core_model::FailureStage::SelectorRejected);
        assert_eq!(orch.get_snapshot().await.revision, before);
    }
    let selection = orch.select_proxy("🚀 节点选择", "🇭🇰 香港 / 01").await;
    if guarded {
        // The mock kernel has no protected TUN session.
        assert_eq!(selection.unwrap_err().stage, FailureStage::SelectorRejected);
    } else {
        selection.unwrap();
    }
    let delay = orch.test_proxy_delay("🇭🇰 香港 / 01").await.unwrap();
    assert_eq!(delay, 37);
    let batch = orch
        .test_proxies_batch(vec!["🇭🇰 香港 / 01".into()])
        .await
        .unwrap();
    assert_eq!(batch.get("🇭🇰 香港 / 01").copied().flatten(), Some(37));
    orch.close_all_connections().await.unwrap();
    assert!(orch.get_connections().await.unwrap().connections.is_empty());
    assert_eq!(orch.get_connection_count().await.unwrap(), 0);

    let before_mode = orch.get_snapshot().await.routing_mode;
    assert!(
        orch.set_routing_mode(core_model::RoutingMode::Global)
            .await
            .is_err()
    );
    assert_eq!(orch.get_snapshot().await.routing_mode, before_mode);
    // Ambiguous mode changes must not turn the next matching request into a no-op.
    assert!(orch.exit_protection().await.uncertain);
    assert!(orch.set_routing_mode(before_mode).await.is_err());

    // 4. Preflight failure must keep current running kernel untouched
    let bad_check_json = serde_json::json!({
        "fail_check": true,
        "inbounds": [{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 17891 }],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": { "rules": [], "final": "direct" }
    })
    .to_string();
    let p_bad_check = orch
        .import_profile_text("Bad-Check".into(), bad_check_json, None)
        .await
        .unwrap();
    let check_err = orch
        .start_or_reload_profile(&p_bad_check.id)
        .await
        .unwrap_err();
    assert_eq!(check_err.stage, FailureStage::KernelPreflight);
    assert!(orch.get_snapshot().await.kernel_ready);

    assert_eq!(orch.get_snapshot().await.kernel, live_identity);
    assert!(!paths.profile_candidate_path(&p_bad_check.id).exists());
    assert!(!paths.profile_runtime_path(&p_bad_check.id).exists());
    std::fs::write(paths.profile_raw_path(&p_bad_check.id), "{ invalid").unwrap();
    assert!(orch.start_or_reload_profile(&p_bad_check.id).await.is_err());
    assert_eq!(orch.get_snapshot().await.kernel, live_identity);
    assert!(
        !std::fs::read_dir(&paths.run_dir)
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().starts_with(".staged-"))
    );

    // 5. Runtime spawn crash must automatically roll back to p_good (LKG)
    let bad_spawn_json = serde_json::json!({
        "fail_spawn": true,
        "inbounds": [{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 17892 }],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": { "rules": [], "final": "direct" }
    })
    .to_string();
    let p_bad_spawn = orch
        .import_profile_text("Bad-Spawn".into(), bad_spawn_json, None)
        .await
        .unwrap();
    let spawn_err = orch
        .start_or_reload_profile(&p_bad_spawn.id)
        .await
        .unwrap_err();
    assert!(spawn_err.rolled_back, "expected automatic rollback to LKG");
    let rb_snap = orch.get_snapshot().await;
    assert!(rb_snap.kernel_ready);
    assert_eq!(
        rb_snap.active_profile_id.as_deref(),
        Some(p_good.id.as_str())
    );
    let rb_pid = match rb_snap.kernel {
        KernelState::Running { pid, .. } => pid,
        other => panic!("expected Running rolled-back kernel, got {other:?}"),
    };
    assert_ne!(rb_pid, live_pid);

    // 6. Background crash Watchdog must proactively detect SIGKILL without polling get_snapshot()
    let mut sub = orch.subscribe_snapshots();
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(rb_pid as i32),
        nix::sys::signal::Signal::SIGKILL,
    );

    let crash_snap = tokio::time::timeout(std::time::Duration::from_secs(4), async {
        loop {
            if let Ok(s) = sub.recv().await
                && matches!(s.kernel, KernelState::Error { .. })
            {
                return s;
            }
        }
    })
    .await
    .expect("background watchdog did not broadcast KernelState::Error after SIGKILL");
    assert!(!crash_snap.kernel_ready);
    assert!(!crash_snap.traffic_routed);
    assert!(!paths.profile_runtime_path(&p_bad_spawn.id).exists());
    assert!(!paths.profile_runtime_path(&p_good.id).exists());

    let _ = orch.stop_kernel().await;
    assert!(
        !paths.profile_runtime_path(&p_good.id).exists(),
        "stop_kernel must purge temporary runtime config containing ephemeral secret"
    );
}

#[tokio::test]
async fn unknown_and_unowned_profiles_cannot_touch_files_or_secrets() {
    let tmp = TempDir::new().unwrap();
    let paths = VaultPaths::from_root(tmp.path().join("vault")).unwrap();
    let orch = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let unowned = paths.profiles_dir.join("unowned");
    std::fs::create_dir(&unowned).unwrap();
    std::fs::write(unowned.join("raw.txt"), "fixture").unwrap();
    for id in ["unowned", "absent", "", "..", ".", "../other"] {
        assert!(orch.get_profile_raw(id).await.is_err());
        assert!(orch.delete_profile(id).await.is_err());
        assert!(
            orch.update_profile_info(id, "x".into(), Some("".into()))
                .await
                .is_err()
        );
        assert!(orch.refresh_subscription(id, false).await.is_err());
    }
    assert!(unowned.join("raw.txt").exists());
    let meta = orch
        .import_profile_text("test".into(), SAMPLE_YAML.into(), None)
        .await
        .unwrap();
    let path = paths.profile_raw_path(&meta.id);
    std::fs::rename(&path, path.with_extension("backup")).unwrap();
    std::os::unix::fs::symlink(unowned.join("raw.txt"), &path).unwrap();
    assert!(orch.get_profile_raw(&meta.id).await.is_err());
    assert!(
        orch.update_profile_info(&meta.id, "changed".into(), None)
            .await
            .is_err()
    );
    assert!(
        orch.set_profile_update_interval(&meta.id, Some(3600))
            .await
            .is_err()
    );
    let original = &orch.list_profiles().await[0];
    assert_eq!(original.name, meta.name);
    assert_eq!(original.update_interval_secs, meta.update_interval_secs);
    assert!(orch.delete_profile(&meta.id).await.is_err());
    assert!(Orchestrator::open_with_paths(paths).is_err());
}

#[tokio::test]
async fn failed_index_commit_preserves_profile_and_reorder_is_atomic() {
    let tmp = TempDir::new().unwrap();
    let paths = VaultPaths::from_root(tmp.path().to_owned()).unwrap();
    let orch = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let meta = orch
        .import_profile_text("test".into(), SAMPLE_YAML.into(), None)
        .await
        .unwrap();
    std::fs::rename(&paths.profiles_index, tmp.path().join("saved-index")).unwrap();
    std::fs::create_dir(&paths.profiles_index).unwrap();
    assert!(
        orch.update_profile_info(&meta.id, "changed".into(), None)
            .await
            .is_err()
    );
    assert!(
        orch.set_profile_update_interval(&meta.id, Some(3600))
            .await
            .is_err()
    );
    let original = &orch.list_profiles().await[0];
    assert_eq!(original.name, meta.name);
    assert_eq!(original.update_interval_secs, meta.update_interval_secs);
    let _ = std::fs::remove_file(&paths.settings_file);
    std::fs::create_dir(&paths.settings_file).unwrap();
    let original = orch.get_settings().await.block_ads_telemetry;
    assert!(orch.set_ads_telemetry_shield(!original).await.is_err());
    assert_eq!(orch.get_settings().await.block_ads_telemetry, original);
    assert!(orch.delete_profile(&meta.id).await.is_err());
    assert_eq!(orch.get_profile_raw(&meta.id).await.unwrap(), SAMPLE_YAML);
    for id in ["a", "b"] {
        orch.save_override(OverrideLayer {
            id: id.into(),
            name: id.into(),
            scope: OverrideScope::Global,
            profile_id: None,
            kind: OverrideKind::JsonPatch,
            enabled: true,
            order: 1,
            content: "{}".into(),
            remote_url: None,
            updated_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    }
    assert!(
        orch.reorder_overrides(vec!["a".into(), "a".into()])
            .await
            .is_err()
    );
    orch.reorder_overrides(vec!["b".into(), "a".into()])
        .await
        .unwrap();
    let before = orch.list_overrides().await;
    assert_eq!((before[0].order, before[1].order), (2, 1));
    std::fs::rename(&paths.overrides_index, tmp.path().join("saved-overrides")).unwrap();
    std::fs::create_dir(&paths.overrides_index).unwrap();
    assert!(orch.delete_override("b").await.is_err());
    assert_eq!(orch.list_overrides().await, before);
}

#[tokio::test]
async fn proxy_required_never_falls_back_and_new_remote_scripts_stay_disabled() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tmp = TempDir::new().unwrap();
    let orch = Orchestrator::open_with_paths(VaultPaths::from_root(tmp.path().to_owned()).unwrap())
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/private.js", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for text in [
            "function main(cfg){return cfg;}",
            "function main(config){return config;}",
        ] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req = [0; 2048];
            let _ = socket.read(&mut req).await.unwrap();
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{text}",
                        text.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        }
    });
    let err = orch
        .import_profile_url("remote".into(), url.clone(), true)
        .await
        .unwrap_err();
    assert!(err.message.contains("代理"));
    let mut script = orch
        .import_override_url("".into(), url, OverrideScope::Global, None, false)
        .await
        .unwrap();
    assert!(!script.enabled);
    assert!(!script.name.contains("private"));
    script.enabled = true;
    orch.save_override(script.clone()).await.unwrap();
    let refreshed = orch.refresh_override(&script.id, false).await.unwrap();
    assert!(!refreshed.enabled);
    assert_ne!(refreshed.content, script.content);
    server.await.unwrap();
}

#[tokio::test]
async fn kernel_selection_and_rollback_survive_noop_and_failed_writes() {
    use core_model::KernelSource;
    let tmp = TempDir::new().unwrap();
    let bin = create_mock_singbox_binary(tmp.path())
        .to_string_lossy()
        .into_owned();
    let paths = VaultPaths::from_root(tmp.path().join("vault")).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let a = app
        .register_kernel("A".into(), bin.clone(), KernelSource::CustomBinary)
        .await
        .unwrap();
    let b = app
        .register_kernel("B".into(), bin, KernelSource::CustomBinary)
        .await
        .unwrap();
    app.switch_kernel(&b.id).await.unwrap();
    assert_eq!(app.rollback_kernel().await.unwrap(), a.id);
    drop(app);
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    assert_eq!(
        app.get_snapshot().await.active_kernel_id.as_ref(),
        Some(&a.id)
    );
    std::fs::rename(&paths.kernels_index, tmp.path().join("saved")).unwrap();
    std::fs::create_dir(&paths.kernels_index).unwrap();
    assert!(app.switch_kernel(&b.id).await.is_err());
    assert_eq!(app.get_snapshot().await.active_kernel_id, Some(a.id));
}

async fn assert_loopback_forwarding(live_port: u16) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = target_listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf).await;
            let body = "nodalroute-forwarded-ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let proxy_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{live_port}")).unwrap())
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let body = proxy_client
        .get(format!("http://{target_addr}/ping"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "nodalroute-forwarded-ok");
    let _ = target_task.await;
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX pointing to a verified local binary"]
async fn real_sing_box_loopback_only() {
    use core_model::{KernelSource, KernelState};
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    let tmp = TempDir::new().unwrap();
    let paths = VaultPaths::from_root(tmp.path().join("vault")).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    app.register_kernel("integration".into(), binary, KernelSource::CustomBinary)
        .await
        .unwrap();
    let mut settings = app.get_settings().await;
    settings.mixed_port = singbox_manager::allocate_loopback_port().unwrap();
    settings.allow_lan = false;
    app.update_settings(settings).await.unwrap();
    let outside = tmp.path().join("unmanaged.log");
    let raw = serde_json::json!({"outbounds":[{"type":"direct","tag":"direct"}],
        "log":{"level":"info","output":outside},
        "route":{"final":"direct"}})
    .to_string();
    let mut telemetry = app.subscribe_telemetry();
    let profile = app
        .import_profile_text("loopback".into(), raw, None)
        .await
        .unwrap();
    let snapshot = app.start_or_reload_profile(&profile.id).await.unwrap();
    assert!(snapshot.kernel_ready && !snapshot.traffic_routed);
    let KernelState::Running { mixed_port, .. } = snapshot.kernel else {
        panic!()
    };
    assert_ne!(mixed_port, 0);
    let mut received = false;
    for _ in 0..4 {
        assert_loopback_forwarding(mixed_port).await;
        if tokio::time::timeout(std::time::Duration::from_millis(600), async {
            loop {
                if let singbox_manager::TelemetryEvent::Logs { entries, .. } =
                    telemetry.recv().await.unwrap()
                    && entries
                        .iter()
                        .any(|entry| entry.message.contains("127.0.0.1"))
                {
                    break;
                }
            }
        })
        .await
        .is_ok()
        {
            received = true;
            break;
        }
    }
    assert!(received, "Missing WebSocket log batch from real loopback");
    assert!(!outside.exists());
    assert!(
        paths
            .run_dir
            .join("nodalroute.core.log")
            .metadata()
            .unwrap()
            .len()
            > 0
    );
    app.get_connections().await.unwrap();
    app.get_connection_count().await.unwrap();
    let stopped = app.stop_kernel().await.unwrap();
    assert!(!stopped.kernel_ready && !stopped.traffic_routed);
    assert!(!paths.profile_runtime_path(&profile.id).exists());
    assert!(!paths.recovery_ledger.exists());
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and local loopback sockets"]
async fn real_virtual_global_and_explicit_selector() {
    use core_model::{FailureStage, KernelSource, RoutingMode};
    use serde_json::json;
    let tmp = TempDir::new().unwrap();
    let app =
        Orchestrator::open_with_paths(VaultPaths::from_root(tmp.path().into()).unwrap()).unwrap();
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    app.register_kernel("integration".into(), binary, KernelSource::CustomBinary)
        .await
        .unwrap();
    let mut settings = app.get_settings().await;
    settings.mixed_port = singbox_manager::allocate_loopback_port().unwrap();
    settings.ai_core_stability = false;
    app.update_settings(settings).await.unwrap();
    let mut retired = None;
    for target in ["Manual-Exit", "GLOBAL"] {
        // First outbound is deliberately different from the global-mode route.
        let doc = json!({
            "outbounds":[
                {"type":"selector","tag":"AI-Exit","outbounds":["A","B"]},
                {"type":"selector","tag":target,"outbounds":["A","B"]},
                {"type":"http","tag":"A","server":"127.0.0.1","server_port":10001},
                {"type":"http","tag":"B","server":"127.0.0.1","server_port":10002}
            ],
            "route":{"final":"AI-Exit","rules":[{"clash_mode":"global","outbound":target}]}
        });
        let profile = app
            .import_profile_text(target.into(), doc.to_string(), None)
            .await
            .unwrap();
        app.start_or_reload_profile(&profile.id).await.unwrap();
        app.set_routing_mode(RoutingMode::Global).await.unwrap();
        let ps = app.get_proxies().await.unwrap();
        assert_eq!(ps.global_outbound.as_deref(), Some(target));
        let global = ps.groups.iter().find(|g| g.name == "GLOBAL").unwrap();
        if let Some(old) = retired.as_deref() {
            assert!(global.is_selector());
            assert!(
                app.select_proxy_for_controller(old, "AI-Exit", "B")
                    .await
                    .is_err()
            );
        } else {
            assert_eq!(global.group_type, "Fallback");
            let err = app.select_proxy("GLOBAL", "B").await.unwrap_err();
            assert_eq!(err.stage, FailureStage::SelectorRejected);
        }
        app.select_proxy_for_controller(&ps.controller_id, target, "B")
            .await
            .unwrap();
        let updated = app.get_proxies().await.unwrap();
        for (group, expected) in [(target, "B"), ("AI-Exit", "A")] {
            let g = updated.groups.iter().find(|g| g.name == group).unwrap();
            assert_eq!(g.now.as_deref(), Some(expected));
        }
        retired = Some(ps.controller_id);
        app.stop_kernel().await.unwrap();
    }
}

/// Give each outbound tag a distinct loopback sink, including "direct".
/// No listener forwards the CONNECT request or resolves its destination.
#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and local loopback sockets"]
async fn real_routing_modes_override_ai_pin() {
    use core_model::{KernelSource, KernelState, RoutingMode};
    use serde_json::json;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{Duration, timeout};

    let tmp = TempDir::new().unwrap();
    let app =
        Orchestrator::open_with_paths(VaultPaths::from_root(tmp.path().join("vault")).unwrap())
            .unwrap();
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    app.register_kernel("integration".into(), binary, KernelSource::CustomBinary)
        .await
        .unwrap();
    let mut settings = app.get_settings().await;
    settings.mixed_port = singbox_manager::allocate_loopback_port().unwrap();
    settings.ai_core_stability = true;
    settings.sniff.enabled = false;
    app.update_settings(settings).await.unwrap();

    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let global = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ai = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink = |tag: &str, listener: &TcpListener| json!({"type":"http","tag":tag,"server":"127.0.0.1","server_port":listener.local_addr().unwrap().port()});
    let raw = json!({
        "outbounds":[sink("direct", &direct), sink("default-node", &global), sink("ai-node", &ai),
            {"type":"selector","tag":"GLOBAL","outbounds":["default-node"]},
            {"type":"selector","tag":"AI-Exit","outbounds":["ai-node"]}],
        "route":{"final":"GLOBAL","rules":[
            {"protocol":"dns","action":"hijack-dns"},
            {"ip_is_private":true,"outbound":"direct"}
        ]}
    });
    let profile = app
        .import_profile_text("mode test".into(), raw.to_string(), None)
        .await
        .unwrap();
    let snapshot = app.start_or_reload_profile(&profile.id).await.unwrap();
    let KernelState::Running { mixed_port, .. } = snapshot.kernel else {
        panic!()
    };
    let check = timeout(Duration::from_secs(8), async {
        let mut observed = Vec::new();
        for mode in [
            RoutingMode::Rule,
            RoutingMode::Direct,
            RoutingMode::Global,
            RoutingMode::Rule,
        ] {
            app.set_routing_mode(mode).await.unwrap();
            let mut request = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
            request
                .write_all(
                    b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n",
                )
                .await
                .unwrap();
            let (outbound, mut sink) = tokio::select! {
                Ok((s,_)) = direct.accept() => ("direct", s),
                Ok((s,_)) = global.accept() => ("global", s),
                Ok((s,_)) = ai.accept() => ("ai", s),
            };
            sink.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            observed.push(outbound);
            let mut confirmed = false;
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(25)).await;
                let report = app
                    .inspect_path(
                        &profile.id,
                        core_model::RuleLabInput {
                            target: "api.openai.com".into(),
                            port: Some(443),
                            network: "tcp".into(),
                            process_name: None,
                        },
                    )
                    .await
                    .unwrap();
                let report = serde_json::to_value(report).unwrap();
                assert_eq!(report["evidence"]["mode"], json!(mode));
                let expected = match mode {
                    RoutingMode::Global => "GLOBAL",
                    RoutingMode::Direct => "direct",
                    RoutingMode::Rule => "AI-Exit",
                };
                assert_eq!(report["final_outbound"], expected);
                if report["evidence"]["status"] == "observed" {
                    assert_eq!(report["evidence"]["chains"][0], expected);
                    assert!(report["evidence"]["applied"].is_string());
                    confirmed = true;
                    break;
                }
            }
            assert!(confirmed, "no matching real connection in {mode:?}");
        }
        observed
    })
    .await;
    app.stop_kernel().await.unwrap();
    assert_eq!(check.unwrap(), ["ai", "direct", "global", "ai"]);
}

/// All endpoints, including DNS and both HTTP proxy hops, stay on loopback.
/// No user profiles, system proxy settings or administrative privileges are used.
#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and local loopback sockets"]
async fn real_settings_dns_sniff_chain_loopback() {
    use core_model::{ChainProxyRule, HostEntry, KernelSource};
    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{Duration, timeout};

    async fn relay(socket: TcpStream, port: u16) {
        let mut stream = BufReader::new(socket);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with(&format!("CONNECT 127.0.0.1:{port} ")),
            "{line:?}"
        );
        loop {
            line.clear();
            assert!(stream.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
        }
        // Forward to a distinct listener. Never use an address supplied by the client.
        let mut next = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
        tokio::io::copy_bidirectional(&mut stream, &mut next)
            .await
            .unwrap();
    }

    let tmp = TempDir::new().unwrap();
    let paths = VaultPaths::from_root(tmp.path().join("vault")).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    app.register_kernel("integration".into(), binary, KernelSource::CustomBinary)
        .await
        .unwrap();
    let transit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let landing = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let landing_port = landing.local_addr().unwrap().port();
    let dest_port = destination.local_addr().unwrap().port();
    let dns_port = singbox_manager::allocate_loopback_port().unwrap();
    let data_port = singbox_manager::allocate_loopback_port().unwrap();
    let internal_dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut settings = app.get_settings().await;
    settings.mixed_port = singbox_manager::allocate_loopback_port().unwrap();
    settings.dns_override.enabled = true;
    settings.dns_override.bootstrap_dns = "127.0.0.1".into();
    settings.dns_override.remote_dns = "127.0.0.1".into();
    settings.dns_override.direct_dns = "127.0.0.1".into();
    settings.dns_override.internal.enabled = true;
    settings.dns_override.internal.server = internal_dns.local_addr().unwrap().to_string();
    settings.dns_override.internal.suffixes = "corp.invalid".into();
    settings.dns_override.custom_hosts = vec![HostEntry {
        domain: "probe.invalid".into(),
        ips: vec!["127.0.0.42".into()],
    }];
    settings.sniff.enabled = true;
    settings.chain_proxies = vec![ChainProxyRule {
        id: "chain".into(),
        enabled: true,
        transit_tag: "transit".into(),
        landing_tag: "landing".into(),
    }];
    // A pre-upgrade vault with an existing global rule.
    orchestrator::vault::save_json_atomic(&paths.settings_file, &settings).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let raw = json!({
        "inbounds":[
            {"type":"direct","tag":"resolver","network":"tcp","listen":"127.0.0.1","listen_port":dns_port,"override_address":"127.0.0.1","override_port":53},
            {"type":"direct","tag":"probe","network":"tcp","listen":"127.0.0.1","listen_port":data_port,"override_address":"127.0.0.1","override_port":dest_port}
        ],
        "outbounds":[{"type":"direct","tag":"direct"},
            {"type":"http","tag":"transit","server":"127.0.0.1","server_port":transit.local_addr().unwrap().port()},
            {"type":"http","tag":"landing","server":"127.0.0.1","server_port":landing_port}],
        "route":{"final":"direct","rules":[
            {"inbound":"resolver","action":"hijack-dns"},
            {"domain":"probe.invalid","outbound":"landing"}
        ]}
    });
    let profile = app
        .import_profile_text("loopback".into(), raw.to_string(), None)
        .await
        .unwrap();
    app.start_or_reload_profile(&profile.id).await.unwrap();
    let check = timeout(Duration::from_secs(6), async {
        // A real framed TCP DNS query must be answered by our configured Hosts entry.
        let mut dns = TcpStream::connect(("127.0.0.1", dns_port)).await.unwrap();
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05probe\x07invalid\x00\x00\x01\x00\x01";
        dns.write_u16(query.len() as u16).await.unwrap();
        dns.write_all(query).await.unwrap();
        let mut answer = vec![0; dns.read_u16().await.unwrap() as usize];
        dns.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer[..2], &[0x12, 0x34]);
        assert!(answer.ends_with(&[127, 0, 0, 42]), "{answer:?}");

        // The configured private resolver receives the subdomain over UDP.
        // Respond with an address distinct from the local Hosts control above.
        let mut dns = TcpStream::connect(("127.0.0.1", dns_port)).await.unwrap();
        let query = b"\x12\x35\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03git\x04corp\x07invalid\x00\x00\x01\x00\x01";
        dns.write_u16(query.len() as u16).await.unwrap();
        dns.write_all(query).await.unwrap();
        let mut packet = [0; 1024];
        let (length, peer) = internal_dns.recv_from(&mut packet).await.unwrap();
        assert!(length >= query.len());
        assert_eq!(&packet[12..query.len()], &query[12..]);
        let mut reply = query.to_vec();
        reply[..2].copy_from_slice(&packet[..2]);
        reply[2..4].copy_from_slice(&[0x81, 0x80]);
        reply[7] = 1;
        reply.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x2b");
        internal_dns.send_to(&reply, peer).await.unwrap();
        let mut answer = vec![0; dns.read_u16().await.unwrap() as usize];
        dns.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer[..2], &[0x12, 0x35]);
        assert!(answer.ends_with(&[127, 0, 0, 43]), "{answer:?}");

        // The destination is an IP. Only sniffing HTTP Host can match the domain rule.
        let mut client = TcpStream::connect(("127.0.0.1", data_port)).await.unwrap();
        let request = b"GET / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n";
        client.write_all(request).await.unwrap();
        let (socket, _) = tokio::select! {
            s = transit.accept() => s.unwrap(),
            _ = landing.accept() => panic!("detour was not used"),
            _ = destination.accept() => panic!("sniffed domain did not match"),
        };
        let through_both_hops = async {
            let mut endpoint = destination.accept().await.unwrap().0;
            let mut data = vec![0; request.len()];
            endpoint.read_exact(&mut data).await.unwrap();
            assert_eq!(data, request);
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ntwohop";
            endpoint.write_all(reply).await.unwrap();
            let mut response = vec![0; reply.len()];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(response, reply);
        };
        tokio::select! {
            _ = relay(socket, landing_port) => panic!("transit ended before response"),
            _ = async { relay(landing.accept().await.unwrap().0, dest_port).await } =>
                panic!("landing ended before response"),
            _ = through_both_hops => {}
        }
    }).await;
    app.stop_kernel().await.unwrap();
    check.expect("DNS and nested proxy requests must both finish");
    // Negative control: same IP and Host, same rule, but no sniff action.
    let mut settings = app.get_settings().await;
    settings.sniff.enabled = false;
    app.update_settings(settings).await.unwrap();
    app.start_or_reload_profile(&profile.id).await.unwrap();
    let mut client = TcpStream::connect(("127.0.0.1", data_port)).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n")
        .await
        .unwrap();
    let direct = timeout(Duration::from_secs(4), destination.accept()).await;
    app.stop_kernel().await.unwrap();
    direct
        .expect("without sniffing the domain rule must not match")
        .unwrap();
    assert!(!paths.recovery_ledger.exists());
}

/// Run separately. Reads local macOS status without using app data, changing
/// proxy settings, contacting peers, or printing hostnames and addresses.
#[tokio::test]
#[ignore = "requires a Mac with the external Tailscale CLI and local status access"]
async fn macos_coexistence_read_only() {
    let tmp = TempDir::new().unwrap();
    let paths = VaultPaths::from_root(tmp.path().join("vault")).unwrap();
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    let before = app.list_network_services().await.unwrap();
    let report = app.inspect_tailscale(true).await.unwrap();
    let doctor = app.doctor_with_plan().await.unwrap();
    let doctor = serde_json::to_value(doctor).unwrap();
    eprintln!(
        "CLI installed={} state={} running={} exit_in_use={} warnings={} doctor_checks={}",
        report.installed,
        report.backend_state,
        report.running,
        report.active_exit_node_id.is_some(),
        report.conflict_warnings.len(),
        doctor["checks"].as_array().unwrap().len()
    );
    assert!(doctor["repair"].is_null());
    assert!(!paths.recovery_ledger.exists());
    assert!(report.installed && report.error.is_none());
    if report.backend_state == "Stopped" {
        assert!(report.active_exit_node_id.is_none());
    }
    let preflight = local_net::tailscale::check_tun_conflict(&report);
    assert_eq!(preflight.is_err(), report.active_exit_node_id.is_some());
    let after = app.list_network_services().await.unwrap();
    assert_eq!(before.len(), after.len());
    assert!(
        before.iter().all(|s| after.contains(s)),
        "network state changed during observation"
    );
}

#[tokio::test]
#[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and loopback sockets"]
async fn real_independent_global_and_pinnable_urltest() {
    use core_model::{KernelSource, RoutingMode};
    use orchestrator::exit_protection::{Mode, Policy, Service};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{Duration, timeout};

    async fn check_exit(port: u16, host: &str, expected: &TcpListener) {
        timeout(Duration::from_secs(3), async {
            let mut request = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            request
                .write_all(
                    format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            loop {
                let (mut conn, _) = expected.accept().await.unwrap();
                let mut buf = [0; 1024];
                let n = conn.read(&mut buf).await.unwrap();
                // Native URLTest can also reach these sinks, but only for its
                // own loopback URL. Never forward or resolve any request.
                if String::from_utf8_lossy(&buf[..n]).starts_with(&format!("CONNECT {host}:443 ")) {
                    break;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("wrong exit for {host}"));
    }
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tmp = TempDir::new().unwrap();
    let app =
        Orchestrator::open_with_paths(VaultPaths::from_root(tmp.path().into()).unwrap()).unwrap();
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    app.register_kernel("integration".into(), binary, KernelSource::CustomBinary)
        .await
        .unwrap();
    let mut settings = app.get_settings().await;
    settings.mixed_port = singbox_manager::allocate_loopback_port().unwrap();
    let port = settings.mixed_port;
    settings.sniff.enabled = false;
    settings.ai_core_stability = false;
    app.update_settings(settings).await.unwrap();
    let policy = Policy {
        mode: Mode::Confirm,
        ..Policy::default()
    };
    app.set_exit_protection(policy.clone(), app.exit_protection().await.revision, false)
        .await
        .unwrap();
    let raw = json!({
        "outbounds":[
            {"type":"selector","tag":"Manual-Exit","outbounds":["A","B"]},
            {"type":"selector","tag":"AI-Exit","outbounds":["A","B"]},
            {"type":"urltest","tag":"自动 / Auto","outbounds":["A","B"],"url":"http://127.0.0.1:1/check"},
            {"type":"http","tag":"A","server":"127.0.0.1","server_port":a.local_addr().unwrap().port()},
            {"type":"http","tag":"B","server":"127.0.0.1","server_port":b.local_addr().unwrap().port()},
            {"type":"http","tag":"C","server":"127.0.0.1","server_port":c.local_addr().unwrap().port()}
        ],
        "route":{"final":"Manual-Exit","rules":[
            {"domain":["api.openai.com"],"outbound":"AI-Exit"},
            {"domain":["test.invalid"],"outbound":"自动 / Auto"}
        ]}
    });
    let profile = app
        .import_profile_text("wrapped".into(), raw.to_string(), None)
        .await
        .unwrap();
    app.start_or_reload_profile(&profile.id).await.unwrap();
    let ps = app.get_proxies().await.unwrap();
    assert_eq!(ps.groups.len(), 4, "{:?}", ps.groups);
    let auto = ps.groups.iter().find(|g| g.name == "自动 / Auto").unwrap();
    let restore = auto.automatic.as_deref().unwrap();
    assert_eq!(auto.now.as_deref(), Some(restore));
    let global = ps.groups.iter().find(|g| g.name == "GLOBAL").unwrap();
    assert_eq!(global.follow.as_deref(), Some("Manual-Exit"));
    assert!(global.is_selector());
    app.select_proxy("Manual-Exit", "B").await.unwrap();
    app.select_proxy(&auto.name, "B").await.unwrap();
    app.set_routing_mode(RoutingMode::Global).await.unwrap();
    let status = app.exit_protection().await;
    assert_eq!(status.applied, Some(policy.clone()));
    app.allow_exit(status.route, Service::Claude).await.unwrap();
    assert!(
        app.select_proxy(global.automatic.as_ref().unwrap(), "B")
            .await
            .is_err()
    );
    assert!(app.select_proxy(&auto.name, "C").await.is_err());
    assert!(app.exit_protection().await.lease.is_some());
    app.select_proxy("GLOBAL", "C").await.unwrap();
    assert!(app.exit_protection().await.lease.is_none());
    check_exit(port, "api.openai.com", &c).await;
    check_exit(port, "test.invalid", &c).await;
    for restart in [false, true] {
        if restart {
            app.stop_kernel().await.unwrap();
            app.start_or_reload_profile(&profile.id).await.unwrap();
        }
        app.set_routing_mode(RoutingMode::Rule).await.unwrap();
        check_exit(port, "api.openai.com", &a).await;
        check_exit(port, "test.invalid", &b).await;
        check_exit(port, "other.invalid", &b).await;
        let applied = app.get_proxies().await.unwrap();
        for (group, expected) in [
            ("Manual-Exit", "B"),
            ("AI-Exit", "A"),
            ("GLOBAL", "C"),
            ("自动 / Auto", "B"),
        ] {
            let g = applied.groups.iter().find(|g| g.name == group).unwrap();
            assert_eq!(
                g.now.as_deref(),
                Some(expected),
                "{group}, restart={restart}"
            );
        }
        assert_eq!(app.exit_protection().await.applied, Some(policy.clone()));
    }
    app.select_proxy(&auto.name, restore).await.unwrap();
    app.select_proxy("GLOBAL", "Manual-Exit").await.unwrap();
    let applied = app.get_proxies().await.unwrap();
    let g = applied.groups.iter().find(|g| g.name == "GLOBAL").unwrap();
    assert_eq!(g.effective.as_deref(), Some("B"));
    assert_eq!(
        applied
            .groups
            .iter()
            .find(|g| g.name == auto.name)
            .unwrap()
            .now
            .as_deref(),
        Some(restore)
    );
    app.set_routing_mode(RoutingMode::Global).await.unwrap();
    check_exit(port, "api.openai.com", &b).await;
    assert_eq!(
        app.get_profile_raw(&profile.id).await.unwrap(),
        raw.to_string()
    );

    // A refreshed subscription drops the pinned global node and removes the
    // Auto pin from that group's membership. Neither may become a direct exit.
    app.select_proxy("GLOBAL", "C").await.unwrap();
    app.select_proxy(&auto.name, "B").await.unwrap();
    app.stop_kernel().await.unwrap();
    let mut refreshed = raw;
    refreshed["outbounds"].as_array_mut().unwrap().pop();
    refreshed["outbounds"][2]["outbounds"] = json!(["A"]);
    let version = app.profile_source(&profile.id).await.unwrap().version;
    app.save_profile_raw(&profile.id, refreshed.to_string(), &version)
        .await
        .unwrap();
    app.start_or_reload_profile(&profile.id).await.unwrap();
    let ps = app.get_proxies().await.unwrap();
    for (name, expect) in [
        ("GLOBAL", "Manual-Exit"),
        (&auto.name, restore),
        ("Manual-Exit", "B"),
        ("AI-Exit", "A"),
    ] {
        let g = ps.groups.iter().find(|g| g.name == name).unwrap();
        assert_eq!(g.now.as_deref(), Some(expect), "{name}");
    }
    assert!(app.select_proxy("GLOBAL", "C").await.is_err());
    assert!(app.select_proxy(&auto.name, "B").await.is_err());
    assert_eq!(app.exit_protection().await.applied, Some(policy));
    app.stop_kernel().await.unwrap();
}
