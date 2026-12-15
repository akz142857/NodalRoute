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
        content: "route:\n  +rules:\n    - domain_suffix: [\"corp.local\"]\n      outbound: direct\n"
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
async fn e2e_update_interval_cache_invalidation_and_conflict_abandon() {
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
        content: "route:\n  +rules:\n    - domain: [\"scope-check.test\"]\n      outbound: direct\n"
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
        content: "route:\n  +rules:\n    - domain: [\"scope-check.test\"]\n      outbound: direct\n"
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

    // Abandoning conflict clears recovery ledger without mutating external settings
    std::fs::write(&ledger_path, b"{}").unwrap();
    let snap = orch.abandon_system_proxy_conflict().await.unwrap();
    assert!(matches!(snap.system_proxy, SystemProxyState::Disabled));
    assert!(!ledger_path.exists());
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
    if (req.method === 'PATCH' && path === '/configs') {{
      res.writeHead(204);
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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

    let snap = orch.start_or_reload_profile(&p_good.id).await.unwrap();
    assert!(snap.kernel_ready);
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

    // Verify connections recorded & CJK/Emoji Clash API percent-encoding works
    let conns = orch.get_connections().await.unwrap();
    assert_eq!(conns.connections.len(), 1);
    orch.select_proxy("🚀 节点选择", "🇭🇰 香港 / 01").await.unwrap();
    let delay = orch.test_proxy_delay("🇭🇰 香港 / 01").await.unwrap();
    assert_eq!(delay, 37);
    let batch = orch
        .test_proxies_batch(vec!["🇭🇰 香港 / 01".into()])
        .await
        .unwrap();
    assert_eq!(batch.get("🇭🇰 香港 / 01").copied().flatten(), Some(37));
    orch.close_all_connections().await.unwrap();
    assert!(orch.get_connections().await.unwrap().connections.is_empty());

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
    assert_eq!(rb_snap.active_profile_id.as_deref(), Some(p_good.id.as_str()));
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

    let _ = orch.stop_kernel().await;
    assert!(
        !paths.profile_runtime_path(&p_good.id).exists(),
        "stop_kernel must purge temporary runtime config containing ephemeral secret"
    );
}
