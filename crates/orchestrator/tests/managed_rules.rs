//! Run with a verified binary:
//! NODAL_ROUTE_TEST_SING_BOX=/path/to/sing-box cargo test -p orchestrator --test managed_rules -- --ignored --nocapture
//! No system proxy, TUN or upstream network access. A and B are loopback HTTP sinks.
use core_model::{KernelSource, KernelState};
use orchestrator::{
    Orchestrator,
    managed_rules::active_digest,
    vault::{self, VaultPaths},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

fn compile(binary: &str, dir: &Path, host: &str) -> Vec<u8> {
    std::fs::write(
        dir.join("test.json"),
        json!({"version":3,"rules":[{"domain":[host]}]}).to_string(),
    )
    .unwrap();
    assert!(
        std::process::Command::new(binary)
            .current_dir(dir)
            .args(["rule-set", "compile", "test.json"])
            .status()
            .unwrap()
            .success()
    );
    std::fs::read(dir.join("test.srs")).unwrap()
}

struct Pair(TcpListener, TcpListener);
impl Pair {
    async fn bind() -> Self {
        Self(
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
        )
    }
    fn outbounds(&self) -> Value {
        json!([{"type":"http","tag":"direct","server":"127.0.0.1","server_port":self.0.local_addr().unwrap().port()},
            {"type":"http","tag":"B","server":"127.0.0.1","server_port":self.1.local_addr().unwrap().port()}])
    }
    async fn ask(&self, port: u16, host: &str) -> (char, TcpStream, TcpStream) {
        timeout(Duration::from_secs(3), async {
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            client
                .write_all(
                    format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let (name, mut sink) = tokio::select! {
                s=self.0.accept()=>('A',s.unwrap().0),
                s=self.1.accept()=>('B',s.unwrap().0)
            };
            let mut buf = [0u8; 1024];
            let n = sink.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(format!("CONNECT {host}:443 ").as_bytes()));
            sink.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let n = client.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
            (name, client, sink)
        })
        .await
        .unwrap()
    }
    async fn check(&self, port: u16, expected: &str) {
        let mut actual = String::new();
        for host in ["old.example", "new.example", "unchanged.example"] {
            actual.push(self.ask(port, host).await.0);
        }
        assert_eq!(actual, expected);
        println!("old / new / unchanged = {actual}");
    }
}

fn config(pair: &Pair, set: Value) -> String {
    json!({"outbounds":pair.outbounds(),"route":{"rule_set":[set],"rules":[{"rule_set":["sample"],"outbound":"B"}],"final":"direct"}}).to_string()
}

async fn app(paths: &VaultPaths, binary: &str) -> Orchestrator {
    let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
    app.register_kernel("test".into(), binary.into(), KernelSource::CustomBinary)
        .await
        .unwrap();
    let mut settings = app.get_settings().await;
    settings.allow_lan = false;
    settings.mixed_port = singbox_manager::allocate_loopback_port().unwrap();
    app.update_settings(settings).await.unwrap();
    app
}

#[tokio::test]
#[ignore = "real sing-box and loopback sockets"]
async fn same_pid_atomic_replacement_preserves_open_tunnel() {
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().join("vault")).unwrap();
    let pair = Pair::bind().await;
    let app = app(&paths, &binary).await;
    let old = compile(&binary, dir.path(), "old.example");
    let new = compile(&binary, dir.path(), "new.example");
    let path = dir.path().join("active.srs");
    vault::write_bytes_atomic(&path, &old).unwrap();
    let profile = app
        .import_profile_text(
            "local".into(),
            config(
                &pair,
                json!({"type":"local","format":"binary","tag":"sample","path":path}),
            ),
            None,
        )
        .await
        .unwrap();
    let snapshot = app.start_or_reload_profile(&profile.id).await.unwrap();
    assert!(snapshot.kernel_ready && !snapshot.traffic_routed);
    let KernelState::Running {
        mixed_port, pid, ..
    } = snapshot.kernel
    else {
        panic!()
    };
    let (name, mut client, mut sink) = pair.ask(mixed_port, "old.example").await;
    assert_eq!(name, 'B');
    pair.check(mixed_port, "BAA").await;
    for (bytes, expected) in [(&new, "ABA"), (&old, "BAA")] {
        vault::write_bytes_atomic(&path, bytes).unwrap();
        sleep(Duration::from_millis(1400)).await;
        pair.check(mixed_port, expected).await;
        assert!(
            matches!(app.get_snapshot().await.kernel,KernelState::Running{pid:now,..} if now==pid)
        );
        client.write_all(b"hold").await.unwrap();
        let mut received = [0u8; 4];
        timeout(Duration::from_secs(2), sink.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received, b"hold");
        println!("PID {pid} and original tunnel preserved");
    }
    app.stop_kernel().await.unwrap();
    assert!(!paths.recovery_ledger.exists());
}

async fn status(app: &Orchestrator, id: &str) -> Value {
    serde_json::to_value(app.managed_rule_status(id).await.unwrap()).unwrap()
}

// Inject a download fixture at the persisted staging boundary; apply re-verifies
// every byte and both samples in the same isolated subprocess used by the UI.
async fn stage(
    app: &Orchestrator,
    paths: &VaultPaths,
    id: &str,
    bytes: &[u8],
    hit: &str,
) -> String {
    let status = status(app, id).await;
    let sha = hex::encode(Sha256::digest(bytes));
    let path = paths.profile_dir(id).join(format!("nr-managed-{sha}.srs"));
    vault::write_bytes_atomic(&path, bytes).unwrap();
    let mut record = if status["record"].is_null() {
        json!({"source":status["sources"][0],"next_check":0,"automatic":false,"checked_at":0,"failures":0})
    } else {
        status["record"].clone()
    };
    record["staged"] = json!({"sha256":sha,"bytes":bytes.len(),"hit":hit,"miss":"unchanged.example","verified_at":0});
    record["token"] = json!(hit);
    vault::save_json_atomic(&paths.profile_dir(id).join("managed-rule.json"), &record).unwrap();
    sha
}

#[tokio::test]
#[ignore = "real sing-box and loopback sockets"]
async fn staged_revision_rechecks_and_controlled_reload_reverts() {
    let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let paths = VaultPaths::from_root(dir.path().join("vault")).unwrap();
    let pair = Pair::bind().await;
    let app = app(&paths, &binary).await;
    let old = compile(&binary, dir.path(), "old.example");
    let new = compile(&binary, dir.path(), "new.example");
    let raw = config(
        &pair,
        json!({"type":"remote","format":"binary","tag":"sample","url":"https://example.invalid/private/sample.srs?token=secret"}),
    );
    let id = app
        .import_profile_text("managed".into(), raw.clone(), None)
        .await
        .unwrap()
        .id;
    assert!(!status(&app, &id).await.to_string().contains("secret"));
    let original = stage(&app, &paths, &id, &old, "old.example").await;
    let route = status(&app, &id).await["route"].as_u64().unwrap();
    assert!(
        app.apply_managed_rule(&id, "stale", false, route)
            .await
            .is_err()
    );
    assert_eq!(active_digest(&paths, &id).unwrap(), None);
    app.apply_managed_rule(&id, "old.example", false, route)
        .await
        .unwrap();
    assert_eq!(
        active_digest(&paths, &id).unwrap().as_deref(),
        Some(original.as_str())
    );
    let snapshot = app.start_or_reload_profile(&id).await.unwrap();
    assert!(!snapshot.traffic_routed);
    let KernelState::Running {
        mixed_port, pid, ..
    } = snapshot.kernel
    else {
        panic!()
    };
    pair.check(mixed_port, "BAA").await;
    let route = status(&app, &id).await["route"].as_u64().unwrap();
    for (bytes, hit) in [
        (b"SRSbad".as_slice(), "bad.example"),
        (new.as_slice(), "wrong.example"),
    ] {
        stage(&app, &paths, &id, bytes, hit).await;
        assert!(
            app.apply_managed_rule(&id, hit, false, route)
                .await
                .is_err()
        );
        assert!(
            matches!(app.get_snapshot().await.kernel,KernelState::Running{pid:now,..} if now==pid)
        );
        pair.check(mixed_port, "BAA").await;
    }
    let updated = stage(&app, &paths, &id, &new, "new.example").await;
    app.apply_managed_rule(&id, "new.example", false, route)
        .await
        .unwrap();
    assert_eq!(active_digest(&paths, &id).unwrap(), Some(updated));
    let KernelState::Running { mixed_port, .. } = app.get_snapshot().await.kernel else {
        panic!()
    };
    pair.check(mixed_port, "ABA").await;
    let info = status(&app, &id).await;
    assert_eq!(info["loaded"], true);
    let token = info["record"]["token"].as_str().unwrap();
    assert!(app.remove_managed_rule(&id, token).await.is_err());
    assert!(
        app.apply_managed_rule(&id, token, true, route)
            .await
            .is_err()
    );
    app.apply_managed_rule(&id, token, true, info["route"].as_u64().unwrap())
        .await
        .unwrap();
    assert_eq!(active_digest(&paths, &id).unwrap(), Some(original));
    let KernelState::Running { mixed_port, .. } = app.get_snapshot().await.kernel else {
        panic!()
    };
    pair.check(mixed_port, "BAA").await;
    app.stop_kernel().await.unwrap();
    let info = status(&app, &id).await;
    app.remove_managed_rule(&id, info["record"]["token"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(active_digest(&paths, &id).unwrap(), None);
    assert_eq!(app.get_profile_raw(&id).await.unwrap(), raw);
    assert!(!paths.recovery_ledger.exists());
}
