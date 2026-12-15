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
