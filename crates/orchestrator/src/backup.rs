use super::*;
use std::collections::HashSet;

#[derive(Deserialize)]
pub(super) struct StoredProfile {
    pub id: Option<String>,
    pub name: String,
    pub raw: String,
    pub remote_url: Option<String>,
    pub update_interval_secs: Option<u64>,
    pub download_via_proxy: Option<bool>,
    #[serde(default)]
    pub skip_unsupported: bool,
}

fn invalid() -> RouteError {
    RouteError::new(
        FailureStage::BackupSync,
        "备份格式不支持、标识重复或配置内容为空",
    )
}

impl Orchestrator {
    pub(super) async fn restore_bundle(
        &self,
        bundle: sync_backup::BackupBundle,
    ) -> RouteResult<(usize, usize)> {
        // iOS transfers only append standalone profiles. Old clients reject
        // v2 instead of interpreting an empty desktop settings object as a reset.
        let profiles_only = bundle.version == 2;
        if profiles_only {
            if bundle.settings != serde_json::json!({"profiles_only":true})
                || bundle.overrides != serde_json::json!([])
                || !bundle.profiles.as_array().is_some_and(|items| {
                    items.len() == 1
                        && items[0].as_object().is_some_and(|row| {
                            row.len() == 2 && row.contains_key("name") && row.contains_key("raw")
                        })
                })
            {
                return Err(invalid());
            }
        } else if bundle.version != 1 {
            return Err(invalid());
        }
        let mut settings: AppSettings =
            serde_json::from_value(bundle.settings).map_err(|_| invalid())?;
        // Invariant I25: Validate settings (including DNS rules) BEFORE staging any
        // profile files, Keychain secrets, or overrides.
        singbox_compiler::validate_dns_settings(&settings)?;
        let mut layers: Vec<OverrideLayer> =
            serde_json::from_value(bundle.overrides).map_err(|_| invalid())?;
        let mut profiles: Vec<StoredProfile> =
            serde_json::from_value(bundle.profiles).map_err(|_| invalid())?;
        if profiles_only {
            let item = &profiles[0];
            if item.name.trim().is_empty()
                || item.name.len() > 64
                || item.name.contains(char::is_control)
                || singbox_compiler::ios::compile_node(&item.raw, 0).is_err()
            {
                return Err(invalid());
            }
        }
        let mut remap = HashMap::new();
        for profile in &mut profiles {
            let new = format!("prof-{}", uuid::Uuid::new_v4());
            if profile.raw.trim().is_empty()
                || profile
                    .id
                    .replace(new.clone())
                    .is_some_and(|old| old.trim().is_empty() || remap.insert(old, new).is_some())
            {
                return Err(invalid());
            }
        }
        // An imported policy cannot consent to changing a local selector
        // or injecting local self-hosted trusted certificate pins.
        settings.ai_guard.auto_switch = false;
        settings.ai_guard.approve_advice = None;
        settings.local_trusted_cert_pins.clear();
        // Older bundles have no profile IDs. Never bind by name or position.
        for rule in &mut settings.context_rules {
            if let ContextAction::SwitchProfile { profile_id } = &mut rule.action {
                if let Some(new) = remap.get(profile_id) {
                    profile_id.clone_from(new);
                } else {
                    rule.enabled = false;
                }
            }
        }
        settings.profile_chains = settings
            .profile_chains
            .into_iter()
            .filter_map(|(old, rules)| Some((remap.get(&old)?.clone(), rules)))
            .collect();
        let mut ids = HashSet::new();
        for layer in &mut layers {
            if layer.id.is_empty() || !ids.insert(layer.id.clone()) {
                return Err(invalid());
            }
            if layer.scope == OverrideScope::Profile {
                layer.profile_id = layer
                    .profile_id
                    .as_ref()
                    .and_then(|old| remap.get(old))
                    .cloned();
                layer.enabled &= layer.profile_id.is_some();
            }
            if layer.kind == OverrideKind::JsScript {
                layer.enabled = false;
            }
        }
        let counts = (profiles.len(), layers.len());
        let _op = self.op_lock.lock().await;
        let (paths, mut index, mut merged) = {
            let g = self.data.read().await;
            if profiles_only {
                settings = g.state.settings.clone();
            }
            // A backup from another machine cannot opt this one into taking
            // over its proxy or TUN on launch, including by re-enabling autostart.
            settings.resume_traffic_on_launch = g.state.settings.resume_traffic_on_launch
                && (g.state.settings.auto_start_kernel || !settings.auto_start_kernel);
            // Existing profiles keep their own local bindings. Restored IDs are fresh.
            settings
                .profile_chains
                .extend(g.state.settings.profile_chains.clone());
            settings.local_trusted_cert_pins = g.state.settings.local_trusted_cert_pins.clone();
            (
                g.paths.clone(),
                g.state.profiles.clone(),
                g.state.overrides.clone(),
            )
        };
        merged.retain(|layer| !ids.contains(&layer.id));
        merged.extend(layers);
        {
            let g = self.data.read().await;
            // Refuse before anything is stored. A retry must not import twice.
            Self::check_settings(&g, &settings)?;
            service_routing::ensure_overrides_compatible(&g, &merged)?;
        }
        self.check_override_names(&merged).await?;
        let discard = |ids: &[String]| {
            for id in ids {
                let _ = std::fs::remove_dir_all(paths.profile_dir(id));
                sync_backup::delete_secret(&paths.root, &format!("sub-url-{id}"));
            }
        };
        let mut staged_ids: Vec<String> = Vec::with_capacity(profiles.len());
        for profile in profiles {
            match Self::stage_profile(&paths, profile, merged.clone(), settings.clone()).await {
                Ok(meta) => {
                    staged_ids.push(meta.id.clone());
                    index.push(meta);
                }
                Err(err) => {
                    discard(&staged_ids);
                    return Err(err);
                }
            }
        }
        // Undo in memory and on disk if a later write fails.
        let (profiles_before, layers_before) = {
            let mut g = self.data.write().await;
            let before = (g.state.profiles.clone(), g.state.overrides.clone());
            if let Err(error) = g.save_overrides(merged) {
                discard(&staged_ids);
                return Err(error);
            }
            if let Err(error) = vault::save_json_atomic(&paths.profiles_index, &index) {
                let _ = g.save_overrides(before.1);
                discard(&staged_ids);
                return Err(error);
            }
            g.config_revision += 1;
            g.state.profiles = index;
            if g.state.active_profile_id.is_none() {
                let active = g.state.profiles.first().map(|p| p.id.clone());
                g.state.active_profile_id = active.clone();
                g.snapshot.active_profile_id = active;
            }
            self.publish_locked(&mut g);
            before
        };
        if profiles_only {
            return Ok(counts);
        }
        let bypass_changed = match self.commit_settings_locked(settings).await {
            Ok((_, changed)) => changed,
            Err(error) => {
                let mut g = self.data.write().await;
                // Files go only once nothing on disk refers to them.
                if vault::save_json_atomic(&paths.profiles_index, &profiles_before).is_ok() {
                    g.state.active_profile_id = g
                        .state
                        .active_profile_id
                        .take()
                        .filter(|id| profiles_before.iter().any(|p| &p.id == id));
                    g.snapshot.active_profile_id = g.state.active_profile_id.clone();
                    g.state.profiles = profiles_before;
                    let _ = g.save_overrides(layers_before);
                    discard(&staged_ids);
                }
                self.publish_locked(&mut g);
                return Err(error);
            }
        };
        // The restore is complete here. A failed bypass update is reported in
        // the snapshot and must not read as a failed restore.
        if bypass_changed {
            let _ = self.reconcile_active_system_proxy_bypass().await;
        }
        Ok(counts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn bundle() -> sync_backup::BackupBundle {
        let mut settings = serde_json::to_value(AppSettings::default()).unwrap();
        settings["ai_guard"]["auto_switch"] = json!(true);
        settings["profile_chains"] = json!({"old":{"exit":{"group":"AI","rule":null}}});
        settings["context_rules"] = json!([{"id":"r","name":"r","enabled":true,"ssid_pattern":"wifi",
            "action":{"type":"switch_profile","profile_id":"old"}}]);
        sync_backup::BackupBundle {
            version: 1,
            exported_at: String::new(),
            settings,
            overrides: json!([{"id":"o","name":"patch","scope":"profile","profile_id":"old",
                "kind":"json_patch","enabled":true,"order":1,"content":"{\"marker\":true}","updated_at":Utc::now()}]),
            profiles: json!([{"id":"old","name":"duplicate","raw":"{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}","update_interval_secs":600},
                {"id":"other","name":"duplicate","raw":"{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}"}]),
        }
    }

    #[tokio::test]
    async fn imported_launch_settings_cannot_grant_traffic_takeover() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let mut opted_out = app.get_settings().await;
        opted_out.auto_start_kernel = false;
        opted_out.resume_traffic_on_launch = false;
        app.update_settings(opted_out).await.unwrap();
        let mut imported = bundle();
        imported.settings["auto_start_kernel"] = json!(true);
        imported.settings["resume_traffic_on_launch"] = json!(true);
        app.restore_bundle(imported).await.unwrap();
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let mut local = app.get_settings().await;
        assert!(local.auto_start_kernel && !local.resume_traffic_on_launch);
        local.resume_traffic_on_launch = true;
        app.update_settings(local).await.unwrap();
        let mut legacy = bundle();
        legacy.settings["auto_start_kernel"] = json!(true);
        legacy
            .settings
            .as_object_mut()
            .unwrap()
            .remove("resume_traffic_on_launch");
        app.restore_bundle(legacy).await.unwrap();
        assert!(app.get_settings().await.resume_traffic_on_launch);
        let mut disabled = app.get_settings().await;
        disabled.auto_start_kernel = false;
        app.update_settings(disabled).await.unwrap();
        let mut imported = bundle();
        imported.settings["auto_start_kernel"] = json!(true);
        app.restore_bundle(imported).await.unwrap();
        assert!(!app.get_settings().await.resume_traffic_on_launch);
    }

    #[tokio::test]
    async fn a_refused_restore_leaves_nothing_behind() {
        for fault in ["port", "settings_file"] {
            let dir = tempfile::tempdir().unwrap();
            let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
            let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
            let mut bad = bundle();
            if fault == "port" {
                bad.settings["mixed_port"] = json!(0);
            } else {
                // The settings are valid but cannot be written.
                let _ = std::fs::remove_file(&paths.settings_file);
                std::fs::create_dir(&paths.settings_file).unwrap();
            }
            assert!(app.restore_bundle(bad).await.is_err(), "{fault}");
            {
                let g = app.data.read().await;
                assert!(g.state.profiles.is_empty() && g.state.overrides.is_empty(), "{fault}");
                assert!(g.state.active_profile_id.is_none(), "{fault}");
            }
            assert_eq!(std::fs::read_dir(&paths.profiles_dir).unwrap().count(), 0, "{fault}");
            if fault == "settings_file" {
                std::fs::remove_dir(&paths.settings_file).unwrap();
            }
            assert_eq!(app.restore_bundle(bundle()).await.unwrap(), (2, 1));
            let app = Orchestrator::open_with_paths(paths).unwrap();
            assert_eq!(app.data.read().await.state.profiles.len(), 2, "{fault}");
        }
    }

    #[tokio::test]
    async fn remaps_scoped_layers_and_actions_and_rejects_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let mut bad = bundle();
        bad.profiles[1]["id"] = json!("old");
        assert!(app.restore_bundle(bad).await.is_err());
        assert!(app.data.read().await.state.profiles.is_empty());
        assert_eq!(app.restore_bundle(bundle()).await.unwrap(), (2, 1));
        let app = Orchestrator::open_with_paths(paths).unwrap();
        let (a, b) = {
            let g = app.data.read().await;
            let state = &g.state;
            let a = state.profiles[0].id.clone();
            assert!(!state.settings.ai_guard.auto_switch);
            assert_ne!(a, "old");
            assert!(state.settings.profile_chains[&a].contains_key("exit"));
            assert!(!state.settings.profile_chains.contains_key("old"));
            assert_eq!(state.profiles[0].update_interval_secs, Some(600));
            assert!(
                matches!(&state.settings.context_rules[0].action, ContextAction::SwitchProfile { profile_id } if profile_id == &a)
            );
            (a, state.profiles[1].id.clone())
        };
        assert_eq!(
            app.preview_compile(&a).await.unwrap().compiled_json["marker"],
            true
        );
        assert!(
            app.preview_compile(&b)
                .await
                .unwrap()
                .compiled_json
                .get("marker")
                .is_none()
        );

        let mut legacy = bundle();
        legacy.profiles[0].as_object_mut().unwrap().remove("id");
        app.restore_bundle(legacy).await.unwrap();
        let g = app.data.read().await;
        assert!(!g.state.overrides[0].enabled);
        assert!(!g.state.settings.context_rules[0].enabled);
    }
}
