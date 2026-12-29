use super::*;

pub(super) fn separate_api_port(mixed_port: u16) -> RouteResult<u16> {
    for _ in 0..8 {
        let port = allocate_loopback_port()?;
        if port != mixed_port {
            return Ok(port);
        }
    }
    Err(RouteError::new(
        FailureStage::KernelSpawn,
        "No independent API port available",
    ))
}

impl OrchestratorData {
    pub(super) fn detach_kernel(&mut self) -> Option<ManagedKernelProcess> {
        for task in self.telemetry_tasks.drain(..) {
            task.abort();
        }
        if let Some(watchdog) = self.watchdog_task.take() {
            watchdog.abort();
        }
        self.snapshot.isolated_nodes.clear();
        self.exit.user = None;
        self.exit.reset_lease();
        self.service_routing.clear_user_runtime_plan();
        self.active_kernel.take()
    }
}

impl Orchestrator {
    #[cfg(not(target_os = "macos"))]
    pub(super) async fn check_or_recover_port(&self, port: u16, lan: bool) -> RouteResult<()> {
        check_mixed_port(port, lan)
    }

    /// Compiles candidate config, runs `sing-box check`, spawns runtime with ephemeral loopback
    /// clash_api + random secret, rolls back on failure, and reconciles active system proxy port.
    pub async fn start_or_reload_profile(&self, profile_id: &str) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let pending = {
            let mut data = self.data.write().await;
            data.pending_resume.take().filter(|session| {
                session.profile_id == profile_id
                    && data.active_kernel.is_none()
                    && matches!(data.snapshot.tun, TunState::Disabled)
                    && matches!(data.snapshot.system_proxy, SystemProxyState::Disabled)
                    && data.snapshot.last_error.as_ref().is_some_and(launch::port_in_use)
            })
        };
        let result = self.start_profile_locked(profile_id).await;
        match (result, pending) {
            // Retrying after a launch-time port conflict finishes that launch.
            (Ok(started), Some(session)) => {
                Ok(self.resume_after_start(started, session).await)
            }
            (Err(err), Some(session)) if launch::port_in_use(&err) => {
                self.data.write().await.pending_resume = Some(session);
                Err(err)
            }
            (result, _) => result,
        }
    }

    pub(super) async fn start_profile_locked(
        &self,
        profile_id: &str,
    ) -> RouteResult<RuntimeSnapshot> {
        self.start_with_rules_locked(profile_id, None).await
    }

    pub(super) async fn start_with_rules_locked(
        &self,
        profile_id: &str,
        proposed: Option<&managed_rules::Record>,
    ) -> RouteResult<RuntimeSnapshot> {
        self.start_cancellable_locked(profile_id, proposed, self.cancel_launch.subscribe())
            .await
    }

    pub(super) async fn start_cancellable_locked(
        &self,
        profile_id: &str,
        proposed: Option<&managed_rules::Record>,
        mut cancel: watch::Receiver<()>,
    ) -> RouteResult<RuntimeSnapshot> {
        let cancelled = || {
            RouteError::new(FailureStage::KernelPreflight, "已取消启动内核。")
                .with_code("launch_cancelled")
        };
        if cancel.has_changed().unwrap_or(true) {
            return Err(cancelled());
        }
        let mut result = self.switch_profile_locked(profile_id, proposed, None).await;
        if let Err(error) = &result
            && let Some(conflict) = error.port_conflict.as_deref().filter(|c| c.tcp)
            && cfg!(target_os = "macos")
            && self.data.read().await.active_kernel.is_none()
        {
            let (port, lan) = (conflict.port, conflict.allow_lan);
            let wait = launch::wait_for_unowned_tcp_drain_on_wait(port, lan, || async {
                let mut guard = self.data.write().await;
                if guard.active_kernel.is_none() {
                    guard.snapshot.kernel = KernelState::WaitingForPort { port };
                    self.publish_locked(&mut guard);
                }
            });
            let ready = tokio::select! {
                biased;
                _ = cancel.changed() => {
                    let mut guard = self.data.write().await;
                    guard.snapshot.kernel = KernelState::Stopped;
                    self.publish_locked(&mut guard);
                    return Err(cancelled());
                }
                ready = wait => ready,
            };
            result = match ready {
                Ok(()) => self.switch_profile_locked(profile_id, proposed, None).await,
                Err(drain_err) => Err(drain_err),
            };
        }
        if let Err(err) = &mut result {
            let mut guard = self.data.write().await;
            self.publish_start_error(&mut guard, profile_id, err);
        }
        result
    }

    pub(super) fn publish_start_error(
        &self,
        data: &mut OrchestratorData,
        profile_id: &str,
        err: &mut RouteError,
    ) -> RuntimeSnapshot {
        if let Some(conflict) = &mut err.port_conflict {
            conflict.profile_id = Some(profile_id.to_owned());
        }
        if data.active_kernel.is_none() {
            data.snapshot.kernel = KernelState::Error {
                stage: format!("{:?}", err.stage),
                message: err.to_string(),
            };
        }
        data.snapshot.last_error = Some(err.clone());
        self.publish_locked(data)
    }

    pub(super) async fn switch_profile_locked(
        &self,
        profile_id: &str,
        proposed: Option<&managed_rules::Record>,
        candidate_raw: Option<(String, pinning::Verified)>,
    ) -> RouteResult<RuntimeSnapshot> {
        self.switch_with_chain_locked(profile_id, proposed, candidate_raw, None).await
    }

    pub(super) async fn switch_with_chain_locked(
        &self,
        profile_id: &str,
        proposed: Option<&managed_rules::Record>,
        candidate_raw: Option<(String, pinning::Verified)>,
        chain: Option<&chain::Reload<'_>>,
    ) -> RouteResult<RuntimeSnapshot> {
        self.switch_staged_locked(profile_id, proposed, candidate_raw, chain, None, None)
            .await
    }

    pub(super) async fn switch_with_service_store_locked(
        &self,
        profile_id: &str,
        service_store: Option<&core_model::ServiceRouteStore>,
    ) -> RouteResult<RuntimeSnapshot> {
        self.switch_staged_locked(profile_id, None, None, None, None, service_store)
            .await
    }

    pub(super) async fn switch_staged_locked(
        &self,
        profile_id: &str,
        proposed: Option<&managed_rules::Record>,
        candidate_raw: Option<(String, pinning::Verified)>,
        chain: Option<&chain::Reload<'_>>,
        app_rule: Option<&local_ai::AppReload>,
        service_store_override: Option<&core_model::ServiceRouteStore>,
    ) -> RouteResult<RuntimeSnapshot> {
        let (candidate_raw, verified) = candidate_raw
            .map(|(raw, pins)| (Some(raw), Some(pins)))
            .unwrap_or_default();
        let (
            kernel_rec,
            source_kind,
            raw,
            overrides,
            settings,
            paths,
            current_mode,
            own_mixed_port,
            profiles_snapshot,
            effective_service_store,
        ) = {
            let mut guard = self.data.write().await;
            if guard.service_routing.has_active_bindings()
                && let Some(reason) = service_routing::protection_conflict_for_service_route(&guard)
            {
                return Err(RouteError::new(FailureStage::KernelPreflight, reason)
                    .with_code("protection_conflict"));
            }
            if guard.service_routing.recovery_required {
                return Err(RouteError::new(
                    FailureStage::KernelPreflight,
                    guard
                        .service_routing
                        .recovery_reason
                        .clone()
                        .unwrap_or_else(|| "服务路由存在未完成恢复记录，请先核对并恢复。".into()),
                )
                .with_code("recovery_required"));
            }
            #[cfg(target_os = "macos")]
            if guard.service_routing.kill_switch_active() {
                return Err(RouteError::new(FailureStage::KernelSpawn, "当前保护策略不允许此操作。请先在概览解除保护。"));
            }
            // Invariant I22: Never start a user-mode kernel while root TUN is active,
            // installing, or residual — prevents dual-kernel split-brain & routing loops.
            if !matches!(guard.snapshot.tun, TunState::Disabled | TunState::Error { .. }) {
                return Err(RouteError::new(
                    FailureStage::KernelSpawn,
                    "TUN 模式正在运行或存在残留，请先关闭 TUN 后再启动普通内核。",
                ));
            }
            let kernel_rec = guard
                .state
                .active_kernel_id
                .as_ref()
                .and_then(|id| guard.state.kernels.iter().find(|k| &k.id == id))
                .cloned()
                .ok_or_else(|| {
                    RouteError::new(
                        FailureStage::KernelPreflight,
                        "No sing-box kernel configured. Register a sing-box binary path first.",
                    )
                })?;
            let source_kind = guard.profile(profile_id)?.source_kind;
            let raw = if let Some(raw) = candidate_raw {
                raw
            } else {
                std::fs::read_to_string(guard.paths.profile_raw_path(profile_id)).map_err(|e| {
                    RouteError::new(FailureStage::StorageIo, "Failed reading raw profile")
                        .with_detail(e.to_string())
                })?
            };

            let own_mixed_port = guard.active_kernel.as_ref().map(|k| k.mixed_port);
            // A replacement is still serving traffic during compilation and preflight.
            if guard.active_kernel.is_none() {
                guard.snapshot.kernel = KernelState::Validating {
                    profile_id: profile_id.to_string(),
                };
                self.publish_locked(&mut guard);
            }

            let effective_service_store = service_store_override
                .cloned()
                .unwrap_or_else(|| guard.service_routing.store.clone());

            (
                kernel_rec,
                source_kind,
                raw,
                guard.state.overrides.clone(),
                guard.state.settings.clone(),
                guard.paths.clone(),
                guard.snapshot.routing_mode,
                own_mixed_port,
                guard.state.profiles.clone(),
                effective_service_store,
            )
        };

        // Invariant I24: If our own outgoing kernel holds `settings.mixed_port`, retain it
        // (freed before spawning the new kernel) instead of ping-ponging 7890 <-> 7891.
        let active_mixed_port = settings.mixed_port;
        if own_mixed_port != Some(active_mixed_port) {
            self.check_or_recover_port(active_mixed_port, settings.allow_lan).await?;
        }
        let api_port = separate_api_port(active_mixed_port)?;
        let api_addr = format!("127.0.0.1:{api_port}");
        let secret = generate_session_secret();

        let v114 = kernels::supports_1_14(&kernel_rec.version);
        let runtime_inj = RuntimeInjection {
            mixed_port: active_mixed_port,
            allow_lan: settings.allow_lan,
            clash_api_addr: api_addr.clone(),
            clash_api_secret: secret.clone(),
            cache_file_path: Some(paths.cache_db.to_string_lossy().to_string()),
            enable_tun: false,
            lan_dns: v114.then(|| lan_dns::resolver(false)),
            tun_stack: settings.tun_stack.clone(),
            routing_mode: current_mode,
        };

        let pid_owned = profile_id.to_string();
        let mut settings_clone = settings.clone();
        if let Some(change) = chain {
            change.stage(&mut settings_clone);
        }
        if let Some(change) = app_rule {
            change.stage(&mut settings_clone)?;
        }
        let overrides_for_svc = overrides.clone();
        let settings_for_svc = settings_clone.clone();
        let compiled = tokio::task::spawn_blocking(move || {
            singbox_compiler::compile_profile(
                &pid_owned,
                &raw,
                source_kind,
                &overrides,
                &settings_clone,
                Some(&runtime_inj),
                None,
            )
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;

        let compiled = managed_rules::resolve(&paths, profile_id, compiled, proposed)?;
        if app_rule.is_some() && pinning::required(&compiled.compiled_json) {
            return Err(chain::stale());
        }
        let pins = match verified {
            Some(pins) => pins,
            None => pinning::Verified::prepare(&compiled.compiled_json).await?,
        };
        let resolved = pins.apply(compiled)?;
        let mut isolated = resolved.isolated.clone();

        // Keep base archive strictly free of borrowed service outbounds/credentials (SR6, T15).
        let (runtime_compiled, mut applied_service_plan) =
            if effective_service_store.bindings.is_empty() {
                (None, None)
            } else {
                let paths_svc = paths.clone();
                let base_out = resolved.output.clone();
                let store_svc = effective_service_store.clone();
                let salt = secret.clone();
                let svc_compiled = tokio::task::spawn_blocking(move || {
                    service_routing::compile_with_service_routes(
                        &paths_svc,
                        &profiles_snapshot,
                        &overrides_for_svc,
                        &settings_for_svc,
                        &base_out,
                        &store_svc,
                        &salt,
                    )
                })
                .await
                .map_err(|e| RouteError::new(FailureStage::CompileOverride, e.to_string()))??;

                // Independently verify any pending TLS pins on borrowed outbounds.
                let svc_pins =
                    pinning::Verified::prepare(&svc_compiled.output.compiled_json).await?;
                let svc_resolved = svc_pins.apply(svc_compiled.output)?;
                isolated.extend(svc_resolved.isolated);
                let plan_meta = service_routing::AppliedServicePlan {
                    owner: service_routing::AppliedPlanOwner::UserKernel,
                    store_revision: effective_service_store.revision,
                    profile_id: profile_id.to_string(),
                    service_outbound_tags: svc_compiled.service_outbound_tags,
                    runtime_sha256: svc_resolved.output.sha256.clone(),
                };
                (Some(svc_resolved.output), Some(plan_meta))
            };

        let compiled = runtime_compiled.as_ref().unwrap_or(&resolved.output);
        let bin_path = PathBuf::from(&kernel_rec.path);
        let policy = self.data.read().await.exit.policy.clone();
        let mut plan = exit_protection::Plan::prepare(&compiled.compiled_json, policy, false);
        let egress = self.user_egress(&compiled.compiled_json).await;
        let candidate = retention::stage(
            &paths.run_dir,
            compiled,
            retention::Sink::UserKernel,
            Some(&mut plan),
            egress.as_ref(),
            v114,
        )?;
        if let Some(meta) = &mut applied_service_plan {
            meta.runtime_sha256 = service_routing::runtime_digest(candidate.path())?;
        }
        preflight_check_config(&bin_path, candidate.path()).await?;
        if !effective_service_store.bindings.is_empty() || service_store_override.is_some() {
            let data = self.data.read().await;
            if let Some(reason) = service_routing::protection_conflict_for_service_route(&data) {
                return Err(RouteError::new(FailureStage::KernelPreflight,reason).with_code("protection_conflict"));
            }
        }
        if let Some(change) = chain {
            change.commit(self, candidate.path()).await?;
        }
        if let Some(change) = app_rule {
            change.commit(self, candidate.path()).await?;
        }
        let runtime_path = paths.profile_runtime_path(profile_id);
        // Commit exactly the bytes checked, before taking down the previous instance.
        vault::commit_file(candidate, &runtime_path)?;
        self.capture_final_traffic_fast().await;

        let (previous, previous_warnings) = {
            let mut guard = self.data.write().await;
            let previous_warnings = std::mem::take(&mut guard.snapshot.isolated_nodes);
            let old = guard.detach_kernel();
            guard.snapshot.kernel = KernelState::Starting {
                profile_id: profile_id.into(),
            };
            self.publish_locked(&mut guard);
            (old, previous_warnings)
        };
        let mut rollback = None;
        if let Some(mut old) = previous {
            if let Err(err) = old.shutdown().await {
                let _ = self.restore_proxy_locked().await;
                self.data.read().await.paths.purge_kernel_configs();
                return Err(err);
            }
            if old.config_path != runtime_path {
                let _ = std::fs::remove_file(&old.config_path);
            }
            rollback = Some((
                old.profile_id.clone(),
                old.binary_path.clone(),
                old.mixed_port,
            ));
        }

        let launched = ManagedKernelProcess::spawn_and_probe(
            profile_id.to_string(),
            bin_path,
            runtime_path.clone(),
            paths.run_dir.clone(),
            api_addr,
            secret,
            active_mixed_port,
        )
        .await;
        let launched = match (launched, &applied_service_plan) {
            (Ok(handle), Some(meta)) => meta.verify(handle, current_mode).await,
            (result, _) => result,
        };
        match launched {
            Ok(handle) => {
                let saved = self
                    .save_last_good(&paths, profile_id, resolved.into_archive())
                    .await;
                let snap = self
                    .adopt_kernel(
                        handle,
                        plan,
                        applied_service_plan,
                        saved.clone().err(),
                        isolated,
                    )
                    .await?;
                saved.map(|_| snap)
            }
            Err(mut err) => {
                let _ = std::fs::remove_file(runtime_path);
                if let Some(previous) = rollback {
                    {
                        let mut guard = self.data.write().await;
                        guard.snapshot.kernel = KernelState::RollingBack {
                            from_profile_id: profile_id.to_string(),
                            reason: err.to_string(),
                        };
                        self.publish_locked(&mut guard);
                    }
                    return Err(self
                        .restore_previous_kernel(
                            &paths,
                            previous,
                            current_mode,
                            previous_warnings,
                            err,
                        )
                        .await);
                }
                if let Err(restore_error) = self.restore_proxy_locked().await {
                    err = append_failure(err, restore_error);
                }
                Err(err)
            }
        }
    }

    pub(super) async fn restore_previous_kernel(
        &self,
        paths: &VaultPaths,
        (prev_id, bin, port): (String, PathBuf, u16),
        mode: RoutingMode,
        warnings: Vec<String>,
        mut err: RouteError,
    ) -> RouteError {
        match self
            .rollback_process(paths, &prev_id, bin, port, mode)
            .await
        {
            Ok((handle, plan, applied_service_plan)) => {
                err.rolled_back = true;
                if let Err(proxy_error) = self
                    .adopt_kernel(
                        handle,
                        plan,
                        applied_service_plan,
                        Some(err.clone()),
                        warnings,
                    )
                    .await
                {
                    err = append_failure(err, proxy_error);
                }
            }
            Err(rollback_error) => {
                err = append_failure(err, rollback_error);
                if let Err(restore_error) = self.restore_proxy_locked().await {
                    err = append_failure(err, restore_error);
                }
            }
        }
        err
    }

    async fn save_last_good(
        &self,
        paths: &VaultPaths,
        id: &str,
        mut doc: Value,
    ) -> RouteResult<()> {
        if let Some(api) = doc
            .pointer_mut("/experimental/clash_api")
            .and_then(Value::as_object_mut)
        {
            api.remove("secret");
        }
        let bytes = serde_json::to_vec_pretty(&doc)
            .map_err(|e| RouteError::new(FailureStage::StorageIo, e.to_string()))?;
        vault::write_bytes_atomic(&paths.profile_lkg_path(id), &bytes)?;
        vault::write_bytes_atomic(&paths.profile_compiled_path(id), &bytes)?;
        let mut guard = self.data.write().await;
        let mut profiles = guard.state.profiles.clone();
        if let Some(index) = profiles.iter().position(|p| p.id == id) {
            let digest = hex::encode(Sha256::digest(&bytes));
            profiles[index].pending_activation = false;
            if profiles[index].refresh_notice.as_deref() == Some("tun_rebuild") {
                profiles[index].refresh_notice = None
            }
            profiles[index].last_known_good_hash = Some(digest.clone());
            profiles[index].last_compiled_hash = Some(digest);
            // The first entry is selected when reopening the vault.
            profiles[..=index].rotate_right(1);
        }
        vault::save_json_atomic(&paths.profiles_index, &profiles)?;
        guard.state.profiles = profiles;
        guard.compile_cache.clear();
        Ok(())
    }

    pub(super) async fn rollback_process(
        &self,
        paths: &VaultPaths,
        id: &str,
        binary: PathBuf,
        port: u16,
        mode: RoutingMode,
    ) -> RouteResult<(
        ManagedKernelProcess,
        exit_protection::Plan,
        Option<service_routing::AppliedServicePlan>,
    )> {
        let fail = |e: String| RouteError::new(FailureStage::Rollback, e);
        let (profile, service_store, service_recovery, profiles_snapshot, overrides_snapshot, settings_snapshot) = {
            let guard = self.data.read().await;
            (
                guard.profile(id)?.clone(),
                guard.service_routing.store.clone(),
                guard.service_routing.recovery_required,
                guard.state.profiles.clone(),
                guard.state.overrides.clone(),
                guard.state.settings.clone(),
            )
        };
        if service_recovery {
            return Err(fail("服务路由处于待恢复状态，禁止自动回滚到旧配置。".into()));
        }
        let expected = profile.last_known_good_hash;
        let bytes = std::fs::read(paths.profile_lkg_path(id)).map_err(|e| fail(e.to_string()))?;
        let actual = hex::encode(Sha256::digest(&bytes));
        if expected.as_ref() != Some(&actual) {
            return Err(fail("Last known good configuration digest mismatch".into()));
        }
        let mut doc: Value = serde_json::from_slice(&bytes).map_err(|e| fail(e.to_string()))?;
        if profile.source_kind != SourceKind::SingBoxJson {
            let blocked = || fail("旧配置无法保证证书校验或缺少代理节点，请重新启用订阅。".into());
            if singbox_compiler::source::proxy_count(&doc) == 0
                || doc["outbounds"].as_array().is_some_and(|obs| {
                    obs.iter().any(|o| {
                        o["type"] == "anytls"
                            && (o["tls"]["enabled"] != true || o["tls"]["insecure"] == true)
                    })
                })
            {
                return Err(blocked());
            }
            if profile.requires_certificate_probe
                || !profile.source_checked
                || profile.migration_notice.is_some()
            {
                let path = paths.profile_raw_path(id);
                doc = tokio::task::spawn_blocking(move || {
                    let raw = std::fs::read_to_string(path).ok()?;
                    let template = imports::translated(&raw, profile.source_kind).ok()??;
                    pinning::restore(&template, doc)
                })
                .await
                .ok()
                .flatten()
                .ok_or_else(blocked)?;
            }
        }
        managed_rules::verify_rollback(paths, id, &doc)?;
        let allow_lan = doc["inbounds"]
            .as_array()
            .and_then(|items| items.iter().find(|item| item["type"] == "mixed"))
            .is_some_and(|item| item["listen"] == "0.0.0.0");
        check_mixed_port(port, allow_lan)?;
        let api_addr = format!("127.0.0.1:{}", separate_api_port(port)?);
        let secret = generate_session_secret();
        let api = doc
            .pointer_mut("/experimental/clash_api")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| fail("Missing rollback controller".into()))?;
        api.insert(
            "external_controller".into(),
            Value::String(api_addr.clone()),
        );
        api.insert("secret".into(), Value::String(secret.clone()));
        api.insert("default_mode".into(), serde_json::json!(mode));
        let mixed = doc
            .get_mut("inbounds")
            .and_then(Value::as_array_mut)
            .and_then(|arr| arr.iter_mut().find(|i| i["type"] == "mixed"))
            .ok_or_else(|| fail("Missing mixed inbound".into()))?;
        mixed["listen_port"] = serde_json::json!(port);

        // Re-verify and re-apply current approved service routing bindings BEFORE launching LKG (T15).
        // Never replay an un-bound LKG when bindings exist, and never resurrect revoked authorization.
        let mut applied_service_plan = if !service_store.bindings.is_empty() {
            if allow_lan {
                return Err(fail("旧配置开启了局域网共享，与当前服务路由冲突，已拒绝回滚。".into()));
            }
            let base_pretty = serde_json::to_string_pretty(&doc).map_err(|e| fail(e.to_string()))?;
            let base_sha = hex::encode(Sha256::digest(base_pretty.as_bytes()));
            let base_out = CompilationOutput {
                generated_global: None,
                isolated_chain_tags: Default::default(),
                compiled_json: doc,
                compiled_pretty: base_pretty,
                sha256: base_sha,
                provenance: Vec::new(),
                diff_from_previous: Vec::new(),
                warnings: Vec::new(),
            };
            let paths_rb = paths.clone();
            let store_rb = service_store.clone();
            let salt_rb = secret.clone();
            let svc_compiled = tokio::task::spawn_blocking(move || {
                service_routing::compile_with_service_routes(
                    &paths_rb,
                    &profiles_snapshot,
                    &overrides_snapshot,
                    &settings_snapshot,
                    &base_out,
                    &store_rb,
                    &salt_rb,
                )
            })
            .await
            .map_err(|e| fail(e.to_string()))?
            .map_err(|e| fail(format!("服务路由授权校验未通过，拒绝回滚旧配置：{}", e.message)))?;
            if pinning::required(&svc_compiled.output.compiled_json) {
                return Err(fail(
                    "借用节点需要重新进行证书核验，回滚阶段禁止跳过核验。".into(),
                ));
            }
            doc = svc_compiled.output.compiled_json;
            Some(service_routing::AppliedServicePlan {
                owner: service_routing::AppliedPlanOwner::UserKernel,
                store_revision: service_store.revision,
                profile_id: id.to_string(),
                service_outbound_tags: svc_compiled.service_outbound_tags,
                runtime_sha256: svc_compiled.output.sha256,
            })
        } else {
            None
        };

        let (policy, v114) = {
            let data = self.data.read().await;
            (data.exit.policy.clone(), kernels::supports_1_14_path(&data, &binary))
        };
        if v114 {
            rule_seeds::install(&paths.run_dir, &mut doc)?;
        }
        let mut plan = exit_protection::Plan::prepare(&doc, policy, false);
        if let Some(egress) = self.user_egress(&doc).await {
            egress.apply(&mut doc);
        }
        plan.install(&mut doc)?;
        retention::constrain(&paths.run_dir, &mut doc, retention::Sink::UserKernel)?;
        let path = paths.profile_runtime_path(id);
        vault::save_json_atomic(&path, &doc)?;
        if let Some(meta) = &mut applied_service_plan {
            meta.runtime_sha256 = service_routing::runtime_digest(&path)?;
            if let Err(err) = preflight_check_config(&binary,&path).await {
                let _ = std::fs::remove_file(&path);
                return Err(err);
            }
        }
        let result = ManagedKernelProcess::spawn_and_probe(
            id.into(),
            binary,
            path.clone(),
            paths.run_dir.clone(),
            api_addr,
            secret,
            port,
        )
        .await;
        let result = match (result, &applied_service_plan) {
            (Ok(handle), Some(meta)) => meta.verify(handle, mode).await,
            (other, _) => other,
        };
        if result.is_err() {
            let _ = std::fs::remove_file(path);
        }
        result.map(|handle| (handle, plan, applied_service_plan))
    }

    async fn adopt_kernel(
        &self,
        handle: ManagedKernelProcess,
        mut plan: exit_protection::Plan,
        applied_service_plan: Option<service_routing::AppliedServicePlan>,
        error: Option<RouteError>,
        isolated: Vec<String>,
    ) -> RouteResult<RuntimeSnapshot> {
        #[cfg(target_os = "macos")]
        kernel_handoff::remember(&handle);
        let port = handle.mixed_port;
        // The TUN and child caches can contain different modes.
        let requested = {
            let data = self.data.read().await;
            data.mode_initialized.then_some(data.snapshot.routing_mode)
        };
        let live_mode = match requested {
            Some(mode) => exit_protection::Plan::ensure_mode(&handle.api_client, mode).await,
            None => exit_protection::Plan::live_mode(&handle.api_client).await,
        };
        let reconcile = self.update_owned_proxy_locked(Some(port)).await;
        let mut guard = self.data.write().await;
        if let Some(mode) = live_mode {
            guard.mode_initialized = true;
            guard.snapshot.routing_mode = mode;
        } else {
            guard.exit.uncertain = true;
        }
        guard.telemetry_tasks = singbox_manager::telemetry::spawn_observed_telemetry(
            &handle.api_client, self.telemetry_tx.clone(), plan.observer(self.exit_denials.clone()),
        );
        guard.state.active_profile_id = Some(handle.profile_id.clone());
        guard.snapshot.active_profile_id = Some(handle.profile_id.clone());
        guard.snapshot.kernel = KernelState::Running {
            profile_id: handle.profile_id.clone(),
            kernel_version: handle.kernel_version.clone(),
            pid: handle.pid().unwrap_or(0),
            mixed_port: port,
            api_addr: handle.api_addr.clone(),
            started_at: Utc::now(),
        };
        guard.snapshot.isolated_nodes = isolated;
        guard.snapshot.last_error = reconcile.as_ref().err().cloned().or(error);
        guard.exit.user = Some(plan);
        guard.service_routing.applied_plan = applied_service_plan;
        guard.active_kernel = Some(handle);
        guard.watchdog_task = Some(self.spawn_kernel_watchdog());
        let snap = self.publish_locked(&mut guard);
        drop(guard);
        self.eval_trigger.notify_one();
        reconcile.map(|_| snap)
    }

    pub async fn restart_kernel(&self) -> RouteResult<RuntimeSnapshot> {
        let _op = self.op_lock.lock().await;
        let id = self
            .data
            .read()
            .await
            .state
            .active_profile_id
            .clone()
            .ok_or_else(|| {
                RouteError::new(
                    FailureStage::ParseSource,
                    "No active profile selected to restart kernel",
                )
            })?;
        self.start_profile_locked(&id).await
    }

    pub async fn stop_kernel(&self) -> RouteResult<RuntimeSnapshot> {
        self.cancel_launch.send_replace(());
        let _op = self.op_lock.lock().await;
        self.data.write().await.pending_resume = None;
        let restore = self.restore_proxy_locked().await.map(|_| ());
        self.finish_kernel_stop_locked(restore).await
    }

    pub(super) async fn finish_kernel_stop_locked(
        &self,
        restore: RouteResult<()>,
    ) -> RouteResult<RuntimeSnapshot> {
        self.capture_final_traffic_fast().await;
        let handle = self.data.write().await.detach_kernel();
        let shutdown_err = if let Some(mut handle) = handle {
            handle.shutdown().await.err()
        } else {
            None
        };
        let mut guard = self.data.write().await;
        guard.paths.purge_kernel_configs();
        guard.snapshot.kernel = KernelState::Stopped;
        let combined = match (shutdown_err, restore) {
            (Some(err), _) => Err(err),
            (None, res) => res,
        };
        guard.snapshot.last_error = combined.as_ref().err().cloned();
        let snap = self.publish_locked(&mut guard);
        combined.map(|_| snap)
    }

    pub(super) async fn restore_proxy_locked(&self) -> RouteResult<RecoveryReport> {
        let ledger = self.data.read().await.paths.recovery_ledger.clone();
        let backend = self.proxy_backend.clone();
        let result = tokio::task::spawn_blocking(move || {
            SystemProxyController::new(backend).restore_from_ledger(&ledger)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyRestore, e.to_string()))
        .and_then(|r| r);
        let mut guard = self.data.write().await;
        guard.snapshot.system_proxy = match &result {
            Ok(report) if report.conflicts.is_empty() => SystemProxyState::Disabled,
            Ok(report) => SystemProxyState::Conflict {
                conflicts: report.conflicts.clone(),
            },
            Err(err) => SystemProxyState::Error {
                message: err.to_string(),
            },
        };
        result
    }

    // Caller holds op_lock across the ownership check, system I/O, and publication.
    pub(super) async fn update_owned_proxy_locked(&self, new_port: Option<u16>) -> RouteResult<()> {
        let (ledger, services, port, bypass) = {
            let guard = self.data.read().await;
            let SystemProxyState::Active {
                services,
                mixed_port,
                ..
            } = &guard.snapshot.system_proxy
            else {
                return Ok(());
            };
            (
                guard.paths.recovery_ledger.clone(),
                services.clone(),
                new_port.unwrap_or(*mixed_port),
                guard.state.settings.system_proxy_bypass.clone(),
            )
        };
        let backend = self.proxy_backend.clone();
        let result = tokio::task::spawn_blocking(move || {
            SystemProxyController::new(backend)
                .update_owned_proxy(&ledger, &services, port, &bypass)
        })
        .await
        .map_err(|e| RouteError::new(FailureStage::SystemProxyWrite, e.to_string()))
        .and_then(|r| r);
        match result {
            Ok(services) => {
                self.data.write().await.snapshot.system_proxy = SystemProxyState::Active {
                    services,
                    mixed_port: port,
                    verified_at: Utc::now(),
                };
                Ok(())
            }
            Err(err) => {
                // A stale proxy may now point to a dead port. Restore only what we own.
                if let Err(restore_error) = self.restore_proxy_locked().await {
                    return Err(append_failure(err, restore_error));
                }
                Err(err)
            }
        }
    }
}

fn append_failure(mut first: RouteError, next: RouteError) -> RouteError {
    let detail = first.detail.take().unwrap_or_default();
    first.with_detail(format!("{detail}\n{next}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires NODAL_ROUTE_TEST_SING_BOX and loopback sockets"]
    async fn cancelled_tun_handoff_restores_the_same_port() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let binary = std::env::var("NODAL_ROUTE_TEST_SING_BOX").unwrap();
        app.register_kernel("test".into(), binary, KernelSource::CustomBinary)
            .await
            .unwrap();
        let mut settings = app.get_settings().await;
        settings.mixed_port = singbox_manager::allocate_loopback_port().unwrap();
        app.update_settings(settings.clone()).await.unwrap();
        let raw = serde_json::json!({"outbounds":[{"type":"direct","tag":"direct"}]});
        let profile = app
            .import_profile_text("test".into(), raw.to_string(), None)
            .await
            .unwrap();
        app.start_or_reload_profile(&profile.id).await.unwrap();
        let port = app.effective_mixed_port().await;
        assert_eq!(port, settings.mixed_port);

        // An external listener must block both paths before the old kernel
        // is detached and before TUN asks for administrator authorization.
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        settings.mixed_port = busy.local_addr().unwrap().port();
        app.update_settings(settings.clone()).await.unwrap();
        let err = app
            .enable_tun_with(None, |_, _, _| panic!("unexpected launch"))
            .await
            .unwrap_err();
        assert!(err.message.contains(&settings.mixed_port.to_string()));
        assert!(app.get_snapshot().await.kernel_ready);
        assert_eq!(app.effective_mixed_port().await, port);
        let reload = app.start_or_reload_profile(&profile.id).await.unwrap_err();
        assert_eq!(reload.message, err.message);
        assert_eq!(app.effective_mixed_port().await, port);
        drop(busy);

        settings.mixed_port = port;
        app.update_settings(settings).await.unwrap();
        let err = app
            .enable_tun_with(None, move |_, path, _| {
                let compiled: Value = vault::load_json_or_default(path)?;
                assert_eq!(compiled["inbounds"][0]["listen_port"], port);
                let _free = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
                Err(RouteError::new(
                    FailureStage::TunStart,
                    "simulated cancellation",
                ))
            })
            .await
            .unwrap_err();
        assert_eq!(err.message, "simulated cancellation");
        assert!(app.get_snapshot().await.kernel_ready);
        assert_eq!(app.effective_mixed_port().await, port);
        assert!(
            !paths
                .run_dir
                .join(format!("{}.tun.json", profile.id))
                .exists()
        );
        assert!(err.rolled_back);
        let mut connection = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        connection.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            connection.read_exact(&mut greeting),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(greeting, [5, 0]);
        app.stop_kernel().await.unwrap();
    }

    #[tokio::test]
    async fn rollback_refuses_changed_bytes_before_execution() {
        let dir = tempfile::tempdir().unwrap();
        let paths = VaultPaths::from_root(dir.path().to_owned()).unwrap();
        let app = Orchestrator::open_with_paths(paths.clone()).unwrap();
        let doc = serde_json::json!({"outbounds":[{"type":"direct","tag":"direct"}]});
        let p = app
            .import_profile_text("test".into(), doc.to_string(), None)
            .await
            .unwrap();
        app.save_last_good(&paths, &p.id, doc).await.unwrap();
        std::fs::write(paths.profile_lkg_path(&p.id), "{}").unwrap();
        let Err(error) = app
            .rollback_process(
                &paths,
                &p.id,
                dir.path().join("absent"),
                7890,
                RoutingMode::Rule,
            )
            .await
        else {
            panic!()
        };
        assert!(error.message.contains("digest mismatch"));
        assert!(!paths.profile_runtime_path(&p.id).exists());
    }
}
