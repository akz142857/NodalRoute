pub mod doctor;
pub mod ledger;
pub mod sysproxy;
pub mod watcher;

use std::path::Path;

use core_model::{
    FailureStage, NetworkServiceProxy, RecoveryLedger, RecoveryReport, RouteError, RouteResult,
    ServiceRecoveryRecord,
};

use crate::sysproxy::{SystemProxyBackend, build_managed_proxy_target};

#[derive(Clone, Copy)]
enum ProxyWrite<'a> {
    Manual,
    UpdateOwned,
    Resume(Option<&'a str>),
}

/// Coordinates write-ahead RecoveryLedger persistence, idempotent updates,
/// 4-protocol post-write verification, and conflict-safe restoration.
pub struct SystemProxyController<B: SystemProxyBackend> {
    backend: B,
}

impl<B: SystemProxyBackend> SystemProxyController<B> {
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Enables or updates system proxy on selected services.
    /// Invariant I3: If a RecoveryLedger already tracks a service and `current == written`,
    /// preserves the true pre-NodalRoute `original` value rather than overwriting it with NodalRoute's port.
    pub fn enable_system_proxy(
        &self,
        ledger_path: &Path,
        target_service_names: &[String],
        mixed_port: u16,
    ) -> RouteResult<Vec<String>> {
        self.enable_system_proxy_with_bypass(ledger_path, target_service_names, mixed_port, &[])
    }

    pub fn enable_system_proxy_with_bypass(
        &self,
        ledger_path: &Path,
        target_service_names: &[String],
        mixed_port: u16,
        custom_bypass: &[String],
    ) -> RouteResult<Vec<String>> {
        self.apply_proxy(
            ledger_path,
            target_service_names,
            mixed_port,
            custom_bypass,
            ProxyWrite::Manual,
        )
    }

    /// Automatic port/bypass changes must not silently take over another client's proxy.
    pub fn update_owned_proxy(
        &self,
        ledger_path: &Path,
        services: &[String],
        mixed_port: u16,
        bypass: &[String],
    ) -> RouteResult<Vec<String>> {
        self.apply_proxy(
            ledger_path,
            services,
            mixed_port,
            bypass,
            ProxyWrite::UpdateOwned,
        )
    }

    /// Resume only the original services by ID. Never fall back to the current
    /// default service or replace a proxy that appeared while the app was closed.
    pub fn resume_system_proxy(
        &self,
        ledger_path: &Path,
        service_ids: &[String],
        mixed_port: u16,
        bypass: &[String],
    ) -> RouteResult<Vec<String>> {
        self.apply_proxy(
            ledger_path,
            service_ids,
            mixed_port,
            bypass,
            ProxyWrite::Resume(None),
        )
    }

    pub fn resume_update_proxy(
        &self,
        ledger_path: &Path,
        service_ids: &[String],
        mixed_port: u16,
        bypass: &[String],
        expected: &str,
    ) -> RouteResult<Vec<String>> {
        self.apply_proxy(
            ledger_path,
            service_ids,
            mixed_port,
            bypass,
            ProxyWrite::Resume(Some(expected)),
        )
    }

    fn apply_proxy(
        &self,
        ledger_path: &Path,
        targets: &[String],
        mixed_port: u16,
        custom_bypass: &[String],
        mode: ProxyWrite<'_>,
    ) -> RouteResult<Vec<String>> {
        let require_ownership = matches!(mode, ProxyWrite::UpdateOwned);
        let resume = matches!(mode, ProxyWrite::Resume(_));
        let existing_ledger = ledger::load_ledger(ledger_path)?;
        let all_services = self.backend.list_services()?;
        let primary_iface = crate::sysproxy::read_primary_interface_via_sc();
        let selected: Vec<NetworkServiceProxy> = all_services
            .iter()
            .filter(|s| {
                if resume {
                    targets.contains(&s.service_id)
                } else if !targets.is_empty() {
                    targets.contains(&s.service_name)
                } else if let Some(ref p_iface) = primary_iface {
                    s.is_active && s.interface_name.as_deref() == Some(p_iface.as_str())
                } else {
                    s.is_active && is_primary_desktop_service(&s.service_name)
                }
            })
            .cloned()
            .collect();

        // Fallback to any active primary desktop service if primary_iface didn't match (e.g. mock tests)
        let selected = if !resume && selected.is_empty() && targets.is_empty() {
            all_services
                .iter()
                .filter(|s| s.is_active && is_primary_desktop_service(&s.service_name))
                .cloned()
                .collect()
        } else {
            selected
        };

        if resume
            && (existing_ledger.is_some()
                || targets.is_empty()
                || selected.len() != targets.len()
                || match mode {
                    ProxyWrite::Resume(Some(expected)) => {
                        ledger::proxy_fingerprint(selected.iter()) != expected
                    }
                    _ => selected.iter().any(has_any_proxy_enabled),
                }
                || selected.iter().any(|s| {
                    s.service_id.is_empty()
                        || !s.is_active
                        || all_services
                            .iter()
                            .filter(|other| other.service_name == s.service_name)
                            .count()
                            != 1
                }))
        {
            return Err(RouteError::new(
                FailureStage::SystemProxyWrite,
                "网络服务已变化或已有代理，未自动接管系统代理。",
            ));
        }
        if selected.is_empty() {
            return Err(RouteError::new(
                FailureStage::SystemProxyRead,
                "No matching active network services found",
            ));
        }

        // Reject ambiguous duplicate macOS network service display names so networksetup
        // never mutates one service while readback checks another.
        {
            let mut seen_names = std::collections::HashSet::with_capacity(selected.len());
            for s in &selected {
                if !seen_names.insert(s.service_name.as_str()) {
                    return Err(RouteError::new(
                        FailureStage::SystemProxyRead,
                        format!(
                            "Duplicate macOS network service name '{}' detected; please rename one in System Settings",
                            s.service_name
                        ),
                    ));
                }
            }
        }

        if require_ownership
            && (targets.is_empty()
                || targets
                    .iter()
                    .any(|name| !selected.iter().any(|service| &service.service_name == name))
                || selected.iter().any(|service| {
                    !existing_ledger.as_ref().is_some_and(|ledger| {
                        ledger.services.iter().any(|record| {
                            record.service_id == service.service_id
                                && ledger::proxy_settings_match(&record.written, service)
                        })
                    })
                }))
        {
            return Err(RouteError::new(
                FailureStage::SystemProxyWrite,
                "网络服务或代理已被外部修改，已取消自动更新",
            ));
        }
        let mut records = Vec::with_capacity(selected.len());
        let mut pairs: Vec<(NetworkServiceProxy, NetworkServiceProxy)> =
            Vec::with_capacity(selected.len());

        for current in &selected {
            let true_original = if let Some(ref prev_ledger) = existing_ledger {
                if let Some(prev_rec) = prev_ledger
                    .services
                    .iter()
                    .find(|r| r.service_id == current.service_id)
                {
                    let conflicts = ledger::detect_service_conflicts(prev_rec, current);
                    if conflicts.is_empty() {
                        // NodalRoute still owns this service (e.g. port update): preserve original (Invariant I3)
                        prev_rec.original.clone()
                    } else if !has_any_proxy_enabled(current) {
                        // External tool already cleared system proxy; stale ledger can be superseded cleanly
                        current.clone()
                    } else if is_loopback_proxy(current) && !is_loopback_proxy(&prev_rec.original) {
                        // Another local proxy (e.g. Clash Party) briefly took over; keep true non-loopback original
                        prev_rec.original.clone()
                    } else {
                        // User explicitly requested takeover over a new external/corporate proxy; record it as original
                        current.clone()
                    }
                } else {
                    current.clone()
                }
            } else {
                current.clone()
            };

            let mut target = build_managed_proxy_target(&true_original, mixed_port, custom_bypass);
            target.service_name.clone_from(&current.service_name);
            records.push(ServiceRecoveryRecord {
                service_id: current.service_id.clone(),
                service_name: current.service_name.clone(),
                original: true_original,
                written: target.clone(),
            });
            pairs.push((current.clone(), target));
        }

        // Even a same-port handoff must verify ownership above. Skip the
        // write only once all live proxy settings match the intended target.
        if require_ownership
            && pairs
                .iter()
                .all(|(current, target)| ledger::proxy_settings_match(current, target))
        {
            self.verify(
                pairs.iter().map(|(_, target)| target),
                FailureStage::SystemProxyWrite,
            )?;
            return Ok(pairs
                .into_iter()
                .map(|(_, target)| target.service_name)
                .collect());
        }

        // A change to the selected services must keep ownership records for the other services.
        if let Some(previous) = &existing_ledger {
            records.extend(
                previous
                    .services
                    .iter()
                    .filter(|record| {
                        !selected
                            .iter()
                            .any(|service| service.service_id == record.service_id)
                    })
                    .cloned(),
            );
        }
        let ledger = ledger::new_ledger(records);
        ledger::write_ledger_atomic(ledger_path, &ledger)?;

        let mut attempted = 0;
        let result = (|| {
            for (current, target) in &pairs {
                if resume || require_ownership {
                    self.check_before_write(current, FailureStage::SystemProxyWrite)?;
                }
                attempted += 1;
                self.write_checked(current, target)?;
            }

            self.verify(
                pairs.iter().map(|(_, target)| target),
                FailureStage::SystemProxyWrite,
            )
        })();

        if let Err(err) = result {
            return Err(self.undo_error(
                err,
                ledger_path,
                &pairs[..attempted],
                existing_ledger.as_ref(),
            ));
        }

        Ok(pairs
            .into_iter()
            .map(|(_, target)| target.service_name)
            .collect())
    }

    fn check_before_write(
        &self,
        before: &NetworkServiceProxy,
        stage: FailureStage,
    ) -> RouteResult<()> {
        let unchanged = |services: &[NetworkServiceProxy]| {
            let mut matches = services.iter().filter(|s| {
                s.service_id == before.service_id || s.service_name == before.service_name
            });
            matches.next().is_some_and(|s| {
                s.service_id == before.service_id
                    && s.service_name == before.service_name
                    && s.is_active == before.is_active
                    && ledger::proxy_settings_match(s, before)
            }) && matches.next().is_none()
        };
        if !unchanged(&self.backend.list_services()?)
            || self
                .backend
                .committed_services()?
                .is_some_and(|v| !unchanged(&v))
        {
            return Err(RouteError::new(stage, "网络服务或代理已变化，已取消操作。"));
        }
        Ok(())
    }

    fn write_checked(
        &self,
        before: &NetworkServiceProxy,
        target: &NetworkServiceProxy,
    ) -> RouteResult<()> {
        self.backend
            .apply_service_proxy(Some(before), target)
            .inspect_err(|_| {
                // An early command may already have succeeded even if a later
                // one failed. Let configd publish it before deciding what to undo.
                let _ = self.verify(std::iter::once(target), FailureStage::SystemProxyWrite);
            })
    }

    // networksetup can return before configd publishes the last protocol change.
    // Only retry reads, on the blocking worker, for at most 875 ms of backoff.
    fn verify<'a>(
        &self,
        expected: impl Iterator<Item = &'a NetworkServiceProxy> + Clone,
        stage: FailureStage,
    ) -> RouteResult<()> {
        let mut delays = [25, 50, 100, 200, 500].into_iter();
        loop {
            let views = self.backend.list_services().and_then(|services| {
                self.backend
                    .committed_services()
                    .map(|saved| (services, saved))
            });
            let error = match views {
                Ok((services, saved)) => {
                    let Some(missing) = expected.clone().find(|target| {
                        let matches = |live: &NetworkServiceProxy| {
                            live.service_id == target.service_id
                                && ledger::proxy_settings_match(target, live)
                        };
                        !services.iter().any(matches)
                            || saved.as_ref().is_some_and(|v| !v.iter().any(matches))
                    }) else {
                        return Ok(());
                    };
                    let message = match stage {
                        FailureStage::SystemProxyWrite => "系统代理写入后未通过验证。",
                        FailureStage::Rollback => "未能确认系统代理已回滚，请在网络医生中检查。",
                        _ => "未能确认系统代理已还原。",
                    };
                    RouteError::new(stage, message).with_detail(missing.service_name.clone())
                }
                Err(error) => error,
            };
            let Some(ms) = delays.next() else {
                return Err(error);
            };
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
    }

    fn undo_error(
        &self,
        err: RouteError,
        path: &Path,
        pairs: &[(NetworkServiceProxy, NetworkServiceProxy)],
        previous: Option<&RecoveryLedger>,
    ) -> RouteError {
        match self.rollback_attempt(path, pairs, previous) {
            Ok(()) => err.with_rolled_back(true),
            Err(rollback) => {
                let detail = [
                    err.detail.as_deref(),
                    Some(&rollback.message),
                    rollback.detail.as_deref(),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("\n");
                err.with_detail(detail)
            }
        }
    }

    /// Roll back to the pre-attempt settings. Keep the write-ahead ledger until rollback verifies.
    fn rollback_attempt(
        &self,
        ledger_path: &Path,
        attempted: &[(NetworkServiceProxy, NetworkServiceProxy)],
        previous: Option<&RecoveryLedger>,
    ) -> RouteResult<()> {
        let mut failure = None;
        for (before, written) in attempted.iter().rev() {
            let current = if let Some(saved) = self.backend.committed_services()? {
                saved
            } else {
                // With no independent view, an unchanged read after a write
                // may still be stale. Never discard the ledger on that alone.
                let mut live = self.backend.list_services()?;
                let unchanged = |live: &[NetworkServiceProxy]| {
                    live.iter().any(|s| {
                        s.service_id == before.service_id && ledger::proxy_settings_match(before, s)
                    })
                };
                if !ledger::proxy_settings_match(before, written) {
                    for ms in [25, 50, 100, 200, 500] {
                        if !unchanged(&live) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(ms));
                        live = self.backend.list_services()?;
                    }
                    if unchanged(&live) {
                        failure = Some(RouteError::new(
                            FailureStage::Rollback,
                            "未能确认系统代理已回滚，请在网络医生中检查。",
                        ));
                        continue;
                    }
                }
                live
            };
            let Some(live) = current.iter().find(|s| s.service_id == before.service_id) else {
                continue; // verification below retains the ledger
            };
            if ledger::proxy_settings_match(before, live) {
                continue;
            }
            if live.service_name != before.service_name
                || current
                    .iter()
                    .filter(|s| s.service_name == live.service_name)
                    .count()
                    != 1
                || !ledger::can_undo(before, written, live)
            {
                failure = Some(RouteError::new(
                    FailureStage::Rollback,
                    "网络服务或代理已被其他应用更改，已保留当前设置。",
                ));
                continue;
            }
            if let Err(err) = self.backend.apply_service_proxy(Some(live), before) {
                failure = Some(err);
            }
        }
        self.verify(
            attempted.iter().map(|(before, _)| before),
            FailureStage::Rollback,
        )
        .map_err(|err| failure.clone().unwrap_or(err))?;
        if let Some(error) = failure {
            return Err(error);
        }
        match previous {
            Some(ledger) if ledger::load_ledger(ledger_path)?.as_ref() == Some(ledger) => Ok(()),
            Some(ledger) => ledger::write_ledger_atomic(ledger_path, ledger),
            None => ledger::remove_ledger(ledger_path),
        }
    }

    /// An update needs all services or none. Keep the listener running while
    /// restoring originals and undo partial writes before returning an error.
    pub fn suspend_for_update(
        &self,
        path: &Path,
        expected: &RecoveryLedger,
    ) -> RouteResult<Vec<core_model::ProxyConflict>> {
        let preflight = |error: RouteError| error.with_code("proxy_preflight");
        let current = self.backend.list_services().map_err(preflight)?;
        let plan = ledger::compute_recovery_plan(expected, &current);
        if !plan.conflicts.is_empty() {
            return Ok(plan.conflicts);
        }
        if ledger::load_ledger(path).map_err(preflight)?.as_ref() != Some(expected)
            || !doctor::owned(expected, &current)
            || expected.services.iter().any(|r| {
                r.service_id != r.original.service_id
                    || r.service_id != r.written.service_id
                    || current
                        .iter()
                        .filter(|s| s.service_name == r.service_name)
                        .count()
                        != 1
            })
        {
            return Err(RouteError::new(
                FailureStage::SystemProxyRestore,
                "网络服务或代理已变化，已取消安装。",
            )
            .with_code("proxy_preflight"));
        }
        let mut attempted = Vec::new();
        let result = (|| {
            for target in plan.to_restore {
                let before = current
                    .iter()
                    .find(|s| s.service_id == target.service_id)
                    .expect("owned service");
                self.check_before_write(before, FailureStage::SystemProxyRestore)?;
                attempted.push((before.clone(), target.clone()));
                self.write_checked(before, &target)?;
            }
            self.verify(
                attempted.iter().map(|(_, target)| target),
                FailureStage::SystemProxyRestore,
            )?;
            ledger::remove_ledger(path)
        })();
        if let Err(error) = result {
            if attempted.is_empty() {
                return Err(preflight(error));
            }
            let error = self.undo_error(error, path, &attempted, Some(expected));
            let live = self.backend.list_services()?;
            let conflicts = ledger::compute_recovery_plan(expected, &live).conflicts;
            if !conflicts.is_empty() {
                return Ok(conflicts);
            }
            let restored = error.rolled_back
                && doctor::owned(expected, &live)
                && ledger::load_ledger(path)?.as_ref() == Some(expected);
            return Err(error.with_rolled_back(restored));
        }
        Ok(Vec::new())
    }

    /// Adopt only an unchanged lease pointing at the authenticated TUN listener.
    /// No system writes. Keep the original ledger for the eventual stop.
    pub fn resume_tun_proxy(&self, path: &Path, port: u16) -> RouteResult<Option<Vec<String>>> {
        let Some(ledger) = ledger::load_ledger(path)? else {
            return Ok(None);
        };
        if port == 0 || !ledger.services.iter().all(|record| {
            let written = &record.written;
            let expected = build_managed_proxy_target(written, port, &written.bypass_domains);
            record.service_id == written.service_id
                && record.service_id == record.original.service_id
                && record.service_name == written.service_name
                && ledger::endpoints_match(written, &expected)
        }) || !doctor::owned(&ledger, &self.backend.list_services()?) {
            return Ok(None);
        }
        Ok(Some(ledger.services.into_iter().map(|s| s.service_name).collect()))
    }

    /// Restore only fields still owned by NodalRoute and surface conflicts.
    pub fn restore_from_ledger(&self, ledger_path: &Path) -> RouteResult<RecoveryReport> {
        self.restore_checked(ledger_path, None)
    }

    /// Interactive recovery is all-or-nothing at admission, even if one service
    /// could still be restored separately by normal crash recovery.
    pub fn restore_if_unchanged(
        &self,
        path: &Path,
        expected: &RecoveryLedger,
        live: &[NetworkServiceProxy],
    ) -> RouteResult<RecoveryReport> {
        self.restore_checked(path, Some((expected, live)))
    }

    fn restore_checked(
        &self,
        ledger_path: &Path,
        expected: Option<(&RecoveryLedger, &[NetworkServiceProxy])>,
    ) -> RouteResult<RecoveryReport> {
        let changed = || {
            RouteError::new(
                FailureStage::SystemProxyRestore,
                "Recovery conditions changed. Run diagnostics again.",
            )
        };
        let Some(ledger) = ledger::load_ledger(ledger_path)? else {
            if expected.is_some() {
                return Err(changed());
            }
            return Ok(RecoveryReport {
                restored_services: Vec::new(),
                conflicts: Vec::new(),
                remaining_ledger: None,
            });
        };

        let current = self.backend.list_services()?;
        if let Some((prior, live)) = expected
            && (prior != &ledger || live != current || !doctor::owned(&ledger, &current))
        {
            return Err(changed());
        }
        let plan = ledger::compute_recovery_plan(&ledger, &current);

        let mut restored_services = Vec::new();
        for orig in &plan.to_restore {
            let cur = current
                .iter()
                .find(|s| s.service_id == orig.service_id)
                .ok_or_else(changed)?;
            self.check_before_write(cur, FailureStage::SystemProxyRestore)?;
            self.backend.apply_service_proxy(Some(cur), orig)?;
            restored_services.push(orig.service_name.clone());
        }

        // Even a service that looked restored without a write can still
        // have a pending proxy change in the committed configuration.
        let released = ledger
            .services
            .iter()
            .filter(|r| {
                !plan
                    .remaining_records
                    .iter()
                    .any(|keep| keep.service_id == r.service_id)
            })
            .map(|r| &r.original);
        if released.clone().next().is_some() {
            self.verify(released, FailureStage::SystemProxyRestore)?;
        }

        let remaining_ledger = if plan.remaining_records.is_empty() {
            ledger::remove_ledger(ledger_path)?;
            None
        } else {
            let updated = RecoveryLedger {
                services: plan.remaining_records,
                ..ledger
            };
            ledger::write_ledger_atomic(ledger_path, &updated)?;
            Some(updated)
        };

        Ok(RecoveryReport {
            restored_services,
            conflicts: plan.conflicts,
            remaining_ledger,
        })
    }

    /// Abandons NodalRoute's proxy ledger without touching current macOS proxy settings.
    /// Used when external VPN/proxy conflicts exist and the user prefers keeping the external tool active.
    pub fn abandon_ledger(&self, ledger_path: &Path) -> RouteResult<()> {
        ledger::remove_ledger(ledger_path)
    }

    /// Panic Reset: forcibly turns off HTTP/HTTPS/SOCKS/PAC on primary desktop services and clears ledger.
    pub fn panic_reset(&self, ledger_path: &Path) -> RouteResult<Vec<String>> {
        let services = self.backend.list_services()?;
        let mut reset_names = Vec::new();
        let mut first_error = None;
        for svc in services {
            if is_primary_desktop_service(&svc.service_name)
                || svc.http_enabled
                || svc.https_enabled
                || svc.socks_enabled
                || svc.pac_enabled
            {
                let mut cleared = svc.clone();
                cleared.http_enabled = false;
                cleared.https_enabled = false;
                cleared.socks_enabled = false;
                cleared.pac_enabled = false;
                #[cfg(windows)]
                if let Some(raw) = &mut cleared.wininet {
                    raw.flags = windows_sys::Win32::Networking::WinInet::PROXY_TYPE_DIRECT;
                }
                match self.backend.apply_service_proxy(Some(&svc), &cleared) {
                    Ok(()) => reset_names.push(svc.service_name),
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        let after = self.backend.list_services()?;
        if after
            .iter()
            .any(|s| reset_names.contains(&s.service_name) && has_any_proxy_enabled(s))
        {
            return Err(RouteError::new(
                FailureStage::SystemProxyRestore,
                "System proxy reset could not be verified",
            ));
        }
        ledger::remove_ledger(ledger_path)?;
        Ok(reset_names)
    }
}

fn has_any_proxy_enabled(s: &NetworkServiceProxy) -> bool {
    s.http_enabled || s.https_enabled || s.socks_enabled || s.pac_enabled
}

fn is_loopback_proxy(s: &NetworkServiceProxy) -> bool {
    let hosts = [
        s.http_enabled.then_some(s.http_host.as_deref()).flatten(),
        s.https_enabled.then_some(s.https_host.as_deref()).flatten(),
        s.socks_enabled.then_some(s.socks_host.as_deref()).flatten(),
    ];
    let mut saw_any = false;
    for host in hosts.into_iter().flatten() {
        saw_any = true;
        let h = host.trim().to_ascii_lowercase();
        if h != "127.0.0.1" && h != "localhost" && h != "::1" {
            return false;
        }
    }
    saw_any && !s.pac_enabled
}

pub fn is_primary_desktop_service(name: &str) -> bool {
    let lower = name.to_lowercase();
    (cfg!(windows) && lower == "windows") || lower.contains("wi-fi")
        || lower.contains("wifi")
        || lower.contains("ethernet")
        || lower.contains("usb")
        || lower.contains("thunderbolt bridge")
        || lower.contains("ax88")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    #[derive(Clone)]
    struct MockBackend {
        services: Arc<Mutex<Vec<NetworkServiceProxy>>>,
        drop_socks_on_write: bool,
    }

    impl SystemProxyBackend for MockBackend {
        fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
            Ok(self.services.lock().unwrap().clone())
        }

        fn apply_service_proxy(
            &self,
            _current: Option<&NetworkServiceProxy>,
            target: &NetworkServiceProxy,
        ) -> RouteResult<()> {
            let mut guard = self.services.lock().unwrap();
            if let Some(existing) = guard
                .iter_mut()
                .find(|s| s.service_name == target.service_name)
            {
                let mut stored = target.clone();
                if self.drop_socks_on_write {
                    stored.socks_enabled = false;
                }
                *existing = stored;
            }
            Ok(())
        }
    }

    fn sample_wifi_with_pac() -> NetworkServiceProxy {
        NetworkServiceProxy {
            service_id: "WIFI-UUID-1".into(),
            service_name: "Wi-Fi".into(),
            interface_name: Some("en0".into()),
            is_active: true,
            pac_enabled: true,
            pac_url: Some("http://corp.internal/proxy.pac".into()),
            bypass_domains: vec!["*.corp.internal".into()],
            ..Default::default()
        }
    }

    #[test]
    fn recovery_and_update_preserve_external_pac_even_while_disabled() {
        for suspend in [false, true] {
            for (originally_on, original_url, now_on, current_url) in [
                (true, Some("a"), false, Some("a")),
                (true, Some("a"), false, Some("b")),
                (true, Some("a"), true, Some("b")),
                (true, Some("a"), false, None),
                (false, Some("a"), false, Some("a")),
                (false, None, false, None),
                (false, None, false, Some("b")),
            ] {
                let dir = TempDir::new().unwrap();
                let path = dir.path().join("ledger.json");
                let url = |name| format!("https://{name}.example/proxy.pac");
                let mut original = sample_wifi_with_pac();
                original.pac_enabled = originally_on;
                original.pac_url = original_url.map(url);
                let services = Arc::new(Mutex::new(vec![original.clone()]));
                let ctrl = SystemProxyController::new(MockBackend {
                    services: services.clone(),
                    drop_socks_on_write: false,
                });
                ctrl.enable_system_proxy(&path, &["Wi-Fi".into()], 7890)
                    .unwrap();
                let lease = ledger::load_ledger(&path).unwrap().unwrap();
                let mut current = lease.services[0].written.clone();
                current.pac_enabled = now_on;
                current.pac_url = current_url.map(url);
                services.lock().unwrap()[0] = current.clone();
                let conflicts = if suspend {
                    ctrl.suspend_for_update(&path, &lease).unwrap()
                } else {
                    let report = ctrl.restore_from_ledger(&path).unwrap();
                    let wire = serde_json::to_value(&report).unwrap();
                    assert!(wire.get("remaining_ledger").is_none());
                    assert!(!wire.to_string().contains(".example"));
                    assert_eq!(
                        report.remaining_ledger.is_some(),
                        original_url != current_url
                    );
                    report.conflicts
                };
                if original_url == current_url {
                    assert!(ledger::can_undo(&original, &current, &original));
                    assert!(conflicts.is_empty());
                    assert_eq!(services.lock().unwrap()[0], original);
                    assert!(!path.exists());
                } else {
                    assert!(!ledger::can_undo(
                        &original,
                        &lease.services[0].written,
                        &current
                    ));
                    assert!(conflicts.iter().any(|c| c.field == "pac_proxy"));
                    assert!(
                        !serde_json::to_string(&conflicts)
                            .unwrap()
                            .contains(".example")
                    );
                    assert_eq!(services.lock().unwrap()[0], current);
                    assert_eq!(ledger::load_ledger(&path).unwrap(), Some(lease));
                }
            }
        }
    }

    #[test]
    fn startup_resume_skips_replaced_inactive_or_occupied_services() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ledger.json");
        let services = Arc::new(Mutex::new(vec![sample_wifi_with_pac()]));
        let controller = SystemProxyController::new(MockBackend {
            services: services.clone(),
            drop_socks_on_write: false,
        });
        let resume = |id: &str| controller.resume_system_proxy(&path, &[id.into()], 7891, &[]);
        let id = "WIFI-UUID-1";
        assert!(resume(id).is_err());
        services.lock().unwrap()[0].pac_enabled = false;
        assert!(resume("other").is_err());
        services.lock().unwrap()[0].is_active = false;
        assert!(resume(id).is_err());
        assert!(!path.exists());
        services.lock().unwrap()[0].is_active = true;
        assert_eq!(resume(id).unwrap(), vec!["Wi-Fi"]);
        assert!(resume(id).is_err());
        controller.restore_from_ledger(&path).unwrap();
        assert!(!services.lock().unwrap()[0].http_enabled);
    }

    #[test]
    fn resume_requires_unchanged_live_settings_and_the_verified_port() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ledger.json");
        let services = Arc::new(Mutex::new(vec![sample_wifi_with_pac()]));
        let controller = SystemProxyController::new(MockBackend {
            services: services.clone(), drop_socks_on_write: false,
        });
        assert_eq!(controller.resume_tun_proxy(&path, 7891).unwrap(), None);
        controller.enable_system_proxy(&path, &["Wi-Fi".into()], 7891).unwrap();
        let saved = std::fs::read(&path).unwrap();
        assert_eq!(controller.resume_tun_proxy(&path, 7891).unwrap(), Some(vec!["Wi-Fi".into()]));
        assert_eq!(controller.resume_tun_proxy(&path, 7890).unwrap(), None);
        services.lock().unwrap()[0].socks_port = Some(7890);
        assert_eq!(controller.resume_tun_proxy(&path, 7891).unwrap(), None);
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        assert_eq!(services.lock().unwrap()[0].socks_port, Some(7890));
    }

    #[test]
    fn interactive_recovery_rechecks_every_service_and_preserves_failed_readback() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("recovery.json");
        let mut first = sample_wifi_with_pac();
        first.socks_enabled = true;
        first.socks_host = Some("localhost".into());
        first.socks_port = Some(9080);
        let mut second = first.clone();
        second.service_id = "two".into();
        second.service_name = "Ethernet".into();
        let original = vec![first, second];
        let backend = MockBackend {
            services: Arc::new(Mutex::new(original.clone())),
            drop_socks_on_write: false,
        };
        let ctrl = SystemProxyController::new(backend.clone());
        ctrl.enable_system_proxy(&path, &["Wi-Fi".into(), "Ethernet".into()], 7890)
            .unwrap();
        let live = backend.list_services().unwrap();
        let record = ledger::load_ledger(&path).unwrap().unwrap();
        assert!(doctor::owned(&record, &live));
        let mut wrong = record.clone();
        wrong.session_id.push('x');
        assert!(ctrl.restore_if_unchanged(&path, &wrong, &live).is_err());
        for field in 0..4 {
            let mut outside = live.clone();
            match field {
                0 => outside[1].bypass_domains.push("outside".into()),
                1 => outside[1].pac_enabled = true,
                2 => outside[1].https_port = Some(7891),
                _ => outside[1].service_id = "changed".into(),
            }
            assert!(!doctor::owned(&record, &outside));
            *backend.services.lock().unwrap() = outside.clone();
            assert!(ctrl.restore_if_unchanged(&path, &record, &live).is_err());
            assert_eq!(backend.list_services().unwrap(), outside);
            assert_eq!(ledger::load_ledger(&path).unwrap().unwrap(), record);
        }
        *backend.services.lock().unwrap() = live.clone();
        let broken = SystemProxyController::new(MockBackend {
            drop_socks_on_write: true,
            ..backend.clone()
        });
        assert!(broken.restore_if_unchanged(&path, &record, &live).is_err());
        assert_eq!(ledger::load_ledger(&path).unwrap().unwrap(), record);
        *backend.services.lock().unwrap() = live.clone();
        ctrl.restore_if_unchanged(&path, &record, &live).unwrap();
        assert_eq!(backend.list_services().unwrap(), original);
        assert!(!path.exists());
        assert!(ctrl.restore_if_unchanged(&path, &record, &live).is_err());
    }

    #[test]
    fn unavailable_system_settings_are_not_a_clean_diagnosis() {
        let report = doctor::inspect(&core_model::RuntimeSnapshot::default(), None, None);
        let item = report.checks.iter().find(|c| c.id == "sysproxy").unwrap();
        assert_eq!(item.status, core_model::CheckStatus::Warning);
        assert_ne!(report.overall, core_model::CheckStatus::Ok);
    }

    #[test]
    fn enables_and_restores_original_pac_and_bypass_cleanly() {
        let dir = TempDir::new().unwrap();
        let ledger_path = dir.path().join("recovery_ledger.json");
        let backend = MockBackend {
            services: Arc::new(Mutex::new(vec![sample_wifi_with_pac()])),
            drop_socks_on_write: false,
        };
        let ctrl = SystemProxyController::new(backend.clone());

        let enabled = ctrl
            .enable_system_proxy(&ledger_path, &["Wi-Fi".into()], 7890)
            .unwrap();
        assert_eq!(enabled, vec!["Wi-Fi"]);
        assert!(ledger_path.exists());

        let report = ctrl.restore_from_ledger(&ledger_path).unwrap();
        assert_eq!(report.restored_services, vec!["Wi-Fi"]);
        assert!(report.conflicts.is_empty());
        assert!(!ledger_path.exists());

        let restored = backend.list_services().unwrap();
        assert!(!restored[0].http_enabled);
        assert!(restored[0].pac_enabled);
        assert_eq!(
            restored[0].pac_url.as_deref(),
            Some("http://corp.internal/proxy.pac")
        );
    }

    #[test]
    fn re_enabling_on_new_port_preserves_true_pre_nodalroute_original() {
        let dir = TempDir::new().unwrap();
        let ledger_path = dir.path().join("recovery_ledger.json");
        let backend = MockBackend {
            services: Arc::new(Mutex::new(vec![sample_wifi_with_pac()])),
            drop_socks_on_write: false,
        };
        let ctrl = SystemProxyController::new(backend.clone());

        ctrl.enable_system_proxy(&ledger_path, &["Wi-Fi".into()], 7890)
            .unwrap();
        // Re-enable on a new port WITHOUT disabling first (Invariant I3 test!)
        ctrl.enable_system_proxy(&ledger_path, &["Wi-Fi".into()], 7891)
            .unwrap();

        let live = backend.list_services().unwrap();
        assert_eq!(live[0].http_port, Some(7891));

        // Disabling must still restore the ORIGINAL PAC URL, NOT 127.0.0.1:7890!
        ctrl.restore_from_ledger(&ledger_path).unwrap();
        let restored = backend.list_services().unwrap();
        assert!(!restored[0].http_enabled);
        assert!(restored[0].pac_enabled);
        assert_eq!(
            restored[0].pac_url.as_deref(),
            Some("http://corp.internal/proxy.pac")
        );
    }

    #[test]
    fn detects_external_vpn_modification_without_overwriting() {
        let dir = TempDir::new().unwrap();
        let ledger_path = dir.path().join("recovery_ledger.json");
        let backend = MockBackend {
            services: Arc::new(Mutex::new(vec![sample_wifi_with_pac()])),
            drop_socks_on_write: false,
        };
        let ctrl = SystemProxyController::new(backend.clone());

        ctrl.enable_system_proxy(&ledger_path, &["Wi-Fi".into()], 7890)
            .unwrap();

        {
            let mut guard = backend.services.lock().unwrap();
            guard[0].http_port = Some(9999);
        }

        let report = ctrl.restore_from_ledger(&ledger_path).unwrap();
        assert!(report.restored_services.is_empty());
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.conflicts[0].field, "http_proxy");
        assert!(report.remaining_ledger.is_some());

        let current = backend.list_services().unwrap();
        assert_eq!(current[0].http_port, Some(9999));
    }

    #[test]
    fn partial_write_failure_triggers_4_protocol_verification_rollback() {
        let dir = TempDir::new().unwrap();
        let ledger_path = dir.path().join("recovery_ledger.json");
        let backend = MockBackend {
            services: Arc::new(Mutex::new(vec![sample_wifi_with_pac()])),
            drop_socks_on_write: true,
        };
        let ctrl = SystemProxyController::new(backend.clone());

        let res = ctrl.enable_system_proxy(&ledger_path, &["Wi-Fi".into()], 7890);
        assert!(res.is_err());

        // Must have rolled back to original PAC
        let after = backend.list_services().unwrap();
        assert!(!after[0].http_enabled);
        assert!(after[0].pac_enabled);
    }

    #[test]
    fn abandon_ledger_preserves_external_vpn_proxy_and_clears_conflict() {
        let dir = TempDir::new().unwrap();
        let ledger_path = dir.path().join("recovery_ledger.json");
        let backend = MockBackend {
            services: Arc::new(Mutex::new(vec![sample_wifi_with_pac()])),
            drop_socks_on_write: false,
        };
        let ctrl = SystemProxyController::new(backend.clone());

        ctrl.enable_system_proxy(&ledger_path, &["Wi-Fi".into()], 7890)
            .unwrap();
        {
            let mut guard = backend.services.lock().unwrap();
            guard[0].http_port = Some(8888);
        }

        ctrl.abandon_ledger(&ledger_path).unwrap();
        assert!(!ledger_path.exists());
        let current = backend.list_services().unwrap();
        assert_eq!(current[0].http_port, Some(8888));
    }

    #[test]
    fn custom_bypass_domains_applied_and_original_bypass_restored() {
        let dir = TempDir::new().unwrap();
        let ledger_path = dir.path().join("recovery_ledger.json");
        let backend = MockBackend {
            services: Arc::new(Mutex::new(vec![sample_wifi_with_pac()])),
            drop_socks_on_write: false,
        };
        let ctrl = SystemProxyController::new(backend.clone());

        let custom = vec![
            "127.0.0.1".into(),
            "*.ts.net".into(),
            "100.64.0.0/10".into(),
        ];
        ctrl.enable_system_proxy_with_bypass(&ledger_path, &["Wi-Fi".into()], 7890, &custom)
            .unwrap();
        let live = backend.list_services().unwrap();
        assert_eq!(live[0].bypass_domains, custom);

        let updated = vec!["*.new.example".into(), "localhost".into()];
        ctrl.update_owned_proxy(&ledger_path, &["Wi-Fi".into()], 7890, &updated)
            .unwrap();
        assert_eq!(backend.list_services().unwrap()[0].bypass_domains, updated);
        ctrl.update_owned_proxy(&ledger_path, &["Wi-Fi".into()], 7890, &[])
            .unwrap();
        assert_eq!(
            backend.list_services().unwrap()[0].bypass_domains,
            vec!["*.corp.internal"]
        );

        ctrl.restore_from_ledger(&ledger_path).unwrap();
        let restored = backend.list_services().unwrap();
        assert_eq!(restored[0].bypass_domains, vec!["*.corp.internal"]);
    }

    #[test]
    fn managed_proxy_target_filters_invalid_bypass_entries_consistently() {
        let dir = TempDir::new().unwrap();
        let ledger_path = dir.path().join("recovery_ledger.json");
        let backend = MockBackend {
            services: Arc::new(Mutex::new(vec![sample_wifi_with_pac()])),
            drop_socks_on_write: false,
        };
        let ctrl = SystemProxyController::new(backend.clone());
        let noisy = vec![
            "-flag.local".into(),
            "Empty".into(),
            "empty".into(),
            "   ".into(),
            "*.safe.local".into(),
        ];
        let enabled = ctrl
            .enable_system_proxy_with_bypass(&ledger_path, &["Wi-Fi".into()], 7890, &noisy)
            .unwrap();
        assert_eq!(enabled, vec!["Wi-Fi".to_string()]);
        assert_eq!(
            backend.list_services().unwrap()[0].bypass_domains,
            vec!["*.safe.local"]
        );
    }

    #[test]
    fn explicit_reenable_supersedes_stale_ledger_after_external_proxy_switch() {
        let dir = TempDir::new().unwrap();
        let ledger_path = dir.path().join("recovery_ledger.json");
        let backend = MockBackend {
            services: Arc::new(Mutex::new(vec![sample_wifi_with_pac()])),
            drop_socks_on_write: false,
        };
        let ctrl = SystemProxyController::new(backend.clone());

        // NodalRoute enables on 7893
        ctrl.enable_system_proxy(&ledger_path, &["Wi-Fi".into()], 7893)
            .unwrap();

        // Simulate Clash Party taking over port 7890 while NodalRoute's ledger is still on disk
        {
            let mut guard = backend.services.lock().unwrap();
            guard[0].http_port = Some(7890);
            guard[0].https_port = Some(7890);
            guard[0].socks_port = Some(7890);
        }

        // User explicitly clicks "Start / Enable System Proxy" in NodalRoute (port 7891) -> must NOT error!
        ctrl.enable_system_proxy(&ledger_path, &["Wi-Fi".into()], 7891)
            .unwrap();
        let live = backend.list_services().unwrap();
        assert_eq!(live[0].http_port, Some(7891));

        // Later disabling NodalRoute still restores the true pre-proxy corporate PAC (not dead 7890!)
        ctrl.restore_from_ledger(&ledger_path).unwrap();
        let restored = backend.list_services().unwrap();
        assert!(!restored[0].http_enabled);
        assert!(restored[0].pac_enabled);
        assert_eq!(
            restored[0].pac_url.as_deref(),
            Some("http://corp.internal/proxy.pac")
        );
    }

    #[test]
    fn restore_clears_stale_ledger_when_live_state_already_matches_original() {
        let dir = TempDir::new().unwrap();
        let ledger_path = dir.path().join("recovery_ledger.json");
        let clean_wifi = NetworkServiceProxy {
            service_id: "WIFI-UUID-2".into(),
            service_name: "Wi-Fi".into(),
            interface_name: Some("en0".into()),
            is_active: true,
            ..Default::default()
        };
        let backend = MockBackend {
            services: Arc::new(Mutex::new(vec![clean_wifi.clone()])),
            drop_socks_on_write: false,
        };
        let ctrl = SystemProxyController::new(backend.clone());

        ctrl.enable_system_proxy(&ledger_path, &["Wi-Fi".into()], 7891)
            .unwrap();
        // External tool turned system proxy off (matches original!)
        {
            let mut guard = backend.services.lock().unwrap();
            guard[0] = clean_wifi;
        }

        let report = ctrl.restore_from_ledger(&ledger_path).unwrap();
        assert!(report.conflicts.is_empty());
        assert!(!ledger_path.exists());
    }
    #[test]
    fn records_remain_owned_when_enabling_another_service() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("recovery.json");
        let wifi = sample_wifi_with_pac();
        let mut ethernet = wifi.clone();
        ethernet.service_id = "ETHERNET-UUID".into();
        ethernet.service_name = "Ethernet".into();
        let controller = SystemProxyController::new(MockBackend {
            services: Arc::new(Mutex::new(vec![wifi, ethernet])),
            drop_socks_on_write: false,
        });
        controller
            .enable_system_proxy(&path, &["Wi-Fi".into()], 7890)
            .unwrap();
        controller
            .enable_system_proxy(&path, &["Ethernet".into()], 7891)
            .unwrap();
        let report = controller.restore_from_ledger(&path).unwrap();
        assert_eq!(report.restored_services.len(), 2);
        assert!(
            controller
                .backend()
                .list_services()
                .unwrap()
                .iter()
                .all(|s| s.pac_enabled)
        );
    }

    #[test]
    fn update_resume_late_publication_cannot_discard_an_unverified_lease() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Late {
            original: NetworkServiceProxy,
            applied: Mutex<Option<NetworkServiceProxy>>,
            reads: AtomicUsize,
            lag: usize,
        }
        impl SystemProxyBackend for Late {
            fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
                let live = self.applied.lock().unwrap();
                if let Some(s) = live.as_ref()
                    && self.reads.fetch_add(1, Ordering::Relaxed) >= self.lag
                {
                    return Ok(vec![s.clone()]);
                }
                Ok(vec![self.original.clone()])
            }
            fn apply_service_proxy(
                &self,
                _: Option<&NetworkServiceProxy>,
                target: &NetworkServiceProxy,
            ) -> RouteResult<()> {
                *self.applied.lock().unwrap() = Some(target.clone());
                Ok(())
            }
        }
        for lag in [8, usize::MAX] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("lease");
            let original = sample_wifi_with_pac();
            let fingerprint = ledger::proxy_fingerprint(std::iter::once(&original));
            let ctrl = SystemProxyController::new(Late {
                original: original.clone(),
                applied: Mutex::new(None),
                reads: AtomicUsize::new(0),
                lag,
            });
            let result = ctrl.resume_update_proxy(
                &path,
                std::slice::from_ref(&original.service_id),
                7890,
                &[],
                &fingerprint,
            );
            let actual = ctrl.backend().applied.lock().unwrap().clone().unwrap();
            if lag == usize::MAX {
                assert!(!result.unwrap_err().rolled_back);
                assert!(path.exists(), "unknown outcome must retain the ledger");
            } else if let Err(error) = result {
                assert!(error.rolled_back);
                assert_eq!(
                    actual, original,
                    "rolled back must mean the original is live"
                );
                assert!(!path.exists());
            } else {
                assert!(actual.http_enabled && path.exists());
            }
        }
    }

    #[test]
    fn committed_settings_decide_rollback_when_publication_is_delayed() {
        struct Lagging {
            original: NetworkServiceProxy,
            saved: Mutex<NetworkServiceProxy>,
            ignore_undo: bool,
        }
        impl SystemProxyBackend for Lagging {
            fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
                Ok(vec![self.original.clone()])
            }
            fn committed_services(&self) -> RouteResult<Option<Vec<NetworkServiceProxy>>> {
                Ok(Some(vec![self.saved.lock().unwrap().clone()]))
            }
            fn apply_service_proxy(
                &self,
                _: Option<&NetworkServiceProxy>,
                target: &NetworkServiceProxy,
            ) -> RouteResult<()> {
                if !self.ignore_undo || target != &self.original {
                    *self.saved.lock().unwrap() = target.clone();
                }
                Ok(())
            }
        }
        for ignore_undo in [false, true] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("lease");
            let original = sample_wifi_with_pac();
            let fingerprint = ledger::proxy_fingerprint(std::iter::once(&original));
            let ctrl = SystemProxyController::new(Lagging {
                original: original.clone(),
                saved: Mutex::new(original.clone()),
                ignore_undo,
            });
            let err = ctrl
                .resume_update_proxy(
                    &path,
                    std::slice::from_ref(&original.service_id),
                    7890,
                    &[],
                    &fingerprint,
                )
                .unwrap_err();
            assert_eq!(err.rolled_back, !ignore_undo);
            assert_eq!(
                *ctrl.backend().saved.lock().unwrap() == original,
                !ignore_undo
            );
            assert_eq!(path.exists(), ignore_undo);
            if ignore_undo {
                assert!(ctrl.restore_from_ledger(&path).is_err());
                assert!(
                    path.exists(),
                    "a stale startup read cannot clear the ledger"
                );
            }
        }
    }

    #[test]
    fn update_resume_rechecks_each_service_and_unwinds_only_its_own_writes() {
        struct Race(Mutex<Vec<NetworkServiceProxy>>);
        impl SystemProxyBackend for Race {
            fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
                Ok(self.0.lock().unwrap().clone())
            }
            fn apply_service_proxy(
                &self,
                _: Option<&NetworkServiceProxy>,
                target: &NetworkServiceProxy,
            ) -> RouteResult<()> {
                let mut live = self.0.lock().unwrap();
                let index = usize::from(target.service_name == "Ethernet");
                live[index] = target.clone();
                if index == 0 && target.http_enabled {
                    live[1].http_enabled = true;
                    live[1].http_host = Some("127.0.0.1".into());
                    live[1].http_port = Some(9001);
                }
                Ok(())
            }
        }
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("lease");
        let wifi = sample_wifi_with_pac();
        let mut eth = wifi.clone();
        eth.service_id = "eth".into();
        eth.service_name = "Ethernet".into();
        let original = vec![wifi.clone(), eth];
        let fingerprint = ledger::proxy_fingerprint(original.iter());
        let ids = original
            .iter()
            .map(|s| s.service_id.clone())
            .collect::<Vec<_>>();
        let ctrl = SystemProxyController::new(Race(Mutex::new(original)));
        assert!(
            ctrl.resume_update_proxy(&path, &ids, 7890, &[], &fingerprint)
                .is_err()
        );
        let after = ctrl.backend().list_services().unwrap();
        assert_eq!(after[0], wifi);
        assert_eq!(after[1].http_port, Some(9001));
        assert!(!path.exists());
    }

    #[test]
    fn delayed_publication_and_pac_round_trip_do_not_repeat_writes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Delayed {
            inner: MockBackend,
            stale: Mutex<Option<NetworkServiceProxy>>,
            writes: AtomicUsize,
        }
        impl SystemProxyBackend for Delayed {
            fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
                if let Some(stale) = self.stale.lock().unwrap().take() {
                    return Ok(vec![stale]);
                }
                self.inner.list_services()
            }
            fn apply_service_proxy(
                &self,
                current: Option<&NetworkServiceProxy>,
                target: &NetworkServiceProxy,
            ) -> RouteResult<()> {
                self.writes.fetch_add(1, Ordering::Relaxed);
                *self.stale.lock().unwrap() = current.cloned();
                self.inner.apply_service_proxy(current, target)
            }
        }
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ledger");
        let original = sample_wifi_with_pac();
        let services = Arc::new(Mutex::new(vec![original.clone()]));
        let ctrl = SystemProxyController::new(Delayed {
            inner: MockBackend {
                services: services.clone(),
                drop_socks_on_write: false,
            },
            stale: Mutex::new(None),
            writes: AtomicUsize::new(0),
        });
        ctrl.enable_system_proxy(&path, &["Wi-Fi".into()], 7890)
            .unwrap();
        let lease = ledger::load_ledger(&path).unwrap().unwrap();
        assert!(ctrl.suspend_for_update(&path, &lease).unwrap().is_empty());
        assert!(!path.exists());
        let fingerprint = ledger::proxy_fingerprint(lease.services.iter().map(|r| &r.original));
        let resume = || {
            ctrl.resume_update_proxy(
                &path,
                std::slice::from_ref(&original.service_id),
                7891,
                &[],
                &fingerprint,
            )
        };
        services.lock().unwrap()[0].pac_url = Some("http://changed.test/pac".into());
        assert!(resume().is_err());
        assert!(!path.exists());
        services.lock().unwrap()[0] = original.clone();
        resume().unwrap();
        assert_eq!(
            ctrl.backend().list_services().unwrap()[0].http_port,
            Some(7891)
        );
        ctrl.restore_from_ledger(&path).unwrap();
        assert_eq!(ctrl.backend().list_services().unwrap()[0], original);
        assert_eq!(ctrl.backend().writes.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn update_partial_restore_undo_preserves_foreign_changes_and_ledger() {
        struct Interrupted {
            inner: MockBackend,
            external: bool,
        }
        impl SystemProxyBackend for Interrupted {
            fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
                self.inner.list_services()
            }
            fn apply_service_proxy(
                &self,
                current: Option<&NetworkServiceProxy>,
                target: &NetworkServiceProxy,
            ) -> RouteResult<()> {
                if target.pac_enabled && target.service_name == "Ethernet" {
                    let mut live = self.inner.services.lock().unwrap();
                    live[1].http_enabled = false;
                    if self.external {
                        live[1].https_port = Some(9999);
                    }
                    return Err(RouteError::new(
                        FailureStage::SystemProxyWrite,
                        "interrupted",
                    ));
                }
                self.inner.apply_service_proxy(current, target)
            }
        }
        for external in [false, true] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("ledger");
            let wifi = sample_wifi_with_pac();
            let mut eth = wifi.clone();
            eth.service_id = "eth-id".into();
            eth.service_name = "Ethernet".into();
            let ctrl = SystemProxyController::new(Interrupted {
                inner: MockBackend {
                    services: Arc::new(Mutex::new(vec![wifi, eth])),
                    drop_socks_on_write: false,
                },
                external,
            });
            ctrl.enable_system_proxy(&path, &["Wi-Fi".into(), "Ethernet".into()], 7890)
                .unwrap();
            let lease = ledger::load_ledger(&path).unwrap().unwrap();
            let before = ctrl.backend().list_services().unwrap();
            let result = ctrl.suspend_for_update(&path, &lease);
            if external {
                assert!(!result.unwrap().is_empty());
            } else {
                assert!(result.unwrap_err().rolled_back);
            }
            assert_eq!(ledger::load_ledger(&path).unwrap().unwrap(), lease);
            let after = ctrl.backend().list_services().unwrap();
            assert_eq!(after[0], before[0]);
            if external {
                assert_eq!(after[1].https_port, Some(9999));
            } else {
                assert_eq!(after, before);
            }
        }
    }

    #[test]
    fn verification_read_failure_rolls_back_or_keeps_the_ledger() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ReadFailureBackend {
            inner: MockBackend,
            reads: AtomicUsize,
            still_unavailable: bool,
        }

        impl SystemProxyBackend for ReadFailureBackend {
            fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
                let read = self.reads.fetch_add(1, Ordering::Relaxed);
                // Exhaust the initial verification read and all five retries.
                if (1..=6).contains(&read) || (read > 6 && self.still_unavailable) {
                    return Err(RouteError::new(
                        FailureStage::SystemProxyRead,
                        "Injected read failure",
                    ));
                }
                self.inner.list_services()
            }

            fn apply_service_proxy(
                &self,
                current: Option<&NetworkServiceProxy>,
                target: &NetworkServiceProxy,
            ) -> RouteResult<()> {
                self.inner.apply_service_proxy(current, target)
            }
        }

        for still_unavailable in [false, true] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("recovery.json");
            let controller = SystemProxyController::new(ReadFailureBackend {
                inner: MockBackend {
                    services: Arc::new(Mutex::new(vec![sample_wifi_with_pac()])),
                    drop_socks_on_write: false,
                },
                reads: AtomicUsize::new(0),
                still_unavailable,
            });
            let error = controller
                .enable_system_proxy(&path, &["Wi-Fi".into()], 7890)
                .unwrap_err();
            let live = controller.backend().inner.list_services().unwrap();
            assert_eq!(error.rolled_back, !still_unavailable);
            assert_eq!(live[0].pac_enabled, !still_unavailable);
            let ledger = ledger::load_ledger(&path).unwrap();
            assert_eq!(ledger.is_some(), still_unavailable);
            #[cfg(unix)]
            if still_unavailable {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
    }

    #[test]
    fn recovery_does_not_take_over_recreated_service_with_same_name() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("recovery.json");
        let backend = MockBackend {
            services: Arc::new(Mutex::new(vec![sample_wifi_with_pac()])),
            drop_socks_on_write: false,
        };
        let controller = SystemProxyController::new(backend.clone());
        controller
            .enable_system_proxy(&path, &["Wi-Fi".into()], 7890)
            .unwrap();
        backend.services.lock().unwrap()[0].service_id = "RECREATED-UUID".into();
        let report = controller.restore_from_ledger(&path).unwrap();
        assert!(report.restored_services.is_empty());
        assert_eq!(report.conflicts[0].field, "network_service");
        assert_eq!(backend.list_services().unwrap()[0].http_port, Some(7890));
    }
    #[test]
    fn automatic_proxy_updates_require_unchanged_service_identity_and_value() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ledger.json");
        let backend = MockBackend {
            services: Arc::new(Mutex::new(vec![sample_wifi_with_pac()])),
            drop_socks_on_write: false,
        };
        let ctrl = SystemProxyController::new(backend.clone());
        let names = ["Wi-Fi".to_string()];
        assert!(ctrl.update_owned_proxy(&path, &names, 7891, &[]).is_err());
        ctrl.enable_system_proxy(&path, &names, 7890).unwrap();
        ctrl.update_owned_proxy(&path, &names, 7891, &[]).unwrap();
        let original_ledger = std::fs::read(&path).unwrap();
        for replace_id in [false, true] {
            {
                let mut services = backend.services.lock().unwrap();
                services[0].http_port = Some(if replace_id { 7891 } else { 7777 });
                if replace_id {
                    services[0].service_id = "different".into();
                }
            }
            let before = backend.list_services().unwrap();
            assert!(ctrl.update_owned_proxy(&path, &names, 7892, &[]).is_err());
            assert_eq!(backend.list_services().unwrap(), before);
            assert_eq!(std::fs::read(&path).unwrap(), original_ledger);
        }
    }
}
