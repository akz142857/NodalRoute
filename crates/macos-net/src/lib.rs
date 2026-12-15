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
        let existing_ledger = ledger::load_ledger(ledger_path)?;
        let all_services = self.backend.list_services()?;
        let primary_iface = crate::sysproxy::read_primary_interface_via_sc();
        let selected: Vec<NetworkServiceProxy> = all_services
            .iter()
            .filter(|s| {
                if !target_service_names.is_empty() {
                    target_service_names.iter().any(|n| n == &s.service_name)
                } else if let Some(ref p_iface) = primary_iface {
                    s.is_active && s.interface_name.as_deref() == Some(p_iface.as_str())
                } else {
                    s.is_active && is_primary_desktop_service(&s.service_name)
                }
            })
            .cloned()
            .collect();

        // Fallback to any primary desktop service if primary_iface didn't match (e.g. mock tests)
        let selected = if selected.is_empty() && target_service_names.is_empty() {
            all_services
                .iter()
                .filter(|s| is_primary_desktop_service(&s.service_name))
                .cloned()
                .collect()
        } else {
            selected
        };

        if selected.is_empty() {
            return Err(RouteError::new(
                FailureStage::SystemProxyRead,
                "No matching active macOS network services found",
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

            let target = build_managed_proxy_target(&true_original, mixed_port, custom_bypass);
            records.push(ServiceRecoveryRecord {
                service_id: current.service_id.clone(),
                service_name: current.service_name.clone(),
                original: true_original,
                written: target.clone(),
            });
            pairs.push((current.clone(), target));
        }

        // Write-ahead persistence with fsync BEFORE mutating SystemConfiguration
        let ledger = ledger::new_ledger(records);
        ledger::write_ledger_atomic(ledger_path, &ledger)?;

        for (current, target) in &pairs {
            if let Err(err) = self.backend.apply_service_proxy(Some(current), target) {
                self.force_rollback_records(ledger_path, &ledger.services);
                return Err(err);
            }
        }

        // Invariant I3: Post-write verification checks ALL 4 protocols (HTTP, HTTPS, SOCKS, PAC=off)
        let after = self.backend.list_services()?;
        for (_, target) in &pairs {
            let verified = after.iter().find(|s| s.service_name == target.service_name);
            let ok = verified.is_some_and(|v| {
                v.http_enabled
                    && v.http_port == Some(mixed_port)
                    && v.https_enabled
                    && v.https_port == Some(mixed_port)
                    && v.socks_enabled
                    && v.socks_port == Some(mixed_port)
                    && !v.pac_enabled
            });
            if !ok {
                self.force_rollback_records(ledger_path, &ledger.services);
                return Err(RouteError::new(
                    FailureStage::SystemProxyWrite,
                    format!(
                        "Post-write 4-protocol verification failed for '{}'; rolled back",
                        target.service_name
                    ),
                ));
            }
        }

        Ok(pairs.into_iter().map(|(_, t)| t.service_name).collect())
    }

    /// Used ONLY when `enable_system_proxy` itself fails mid-transaction / post-write check,
    /// restoring pre-NodalRoute originals regardless of partial-write mismatch.
    fn force_rollback_records(&self, ledger_path: &Path, records: &[ServiceRecoveryRecord]) {
        let current = self.backend.list_services().unwrap_or_default();
        for rec in records {
            let cur = current.iter().find(|s| s.service_id == rec.service_id);
            let _ = self.backend.apply_service_proxy(cur, &rec.original);
        }
        let _ = ledger::remove_ledger(ledger_path);
    }

    /// Restores only fields still owned by NodalRoute; surfaces conflicts without overwriting external tools.
    pub fn restore_from_ledger(&self, ledger_path: &Path) -> RouteResult<RecoveryReport> {
        let Some(ledger) = ledger::load_ledger(ledger_path)? else {
            return Ok(RecoveryReport {
                restored_services: Vec::new(),
                conflicts: Vec::new(),
                remaining_ledger: None,
            });
        };

        let current = self.backend.list_services()?;
        let plan = ledger::compute_recovery_plan(&ledger, &current);

        let mut restored_services = Vec::new();
        for orig in &plan.to_restore {
            let cur = current.iter().find(|s| s.service_id == orig.service_id);
            self.backend.apply_service_proxy(cur, orig)?;
            restored_services.push(orig.service_name.clone());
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
                let _ = self.backend.apply_service_proxy(Some(&svc), &cleared);
                reset_names.push(svc.service_name);
            }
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
    lower.contains("wi-fi")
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

        let custom = vec!["127.0.0.1".into(), "*.ts.net".into(), "100.64.0.0/10".into()];
        ctrl.enable_system_proxy_with_bypass(&ledger_path, &["Wi-Fi".into()], 7890, &custom)
            .unwrap();
        let live = backend.list_services().unwrap();
        assert_eq!(live[0].bypass_domains, custom);

        ctrl.restore_from_ledger(&ledger_path).unwrap();
        let restored = backend.list_services().unwrap();
        assert_eq!(restored[0].bypass_domains, vec!["*.corp.internal"]);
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
}
