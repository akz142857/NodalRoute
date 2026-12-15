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
                    if !conflicts.is_empty() {
                        return Err(RouteError::new(
                            FailureStage::SystemProxyWrite,
                            format!(
                                "External proxy modification detected on '{}' ({}); resolve conflict before re-enabling",
                                current.service_name, conflicts[0].field
                            ),
                        ));
                    }
                    prev_rec.original.clone()
                } else {
                    current.clone()
                }
            } else {
                current.clone()
            };

            let target = build_managed_proxy_target(&true_original, mixed_port);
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
}
