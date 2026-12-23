use super::SystemProxyBackend;
use std::process::Command;

use core_model::{FailureStage, NetworkServiceProxy, RouteError, RouteResult};
use system_configuration::core_foundation::{
    array::CFArray,
    base::TCFType,
    dictionary::CFDictionary,
    number::CFNumber,
    string::CFString,
};
use system_configuration::dynamic_store::SCDynamicStoreBuilder;
use system_configuration::network_configuration::SCNetworkService;
use system_configuration::preferences::SCPreferences;
use system_configuration::sys::network_configuration::{
    SCNetworkProtocolGetConfiguration, SCNetworkServiceCopyProtocol, SCNetworkServiceGetEnabled,
    SCNetworkServiceGetName,
};

#[derive(Debug, Default)]
pub struct MacOsSystemProxyBackend;

impl SystemProxyBackend for MacOsSystemProxyBackend {
    fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
        read_macos_services_via_sc()
    }

    fn committed_services(&self) -> RouteResult<Option<Vec<NetworkServiceProxy>>> {
        read_services(true).map(Some)
    }

    fn apply_service_proxy(
        &self,
        current: Option<&NetworkServiceProxy>,
        target: &NetworkServiceProxy,
    ) -> RouteResult<()> {
        apply_via_networksetup(current, target)
    }
}

/// Reads the active macOS default-route BSD interface (e.g. `en0`) purely via `SCDynamicStore` FFI (<0.2ms).
pub fn read_primary_interface_via_sc() -> Option<String> {
    let store = SCDynamicStoreBuilder::new("NodalRoute-primary-if").build()?;
    let plist = store.get(CFString::new("State:/Network/Global/IPv4"))?;
    let dict = plist.downcast::<CFDictionary>()?;
    get_dict_string(&dict, "PrimaryInterface")
}

/// Reads the active macOS primary DNS server address purely via `SCDynamicStore` FFI (<0.2ms).
pub fn read_primary_dns_via_sc() -> Option<String> {
    let store = SCDynamicStoreBuilder::new("NodalRoute-primary-dns").build()?;
    let plist = store.get(CFString::new("State:/Network/Global/DNS"))?;
    let dict = plist.downcast::<CFDictionary>()?;
    let key = CFString::new("ServerAddresses");
    let val_ptr = dict.find(key.as_CFTypeRef() as *const _)?;
    let cf_type = unsafe {
        system_configuration::core_foundation::base::CFType::wrap_under_get_rule(*val_ptr)
    };
    let arr = cf_type.downcast::<CFArray>()?;
    for item_ptr in arr.iter() {
        let item = unsafe {
            system_configuration::core_foundation::base::CFType::wrap_under_get_rule(*item_ptr)
        };
        if let Some(s) = item.downcast::<CFString>() {
            let ip = s.to_string();
            if ip != "127.0.0.1" && ip != "::1" {
                return Some(ip);
            }
        }
    }
    None
}

/// Reads macOS NetworkServices and their current Proxy setup dictionaries purely via
/// `SCPreferences` + `SCDynamicStore` native FFI (zero subprocess spawns, <1ms).
pub fn read_macos_services_via_sc() -> RouteResult<Vec<NetworkServiceProxy>> {
    read_services(false)
}

fn read_services(committed: bool) -> RouteResult<Vec<NetworkServiceProxy>> {
    let app_name = CFString::new("NodalRoute");
    let prefs = SCPreferences::default(&app_name);
    let store = SCDynamicStoreBuilder::new("NodalRoute-read").build().ok_or_else(|| {
        RouteError::new(FailureStage::SystemProxyRead, "Failed opening macOS SystemConfiguration store")
    })?;
    let sc_services = SCNetworkService::get_services(&prefs);

    let mut results = Vec::new();

    for svc in sc_services.iter() {
        let Some(id_cf) = svc.id() else {
            continue;
        };
        let service_id = id_cf.to_string();
        let is_active = unsafe { SCNetworkServiceGetEnabled(svc.as_concrete_TypeRef()) != 0 };

        let iface = svc.network_interface();
        let interface_name = iface
            .as_ref()
            .and_then(|i| i.bsd_name())
            .map(|s| s.to_string());

        let service_name = unsafe {
            let ptr = SCNetworkServiceGetName(svc.as_concrete_TypeRef());
            if !ptr.is_null() {
                Some(CFString::wrap_under_get_rule(ptr).to_string())
            } else {
                None
            }
        }
        .or_else(|| {
            iface
                .as_ref()
                .and_then(|i| i.display_name())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| service_id.clone());

        let setup_key = format!("Setup:/Network/Service/{service_id}/Proxies");
        let mut entry = NetworkServiceProxy {
            service_id,
            service_name,
            interface_name,
            is_active,
            ..Default::default()
        };

        if committed {
            // A fresh preferences session reads the committed protocol even
            // before configd publishes Setup:/... in the dynamic store.
            let key = CFString::new("Proxies");
            // SAFETY: svc and key remain live. Copy returns an owned CF object.
            let protocol = unsafe {
                SCNetworkServiceCopyProtocol(svc.as_concrete_TypeRef(), key.as_concrete_TypeRef())
            };
            if protocol.is_null() {
                // Never use an absent protocol as proof that a service is clean.
                continue;
            }
            // SAFETY: the protocol owns the borrowed configuration until
            // after wrap_under_get_rule retains it. Drop balances Copy.
            unsafe {
                let _owner =
                    system_configuration::core_foundation::base::CFType::wrap_under_create_rule(
                        protocol,
                    );
                let config = SCNetworkProtocolGetConfiguration(protocol);
                if !config.is_null() {
                    let dict = CFDictionary::wrap_under_get_rule(config);
                    populate_from_cf_dict(&dict, &mut entry);
                }
            }
        } else if let Some(plist) = store.get(CFString::new(&setup_key))
            && let Some(dict) = plist.downcast::<CFDictionary>()
        {
            populate_from_cf_dict(&dict, &mut entry);
        }

        results.push(entry);
    }

    Ok(results)
}

fn populate_from_cf_dict(dict: &CFDictionary, out: &mut NetworkServiceProxy) {
    out.http_enabled = get_dict_bool(dict, "HTTPEnable");
    out.http_host = get_dict_string(dict, "HTTPProxy");
    out.http_port = get_dict_u16(dict, "HTTPPort");

    out.https_enabled = get_dict_bool(dict, "HTTPSEnable");
    out.https_host = get_dict_string(dict, "HTTPSProxy");
    out.https_port = get_dict_u16(dict, "HTTPSPort");

    out.socks_enabled = get_dict_bool(dict, "SOCKSEnable");
    out.socks_host = get_dict_string(dict, "SOCKSProxy");
    out.socks_port = get_dict_u16(dict, "SOCKSPort");

    out.pac_enabled = get_dict_bool(dict, "ProxyAutoConfigEnable");
    out.pac_url = get_dict_string(dict, "ProxyAutoConfigURLString");

    let key = CFString::new("ExceptionsList");
    if let Some(val_ptr) = dict.find(key.as_CFTypeRef() as *const _) {
        let cf_type = unsafe {
            system_configuration::core_foundation::base::CFType::wrap_under_get_rule(*val_ptr)
        };
        if let Some(arr) = cf_type.downcast::<CFArray>() {
            let mut items = Vec::with_capacity(arr.len() as usize);
            for item_ptr in arr.iter() {
                let item = unsafe {
                    system_configuration::core_foundation::base::CFType::wrap_under_get_rule(
                        *item_ptr,
                    )
                };
                if let Some(s) = item.downcast::<CFString>() {
                    items.push(s.to_string());
                }
            }
            out.bypass_domains = items;
        }
    }
}

fn get_dict_bool(dict: &CFDictionary, key_str: &str) -> bool {
    let key = CFString::new(key_str);
    let Some(val_ptr) = dict.find(key.as_CFTypeRef() as *const _) else {
        return false;
    };
    let cf_type = unsafe {
        system_configuration::core_foundation::base::CFType::wrap_under_get_rule(*val_ptr)
    };
    if let Some(n) = cf_type.downcast::<CFNumber>() {
        return n.to_i64().unwrap_or(0) != 0;
    }
    false
}

fn get_dict_u16(dict: &CFDictionary, key_str: &str) -> Option<u16> {
    let key = CFString::new(key_str);
    let val_ptr = dict.find(key.as_CFTypeRef() as *const _)?;
    let cf_type = unsafe {
        system_configuration::core_foundation::base::CFType::wrap_under_get_rule(*val_ptr)
    };
    let n = cf_type.downcast::<CFNumber>()?;
    u16::try_from(n.to_i64()?).ok()
}

fn get_dict_string(dict: &CFDictionary, key_str: &str) -> Option<String> {
    let key = CFString::new(key_str);
    let val_ptr = dict.find(key.as_CFTypeRef() as *const _)?;
    let cf_type = unsafe {
        system_configuration::core_foundation::base::CFType::wrap_under_get_rule(*val_ptr)
    };
    cf_type.downcast::<CFString>().map(|s| s.to_string())
}

/// Applies only fields that differ from `current`, cutting subprocess spawns significantly.
fn apply_via_networksetup(
    current: Option<&NetworkServiceProxy>,
    target: &NetworkServiceProxy,
) -> RouteResult<()> {
    let svc = &target.service_name;

    let http_same = current.is_some_and(|c| {
        c.http_enabled == target.http_enabled
            && (!target.http_enabled
                || (c.http_host == target.http_host && c.http_port == target.http_port))
    });
    if !http_same {
        if target.http_enabled {
            let host = target.http_host.as_deref().unwrap_or("127.0.0.1");
            let port = target.http_port.unwrap_or(7890).to_string();
            run_networksetup(&["-setwebproxy", svc, host, &port])?;
            run_networksetup(&["-setwebproxystate", svc, "on"])?;
        } else {
            run_networksetup(&["-setwebproxystate", svc, "off"])?;
        }
    }

    let https_same = current.is_some_and(|c| {
        c.https_enabled == target.https_enabled
            && (!target.https_enabled
                || (c.https_host == target.https_host && c.https_port == target.https_port))
    });
    if !https_same {
        if target.https_enabled {
            let host = target.https_host.as_deref().unwrap_or("127.0.0.1");
            let port = target.https_port.unwrap_or(7890).to_string();
            run_networksetup(&["-setsecurewebproxy", svc, host, &port])?;
            run_networksetup(&["-setsecurewebproxystate", svc, "on"])?;
        } else {
            run_networksetup(&["-setsecurewebproxystate", svc, "off"])?;
        }
    }

    let socks_same = current.is_some_and(|c| {
        c.socks_enabled == target.socks_enabled
            && (!target.socks_enabled
                || (c.socks_host == target.socks_host && c.socks_port == target.socks_port))
    });
    if !socks_same {
        if target.socks_enabled {
            let host = target.socks_host.as_deref().unwrap_or("127.0.0.1");
            let port = target.socks_port.unwrap_or(7890).to_string();
            run_networksetup(&["-setsocksfirewallproxy", svc, host, &port])?;
            run_networksetup(&["-setsocksfirewallproxystate", svc, "on"])?;
        } else {
            run_networksetup(&["-setsocksfirewallproxystate", svc, "off"])?;
        }
    }

    let pac_same = current.is_some_and(|c| {
        c.pac_enabled == target.pac_enabled
            && (!target.pac_enabled || c.pac_url == target.pac_url)
    });
    if !pac_same {
        if target.pac_enabled {
            if let Some(ref url) = target.pac_url {
                run_networksetup(&["-setautoproxyurl", svc, url])?;
            }
            run_networksetup(&["-setautoproxystate", svc, "on"])?;
        } else {
            run_networksetup(&["-setautoproxystate", svc, "off"])?;
        }
    }

    let bypass_same = current.is_some_and(|c| c.bypass_domains == target.bypass_domains);
    if !bypass_same {
        let filtered_bypass: Vec<&str> = target
            .bypass_domains
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && !s.starts_with('-') && !s.eq_ignore_ascii_case("Empty"))
            .collect();
        if filtered_bypass.is_empty() {
            run_networksetup(&["-setproxybypassdomains", svc, "Empty"])?;
        } else {
            let mut args: Vec<&str> = Vec::with_capacity(2 + filtered_bypass.len());
            args.push("-setproxybypassdomains");
            args.push(svc);
            args.extend(filtered_bypass);
            run_networksetup(&args)?;
        }
    }

    Ok(())
}

fn run_networksetup(args: &[&str]) -> RouteResult<()> {
    let out = Command::new("/usr/sbin/networksetup")
        .args(args)
        .output()
        .map_err(|e| {
            RouteError::new(
                FailureStage::SystemProxyWrite,
                "Failed invoking macOS networksetup",
            )
            .with_detail(e.to_string())
        })?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        let lower = detail.to_lowercase();
        let stage = if lower.contains("canceled")
            || lower.contains("cancelled")
            || lower.contains("not authorized")
            || lower.contains("authentication")
        {
            FailureStage::SystemProxyAuth
        } else {
            FailureStage::SystemProxyWrite
        };
        return Err(RouteError::new(
            stage,
            format!(
                "macOS rejected networksetup {}",
                args.first().copied().unwrap_or("")
            ),
        )
        .with_detail(detail));
    }

    Ok(())
}

#[cfg(test)]
#[test]
#[ignore = "read-only comparison against the host's active primary network service"]
fn committed_and_live_primary_proxy_agree() {
    let iface = read_primary_interface_via_sc().expect("primary interface");
    let live = MacOsSystemProxyBackend.list_services().unwrap();
    let saved = MacOsSystemProxyBackend
        .committed_services()
        .unwrap()
        .unwrap();
    let primary = live
        .iter()
        .find(|s| s.is_active && s.interface_name.as_ref() == Some(&iface))
        .or_else(|| {
            live.iter()
                .find(|s| s.is_active && s.service_name == "Wi-Fi")
        })
        .expect("primary service");
    let prefs = saved
        .iter()
        .find(|s| s.service_id == primary.service_id)
        .expect("committed service");
    assert!(crate::ledger::proxy_settings_match(primary, prefs));
}
