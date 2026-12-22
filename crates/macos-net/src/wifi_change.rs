//! Classify Wi-Fi notifications on the SC run loop. Values never leave this
//! thread. A missing identity, a new interface or any unfamiliar change must
//! take the full network-change path.
use std::collections::HashMap;
use system_configuration::core_foundation::{
    base::{CFType, TCFType},
    boolean::CFBoolean,
    data::CFData,
    dictionary::CFDictionary,
    string::CFString,
};

type Fields = HashMap<String, CFType>;

fn fields(dict: &CFDictionary) -> Option<Fields> {
    let (keys, values) = dict.get_keys_and_values();
    let mut fields = Fields::new();
    for (key, value) in keys.into_iter().zip(values) {
        // SAFETY: both pointers belong to the live SC property-list dictionary.
        // Retain the CF objects and check their types before inspecting them.
        let key = unsafe { CFType::wrap_under_get_rule(key) }
            .downcast::<CFString>()?
            .to_string();
        fields.insert(key, unsafe { CFType::wrap_under_get_rule(value) });
    }
    Some(fields)
}

fn snapshot(key: &str, read: &mut impl FnMut(&str) -> Option<CFDictionary>) -> Option<Fields> {
    let mut fields = fields(&read(key)?)?;
    // A scan can publish the same Busy value more than once. Require a valid
    // flag but compare the network itself, including on duplicate callbacks.
    fields.remove("Busy")?.downcast::<CFBoolean>()?;
    fields.remove("BusyUI");
    fields.remove("AutoJoinTimestamp");
    let ssid = fields.get("SSID")?.downcast::<CFData>()?;
    let bssid = fields.get("BSSID")?.downcast::<CFData>()?;
    if !(1..=32).contains(&ssid.len())
        || matches!(ssid.bytes(), b"<redacted>" | b"<private>")
        || bssid.len() != 6
        || bssid.bytes()[0] & 1 != 0
        || bssid.bytes() == [0; 6]
    {
        return None;
    }
    // A masked BSSID is not proof of identity. Also check the attached
    // network for unmasked BSSIDs, since DHCP can change under the same AP.
    let prefix = key.strip_suffix("/AirPort")?;
    let link = read(&format!("{prefix}/Link"))?;
    let active = link.find(CFString::new("Active").as_CFTypeRef())?;
    // SAFETY: Active is a property-list value owned by link.
    if !bool::from(unsafe { CFType::wrap_under_get_rule(*active) }.downcast::<CFBoolean>()?) {
        return None;
    }
    fields.insert("route/link".into(), link.as_CFType());
    let mut routed = false;
    for family in ["IPv4", "IPv6"] {
        if let Some(ip) = read(&format!("{prefix}/{family}")) {
            let addresses = ip.find(CFString::new("Addresses").as_CFTypeRef())?;
            // SAFETY: the dictionary retains its address array.
            let list = unsafe { CFType::wrap_under_get_rule(*addresses) }
                .downcast::<system_configuration::core_foundation::array::CFArray>()?;
            if list.is_empty() {
                return None;
            }
            fields.insert(format!("route/{family}"), ip.as_CFType());
        }
        // Local addresses (especially IPv6) need not have a global route.
        // Keep both sets in the comparison, including presence/absence.
        if let Some(global) = read(&format!("State:/Network/Global/{family}")) {
            if global.is_empty() {
                return None;
            }
            routed |= fields.contains_key(&format!("route/{family}"));
            fields.insert(format!("global/{family}"), global.as_CFType());
        }
    }
    if !routed {
        return None;
    }
    let dns = read("State:/Network/Global/DNS")?;
    if dns.is_empty() {
        return None;
    }
    fields.insert("global/DNS".into(), dns.as_CFType());
    Some(fields)
}

// Only AirPort notifications from these auxiliary radios can accompany
// a scan. Never suppress global, proxy or unknown interface changes.
const AUXILIARY: [&str; 3] = [
    "State:/Network/Interface/awdl0/AirPort",
    "State:/Network/Interface/llw0/AirPort",
    "State:/Network/Interface/nan0/AirPort",
];

#[derive(Default)]
pub(super) struct WifiChanges(Option<(String, Fields)>);

impl WifiChanges {
    pub(super) fn metadata_only(
        &mut self,
        keys: &[String],
        mut read: impl FnMut(&str) -> Option<CFDictionary>,
    ) -> bool {
        let previous = self.0.take();
        if keys.is_empty() {
            return false;
        }
        let mut primary = None;
        for key in keys {
            if AUXILIARY.contains(&key.as_str()) {
                // An auxiliary radio carrying a Wi-Fi identity is unfamiliar.
                let Some(aux) = read(key).as_ref().and_then(fields) else {
                    return false;
                };
                if aux.contains_key("SSID") || aux.contains_key("BSSID") {
                    return false;
                }
                continue;
            }
            let Some(index) = key
                .strip_prefix("State:/Network/Interface/en")
                .and_then(|s| s.strip_suffix("/AirPort"))
            else {
                return false;
            };
            if index.is_empty()
                || !index.bytes().all(|b| b.is_ascii_digit())
                || primary.is_some_and(|other| other != key)
            {
                return false;
            }
            primary = Some(key);
        }
        // For an auxiliary-only batch re-read the last Wi-Fi interface.
        // Without a baseline or a complete live snapshot, recheck the route.
        let Some(key) = primary.or_else(|| previous.as_ref().map(|(k, _)| k)) else {
            return false;
        };
        let Some(next) = snapshot(key, &mut read) else {
            return false;
        };
        let unchanged = previous
            .as_ref()
            .is_some_and(|(last, state)| last == key && *state == next);
        self.0 = Some((key.clone(), next));
        unchanged
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use system_configuration::core_foundation::array::CFArray;

    fn wifi(ssid: &[u8], bssid: u8, busy: bool, channel: &str) -> CFDictionary {
        CFDictionary::from_CFType_pairs(&[
            (CFString::new("SSID"), CFData::from_buffer(ssid).as_CFType()),
            (
                CFString::new("BSSID"),
                CFData::from_buffer(&if bssid == 0 {
                    [2, 0, 0, 0, 0, 0]
                } else {
                    [0, 1, 2, 3, 4, bssid]
                })
                .as_CFType(),
            ),
            (CFString::new("Busy"), CFBoolean::from(busy).as_CFType()),
            (CFString::new("BusyUI"), CFBoolean::from(busy).as_CFType()),
            (
                CFString::new("AutoJoinTimestamp"),
                CFString::new(if busy { "1" } else { "2" }).as_CFType(),
            ),
            (CFString::new("CHANNEL"), CFString::new(channel).as_CFType()),
        ])
        .into_untyped()
    }

    #[test]
    fn masked_wifi_accepts_repeat_only_with_matching_live_network() {
        let keys = ["State:/Network/Interface/en0/AirPort".to_string()];
        let mut changes = WifiChanges::default();
        let mut sample = |busy, active, addr: &str, route: &str, dns: Option<&str>| {
            changes.metadata_only(&keys, |k| {
                Some(match k {
                    "State:/Network/Interface/en0/AirPort" => wifi(b"x", 0, busy, "36"),
                    "State:/Network/Interface/en0/Link" => {
                        single("Active", CFBoolean::from(active).as_CFType())
                    }
                    "State:/Network/Interface/en0/IPv4" => single(
                        "Addresses",
                        CFArray::from_CFTypes(&[CFString::new(addr)]).as_CFType(),
                    ),
                    "State:/Network/Global/IPv4" => {
                        single("Router", CFString::new(route).as_CFType())
                    }
                    "State:/Network/Global/DNS" => {
                        single("ServerAddresses", CFString::new(dns?).as_CFType())
                    }
                    _ => return None,
                })
            })
        };
        assert!(!sample(true, true, "a", "r", Some("d")));
        assert!(sample(false, true, "a", "r", Some("d")));
        assert!(sample(false, true, "a", "r", Some("d")));
        assert!(!sample(true, true, "b", "r", Some("d")));
        assert!(!sample(false, true, "b", "s", Some("d")));
        assert!(!sample(true, true, "b", "s", Some("e")));
        assert!(!sample(false, true, "b", "s", None));
        assert!(!sample(true, true, "b", "s", Some("e")));
        assert!(!sample(false, false, "b", "s", Some("e")));
    }

    fn single(key: &str, value: CFType) -> CFDictionary {
        CFDictionary::from_CFType_pairs(&[(CFString::new(key), value)]).into_untyped()
    }

    fn network(key: &str, addr: &str, v4: bool, v6: bool) -> Option<CFDictionary> {
        Some(match key {
            "State:/Network/Interface/en0/Link" => {
                single("Active", CFBoolean::from(true).as_CFType())
            }
            "State:/Network/Interface/en0/IPv4" => single(
                "Addresses",
                CFArray::from_CFTypes(&[CFString::new("192.0.2.2")]).as_CFType(),
            ),
            "State:/Network/Interface/en0/IPv6" => single(
                "Addresses",
                CFArray::from_CFTypes(&[CFString::new(addr)]).as_CFType(),
            ),
            "State:/Network/Global/IPv4" if v4 => {
                single("Router", CFString::new("192.0.2.1").as_CFType())
            }
            "State:/Network/Global/IPv6" if v6 => {
                single("Router", CFString::new("fe80::1").as_CFType())
            }
            "State:/Network/Global/DNS" => {
                single("ServerAddresses", CFString::new("dns").as_CFType())
            }
            _ => return None,
        })
    }

    #[test]
    fn local_addresses_without_default_routes_and_auxiliary_scans() {
        let mut changes = WifiChanges::default();
        let key = "State:/Network/Interface/en0/AirPort".to_owned();
        let aux = AUXILIARY[0].to_owned();
        let mut sample = |keys: &[String], busy, addr: &str, v4, v6| {
            changes.metadata_only(keys, |k| {
                if k == key {
                    Some(wifi(b"x", 0, busy, "36"))
                } else if AUXILIARY.contains(&k) {
                    Some(single("AirPlay", CFBoolean::from(false).as_CFType()))
                } else {
                    network(k, addr, v4, v6)
                }
            })
        };
        let one = std::slice::from_ref(&key);
        let aux_only = std::slice::from_ref(&aux);
        assert!(!sample(aux_only, false, "a", true, false));
        assert!(!sample(one, false, "a", true, false));
        assert!(sample(one, true, "a", true, false));
        assert!(sample(&[aux.clone(), key.clone()], true, "a", true, false));
        assert!(sample(aux_only, false, "a", true, false));
        assert!(!sample(aux_only, false, "b", true, false));
        assert!(!sample(one, true, "b", true, true));
        assert!(sample(one, true, "b", true, true));
        assert!(!sample(one, false, "b", false, true));
        assert!(sample(one, true, "b", false, true));
        assert!(!sample(one, false, "b", false, false));
        assert!(!sample(one, true, "b", false, false));
        assert!(!sample(one, true, "b", true, false));
        assert!(!sample(
            &[aux.clone(), "State:/Network/Global/DNS".into()],
            true,
            "b",
            true,
            false
        ));
    }

    #[test]
    fn auxiliary_notifications_need_an_unchanged_live_wifi_baseline() {
        let mut changes = WifiChanges::default();
        let key = "State:/Network/Interface/en0/AirPort".to_owned();
        let primary = std::slice::from_ref(&key);
        let mut sample = |keys: &[String], aux_identity: bool, live: bool| {
            changes.metadata_only(keys, |k| match k {
                k if k == key => live.then(|| wifi(b"active", 0, false, "36")),
                k if AUXILIARY.contains(&k) && aux_identity => Some(wifi(b"other", 1, true, "40")),
                k if AUXILIARY.contains(&k) => {
                    Some(single("AirPlay", CFBoolean::from(false).as_CFType()))
                }
                _ => network(k, "a", true, false),
            })
        };
        assert!(!sample(primary, false, true));
        assert!(sample(primary, false, true));
        for aux in AUXILIARY {
            let batch = [key.clone(), aux.to_owned()];
            assert!(sample(&batch, false, true));
            assert!(!sample(&batch, true, true));
            assert!(!sample(primary, false, true));
            assert!(!sample(&batch[1..], false, false));
            assert!(!sample(primary, false, true));
        }
        assert!(!sample(
            &[key.clone(), "State:/Network/Interface/en2/AirPort".into()],
            false,
            true
        ));
        assert!(!sample(primary, false, true));
    }

    #[test]
    fn only_proven_same_wifi_is_metadata() {
        let mut changes = WifiChanges::default();
        let key = "State:/Network/Interface/en0/AirPort".to_owned();
        let one = std::slice::from_ref(&key);
        let mut sample = |ssid: &[u8], ap, busy, channel: &str| {
            changes.metadata_only(one, |k| {
                if k == key {
                    Some(wifi(ssid, ap, busy, channel))
                } else {
                    network(k, "a", true, false)
                }
            })
        };
        assert!(!sample(b"A", 1, true, "36"));
        assert!(sample(b"A", 1, false, "36"));
        assert!(!sample(b"B", 1, false, "36"));
        assert!(!sample(b"B", 2, true, "36"));
        assert!(!sample(b"B", 2, true, "40"));
        assert!(!sample(b"", 2, true, "40"));
        assert!(!sample(b"B", 2, true, "40"));
        assert!(!changes.metadata_only(one, |_| None));
        assert!(!changes.metadata_only(one, |_| Some(wifi(b"B", 2, true, "40"))));
        assert!(
            !changes.metadata_only(&[key.replace("en0", "en1")], |_| Some(wifi(
                b"B", 2, true, "40"
            )))
        );
        for suffix in ["IPv4", "IPv6", "DNS", "Proxies"] {
            assert!(!changes.metadata_only(
                &[key.clone(), format!("State:/Network/Global/{suffix}")],
                |_| Some(wifi(b"B", 2, false, "40"))
            ));
        }
    }
}
