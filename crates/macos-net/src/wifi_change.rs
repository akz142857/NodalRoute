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

struct WifiState {
    stable: Fields,
    busy: bool,
}

fn snapshot(key: &str, read: &mut impl FnMut(&str) -> Option<CFDictionary>) -> Option<WifiState> {
    let mut fields = fields(&read(key)?)?;
    let busy = bool::from(fields.remove("Busy")?.downcast::<CFBoolean>()?);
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
    // macOS can mask the BSSID. Never use the placeholder as evidence
    // of network identity. Also require an active link, assigned address,
    // the same interface configuration, global routes and resolver.
    if bssid.bytes() == [2, 0, 0, 0, 0, 0] {
        let prefix = key.strip_suffix("/AirPort")?;
        let link = read(&format!("{prefix}/Link"))?;
        let active = link.find(CFString::new("Active").as_CFTypeRef())?;
        // SAFETY: Active is a property-list value owned by link.
        if !bool::from(unsafe { CFType::wrap_under_get_rule(*active) }.downcast::<CFBoolean>()?) {
            return None;
        }
        fields.insert("route/link".into(), link.as_CFType());
        let mut assigned = false;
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
                fields.insert(
                    format!("global/{family}"),
                    read(&format!("State:/Network/Global/{family}"))?.as_CFType(),
                );
                assigned = true;
            }
        }
        if !assigned {
            return None;
        }
        fields.insert(
            "global/DNS".into(),
            read("State:/Network/Global/DNS")?.as_CFType(),
        );
    }
    Some(WifiState {
        stable: fields,
        busy,
    })
}

#[derive(Default)]
pub(super) struct WifiChanges(HashMap<String, WifiState>);

impl WifiChanges {
    pub(super) fn metadata_only(
        &mut self,
        keys: &[String],
        mut read: impl FnMut(&str) -> Option<CFDictionary>,
    ) -> bool {
        let mut unchanged = !keys.is_empty();
        for key in keys {
            if !key.starts_with("State:/Network/Interface/") || !key.ends_with("/AirPort") {
                unchanged = false;
                continue;
            }
            let Some(next) = snapshot(key, &mut read) else {
                self.0.remove(key);
                unchanged = false;
                continue;
            };
            unchanged &= self
                .0
                .get(key)
                .is_some_and(|last| last.stable == next.stable && last.busy != next.busy);
            self.0.insert(key.clone(), next);
        }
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
    fn masked_wifi_requires_busy_transition_and_matching_live_network() {
        let keys = ["State:/Network/Interface/en0/AirPort".to_string()];
        let mut changes = WifiChanges::default();
        let single = |key: &str, value: CFType| {
            CFDictionary::from_CFType_pairs(&[(CFString::new(key), value)]).into_untyped()
        };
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
        assert!(!sample(false, true, "a", "r", Some("d")));
        assert!(!sample(true, true, "b", "r", Some("d")));
        assert!(!sample(false, true, "b", "s", Some("d")));
        assert!(!sample(true, true, "b", "s", Some("e")));
        assert!(!sample(false, true, "b", "s", None));
        assert!(!sample(true, true, "b", "s", Some("e")));
        assert!(!sample(false, false, "b", "s", Some("e")));
    }

    #[test]
    fn only_proven_same_wifi_is_metadata() {
        let mut changes = WifiChanges::default();
        let key = "State:/Network/Interface/en0/AirPort".to_owned();
        let one = std::slice::from_ref(&key);
        let mut sample = |ssid: &[u8], ap, busy, channel: &str| {
            changes.metadata_only(one, |_| Some(wifi(ssid, ap, busy, channel)))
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
