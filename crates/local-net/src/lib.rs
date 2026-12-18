pub mod interfaces;
pub mod lan_radar;
pub mod platform;
pub mod port_owner;
pub mod sockets;
pub mod stealth;
pub mod tailscale;
pub mod toolbox;

/// Normalizes a macOS ARP MAC address (which may omit leading zeros, e.g. `a:1b:c:0:1:2`)
/// into standard uppercase colon-separated `XX:XX:XX:XX:XX:XX`.
pub fn normalize_mac(raw: &str) -> String {
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() != 6 {
        return raw.trim().to_ascii_uppercase();
    }
    parts
        .into_iter()
        .map(|p| {
            let clean = p.trim();
            if clean.len() == 1 {
                format!("0{}", clean.to_ascii_uppercase())
            } else {
                clean.to_ascii_uppercase()
            }
        })
        .collect::<Vec<_>>()
        .join(":")
}

/// Checks if the MAC address has the IEEE 802 Locally Administered (LAA) bit set
/// (typical of iOS/macOS Private Wi-Fi Address or randomized MACs).
pub fn is_locally_administered_mac(mac: &str) -> bool {
    let norm = normalize_mac(mac);
    let Some(first_hex) = norm.split(':').next() else {
        return false;
    };
    u8::from_str_radix(first_hex, 16)
        .map(|b| (b & 0x02) != 0)
        .unwrap_or(false)
}

/// Atomically writes JSON to `path` with `0o600` owner-only permissions (Invariant I2).
/// Uses an `O_CREAT | O_EXCL` 0600 tempfile in the target directory + `fsync` + atomic rename.
pub(crate) fn write_json_atomic_0600<T: serde::Serialize>(path: &std::path::Path, val: &T) {
    use std::io::Write;
    let Some(parent) = path.parent() else {
        return;
    };
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) {
        return;
    }
    let _ = std::fs::create_dir_all(parent);
    let Ok(bytes) = serde_json::to_vec_pretty(val) else {
        return;
    };
    let Ok(mut tmp) = tempfile::NamedTempFile::new_in(parent) else {
        return;
    };
    if tmp.write_all(&bytes).is_ok() && tmp.as_file().sync_all().is_ok() {
        let _ = tmp.persist(path);
    }
}

/// Lightweight offline OUI prefix lookup for common consumer, Apple, router, NAS, and VM vendors.
pub fn lookup_oui_vendor(mac: &str) -> Option<String> {
    let norm = normalize_mac(mac);
    if !norm.is_ascii() || norm.len() < 8 {
        return None;
    }
    if is_locally_administered_mac(&norm) {
        return Some("私有随机 MAC (Apple/移动端)".to_string());
    }
    let prefix = &norm[..8];
    let vendor = match prefix {
        // Apple
        "00:03:93" | "00:0A:95" | "00:1B:63" | "00:1E:C2" | "00:25:00" | "00:26:BB"
        | "04:0C:CE" | "04:15:52" | "14:10:9F" | "18:AF:61" | "20:C9:D0" | "28:CF:E9"
        | "34:15:9E" | "38:F9:D3" | "3C:07:54" | "40:6C:8F" | "48:D7:05" | "54:26:96"
        | "5C:F9:38" | "60:03:08" | "68:5B:35" | "70:56:81" | "78:31:C1" | "7C:D1:C3"
        | "80:E6:50" | "84:38:35" | "88:66:5A" | "8C:85:90" | "90:72:40" | "98:01:A7"
        | "A4:5E:60" | "A4:83:E7" | "AC:BC:32" | "B0:34:95" | "B8:E8:56" | "BC:52:B7"
        | "C8:2A:14" | "C8:69:CD" | "D0:03:4B" | "D4:9A:20" | "DC:A9:04" | "E0:AC:CB"
        | "E4:CE:8F" | "F0:18:98" | "F0:DB:F8" | "F4:5C:89" | "F8:FF:C2" => "Apple",
        // Ubiquiti
        "00:15:6D" | "00:27:22" | "04:18:D6" | "18:E8:29" | "24:5A:4C" | "24:A4:3C"
        | "44:D9:E7" | "68:72:51" | "74:83:C2" | "78:8A:20" | "80:2A:A8" | "B4:FB:E4"
        | "DC:9F:DB" | "E0:63:DA" | "F0:9F:C2" | "FC:EC:DA" => "Ubiquiti",
        // Synology
        "00:11:32" | "90:09:D0" => "Synology NAS",
        // QNAP
        "00:08:9B" | "24:5E:BE" => "QNAP NAS",
        // Raspberry Pi
        "28:CD:C1" | "2C:CF:67" | "B8:27:EB" | "D8:3A:DD" | "DC:A6:32" | "E4:5F:01" => {
            "Raspberry Pi"
        }
        // ASUS
        "04:42:1A" | "08:60:6E" | "10:7B:44" | "1C:87:2C" | "2C:FD:A1" | "38:D5:47"
        | "40:B0:76" | "50:46:5D" | "60:45:CB" | "70:8B:CD" | "74:D0:2B" | "AC:9E:17"
        | "B0:6E:BF" | "D8:50:E6" | "F0:2F:74" => "ASUS",
        // TP-Link
        "00:27:19" | "14:CC:20" | "1C:3B:F3" | "30:B5:C2" | "50:C7:BF" | "54:AF:97"
        | "60:E3:27" | "74:DA:88" | "84:16:F9" | "98:DA:C4" | "A4:2B:B0" | "B0:4E:26"
        | "C0:25:E9" | "D8:07:B6" | "E8:94:F6" | "F4:F2:6D" => "TP-Link",
        // Xiaomi
        "04:CF:8C" | "14:F6:5A" | "28:6C:07" | "34:CE:00" | "50:64:2B" | "64:09:80"
        | "78:11:DC" | "8C:BE:BE" | "9C:99:A0" | "C4:0B:CB" | "D4:97:0B" | "F0:B4:29" => {
            "Xiaomi"
        }
        // Huawei
        "00:E0:FC" | "04:F9:38" | "10:1B:54" | "24:09:95" | "48:46:FB" | "54:89:98"
        | "70:72:3C" | "88:28:B3" | "AC:E2:15" | "C8:D1:5E" | "E0:24:7F" | "F4:E3:FB" => {
            "Huawei"
        }
        // Cisco / Meraki / Linksys
        "00:0C:29" | "00:50:56" => "VMware",
        "00:1C:42" => "Parallels",
        "08:00:27" => "VirtualBox",
        "52:54:00" => "QEMU / UTM",
        "00:1A:A1" | "00:1B:D5" | "00:26:0B" | "3C:08:F6" | "64:D8:14" | "C8:9C:1D" => "Cisco",
        // Intel / Realtek / Netgear / MikroTik
        "00:1B:21" | "3C:A9:F4" | "68:05:CA" | "80:86:F2" | "A0:36:9F" | "B4:96:91" => "Intel",
        "00:E0:4C" | "52:54:AB" => "Realtek",
        "00:1E:2A" | "28:C6:8E" | "44:94:FC" | "6C:B0:CE" | "A0:40:A0" | "C4:04:15" => "Netgear",
        "08:55:31" | "18:FD:74" | "48:8F:5A" | "64:D1:54" | "74:4D:28" | "CC:2D:E0"
        | "D4:CA:6D" | "E4:8D:8C" => "MikroTik",
        // Espressif IoT
        "24:0A:C4" | "30:AE:A4" | "7C:9E:BD" | "84:CC:A8" | "A4:CF:12" | "EC:FA:BC" => {
            "Espressif IoT"
        }
        // Sonos / Google / Amazon
        "00:0E:58" | "5C:AA:FD" | "78:28:CA" | "94:9F:3E" | "B8:E9:37" => "Sonos",
        "18:B4:30" | "3C:5A:B4" | "54:60:09" | "94:EB:2C" | "F4:F5:D8" => "Google / Nest",
        "00:FC:8B" | "44:65:0D" | "68:37:E9" | "74:C2:46" | "AC:63:BE" | "F0:27:2D" => "Amazon",
        _ => return None,
    };
    Some(vendor.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_macos_short_mac_and_detects_laa_and_oui() {
        assert_eq!(normalize_mac("a:1b:c:0:1:2"), "0A:1B:0C:00:01:02");
        assert!(is_locally_administered_mac("0a:1b:0c:00:01:02"));
        assert!(!is_locally_administered_mac("00:11:32:aa:bb:cc"));
        assert_eq!(
            lookup_oui_vendor("00:11:32:aa:bb:cc").as_deref(),
            Some("Synology NAS")
        );
        assert_eq!(
            lookup_oui_vendor("dc:a6:32:12:34:56").as_deref(),
            Some("Raspberry Pi")
        );
        assert_eq!(lookup_oui_vendor("🇺🇸非法非ASCII字符串"), None);
    }
}
