//! Synthetic, offline interop fixture for experiments/ios-kernel/local_profiles.py.
use serde_json::{Value, json};
use sync_backup::{BackupBundle, decrypt_backup_bundle, encrypt_backup_bundle};

fn main() {
    const PASSWORD: &str = "Synthetic test only 37";
    match std::env::args().nth(1).as_deref() {
        Some("generate") => {
            let bundle = BackupBundle {
                version: 1,
                exported_at: "2026-12-28T00:00:00Z".into(),
                settings: json!({"mixed_port": 12345}),
                overrides: json!([{"id":"untrusted"}]),
                profiles: json!([
                    {"name":"First", "raw":"ss://aes-128-gcm:first@one.test:443#First"},
                    {"name":"Second", "raw":"ss://aes-256-gcm:second@two.test:443#Second",
                        "remote_url":"https://sub.test/private"}
                ]),
            };
            let output = encrypt_backup_bundle(&bundle, PASSWORD).unwrap();
            serde_json::to_writer(std::io::stdout(), &output).unwrap();
        }
        Some("verify") => {
            let input = serde_json::from_reader(std::io::stdin()).unwrap();
            let bundle = decrypt_backup_bundle(&input, PASSWORD).unwrap();
            assert_eq!(bundle.version, 2);
            assert_eq!(bundle.settings, json!({"profiles_only":true}));
            assert_eq!(bundle.overrides, json!([]));
            let profiles = bundle.profiles.as_array().unwrap();
            assert_eq!(profiles.len(), 1);
            assert_eq!(profiles[0]["name"], "Second");
            assert_eq!(profiles[0].as_object().unwrap().len(), 2);
            let raw: Value = serde_json::from_str(profiles[0]["raw"].as_str().unwrap()).unwrap();
            assert_eq!(raw["outbounds"][0]["server"], "two.test");
            assert_eq!(raw["outbounds"][0]["password"], "second");
            println!("Rust v1 -> Swift -> Rust profile-only v2 passed");
        }
        _ => panic!("expected generate or verify"),
    }
}
