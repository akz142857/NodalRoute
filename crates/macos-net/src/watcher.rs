use std::thread;

#[cfg(target_os = "macos")]
#[path = "wifi_change.rs"]
mod wifi_change;

#[cfg(target_os = "macos")]
use system_configuration::core_foundation::{
    array::CFArray,
    runloop::{CFRunLoop, kCFRunLoopCommonModes},
    string::CFString,
};
#[cfg(target_os = "macos")]
use system_configuration::dynamic_store::{SCDynamicStoreBuilder, SCDynamicStoreCallBackContext};
use tokio::sync::mpsc::UnboundedSender;

#[derive(Debug, Clone)]
pub enum NetworkChangeEvent {
    ProxiesChanged(Vec<String>),
    WifiMetadataChanged,
    InterfaceOrWifiChanged(Vec<String>),
}

#[cfg(windows)]
pub fn spawn_network_watcher(tx: UnboundedSender<NetworkChangeEvent>) {
    use crate::sysproxy::{NativeSystemProxyBackend, SystemProxyBackend};
    thread::spawn(move || {
        let mut previous = NativeSystemProxyBackend.list_services().ok();
        while !tx.is_closed() {
            thread::sleep(std::time::Duration::from_secs(3));
            if let Ok(next) = NativeSystemProxyBackend.list_services()
                && previous.as_ref() != Some(&next)
            {
                previous = Some(next);
                let _ = tx.send(NetworkChangeEvent::ProxiesChanged(vec!["WinINet".into()]));
            }
        }
    });
}

#[cfg(target_os = "macos")]
/// Starts a native `SCDynamicStore` RunLoop watcher on a dedicated background thread
/// so Wi-Fi transitions and external proxy mutations trigger immediate reconciliation.
pub fn spawn_network_watcher(tx: UnboundedSender<NetworkChangeEvent>) {
    thread::Builder::new()
        .name("nodalroute-sc-watcher".to_string())
        .spawn(move || {
            type WatchContext = (
                UnboundedSender<NetworkChangeEvent>,
                wifi_change::WifiChanges,
            );
            let ctx = SCDynamicStoreCallBackContext {
                callout: |store, changed_keys, (sender, wifi): &mut WatchContext| {
                    if sender.is_closed() {
                        CFRunLoop::get_current().stop();
                        return;
                    }
                    let keys: Vec<String> = changed_keys.iter().map(|k| k.to_string()).collect();
                    let is_proxy = keys.iter().any(|k| k.contains("Proxies"));
                    if keys.iter().any(|k| !k.contains("Proxies")) {
                        let event = if wifi
                            .metadata_only(&keys, |key| store.get(CFString::new(key))?.downcast())
                        {
                            NetworkChangeEvent::WifiMetadataChanged
                        } else {
                            NetworkChangeEvent::InterfaceOrWifiChanged(keys.clone())
                        };
                        if sender.send(event).is_err() {
                            CFRunLoop::get_current().stop();
                            return;
                        }
                    }
                    if is_proxy
                        && sender
                            .send(NetworkChangeEvent::ProxiesChanged(keys))
                            .is_err()
                    {
                        CFRunLoop::get_current().stop();
                    }
                },
                info: (tx, wifi_change::WifiChanges::default()),
            };

            let Some(store) = SCDynamicStoreBuilder::new("NodalRoute-watcher")
                .callback_context(ctx)
                .build()
            else {
                tracing::warn!("Failed creating SCDynamicStore watcher");
                return;
            };

            let keys = CFArray::from_CFTypes(&[
                CFString::new("State:/Network/Global/Proxies"),
                CFString::new("State:/Network/Global/IPv4"),
                CFString::new("State:/Network/Global/IPv6"),
                CFString::new("State:/Network/Global/DNS"),
            ]);
            let patterns = CFArray::from_CFTypes(&[
                CFString::new("Setup:/Network/Service/.*/Proxies"),
                CFString::new("State:/Network/Interface/.*/AirPort"),
            ]);

            if !store.set_notification_keys(&keys, &patterns) {
                tracing::warn!("Failed registering SCDynamicStore notification keys");
                return;
            }

            let Some(source) = store.create_run_loop_source() else {
                tracing::warn!("Failed creating CFRunLoopSource for SCDynamicStore");
                return;
            };

            let rl = CFRunLoop::get_current();
            unsafe {
                rl.add_source(&source, kCFRunLoopCommonModes);
            }
            CFRunLoop::run_current();
        })
        .ok();
}
