//! WinINet default LAN connection for the current user. No machine-wide WinHTTP changes.
use super::SystemProxyBackend;
use core_model::{
    FailureStage, NetworkServiceProxy, RouteError, RouteResult, network::WinInetProxy,
};
use std::ptr::{addr_of_mut, null};
use windows_sys::Win32::{Foundation::GlobalFree, Networking::WinInet::*};

#[derive(Debug, Default)]
pub struct NativeSystemProxyBackend;

pub fn read_primary_interface_via_sc() -> Option<String> {
    Some("WinINet".into())
}

fn option(id: u32) -> INTERNET_PER_CONN_OPTIONW {
    INTERNET_PER_CONN_OPTIONW {
        dwOption: id,
        ..Default::default()
    }
}

fn list(options: &mut [INTERNET_PER_CONN_OPTIONW]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        dwOptionCount: options.len() as u32,
        pOptions: options.as_mut_ptr(),
        ..Default::default()
    }
}

// SAFETY: only for string options returned by a successful InternetQueryOptionW.
unsafe fn take_string(item: INTERNET_PER_CONN_OPTIONW) -> RouteResult<String> {
    unsafe {
        let ptr = item.Value.pszValue;
        if ptr.is_null() {
            return Ok(String::new());
        }
        let mut len = 0;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let value = String::from_utf16(std::slice::from_raw_parts(ptr, len));
        GlobalFree(ptr.cast());
        value.map_err(|_| RouteError::new(FailureStage::SystemProxyRead, "Invalid WinINet text"))
    }
}

fn query() -> RouteResult<NetworkServiceProxy> {
    let mut options = [
        option(INTERNET_PER_CONN_FLAGS_UI),
        option(INTERNET_PER_CONN_PROXY_SERVER),
        option(INTERNET_PER_CONN_PROXY_BYPASS),
        option(INTERNET_PER_CONN_AUTOCONFIG_URL),
    ];
    let mut request = list(&mut options);
    let mut size = request.dwSize;
    // SAFETY: request and its options remain live for the synchronous query.
    let (flags, server, bypass, pac) = unsafe {
        if InternetQueryOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            addr_of_mut!(request).cast(),
            &mut size,
        ) == 0
        {
            return Err(
                RouteError::new(FailureStage::SystemProxyRead, "WinINet query failed")
                    .with_detail(std::io::Error::last_os_error().to_string()),
            );
        }
        (
            options[0].Value.dwValue,
            take_string(options[1]),
            take_string(options[2]),
            take_string(options[3]),
        )
    };
    let (server, bypass, pac) = (server?, bypass?, pac?);
    let enabled = flags & PROXY_TYPE_PROXY != 0;
    let endpoint = |protocol: &str| {
        let addr = if server.contains('=') {
            server
                .split(';')
                .filter_map(|part| part.trim().split_once('='))
                .find(|(k, _)| k.eq_ignore_ascii_case(protocol))
                .map(|(_, v)| v)?
        } else if protocol != "socks" {
            server.as_str()
        } else {
            return None;
        };
        let (host, port) = addr.rsplit_once(':')?;
        Some((host.to_owned(), port.parse::<u16>().ok()?))
    };
    let (http_host, http_port) = endpoint("http").unzip();
    let (https_host, https_port) = endpoint("https").unzip();
    let (socks_host, socks_port) = endpoint("socks").unzip();
    Ok(NetworkServiceProxy {
        service_id: "wininet-lan".into(),
        service_name: "Windows".into(),
        interface_name: read_primary_interface_via_sc(),
        is_active: true,
        http_enabled: enabled && (http_host.is_some() || !server.contains('=')),
        http_host,
        http_port,
        https_enabled: enabled && https_host.is_some(),
        https_host,
        https_port,
        socks_enabled: enabled && socks_host.is_some(),
        socks_host,
        socks_port,
        pac_enabled: flags & PROXY_TYPE_AUTO_PROXY_URL != 0,
        pac_url: (!pac.is_empty()).then_some(pac),
        bypass_domains: bypass
            .split(';')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        wininet: Some(WinInetProxy {
            flags,
            server,
            bypass,
        }),
    })
}

pub(super) fn manage(target: &mut NetworkServiceProxy, port: u16) {
    target.socks_enabled = false;
    target.socks_host = None;
    target.socks_port = None;
    target.wininet = Some(WinInetProxy {
        flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
        server: format!("127.0.0.1:{port}"),
        bypass: target.bypass_domains.join(";"),
    });
}

fn wide(s: &str) -> RouteResult<Vec<u16>> {
    if s.contains('\0') {
        return Err(RouteError::new(
            FailureStage::SystemProxyWrite,
            "Invalid WinINet string",
        ));
    }
    Ok(s.encode_utf16().chain([0]).collect())
}

impl SystemProxyBackend for NativeSystemProxyBackend {
    fn list_services(&self) -> RouteResult<Vec<NetworkServiceProxy>> {
        Ok(vec![query()?])
    }

    fn apply_service_proxy(
        &self,
        current: Option<&NetworkServiceProxy>,
        target: &NetworkServiceProxy,
    ) -> RouteResult<()> {
        let raw = target.wininet.as_ref().ok_or_else(|| {
            RouteError::new(FailureStage::SystemProxyWrite, "Missing WinINet snapshot")
        })?;
        let mut server = wide(&raw.server)?;
        let mut bypass = wide(&raw.bypass)?;
        // Only toggle the PAC flag. Leave the existing URL intact, including
        // the distinction between no URL and an invalid empty URL.
        let mut options = [
            option(INTERNET_PER_CONN_FLAGS),
            option(INTERNET_PER_CONN_PROXY_SERVER),
            option(INTERNET_PER_CONN_PROXY_BYPASS),
        ];
        options[0].Value.dwValue = raw.flags;
        options[1].Value.pszValue = server.as_mut_ptr();
        options[2].Value.pszValue = bypass.as_mut_ptr();
        let mut request = list(&mut options);
        if current != Some(&query()?) {
            return Err(RouteError::new(
                FailureStage::SystemProxyWrite,
                "WinINet settings changed externally",
            ));
        }
        // SAFETY: options and both NUL-terminated strings outlive this synchronous write.
        unsafe {
            if InternetSetOptionW(
                null(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                addr_of_mut!(request).cast(),
                request.dwSize,
            ) == 0
            {
                return Err(RouteError::new(
                    FailureStage::SystemProxyWrite,
                    "WinINet update failed",
                )
                .with_detail(format!(
                    "{} (option {})",
                    std::io::Error::last_os_error(),
                    request.dwOptionError
                )));
            }
            InternetSetOptionW(null(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
            InternetSetOptionW(null(), INTERNET_OPTION_REFRESH, null(), 0);
        }
        Ok(())
    }
}

#[test]
#[ignore = "changes current user proxy on disposable CI runners only"]
fn windows_proxy_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.json");
    let controller = crate::SystemProxyController::new(NativeSystemProxyBackend);
    let before = query().unwrap();
    controller.enable_system_proxy(&path, &[], 57890).unwrap();
    let during = query().unwrap();
    controller.restore_from_ledger(&path).unwrap();
    assert_eq!(query().unwrap(), before);
    assert_eq!(during.http_port, Some(57890));
    assert!(during.http_enabled && during.https_enabled && !during.pac_enabled);
    assert!(!path.exists());

    // Simulate another application's change. Restore must relinquish ownership.
    controller.enable_system_proxy(&path, &[], 57890).unwrap();
    let mut outside = query().unwrap();
    manage(&mut outside, 57891);
    NativeSystemProxyBackend
        .apply_service_proxy(Some(&during), &outside)
        .unwrap();
    let changed = query().unwrap();
    let report = controller.restore_from_ledger(&path).unwrap();
    let preserved = query().unwrap();
    NativeSystemProxyBackend
        .apply_service_proxy(Some(&preserved), &before)
        .unwrap();
    assert_eq!(query().unwrap(), before);
    assert!(!report.conflicts.is_empty());
    assert_eq!(changed, preserved);
    assert_eq!(preserved.http_port, Some(57891));
}
