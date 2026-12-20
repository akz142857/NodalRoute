use super::*;
use std::{os::windows::io::AsRawHandle, ptr::null_mut};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    System::{Diagnostics::ToolHelp::*, Pipes::*, Threading::*},
};
pub type Listener = NamedPipeServer;
fn name(p: &Path) -> String {
    format!(r"\\.\pipe\NodalRoute-{}", digest(p))
}
pub fn listen(p: &Path) -> Result<Listener> {
    create(p, true)
}
fn create(p: &Path, first: bool) -> Result<Listener> {
    // Use the token user SID, not the default owner (which may be Administrators).
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err("ipc_acl");
        }
        let mut data = [0usize; 128];
        let mut len = 0;
        let ok = GetTokenInformation(
            token,
            TokenUser,
            data.as_mut_ptr().cast(),
            size_of_val(&data) as u32,
            &mut len,
        );
        CloseHandle(token);
        if ok == 0 {
            return Err("ipc_acl");
        }
        let sid = (*(data.as_ptr() as *const TOKEN_USER)).User.Sid;
        let mut raw = null_mut();
        if ConvertSidToStringSidA(sid, &mut raw) == 0 {
            return Err("ipc_acl");
        }
        let acl = format!(
            "D:P(A;;GA;;;{})\0",
            std::ffi::CStr::from_ptr(raw.cast()).to_string_lossy()
        );
        LocalFree(raw.cast());
        let mut sd = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorA(
            acl.as_ptr(),
            1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err("ipc_acl");
        }
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let l = ServerOptions::new()
            .reject_remote_clients(true)
            .first_pipe_instance(first)
            .create_with_security_attributes_raw(
                name(p),
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
            );
        LocalFree(sd);
        l.map_err(|_| "ipc_unavailable")
    }
}
fn exe(pid: u32) -> Result<PathBuf> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return Err("invalid_peer");
        }
        let mut buf = [0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok == 0 {
            return Err("invalid_peer");
        }
        Ok(PathBuf::from(
            String::from_utf16(&buf[..len as usize]).map_err(|_| "invalid_peer")?,
        ))
    }
}
fn verify(pid: u32) -> Result<()> {
    if exe(pid)?.canonicalize().ok()
        != std::env::current_exe()
            .and_then(|p| p.canonicalize())
            .map(Some)
            .map_err(|_| "invalid_peer")?
    {
        return Err("invalid_peer");
    }
    Ok(())
}
pub async fn connect(p: &Path) -> Result<NamedPipeClient> {
    let c = ClientOptions::new()
        .open(name(p))
        .map_err(|_| "desktop_offline")?;
    let mut pid = 0;
    if unsafe { GetNamedPipeServerProcessId(c.as_raw_handle(), &mut pid) } == 0 {
        return Err("invalid_peer");
    }
    verify(pid)?;
    Ok(c)
}
pub async fn accept(l: &mut Listener, p: &Path) -> Result<(Listener, String)> {
    l.connect().await.map_err(|_| "ipc_unavailable")?;
    let stream = std::mem::replace(l, create(p, false)?);
    unsafe {
        let mut pid = 0;
        if GetNamedPipeClientProcessId(stream.as_raw_handle(), &mut pid) == 0 {
            return Err("invalid_peer");
        }
        verify(pid)?;
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return Err("invalid_peer");
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(h, &mut e);
        while more != 0 && e.th32ProcessID != pid {
            more = Process32NextW(h, &mut e)
        }
        CloseHandle(h);
        if more == 0 {
            return Err("invalid_peer");
        }
        Ok((
            stream,
            exe(e.th32ParentProcessID)?.to_string_lossy().to_string(),
        ))
    }
}
