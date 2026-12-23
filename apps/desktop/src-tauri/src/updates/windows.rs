use super::Failure;
use std::{
    io,
    path::{Path, PathBuf},
};

// The version-bound updater signature is checked first. NSIS can use an x86
// bootstrap executable even when the installed application is x64.
pub(super) fn validate(bytes: &[u8], _: &str, _: &str) -> io::Result<()> {
    let invalid = || io::Error::other("Expected a Windows installer");
    let offset = bytes.get(60..64).ok_or_else(invalid)?;
    let pe = u32::from_le_bytes(offset.try_into().map_err(|_| invalid())?) as usize;
    if !bytes.starts_with(b"MZ") || bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn installed_bundle(exe: &Path) -> Result<PathBuf, Failure> {
    if exe
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        Ok(exe.to_owned())
    } else {
        Err(Failure::Location)
    }
}

// The Windows updater exits after handing restart to NSIS. Never launch
// a second instance ourselves if that handoff unexpectedly returns.
pub(super) fn relaunch(_: &Path, _: &Path, _: &str) -> io::Result<()> {
    Err(io::Error::other("Windows installer did not take over"))
}
