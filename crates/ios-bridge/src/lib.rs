//! App-only ABI. No filesystem, URL fetching, logging or persistent handles.
use singbox_compiler::ios::{ImportError, MAX_BYTES, compile_node, review_subscription};

/// # Safety
/// Caller owns disjoint readable input and writable output slices of the
/// specified lengths, valid for this call. Output is not NUL terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nr_ios_compile(
    input: *const u8,
    size: usize,
    selected: usize,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    unsafe {
        translate(input, size, output, capacity, |raw| {
            let node = compile_node(raw, selected)?;
            serde_json::to_vec(&node).map_err(|_| ImportError::Invalid)
        })
    }
}

/// # Safety
/// Same disjoint buffer requirements as nr_ios_compile. Output contains
/// credentials for local editing only. Caller must clear the output buffer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nr_ios_catalog(
    input: *const u8,
    size: usize,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    unsafe {
        translate(
            input,
            size,
            output,
            capacity,
            singbox_compiler::ios::editable_catalog,
        )
    }
}

/// # Safety
/// Same buffer requirements as nr_ios_compile. Interactive preview only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nr_ios_extract(
    input: *const u8,
    size: usize,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    unsafe {
        translate(input, size, output, capacity, |raw| {
            let draft = review_subscription(raw)?;
            serde_json::to_vec(&draft).map_err(|_| ImportError::Invalid)
        })
    }
}

/// # Safety
/// Same buffer requirements as nr_ios_compile. Does not perform any I/O.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nr_ios_policy(
    input: *const u8,
    size: usize,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    unsafe {
        translate(input, size, output, capacity, |raw| {
            let result = singbox_compiler::ios_policy::compile_policy(raw)?;
            serde_json::to_vec(&result).map_err(|_| ImportError::Invalid)
        })
    }
}

unsafe fn translate(
    input: *const u8,
    size: usize,
    output: *mut u8,
    capacity: usize,
    encode: impl FnOnce(&str) -> Result<Vec<u8>, ImportError> + std::panic::UnwindSafe,
) -> i32 {
    if input.is_null() || output.is_null() || size == 0 {
        return -1;
    }
    if size > MAX_BYTES {
        return -3;
    }
    std::panic::catch_unwind(|| {
        let Ok(source) = std::str::from_utf8(unsafe { std::slice::from_raw_parts(input, size) })
        else {
            return -1;
        };
        let bytes = match encode(source) {
            Ok(node) => node,
            Err(ImportError::Invalid) => return -1,
            Err(ImportError::Unsupported) => return -2,
            Err(ImportError::Limit) => return -3,
            Err(ImportError::Selection) => return -4,
            Err(ImportError::NoSupportedProtocol) => return -5,
            Err(ImportError::NoCompatibleOptions) => return -6,
            Err(ImportError::NoStandaloneNodes) => return -7,
        };
        if bytes.len() > capacity || bytes.len() > i32::MAX as usize {
            return -3;
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
        bytes.len() as i32
    })
    .unwrap_or(-1)
}

#[test]
fn failures_leave_output_untouched() {
    let mut out = [37; 4];
    for (raw, index, expected) in [
        (&[255u8][..], 0, -1),
        (&b"ss://aes-128-gcm:test@node.test:443"[..], 1, -4),
        (&b"ss://aes-128-gcm:test@node.test:443"[..], 0, -3),
    ] {
        assert_eq!(
            unsafe { nr_ios_compile(raw.as_ptr(), raw.len(), index, out.as_mut_ptr(), out.len()) },
            expected
        );
        assert_eq!(out, [37; 4]);
    }
}

#[test]
fn editing_catalog_is_bounded_and_atomic() {
    let raw = b"ss://aes-128-gcm:synthetic@first.test:443#Example";
    let mut out = [37; 1024];
    let encode = |buf: &mut [u8]| unsafe {
        nr_ios_catalog(raw.as_ptr(), raw.len(), buf.as_mut_ptr(), buf.len())
    };
    assert_eq!(encode(&mut out[..3]), -3);
    assert_eq!(out, [37; 1024]);
    let n = encode(&mut out);
    assert!(n > 0);
    let catalog: serde_json::Value = serde_json::from_slice(&out[..n as usize]).unwrap();
    assert_eq!(catalog[0]["tag"], "Example");
}
