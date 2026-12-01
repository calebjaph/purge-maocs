use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;

/// Reads a string sysctl value without spawning a subprocess.
#[must_use]
pub fn sysctl_string(name: &str) -> Option<String> {
    let name = CString::new(name).ok()?;
    let mut size: libc::size_t = 0;
    // SAFETY: pointers are valid and the size pointer is initialized.
    let result = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 || size == 0 || size > 1024 * 1024 {
        return None;
    }
    let mut buffer = vec![0_u8; size];
    // SAFETY: buffer has at least `size` bytes and name is a valid C string.
    let result = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return None;
    }
    buffer.truncate(size);
    while buffer.last() == Some(&0) {
        buffer.pop();
    }
    String::from_utf8(buffer).ok()
}

#[must_use]
pub fn sysctl_u64(name: &str) -> Option<u64> {
    let name = CString::new(name).ok()?;
    let mut value: u64 = 0;
    let mut size = std::mem::size_of::<u64>() as libc::size_t;
    // SAFETY: value is a properly aligned u64 and size describes it.
    let result = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (result == 0).then_some(value)
}

#[must_use]
pub fn os_version() -> String {
    sysctl_string("kern.osproductversion").unwrap_or_else(|| "unknown".into())
}

#[must_use]
pub fn kernel_version() -> String {
    sysctl_string("kern.osrelease").unwrap_or_else(|| "unknown".into())
}

#[must_use]
pub fn hostname() -> String {
    sysctl_string("kern.hostname").unwrap_or_else(|| "localhost".into())
}

#[must_use]
pub fn hardware_model() -> String {
    sysctl_string("hw.model").unwrap_or_else(|| "unknown".into())
}

#[must_use]
pub fn cpu_brand() -> String {
    sysctl_string("machdep.cpu.brand_string").unwrap_or_else(|| "unknown".into())
}

#[must_use]
pub fn architecture() -> &'static str {
    std::env::consts::ARCH
}

#[must_use]
pub fn memory_bytes() -> Option<u64> {
    sysctl_u64("hw.memsize")
}

#[must_use]
pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[must_use]
pub fn is_root() -> bool {
    euid() == 0
}

#[must_use]
pub fn username(uid: u32) -> Option<String> {
    let mut buffer = vec![0_u8; 16 * 1024];
    let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: buffers and pointers refer to valid writable memory for the call.
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &raw mut passwd,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return None;
    }
    // SAFETY: on success pw_name points into the buffer and is NUL terminated.
    let name = unsafe { std::ffi::CStr::from_ptr(passwd.pw_name) };
    Some(name.to_string_lossy().into_owned())
}

#[must_use]
pub fn owner_label(uid: u32) -> String {
    username(uid).map_or_else(|| format!("uid {uid}"), |name| format!("{name} ({uid})"))
}

/// True when the path is on a local volume mounted with the default data role.
#[must_use]
pub fn is_local_path(path: &std::path::Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stats: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: c_path is a valid C string and stats is writable.
    if unsafe { libc::statfs(c_path.as_ptr(), &raw mut stats) } != 0 {
        return false;
    }
    let fs = unsafe { std::ffi::CStr::from_ptr(stats.f_fstypename.as_ptr()) };
    let fs = fs.to_string_lossy();
    matches!(fs.as_ref(), "apfs" | "hfs")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_macos_identity() {
        assert!(!os_version().is_empty());
        assert!(!architecture().is_empty());
        assert!(memory_bytes().is_some_and(|bytes| bytes > 0));
    }
}
