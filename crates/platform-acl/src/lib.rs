//! Safe facade for private filesystem permissions.
//!
//! The vault calls this crate instead of carrying platform-specific ACL code.
//! Unix uses owner-only mode bits. Windows replaces the DACL with a protected,
//! non-inheritable-for-files (or inheritable-for-directories) entry for the
//! current process user only. All other platforms fail closed.

#![deny(unsafe_code)]

use std::io;
use std::path::Path;

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;

/// Restrict a vault directory to its current process user.
///
/// On Windows the DACL is protected, so inherited entries from parent
/// directories cannot restore access for other principals. The single ACE is
/// inheritable by child files and directories so newly created vault material
/// does not briefly inherit a broader default DACL.
#[cfg(unix)]
pub fn restrict_private_directory(path: &Path) -> io::Result<()> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

/// Restrict a vault directory to its current process user.
#[cfg(windows)]
pub fn restrict_private_directory(path: &Path) -> io::Result<()> {
    windows::restrict(path, true)
}

/// Restrict a vault file to its current process user.
#[cfg(unix)]
pub fn restrict_private_file(path: &Path) -> io::Result<()> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

/// Restrict a vault file to its current process user.
#[cfg(windows)]
pub fn restrict_private_file(path: &Path) -> io::Result<()> {
    windows::restrict(path, false)
}

#[cfg(not(any(unix, windows)))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "private filesystem ACL hardening is not implemented for this platform",
    )
}

/// Restrict a vault directory to its current process user.
#[cfg(not(any(unix, windows)))]
pub fn restrict_private_directory(_path: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// Restrict a vault file to its current process user.
#[cfg(not(any(unix, windows)))]
pub fn restrict_private_file(_path: &Path) -> io::Result<()> {
    Err(unsupported())
}
