//! Windows DACL implementation for the private-path facade.
//!
//! The DACL is rebuilt from an empty ACL with one entry for the process user.
//! `PROTECTED_DACL_SECURITY_INFORMATION` prevents inherited entries from being
//! reintroduced. Directories grant inheritable full control so vault children
//! are private from creation; files use a non-inheritable entry.

use std::ffi::c_void;
use std::fs;
use std::io;
use std::iter;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GetLastError, HANDLE, HLOCAL, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GetExplicitEntriesFromAclW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    SET_ACCESS, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, EqualSid, GetSecurityDescriptorControl,
    GetTokenInformation, NO_INHERITANCE, OBJECT_INHERIT_ACE, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct OwnedLocal(*mut c_void);

impl Drop for OwnedLocal {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

fn last_error(context: &'static str) -> io::Error {
    let code = unsafe { GetLastError() };
    io::Error::other(format!(
        "{context}: {}",
        io::Error::from_raw_os_error(code as i32)
    ))
}

fn check_win32(code: u32, context: &'static str) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{context}: {}",
            io::Error::from_raw_os_error(code as i32)
        )))
    }
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(iter::once(0))
        .collect()
}

/// Invoke `apply` with a borrowed SID for the current process user. The backing
/// token buffer stays alive for the whole call, including any ACL construction.
fn with_current_user_sid<R>(apply: impl FnOnce(PSID) -> io::Result<R>) -> io::Result<R> {
    let process = unsafe { GetCurrentProcess() };
    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error("OpenProcessToken"));
    }
    let _token = OwnedHandle(token);

    let mut needed = 0u32;
    let probe = unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
    if probe != 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || needed == 0 {
        return Err(io::Error::other(
            "GetTokenInformation did not return a bounded TOKEN_USER size",
        ));
    }

    let words = (needed as usize).div_ceil(size_of::<usize>());
    let mut buffer = vec![0usize; words];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(last_error("GetTokenInformation"));
    }

    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let sid = user.User.Sid;
    let start = buffer.as_ptr() as usize;
    let end = start + buffer.len() * size_of::<usize>();
    let sid_address = sid as usize;
    if sid.is_null() || sid_address < start || sid_address >= end {
        return Err(io::Error::other(
            "process token returned an invalid user SID",
        ));
    }
    apply(sid)
}

pub(super) fn restrict(path: &Path, directory: bool) -> io::Result<()> {
    let wide = wide_path(path);
    with_current_user_sid(|sid| {
        let inheritance = if directory {
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        } else {
            NO_INHERITANCE
        };
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: sid as *mut u16,
            },
        };

        // A null old ACL builds a fresh ACL. SET_ACCESS then leaves exactly the
        // one entry above; no inherited or group entries survive.
        let mut acl: *mut ACL = null_mut();
        check_win32(
            unsafe { SetEntriesInAclW(1, &entry, null(), &mut acl) },
            "SetEntriesInAclW",
        )?;
        let _acl = OwnedLocal(acl.cast::<c_void>());

        let flags = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        check_win32(
            unsafe {
                SetNamedSecurityInfoW(
                    wide.as_ptr(),
                    SE_FILE_OBJECT,
                    flags,
                    null_mut(),
                    null_mut(),
                    acl,
                    null(),
                )
            },
            "SetNamedSecurityInfoW",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn read_acl(path: &Path) -> io::Result<(OwnedLocal, *mut ACL)> {
        let wide = wide_path(path);
        let mut acl: *mut ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        check_win32(
            unsafe {
                GetNamedSecurityInfoW(
                    wide.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    &mut acl,
                    null_mut(),
                    &mut descriptor,
                )
            },
            "GetNamedSecurityInfoW",
        )?;
        if acl.is_null() {
            return Err(io::Error::other("private path has no DACL"));
        }
        Ok((OwnedLocal(descriptor.cast::<c_void>()), acl))
    }

    fn assert_single_current_user_ace(path: &Path, expected_inheritance: u32) {
        let (descriptor, acl) = read_acl(path).expect("DACL");

        let mut control = 0u16;
        let mut revision = 0u32;
        assert_ne!(
            unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) },
            0,
            "GetSecurityDescriptorControl"
        );
        assert_ne!(control & SE_DACL_PROTECTED, 0, "DACL is not protected");

        assert_eq!(unsafe { (*acl).AceCount }, 1);

        let mut count = 0u32;
        let mut entries: *mut EXPLICIT_ACCESS_W = null_mut();
        check_win32(
            unsafe { GetExplicitEntriesFromAclW(acl, &mut count, &mut entries) },
            "GetExplicitEntriesFromAclW",
        )
        .expect("explicit ACL entries");
        let _entries = OwnedLocal(entries.cast::<c_void>());
        assert_eq!(count, 1);

        let entry = unsafe { &*entries };
        assert_eq!(entry.grfAccessPermissions, FILE_ALL_ACCESS);
        assert_eq!(entry.grfAccessMode, SET_ACCESS);
        assert_eq!(entry.grfInheritance, expected_inheritance);
        assert_eq!(entry.Trustee.TrusteeForm, TRUSTEE_IS_SID);
        assert_eq!(entry.Trustee.TrusteeType, TRUSTEE_IS_USER);

        with_current_user_sid(|current| {
            assert_eq!(
                unsafe { EqualSid(entry.Trustee.ptstrName as PSID, current) },
                1
            );
            Ok(())
        })
        .expect("current user SID comparison");
    }

    #[test]
    fn windows_file_acl_is_current_user_only() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("private.bin");
        fs::write(&path, b"private").expect("write file");

        restrict(&path, false).expect("restrict file");
        assert_single_current_user_ace(&path, NO_INHERITANCE);
    }

    #[test]
    fn windows_directory_acl_is_current_user_only_with_inheritance() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("private-ancestor");
        fs::create_dir(&path).expect("create dir");

        restrict(&path, true).expect("restrict directory");
        assert_single_current_user_ace(&path, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE);
    }
}
