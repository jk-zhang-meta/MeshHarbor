// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Stateless HKDF/HMAC cryptography for FR-141 resume seals, resume proofs,
//! and remote-desktop restart continuity records.
//!
//! Security model:
//! - The target daemon holds a single 32-byte device-local `MasterKey`
//!   (`ssh-resume.key`, `0600` / protected ACL). It is NEVER sent on the wire
//!   and NEVER exposed in `DesiredConfig`.
//! - Each detached `ssh-pty-host` holds ZERO secrets — only `(descriptor_json, seal)`.
//! - Any future generation of `meshharbord` verifies `seal` and recomputes
//!   `resume_secret = HKDF(master, salt=sid, info="fr141/resume/v1" || SHA256(D))`
//!   statelessly without storing per-session secrets on disk.
//! - Rotating `MasterKey` immediately invalidates every outstanding resume token.

use std::fmt;
use std::path::Path;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::SessionId;

type HmacSha256 = Hmac<Sha256>;

const LABEL_SEAL: &[u8] = b"fr141/seal/v1";
const LABEL_RESUME: &[u8] = b"fr141/resume/v1";
const LABEL_RC_CONTINUITY: &[u8] = b"fr141/rc-continuity/v1";
const DOMAIN_ATTACH_CLIENT: &[u8] = b"fr141-attach-c";
const DOMAIN_ATTACH_SERVER: &[u8] = b"fr141-attach-s";

/// 32-byte device-local master key (zeroized on drop; never logged).
#[derive(Clone)]
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    pub fn generate() -> Self {
        let mut raw = [0u8; 32];
        rand::rng().fill_bytes(&mut raw);
        Self(Zeroizing::new(raw))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Load an existing 32-byte hex/raw key from `path`, or generate & persist
    /// a new one atomically with `0600` permissions on Unix.
    pub fn load_or_create(path: &Path) -> std::io::Result<Self> {
        if let Ok(raw) = std::fs::read(path)
            && let Some(key) = decode_key_file(&raw)
        {
            return Ok(key);
        }
        let key = Self::generate();
        key.save_atomic(path)?;
        Ok(key)
    }

    /// Persist hex-encoded key atomically with strict file permissions.
    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let encoded = Zeroizing::new(hex::encode(self.as_bytes()));
        write_private_atomic(path, encoded.as_bytes())
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

fn decode_key_file(raw: &[u8]) -> Option<MasterKey> {
    if raw.len() == 32 {
        let mut b = [0u8; 32];
        b.copy_from_slice(raw);
        return Some(MasterKey::from_bytes(b));
    }
    let s = std::str::from_utf8(raw).ok()?.trim();
    if s.len() == 64
        && let Ok(bytes) = hex::decode(s)
        && bytes.len() == 32
    {
        let mut b = [0u8; 32];
        b.copy_from_slice(&bytes);
        return Some(MasterKey::from_bytes(b));
    }
    None
}

/// Ensure `dir` exists and is restricted to the current owner (`0700` on Unix,
/// protected owner-only DACL on Windows).
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        win_acl::ensure_private_dir_inner(dir, true)
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Atomically create a brand-new owner-only directory (`0700` on Unix,
/// protected owner-only DACL stripping inherited ACEs on Windows). Fails with
/// `AlreadyExists` if `dir` already exists.
pub fn create_private_dir_exclusive(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir(dir)?;
        if let Err(e) = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)) {
            let _ = std::fs::remove_dir(dir);
            return Err(e);
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        win_acl::ensure_private_dir_inner(dir, false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::create_dir(dir)
    }
}

#[cfg(unix)]
fn write_private_file_unix(path: &Path, bytes: &[u8], replace_existing: bool) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if replace_existing {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let res = (|| -> std::io::Result<()> {
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = res {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

/// Write `bytes` to a freshly created file at `path` with strict owner-only
/// permissions from creation (`0600 | O_NOFOLLOW` on Unix; protected owner-only
/// `SECURITY_DESCRIPTOR` on Windows), replacing any existing file at `path`.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        write_private_file_unix(path, bytes, true)
    }
    #[cfg(windows)]
    {
        win_acl::write_private_file_inner(path, bytes, true)
    }
    #[cfg(not(any(unix, windows)))]
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }
}

/// Atomically create a brand-new owner-only file at `path` (`0600 | O_NOFOLLOW`
/// on Unix; `CREATE_NEW` with protected owner-only `SECURITY_DESCRIPTOR` on
/// Windows). Fails with `AlreadyExists` if `path` already exists.
pub fn create_private_file_exclusive(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        write_private_file_unix(path, bytes, false)
    }
    #[cfg(windows)]
    {
        win_acl::write_private_file_inner(path, bytes, false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }
}

/// Atomically write `bytes` to `path` via a private sibling temp file and rename.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("private");
    let tmp = path.with_file_name(format!(".{fname}.{}.tmp", std::process::id()));
    write_private_file(&tmp, bytes)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Return the current Windows process user's SID string (e.g. `S-1-5-18` or `S-1-5-21-...`).
#[cfg(windows)]
pub fn current_process_user_sid_string() -> std::io::Result<String> {
    win_acl::current_user_sid_string()
}

/// Build a NUL-terminated UTF-16 SDDL granting `FILE_ALL_ACCESS` solely to the
/// current process user (`O:{sid}D:P(A;;FA;;;{sid})`) — for files and non-container
/// kernel objects (e.g. JobObjects).
#[cfg(windows)]
pub fn build_windows_owner_private_sddl() -> std::io::Result<Vec<u16>> {
    let sid = win_acl::current_user_sid_string()?;
    Ok(format!("O:{sid}D:P(A;;FA;;;{sid})")
        .encode_utf16()
        .chain(Some(0))
        .collect())
}

/// Build a NUL-terminated UTF-16 SDDL granting inheritable `FILE_ALL_ACCESS`
/// solely to the current process user (`O:{sid}D:P(A;OICI;FA;;;{sid})`) — MUST
/// be used for directories so NTFS propagates `(I)(F)` to existing and future
/// children instead of stripping them to an empty DACL (`ERROR_ACCESS_DENIED`).
#[cfg(windows)]
pub fn build_windows_owner_private_dir_sddl() -> std::io::Result<Vec<u16>> {
    let sid = win_acl::current_user_sid_string()?;
    Ok(format!("O:{sid}D:P(A;OICI;FA;;;{sid})")
        .encode_utf16()
        .chain(Some(0))
        .collect())
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_acl {
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::Path;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
    const CREATE_NEW: u32 = 1;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const ERROR_ALREADY_EXISTS: i32 = 183;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut core::ffi::c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut core::ffi::c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn CloseHandle(hObject: *mut core::ffi::c_void) -> i32;
        fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn CreateDirectoryW(
            lpPathName: *const u16,
            lpSecurityAttributes: *const SecurityAttributes,
        ) -> i32;
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *const core::ffi::c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            ProcessHandle: *mut core::ffi::c_void,
            DesiredAccess: u32,
            TokenHandle: *mut *mut core::ffi::c_void,
        ) -> i32;
        fn GetTokenInformation(
            TokenHandle: *mut core::ffi::c_void,
            TokenInformationClass: u32,
            TokenInformation: *mut core::ffi::c_void,
            TokenInformationLength: u32,
            ReturnLength: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(
            Sid: *mut core::ffi::c_void,
            StringSid: *mut *mut u16,
        ) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            StringSecurityDescriptor: *const u16,
            StringSDRevision: u32,
            SecurityDescriptor: *mut *mut core::ffi::c_void,
            SecurityDescriptorSize: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorOwner(
            pSecurityDescriptor: *mut core::ffi::c_void,
            pOwner: *mut *mut core::ffi::c_void,
            lpbOwnerDefaulted: *mut i32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            pSecurityDescriptor: *mut core::ffi::c_void,
            lpbDaclPresent: *mut i32,
            pDacl: *mut *mut core::ffi::c_void,
            lpbDaclDefaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: *mut core::ffi::c_void,
            ObjectType: u32,
            SecurityInfo: u32,
            psidOwner: *mut core::ffi::c_void,
            psidGroup: *mut core::ffi::c_void,
            pDacl: *mut core::ffi::c_void,
            pSacl: *mut core::ffi::c_void,
        ) -> u32;
    }

    pub(super) fn current_user_sid_string() -> std::io::Result<String> {
        let mut token: *mut core::ffi::c_void = core::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TOKEN_USER_CLASS, core::ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            unsafe { CloseHandle(token) };
            return Err(std::io::Error::other("GetTokenInformation size query failed"));
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let user_sid = unsafe { (*(buf.as_ptr() as *const SidAndAttributes)).sid };
        let mut sid_w: *mut u16 = core::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(user_sid, &mut sid_w) } == 0 || sid_w.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let sid_str = unsafe {
            let mut len = 0usize;
            while *sid_w.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(core::slice::from_raw_parts(sid_w, len));
            LocalFree(sid_w.cast());
            s
        };
        Ok(sid_str)
    }

    fn alloc_owner_sd(is_dir: bool) -> std::io::Result<*mut core::ffi::c_void> {
        let sddl = if is_dir {
            super::build_windows_owner_private_dir_sddl()?
        } else {
            super::build_windows_owner_private_sddl()?
        };
        let mut sd: *mut core::ffi::c_void = core::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                core::ptr::null_mut(),
            )
        } == 0
            || sd.is_null()
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(sd)
    }

    fn apply_owner_dacl_to_handle(
        handle: *mut core::ffi::c_void,
        sd: *mut core::ffi::c_void,
    ) -> std::io::Result<()> {
        let mut owner: *mut core::ffi::c_void = core::ptr::null_mut();
        let mut owner_def: i32 = 0;
        let mut dacl_present: i32 = 0;
        let mut dacl_def: i32 = 0;
        let mut dacl: *mut core::ffi::c_void = core::ptr::null_mut();
        if unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut owner_def) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_def) } == 0
            || dacl_present == 0
        {
            return Err(std::io::Error::other("owner-private SD missing DACL"));
        }
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                owner,
                core::ptr::null_mut(),
                dacl,
                core::ptr::null_mut(),
            )
        };
        if status == 0 {
            return Ok(());
        }
        // Fallback if token lacks WRITE_OWNER on an existing object: still enforce protected DACL.
        let status2 = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                dacl,
                core::ptr::null_mut(),
            )
        };
        if status2 != 0 {
            return Err(std::io::Error::from_raw_os_error(status2 as i32));
        }
        Ok(())
    }

    /// Convert `path` into a NUL-terminated UTF-16 extended-length Win32 path
    /// (`\\?\...` or `\\?\UNC\...`) so raw Win32 `CreateDirectoryW`/`CreateFileW`
    /// calls work even when `%TEMP%` or a nested path exceeds `MAX_PATH`.
    pub(super) fn to_win32_wide_path(path: &Path) -> std::io::Result<Vec<u16>> {
        let abs = std::path::absolute(path)?;
        let raw: Vec<u16> = abs.as_os_str().encode_wide().collect();
        let has_device_prefix = raw.len() >= 4
            && raw[0] == b'\\' as u16
            && raw[1] == b'\\' as u16
            && (raw[2] == b'?' as u16 || raw[2] == b'.' as u16)
            && raw[3] == b'\\' as u16;
        let mut out = Vec::with_capacity(raw.len() + 9);
        if has_device_prefix {
            out.extend_from_slice(&raw);
        } else if raw.len() >= 2 && raw[0] == b'\\' as u16 && raw[1] == b'\\' as u16 {
            out.extend(r"\\?\UNC\".encode_utf16());
            out.extend_from_slice(&raw[2..]);
        } else {
            out.extend(r"\\?\".encode_utf16());
            out.extend_from_slice(&raw);
        }
        out.push(0);
        Ok(out)
    }

    pub(super) fn ensure_private_dir_inner(dir: &Path, allow_existing: bool) -> std::io::Result<()> {
        if allow_existing
            && let Some(parent) = dir.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let sd = alloc_owner_sd(true)?;
        let sa = SecurityAttributes {
            n_length: core::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };
        let pw = match to_win32_wide_path(dir) {
            Ok(w) => w,
            Err(e) => {
                unsafe { LocalFree(sd) };
                return Err(e);
            }
        };
        let ok = unsafe { CreateDirectoryW(pw.as_ptr(), &sa) };
        let err = std::io::Error::last_os_error();
        let created_here = ok != 0;
        if !created_here && !(allow_existing && err.raw_os_error() == Some(ERROR_ALREADY_EXISTS)) {
            unsafe { LocalFree(sd) };
            return Err(err);
        }
        let h = unsafe {
            CreateFileW(
                pw.as_ptr(),
                READ_CONTROL | WRITE_DAC | WRITE_OWNER,
                FILE_SHARE_ALL,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        let invalid = (-1isize) as *mut core::ffi::c_void;
        let h = if h.is_null() || h == invalid {
            unsafe {
                CreateFileW(
                    pw.as_ptr(),
                    READ_CONTROL | WRITE_DAC,
                    FILE_SHARE_ALL,
                    core::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    core::ptr::null_mut(),
                )
            }
        } else {
            h
        };
        if h.is_null() || h == invalid {
            let e = std::io::Error::last_os_error();
            unsafe { LocalFree(sd) };
            if created_here {
                let _ = std::fs::remove_dir(dir);
            }
            return Err(e);
        }
        let file = unsafe { std::fs::File::from_raw_handle(h) };
        let res = apply_owner_dacl_to_handle(h, sd);
        drop(file);
        unsafe { LocalFree(sd) };
        if res.is_err() && created_here {
            let _ = std::fs::remove_dir(dir);
        }
        res
    }

    pub(super) fn write_private_file_inner(
        path: &Path,
        bytes: &[u8],
        replace_existing: bool,
    ) -> std::io::Result<()> {
        if replace_existing {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        let sd = alloc_owner_sd(false)?;
        let sa = SecurityAttributes {
            n_length: core::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };
        let pw = match to_win32_wide_path(path) {
            Ok(w) => w,
            Err(e) => {
                unsafe { LocalFree(sd) };
                return Err(e);
            }
        };
        let h = unsafe {
            CreateFileW(
                pw.as_ptr(),
                GENERIC_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER,
                0,
                (&sa as *const SecurityAttributes).cast(),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        let invalid = (-1isize) as *mut core::ffi::c_void;
        if h.is_null() || h == invalid {
            let e = std::io::Error::last_os_error();
            unsafe { LocalFree(sd) };
            return Err(e);
        }
        let mut file = unsafe { std::fs::File::from_raw_handle(h) };
        let res = (|| -> std::io::Result<()> {
            apply_owner_dacl_to_handle(h, sd)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        unsafe { LocalFree(sd) };
        if let Err(e) = res {
            drop(file);
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn read_file_sddl(path: &Path) -> std::io::Result<String> {
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn GetNamedSecurityInfoW(
                pObjectName: *const u16,
                ObjectType: u32,
                SecurityInfo: u32,
                ppsidOwner: *mut *mut core::ffi::c_void,
                ppsidGroup: *mut *mut core::ffi::c_void,
                ppDacl: *mut *mut core::ffi::c_void,
                ppSacl: *mut *mut core::ffi::c_void,
                ppSecurityDescriptor: *mut *mut core::ffi::c_void,
            ) -> u32;
            fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
                SecurityDescriptor: *mut core::ffi::c_void,
                RequestedStringSDRevision: u32,
                SecurityInformation: u32,
                StringSecurityDescriptor: *mut *mut u16,
                StringSecurityDescriptorLen: *mut u32,
            ) -> i32;
        }
        let pw = to_win32_wide_path(path)?;
        let mut sd: *mut core::ffi::c_void = core::ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                pw.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &mut sd,
            )
        };
        if status != 0 || sd.is_null() {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        let mut sddl_w: *mut u16 = core::ptr::null_mut();
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut sddl_w,
                core::ptr::null_mut(),
            )
        };
        unsafe { LocalFree(sd) };
        if ok == 0 || sddl_w.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let out = unsafe {
            let mut len = 0usize;
            while *sddl_w.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(core::slice::from_raw_parts(sddl_w, len));
            LocalFree(sddl_w.cast());
            s
        };
        Ok(out)
    }
}

fn hkdf_subkey(master: &MasterKey, salt: Option<&[u8]>, info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(salt, master.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *out)
        .expect("32-byte HKDF-SHA256 output is always valid");
    out
}

/// Compute `seal = HMAC(HKDF(master, "", "fr141/seal/v1"), descriptor_json)`.
pub fn seal_descriptor(master: &MasterKey, descriptor_json: &[u8]) -> [u8; 32] {
    let key = hkdf_subkey(master, None, LABEL_SEAL);
    let mut mac = HmacSha256::new_from_slice(&*key).expect("HMAC accepts 32-byte key");
    mac.update(descriptor_json);
    mac.finalize().into_bytes().into()
}

/// Verify a descriptor seal in constant time.
pub fn verify_descriptor_seal(master: &MasterKey, descriptor_json: &[u8], seal: &[u8; 32]) -> bool {
    let expected = seal_descriptor(master, descriptor_json);
    bool::from(expected.ct_eq(seal))
}

/// Compute `resume_secret = HKDF(master, salt=sid, info="fr141/resume/v1" || SHA256(D))`.
pub fn derive_resume_secret(
    master: &MasterKey,
    sid: &SessionId,
    descriptor_json: &[u8],
) -> Zeroizing<[u8; 32]> {
    let d_hash = Sha256::digest(descriptor_json);
    let mut info = Vec::with_capacity(LABEL_RESUME.len() + 32);
    info.extend_from_slice(LABEL_RESUME);
    info.extend_from_slice(&d_hash);
    hkdf_subkey(master, Some(sid.as_bytes()), &info)
}

/// Client attach proof bound to session ID, both fresh nonces, host key fp, and client key fp.
pub fn compute_client_proof(
    resume_secret: &[u8; 32],
    sid: &SessionId,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    host_key_fp: &str,
    client_key_fp: &str,
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(resume_secret).expect("HMAC accepts 32-byte key");
    mac.update(DOMAIN_ATTACH_CLIENT);
    mac.update(sid.as_bytes());
    mac.update(server_nonce);
    mac.update(client_nonce);
    mac.update(&(host_key_fp.len() as u32).to_be_bytes());
    mac.update(host_key_fp.as_bytes());
    mac.update(&(client_key_fp.len() as u32).to_be_bytes());
    mac.update(client_key_fp.as_bytes());
    mac.finalize().into_bytes().into()
}

pub fn verify_client_proof(
    resume_secret: &[u8; 32],
    sid: &SessionId,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    host_key_fp: &str,
    client_key_fp: &str,
    presented: &[u8; 32],
) -> bool {
    let expected = compute_client_proof(
        resume_secret,
        sid,
        server_nonce,
        client_nonce,
        host_key_fp,
        client_key_fp,
    );
    bool::from(expected.ct_eq(presented))
}

/// Mutual server attach proof proving the daemon owns the same device master key.
pub fn compute_server_proof(
    resume_secret: &[u8; 32],
    sid: &SessionId,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(resume_secret).expect("HMAC accepts 32-byte key");
    mac.update(DOMAIN_ATTACH_SERVER);
    mac.update(sid.as_bytes());
    mac.update(client_nonce);
    mac.update(server_nonce);
    mac.finalize().into_bytes().into()
}

pub fn verify_server_proof(
    resume_secret: &[u8; 32],
    sid: &SessionId,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    presented: &[u8; 32],
) -> bool {
    let expected = compute_server_proof(resume_secret, sid, client_nonce, server_nonce);
    bool::from(expected.ct_eq(presented))
}

/// Seal a remote-desktop restart continuity file under `fr141/rc-continuity/v1`.
pub fn seal_rc_continuity(master: &MasterKey, payload_json: &[u8]) -> [u8; 32] {
    let key = hkdf_subkey(master, None, LABEL_RC_CONTINUITY);
    let mut mac = HmacSha256::new_from_slice(&*key).expect("HMAC accepts 32-byte key");
    mac.update(payload_json);
    mac.finalize().into_bytes().into()
}

/// Verify a remote-desktop restart continuity seal in constant time.
pub fn verify_rc_continuity(master: &MasterKey, payload_json: &[u8], seal: &[u8; 32]) -> bool {
    let expected = seal_rc_continuity(master, payload_json);
    bool::from(expected.ct_eq(seal))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr141_seal_tamper_and_proof_verification() {
        let master = MasterKey::generate();
        let other_master = MasterKey::generate();
        let sid = SessionId::generate();
        let other_sid = SessionId::generate();
        let desc = br#"{"sid":"000102030405060708090a0b0c0d0e0f","deadline_ms":999999}"#;

        let seal = seal_descriptor(&master, desc);
        assert!(verify_descriptor_seal(&master, desc, &seal));
        assert!(!verify_descriptor_seal(&other_master, desc, &seal));
        let mut tampered = desc.to_vec();
        tampered[20] ^= 0x01;
        assert!(!verify_descriptor_seal(&master, &tampered, &seal));

        let secret = derive_resume_secret(&master, &sid, desc);
        let secret_other_sid = derive_resume_secret(&master, &other_sid, desc);
        assert_ne!(&*secret, &*secret_other_sid);

        let s_nonce = [1u8; 32];
        let c_nonce = [2u8; 32];
        let wrong_nonce = [3u8; 32];
        let c_proof = compute_client_proof(
            &secret,
            &sid,
            &s_nonce,
            &c_nonce,
            "SHA256:host",
            "SHA256:cli",
        );
        assert!(verify_client_proof(
            &secret,
            &sid,
            &s_nonce,
            &c_nonce,
            "SHA256:host",
            "SHA256:cli",
            &c_proof
        ));
        assert!(!verify_client_proof(
            &secret,
            &sid,
            &wrong_nonce,
            &c_nonce,
            "SHA256:host",
            "SHA256:cli",
            &c_proof
        ));
        assert!(!verify_client_proof(
            &secret,
            &sid,
            &s_nonce,
            &c_nonce,
            "SHA256:mitm",
            "SHA256:cli",
            &c_proof
        ));
        assert!(!verify_client_proof(
            &secret,
            &sid,
            &s_nonce,
            &c_nonce,
            "SHA256:host",
            "SHA256:other",
            &c_proof
        ));
        assert!(!verify_client_proof(
            &secret_other_sid,
            &sid,
            &s_nonce,
            &c_nonce,
            "SHA256:host",
            "SHA256:cli",
            &c_proof
        ));

        let s_proof = compute_server_proof(&secret, &sid, &c_nonce, &s_nonce);
        assert!(verify_server_proof(
            &secret, &sid, &c_nonce, &s_nonce, &s_proof
        ));
        assert!(!verify_server_proof(
            &secret,
            &sid,
            &wrong_nonce,
            &s_nonce,
            &s_proof
        ));

        // RC continuity seal isolation from SSH descriptor seal.
        let rc_seal = seal_rc_continuity(&master, desc);
        assert_ne!(rc_seal, seal);
        assert!(verify_rc_continuity(&master, desc, &rc_seal));
        assert!(!verify_rc_continuity(&other_master, desc, &rc_seal));
    }

    #[test]
    fn fr141_master_key_load_or_create_persists_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssh-resume.key");
        let k1 = MasterKey::load_or_create(&path).unwrap();
        let k2 = MasterKey::load_or_create(&path).unwrap();
        assert_eq!(k1.as_bytes(), k2.as_bytes());
        assert_eq!(format!("{k1:?}"), "MasterKey(<redacted>)");
    }

    #[cfg(windows)]
    #[test]
    fn windows_ensure_private_dir_preserves_access_to_existing_and_new_children() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("private-dir");
        std::fs::create_dir_all(&target).unwrap();
        let existing = target.join("existing.toml");
        std::fs::write(&existing, b"agent_id = \"preexisting\"\n").unwrap();

        ensure_private_dir(&target).expect("ensure_private_dir must succeed");

        assert_eq!(
            std::fs::read(&existing).expect("pre-existing child must stay readable"),
            b"agent_id = \"preexisting\"\n"
        );
        std::fs::write(&existing, b"agent_id = \"updated\"\n")
            .expect("pre-existing child must stay writable");

        let created = target.join("after.toml");
        std::fs::write(&created, b"ok").expect("new child must be creatable");
        assert_eq!(
            std::fs::read(&created).expect("new child must be readable"),
            b"ok"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_exclusive_private_dir_and_file_strip_inherited_aces_and_reject_existing() {
        let root = tempfile::tempdir().unwrap();
        let sid = current_process_user_sid_string().unwrap();

        let dir = root.path().join("ephemeral-ssh-key");
        create_private_dir_exclusive(&dir).expect("exclusive private dir must succeed");
        let existing_dir_err = create_private_dir_exclusive(&dir).unwrap_err();
        assert_eq!(existing_dir_err.kind(), std::io::ErrorKind::AlreadyExists);

        let dir_sddl = win_acl::read_file_sddl(&dir).unwrap();
        assert!(
            dir_sddl.contains(&format!("D:P(A;OICI;FA;;;{sid})"))
                || dir_sddl.contains(&format!("D:PAI(A;OICI;FA;;;{sid})")),
            "dir must have protected single-ACE owner-only DACL, got: {dir_sddl}"
        );
        assert!(
            !dir_sddl.contains(";ID;"),
            "dir must strip inherited ACEs, got: {dir_sddl}"
        );

        let key_file = dir.join("id");
        create_private_file_exclusive(&key_file, b"private-key-material")
            .expect("exclusive private file must succeed");
        let existing_file_err = create_private_file_exclusive(&key_file, b"again").unwrap_err();
        assert_eq!(existing_file_err.kind(), std::io::ErrorKind::AlreadyExists);

        let file_sddl = win_acl::read_file_sddl(&key_file).unwrap();
        assert!(
            file_sddl.contains(&format!("D:P(A;;FA;;;{sid})"))
                || file_sddl.contains(&format!("D:PAI(A;;FA;;;{sid})")),
            "key file must have protected single-ACE owner-only DACL, got: {file_sddl}"
        );
        assert!(
            !file_sddl.contains(";ID;"),
            "key file must strip inherited ACEs, got: {file_sddl}"
        );
        assert_eq!(std::fs::read(&key_file).unwrap(), b"private-key-material");

        let wide = win_acl::to_win32_wide_path(&key_file).unwrap();
        let wide_str = String::from_utf16_lossy(&wide[..wide.len() - 1]);
        assert!(
            wide_str.starts_with(r"\\?\"),
            "expected extended-length verbatim path prefix, got: {wide_str}"
        );
    }
}
