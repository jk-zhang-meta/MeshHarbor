// SPDX-License-Identifier: MPL-2.0
//! MeshHarbor — the SFTP server a device runs when its OS has none.
//!
//! MeshHarbor SSH serves the `sftp` subsystem by handing the channel to
//! OpenSSH's own `sftp-server`, started as the session's account
//! (`ssh.rs`, `docs/meshharbor-ssh.md` § File transfer). A minimal Debian,
//! Ubuntu or Fedora image ships no `sftp-server` at all, and modern `scp`
//! speaks SFTP, so on those devices every `scp` and `sftp` failed — with a bare
//! "Connection closed" (field, 2026-11-20: three of the four WSL distros).
//!
//! This is the fallback, shipped inside the daemon's own binary:
//! `meshharbord sftp-server` speaks SFTP v3 on stdin/stdout. The daemon starts
//! it **exactly where it would start OpenSSH's**: a child process, under the
//! session's account (`apply_run_as_at_home` on Unix; the console user's token
//! on Windows), in that account's home. So the privilege story is unchanged —
//! every open, read and write is the account's own, checked by the kernel; this
//! process never runs as root/SYSTEM on a session's behalf unless the session
//! itself is root/SYSTEM, which is what OpenSSH's server would have been too.
//!
//! The OS's `sftp-server` stays first wherever it exists: it is the reference
//! implementation, and it is what every device served before this.
//!
//! Paths: Unix paths pass through. On Windows a path is `/C:/dir/file` (the
//! form OpenSSH for Windows uses, and what `realpath` answers), `C:/dir/file`
//! or relative to the home directory; `/` lists the drives.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, Status, StatusCode, Version,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

/// The hidden subcommand: `meshharbord sftp-server`, with nothing after it.
pub const SUBCOMMAND: &str = "sftp-server";

/// OpenSSH's extension for `~` paths. Modern `scp` needs it for `host:~/x`.
const EXPAND_PATH: &str = "expand-path@openssh.com";
/// OpenSSH's extension for atomic POSIX rename (replaces destination without
/// an intermediate unlink window).
const POSIX_RENAME: &str = "posix-rename@openssh.com";
/// MeshHarbor's extension for server-side SHA-256 hashing of `[offset, offset+len)`
/// so `mh cp` verifies resumed prefixes and whole files in O(1) bandwidth.
const HASH_FILE_EXT: &str = "hash-file@meshharbor.net";
/// MeshHarbor's handle-bound SHA-256 extension (`string handle || u64 offset || u64 len`)
/// so `mh cp` hashes an open staged file descriptor directly without pathname TOCTOU.
const HASH_HANDLE_EXT: &str = "hash-handle@meshharbor.net";
/// MeshHarbor's handle-bound atomic commit extension (`string handle || string dest_path`)
/// so `mh cp` commits an open verified staging handle directly into place without
/// closing first or exposing a stage-directory replacement window.
const COMMIT_HANDLE_EXT: &str = "commit-handle@meshharbor.net";

/// The most one READ answers. OpenSSH asks for 32 KiB; a client that asks
/// for more gets a short read, which SFTP allows.
const MAX_READ: u32 = 256 * 1024;

/// Open handles one session may hold: a misbehaving client cannot make this
/// process hold every file descriptor it can get.
const MAX_HANDLES: usize = 1024;

/// Entries per READDIR answer.
const READDIR_BATCH: usize = 128;

/// `true` when argv is exactly `<exe> sftp-server`. Read off argv, not through
/// clap: none of the daemon's startup belongs to this process.
pub fn requested() -> bool {
    let mut args = std::env::args_os().skip(1);
    args.next().as_deref() == Some(OsStr::new(SUBCOMMAND)) && args.next().is_none()
}

/// Serve SFTP on stdin/stdout and exit, when [`requested`]. Nothing is
/// written anywhere else: stdout is the protocol, and no logger is installed,
/// so no line can corrupt it.
pub fn exit_if_requested() {
    if !requested() {
        return;
    }
    let code = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => {
            rt.block_on(serve(tokio::io::stdin(), tokio::io::stdout()));
            0
        }
        Err(e) => {
            eprintln!("meshharbord sftp-server: {e}");
            1
        }
    };
    // Exit rather than return: the stdin reader is a blocking thread that a
    // runtime shutdown would wait on.
    std::process::exit(code);
}

/// Serve one SFTP session over `input`/`output` until the client goes away.
pub async fn serve<R, W>(input: R, output: W)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let stream = Stdio {
        input,
        output,
        done: Some(done_tx),
    };
    // `run` spawns the session and returns; the stream is dropped when the
    // session ends (the client closed its side), which is what `done` reports.
    russh_sftp::server::run(stream, Fs::new()).await;
    let _ = done_rx.await;
}

/// stdin + stdout as one stream, reporting its own drop.
struct Stdio<R, W> {
    input: R,
    output: W,
    done: Option<tokio::sync::oneshot::Sender<()>>,
}

impl<R, W> Drop for Stdio<R, W> {
    fn drop(&mut self) {
        if let Some(done) = self.done.take() {
            let _ = done.send(());
        }
    }
}

impl<R: tokio::io::AsyncRead + Unpin, W: Unpin> tokio::io::AsyncRead for Stdio<R, W> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.input).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Stdio<R, W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.output).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.output).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.output).poll_shutdown(cx)
    }
}

enum DirStream {
    #[cfg(windows)]
    Drives(Vec<File>),
    ReadDir {
        prefix: Vec<File>,
        rd: tokio::fs::ReadDir,
    },
}

enum Entry {
    File {
        file: tokio::fs::File,
        append_only: bool,
        /// Absolute path resolved when the handle was opened, used together with
        /// open-handle identity checks during `commit-handle@meshharbor.net`.
        path: PathBuf,
    },
    /// A directory stream served lazily in bounded `READDIR_BATCH` chunks.
    Dir(DirStream),
}

struct Fs {
    handles: HashMap<String, Entry>,
    next: u64,
}

impl Fs {
    fn new() -> Self {
        Self {
            handles: HashMap::new(),
            next: 0,
        }
    }

    fn insert(&mut self, entry: Entry) -> Result<String, StatusCode> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(StatusCode::Failure);
        }
        self.next += 1;
        let handle = self.next.to_string();
        self.handles.insert(handle.clone(), entry);
        Ok(handle)
    }

    fn file(&mut self, handle: &str) -> Result<&mut tokio::fs::File, StatusCode> {
        match self.handles.get_mut(handle) {
            Some(Entry::File { file, .. }) => Ok(file),
            _ => Err(StatusCode::Failure),
        }
    }

    fn file_with_flags(&mut self, handle: &str) -> Result<(&mut tokio::fs::File, bool), StatusCode> {
        match self.handles.get_mut(handle) {
            Some(Entry::File {
                file, append_only, ..
            }) => Ok((file, *append_only)),
            _ => Err(StatusCode::Failure),
        }
    }
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: "en-US".to_string(),
    }
}

fn status_of(e: std::io::Error) -> StatusCode {
    match e.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        std::io::ErrorKind::UnexpectedEof => StatusCode::Eof,
        _ => StatusCode::Failure,
    }
}

/// The attributes of `meta`, with the file type right for a symlink (the
/// crate's conversion calls everything that is not a directory "regular").
fn attrs_of(meta: &std::fs::Metadata) -> FileAttributes {
    let mut attrs = FileAttributes::from(meta);
    if meta.file_type().is_symlink() {
        attrs.set_regular(false);
        attrs.set_symlink(true);
    }
    attrs
}

/// The directory attributes `/` answers on Windows, where it is the drive list.
#[cfg(windows)]
fn root_attrs() -> FileAttributes {
    let mut attrs = FileAttributes::empty();
    attrs.permissions = Some(0o555);
    attrs.set_dir(true);
    attrs
}

/// What a client's path names on this machine.
enum Target {
    Path(PathBuf),
    /// Windows' `/`: the drive list.
    #[cfg_attr(not(windows), allow(dead_code))]
    Drives,
}

#[cfg(not(windows))]
fn target(path: &str) -> Target {
    Target::Path(if path.is_empty() {
        PathBuf::from(".")
    } else {
        PathBuf::from(path)
    })
}

#[cfg(windows)]
fn target(path: &str) -> Target {
    let p = path.replace('\\', "/");
    if p == "/" {
        return Target::Drives;
    }
    // `/C:/x` → `C:/x`; `/C:` → `C:/`.
    let p = match p.as_bytes() {
        [b'/', d, b':', ..] if d.is_ascii_alphabetic() => p[1..].to_string(),
        _ => p,
    };
    let p = if p.len() == 2 && p.ends_with(':') {
        format!("{p}/")
    } else {
        p
    };
    if p.is_empty() {
        return Target::Path(PathBuf::from("."));
    }
    Target::Path(PathBuf::from(p.replace('/', "\\")))
}

fn path_of(path: &str) -> Result<PathBuf, StatusCode> {
    match target(path) {
        Target::Path(p) => Ok(p),
        Target::Drives => Err(StatusCode::PermissionDenied),
    }
}

/// A path as a client should see it: `/`-separated, and on Windows
/// `/C:/dir` with no `\\?\` prefix.
fn client_path(p: &Path) -> String {
    #[cfg(windows)]
    {
        let s = p.to_string_lossy().replace('\\', "/");
        let s = s.strip_prefix("//?/").unwrap_or(&s).to_string();
        if s.len() >= 2 && s.as_bytes()[1] == b':' {
            return format!("/{s}");
        }
        s
    }
    #[cfg(not(windows))]
    {
        p.to_string_lossy().into_owned()
    }
}

/// Canonicalize `p` against the working directory (the account's home),
/// matching OpenSSH `sftp-server` `REALPATH` semantics:
/// - If `p` exists, returns `std::fs::canonicalize(p)`.
/// - If `p` does not exist yet (e.g. a file about to be uploaded), allows ONLY
///   a single non-existent normal leaf whose parent directory ACTUALLY exists
///   and canonicalizes via `std::fs::canonicalize(parent)` — NEVER lexically
///   collapses `missing/..` into an unrelated existing directory!
fn resolve(p: &Path) -> std::io::Result<PathBuf> {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()?.join(p)
    };
    // On Windows, `CreateFileW` / `GetFullPathNameW` (used by `std::fs::canonicalize`)
    // lexically collapses `missing\..` before touching the filesystem. Verify that
    // every prefix immediately preceding a `..` component exists as a directory
    // so `REALPATH` matches POSIX / OpenSSH semantics on Windows too.
    #[cfg(windows)]
    {
        let mut prefix = PathBuf::new();
        for comp in abs.components() {
            match comp {
                Component::ParentDir => {
                    let meta = std::fs::metadata(&prefix)?;
                    if !meta.is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::NotADirectory,
                            "path component before '..' is not a directory",
                        ));
                    }
                    prefix.push(comp.as_os_str());
                }
                other => prefix.push(other.as_os_str()),
            }
        }
    }
    match std::fs::canonicalize(&abs) {
        Ok(c) => Ok(c),
        Err(orig_err) => {
            if orig_err.kind() == std::io::ErrorKind::NotFound
                && let Some(Component::Normal(leaf)) = abs.components().next_back()
                && let Some(parent) = abs.parent()
                && !parent.as_os_str().is_empty()
                && let Ok(canon_parent) = std::fs::canonicalize(parent)
            {
                let candidate = canon_parent.join(leaf);
                // Only synthesize a path when the leaf itself does NOT exist
                // (never mask a dangling/looping symlink or permission error).
                if matches!(
                    std::fs::symlink_metadata(&candidate),
                    Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
                ) {
                    return Ok(candidate);
                }
            }
            Err(orig_err)
        }
    }
}

/// The account's home: where `~` points. The daemon starts this process there.
fn home() -> std::io::Result<PathBuf> {
    #[cfg(windows)]
    let var = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let var = std::env::var_os("HOME");
    match var {
        Some(h) if !h.is_empty() => Ok(PathBuf::from(h)),
        _ => std::env::current_dir(),
    }
}

/// `~` and `~/x` against the home directory; `~user` is not this account's to
/// answer and is refused.
fn expand(path: &str) -> Result<PathBuf, StatusCode> {
    if path == "~" {
        return home().map_err(status_of);
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return Ok(home().map_err(status_of)?.join(rest));
    }
    if path.starts_with('~') {
        return Err(StatusCode::NoSuchFile);
    }
    path_of(path)
}

fn name_of(id: u32, path: String) -> Name {
    Name {
        id,
        files: vec![File::dummy(path)],
    }
}

/// The one string an extended request carries (`string path`).
fn first_string(data: &[u8]) -> Option<String> {
    let len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let bytes = data.get(4..4 + len)?;
    String::from_utf8(bytes.to_vec()).ok()
}

/// Two length-prefixed strings an extended request carries (`string a, string b`).
fn two_strings(data: &[u8]) -> Option<(String, String)> {
    let len1 = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let end1 = 4usize.checked_add(len1)?;
    let s1 = String::from_utf8(data.get(4..end1)?.to_vec()).ok()?;
    let rem = data.get(end1..)?;
    let len2 = u32::from_be_bytes(rem.get(..4)?.try_into().ok()?) as usize;
    let end2 = 4usize.checked_add(len2)?;
    let s2 = String::from_utf8(rem.get(4..end2)?.to_vec()).ok()?;
    Some((s1, s2))
}

/// Decode `hash-file@meshharbor.net` request: `string path || u64 offset || u64 length`.
fn decode_hash_file_req(data: &[u8]) -> Option<(String, u64, u64)> {
    let len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let end = 4usize.checked_add(len)?;
    let path = String::from_utf8(data.get(4..end)?.to_vec()).ok()?;
    let rem = data.get(end..)?;
    if rem.len() != 16 {
        return None;
    }
    let offset = u64::from_be_bytes(rem[..8].try_into().ok()?);
    let length = u64::from_be_bytes(rem[8..16].try_into().ok()?);
    Some((path, offset, length))
}

#[cfg(windows)]
fn drive_list() -> Vec<File> {
    (b'A'..=b'Z')
        .map(|d| format!("{}:", d as char))
        .filter(|d| Path::new(&format!("{d}\\")).exists())
        .map(|d| File::new(d, root_attrs()))
        .collect()
}

async fn set_attrs(path: &Path, attrs: &FileAttributes) -> Result<(), StatusCode> {
    if let Some(size) = attrs.size {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(status_of)?;
        f.set_len(size).map_err(status_of)?;
    }
    if let Some(mode) = attrs.permissions {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o7777))
                .map_err(status_of)?;
        }
        #[cfg(windows)]
        {
            let mut perms = std::fs::metadata(path).map_err(status_of)?.permissions();
            perms.set_readonly(mode & 0o200 == 0);
            std::fs::set_permissions(path, perms).map_err(status_of)?;
        }
    }
    if attrs.atime.is_some() || attrs.mtime.is_some() {
        let meta = std::fs::metadata(path).map_err(status_of)?;
        // A directory's times on Windows need a handle this cannot open; the
        // file's own (what `scp -p` sets) is what matters.
        if !(cfg!(windows) && meta.is_dir()) {
            let at = |s: u32| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s.into());
            let mut times = std::fs::FileTimes::new();
            if let Some(a) = attrs.atime {
                times = times.set_accessed(at(a));
            }
            if let Some(m) = attrs.mtime {
                times = times.set_modified(at(m));
            }
            let f = std::fs::OpenOptions::new()
                .write(cfg!(windows))
                .read(!cfg!(windows))
                .open(path)
                .map_err(status_of)?;
            f.set_times(times).map_err(status_of)?;
        }
    }
    // uid/gid: this process is the session's own account and cannot give a
    // file away; OpenSSH's server refuses the same request for the same reason.
    Ok(())
}

impl russh_sftp::server::Handler for Fs {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        let mut v = Version::new();
        v.extensions
            .insert(EXPAND_PATH.to_string(), "1".to_string());
        v.extensions
            .insert(POSIX_RENAME.to_string(), "1".to_string());
        v.extensions
            .insert(HASH_FILE_EXT.to_string(), "1".to_string());
        v.extensions
            .insert(HASH_HANDLE_EXT.to_string(), "1".to_string());
        v.extensions
            .insert(COMMIT_HANDLE_EXT.to_string(), "1".to_string());
        Ok(v)
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        // Reserve/check handle capacity BEFORE opening or truncating on disk so
        // an over-limit OPEN can never create or truncate a file while returning Failure.
        if self.handles.len() >= MAX_HANDLES {
            return Err(StatusCode::Failure);
        }
        let path = path_of(&filename)?;
        let abs_path = if path.is_absolute() {
            path.clone()
        } else {
            std::env::current_dir()
                .map(|d| d.join(&path))
                .unwrap_or_else(|_| path.clone())
        };
        let append_only = pflags.contains(OpenFlags::APPEND);
        #[allow(unused_mut)]
        let mut opts: std::fs::OpenOptions = pflags.into();
        #[cfg(unix)]
        if let Some(mode) = attrs.permissions {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode & 0o7777);
        }
        #[cfg(windows)]
        let file = if pflags.contains(OpenFlags::CREATE)
            && attrs.permissions.is_some_and(|m| (m & 0o077) == 0)
        {
            let p_clone = path.clone();
            let std_file = tokio::task::spawn_blocking(move || {
                open_windows_private_dacl_file(&p_clone, pflags)
            })
            .await
            .map_err(|_| StatusCode::Failure)?
            .map_err(status_of)?;
            tokio::fs::File::from_std(std_file)
        } else if pflags.contains(OpenFlags::WRITE)
            || pflags.contains(OpenFlags::APPEND)
            || pflags.contains(OpenFlags::TRUNCATE)
        {
            // Request WRITE_DAC + DELETE opportunistically for existing writable
            // files so handle-bound `fsetstat` private DACL updates and
            // `commit-handle@meshharbor.net` succeed on owner-owned files; fall
            // back to standard access if the caller does not own the file.
            // CRITICAL: when APPEND is set (without TRUNCATE), request ONLY
            // append rights (NEVER GENERIC_WRITE / FILE_WRITE_DATA) so an
            // append-only handle can never overwrite existing bytes!
            use std::os::windows::fs::OpenOptionsExt;
            const GENERIC_READ: u32 = 0x8000_0000;
            const GENERIC_WRITE: u32 = 0x4000_0000;
            const FILE_APPEND_DATA: u32 = 0x0000_0004;
            const FILE_WRITE_EA: u32 = 0x0000_0010;
            const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
            const DELETE: u32 = 0x0001_0000;
            const READ_CONTROL: u32 = 0x0002_0000;
            const WRITE_DAC: u32 = 0x0004_0000;
            const SYNCHRONIZE: u32 = 0x0010_0000;
            let mut mode = if append_only && !pflags.contains(OpenFlags::TRUNCATE) {
                FILE_APPEND_DATA
                    | FILE_WRITE_EA
                    | FILE_WRITE_ATTRIBUTES
                    | READ_CONTROL
                    | SYNCHRONIZE
                    | WRITE_DAC
            } else {
                GENERIC_WRITE | READ_CONTROL | WRITE_DAC | DELETE
            };
            if pflags.contains(OpenFlags::READ) {
                mode |= GENERIC_READ;
            }
            let mut dac_opts: std::fs::OpenOptions = pflags.into();
            dac_opts.access_mode(mode);
            match tokio::fs::OpenOptions::from(dac_opts).open(&path).await {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    tokio::fs::OpenOptions::from(opts)
                        .open(&path)
                        .await
                        .map_err(status_of)?
                }
                Err(e) => return Err(status_of(e)),
            }
        } else {
            tokio::fs::OpenOptions::from(opts)
                .open(&path)
                .await
                .map_err(status_of)?
        };
        #[cfg(not(windows))]
        let file = {
            #[cfg(not(unix))]
            let _ = &attrs;
            tokio::fs::OpenOptions::from(opts)
                .open(&path)
                .await
                .map_err(status_of)?
        };
        let handle = self.insert(Entry::File {
            file,
            append_only,
            path: abs_path,
        })?;
        Ok(Handle { id, handle })
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        match self.handles.remove(&handle) {
            Some(Entry::File { mut file, .. }) => {
                file.flush().await.map_err(status_of)?;
                Ok(ok(id))
            }
            Some(Entry::Dir(_)) => Ok(ok(id)),
            None => Err(StatusCode::Failure),
        }
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let f = self.file(&handle)?;
        f.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(status_of)?;
        let mut data = vec![0u8; len.min(MAX_READ) as usize];
        let mut filled = 0;
        while filled < data.len() {
            let n = f.read(&mut data[filled..]).await.map_err(status_of)?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 && !data.is_empty() {
            return Err(StatusCode::Eof);
        }
        data.truncate(filled);
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let (f, append_only) = self.file_with_flags(&handle)?;
        if append_only {
            f.seek(std::io::SeekFrom::End(0))
                .await
                .map_err(status_of)?;
        } else {
            f.seek(std::io::SeekFrom::Start(offset))
                .await
                .map_err(status_of)?;
        }
        f.write_all(&data).await.map_err(status_of)?;
        Ok(ok(id))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let attrs = match target(&path) {
            #[cfg(windows)]
            Target::Drives => root_attrs(),
            #[cfg(not(windows))]
            Target::Drives => return Err(StatusCode::NoSuchFile),
            Target::Path(p) => attrs_of_path(&p, false).await?,
        };
        Ok(Attrs { id, attrs })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let attrs = match target(&path) {
            #[cfg(windows)]
            Target::Drives => root_attrs(),
            #[cfg(not(windows))]
            Target::Drives => return Err(StatusCode::NoSuchFile),
            Target::Path(p) => attrs_of_path(&p, true).await?,
        };
        Ok(Attrs { id, attrs })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let f = self.file(&handle)?;
        let attrs = attrs_of_file(f).await?;
        Ok(Attrs { id, attrs })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        set_attrs(&path_of(&path)?, &attrs).await?;
        Ok(ok(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let f = self.file(&handle)?;
        if let Some(size) = attrs.size {
            f.set_len(size).await.map_err(status_of)?;
        }
        f.flush().await.map_err(status_of)?;
        let std_file = f.try_clone().await.map_err(status_of)?.into_std().await;
        let rest = FileAttributes {
            size: None,
            ..attrs
        };
        tokio::task::spawn_blocking(move || -> Result<(), StatusCode> {
            if let Some(mode) = rest.permissions {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std_file
                        .set_permissions(std::fs::Permissions::from_mode(mode & 0o7777))
                        .map_err(status_of)?;
                }
                #[cfg(windows)]
                {
                    if (mode & 0o077) == 0 {
                        restrict_windows_sftp_handle_private_dacl(&std_file).map_err(status_of)?;
                    }
                    let mut perms = std_file.metadata().map_err(status_of)?.permissions();
                    perms.set_readonly(mode & 0o200 == 0);
                    std_file.set_permissions(perms).map_err(status_of)?;
                }
            }
            if rest.atime.is_some() || rest.mtime.is_some() {
                let at = |s: u32| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s.into());
                let mut times = std::fs::FileTimes::new();
                if let Some(a) = rest.atime {
                    times = times.set_accessed(at(a));
                }
                if let Some(m) = rest.mtime {
                    times = times.set_modified(at(m));
                }
                std_file.set_times(times).map_err(status_of)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| StatusCode::Failure)??;
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(StatusCode::Failure);
        }
        let stream = match target(&path) {
            #[cfg(windows)]
            Target::Drives => {
                let mut files = drive_list();
                files.reverse();
                DirStream::Drives(files)
            }
            #[cfg(not(windows))]
            Target::Drives => return Err(StatusCode::NoSuchFile),
            Target::Path(dir) => {
                let rd = tokio::fs::read_dir(&dir).await.map_err(status_of)?;
                let mut prefix = Vec::new();
                for dot in ["..", "."] {
                    if let Ok(meta) = tokio::fs::metadata(dir.join(dot)).await {
                        prefix.push(File::new(dot, attrs_of(&meta)));
                    }
                }
                DirStream::ReadDir { prefix, rd }
            }
        };
        let handle = self.insert(Entry::Dir(stream))?;
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        match self.handles.get_mut(&handle) {
            Some(Entry::Dir(stream)) => {
                let mut files = Vec::with_capacity(READDIR_BATCH);
                match stream {
                    #[cfg(windows)]
                    DirStream::Drives(rest) => {
                        let take = rest.len().min(READDIR_BATCH);
                        for _ in 0..take {
                            if let Some(f) = rest.pop() {
                                files.push(f);
                            }
                        }
                    }
                    DirStream::ReadDir { prefix, rd } => {
                        while files.len() < READDIR_BATCH {
                            if let Some(dot) = prefix.pop() {
                                files.push(dot);
                                continue;
                            }
                            match rd.next_entry().await.map_err(status_of)? {
                                Some(entry) => {
                                    let name = entry.file_name().to_string_lossy().into_owned();
                                    match tokio::fs::symlink_metadata(entry.path()).await {
                                        Ok(meta) => files.push(File::new(name, attrs_of(&meta))),
                                        Err(_) => {
                                            files.push(File::new(name, FileAttributes::empty()))
                                        }
                                    }
                                }
                                None => break,
                            }
                        }
                    }
                }
                if files.is_empty() {
                    return Err(StatusCode::Eof);
                }
                Ok(Name { id, files })
            }
            _ => Err(StatusCode::Failure),
        }
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        tokio::fs::remove_file(path_of(&filename)?)
            .await
            .map_err(status_of)?;
        Ok(ok(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let path = path_of(&path)?;
        #[cfg(windows)]
        if attrs.permissions.is_some_and(|m| (m & 0o077) == 0) {
            tokio::task::spawn_blocking(move || create_windows_private_dacl_dir(&path))
                .await
                .map_err(|_| StatusCode::Failure)?
                .map_err(status_of)?;
            return Ok(ok(id));
        }
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(attrs.permissions.map_or(0o777, |m| m & 0o7777));
        }
        #[cfg(not(unix))]
        let _ = &attrs;
        builder.create(&path).map_err(status_of)?;
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        tokio::fs::remove_dir(path_of(&path)?)
            .await
            .map_err(status_of)?;
        Ok(ok(id))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let resolved = match target(&path) {
            Target::Drives => "/".to_string(),
            Target::Path(p) => client_path(&resolve(&p).map_err(status_of)?),
        };
        Ok(name_of(id, resolved))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        let (from, to) = (path_of(&oldpath)?, path_of(&newpath)?);
        // SFTP v3's rename MUST NOT overwrite an existing target (atomic
        // no-replace — never check-then-rename TOCTOU).
        tokio::task::spawn_blocking(move || -> Result<(), StatusCode> {
            #[cfg(target_os = "linux")]
            {
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt;
                let c_from = CString::new(from.as_os_str().as_bytes())
                    .map_err(|_| StatusCode::BadMessage)?;
                let c_to =
                    CString::new(to.as_os_str().as_bytes()).map_err(|_| StatusCode::BadMessage)?;
                // RENAME_NOREPLACE = 1 on Linux
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        libc::AT_FDCWD,
                        c_from.as_ptr(),
                        libc::AT_FDCWD,
                        c_to.as_ptr(),
                        1u32,
                    )
                };
                if rc == 0 {
                    return Ok(());
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOSYS)
                    || err.raw_os_error() == Some(libc::EINVAL)
                {
                    // Never fall back to non-atomic hard_link + unlink by name
                    // (which can delete a concurrently replaced source); fail closed.
                    return Err(StatusCode::OpUnsupported);
                }
                return Err(status_of(err));
            }
            #[cfg(target_os = "macos")]
            {
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt;
                unsafe extern "C" {
                    fn renamex_np(
                        from: *const libc::c_char,
                        to: *const libc::c_char,
                        flags: libc::c_uint,
                    ) -> libc::c_int;
                }
                const RENAME_EXCL: libc::c_uint = 0x0000_0004;
                let c_from = CString::new(from.as_os_str().as_bytes())
                    .map_err(|_| StatusCode::BadMessage)?;
                let c_to =
                    CString::new(to.as_os_str().as_bytes()).map_err(|_| StatusCode::BadMessage)?;
                let rc = unsafe { renamex_np(c_from.as_ptr(), c_to.as_ptr(), RENAME_EXCL) };
                if rc == 0 {
                    return Ok(());
                }
                return Err(status_of(std::io::Error::last_os_error()));
            }
            #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
            {
                let _ = (&from, &to);
                Err(StatusCode::OpUnsupported)
            }
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStrExt;
                unsafe extern "system" {
                    fn MoveFileExW(
                        lpExistingFileName: *const u16,
                        lpNewFileName: *const u16,
                        dwFlags: u32,
                    ) -> i32;
                }
                let src_w: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
                let dst_w: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
                let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
                if ok != 0 {
                    Ok(())
                } else {
                    Err(status_of(std::io::Error::last_os_error()))
                }
            }
        })
        .await
        .map_err(|_| StatusCode::Failure)??;
        Ok(ok(id))
    }

    async fn readlink(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let target = tokio::fs::read_link(path_of(&path)?)
            .await
            .map_err(status_of)?;
        Ok(name_of(id, client_path(&target)))
    }

    async fn symlink(
        &mut self,
        id: u32,
        linkpath: String,
        targetpath: String,
    ) -> Result<Status, Self::Error> {
        // OpenSSH's client sends the TARGET first and the new link second (the
        // reverse of the draft, which every server since has followed), so the
        // crate's `linkpath` is the target here.
        #[cfg(unix)]
        {
            tokio::fs::symlink(path_of(&linkpath)?, path_of(&targetpath)?)
                .await
                .map_err(status_of)?;
            Ok(ok(id))
        }
        #[cfg(not(unix))]
        {
            let _ = (id, linkpath, targetpath);
            Err(StatusCode::OpUnsupported)
        }
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        if request == EXPAND_PATH {
            let path = first_string(&data).ok_or(StatusCode::BadMessage)?;
            let expanded = expand(&path)?;
            let resolved = resolve(&expanded).map_err(status_of)?;
            return Ok(Packet::Name(name_of(id, client_path(&resolved))));
        }
        if request == POSIX_RENAME {
            let (oldpath, newpath) = two_strings(&data).ok_or(StatusCode::BadMessage)?;
            let (from, to) = (path_of(&oldpath)?, path_of(&newpath)?);
            // Let native POSIX rename enforce compatible source/destination types
            // (regular->regular atomic replace, dir->empty_dir atomic replace,
            // file->dir returns EISDIR/Failure). On Windows, explicitly prevent
            // replacing a directory with a non-directory.
            #[cfg(windows)]
            if let (Ok(sm), Ok(dm)) = (
                tokio::fs::symlink_metadata(&from).await,
                tokio::fs::symlink_metadata(&to).await,
            ) && !sm.is_dir()
                && dm.is_dir()
            {
                return Err(StatusCode::Failure);
            }
            tokio::fs::rename(&from, &to).await.map_err(status_of)?;
            return Ok(Packet::Status(ok(id)));
        }
        if request == HASH_FILE_EXT {
            let (raw_path, offset, length) =
                decode_hash_file_req(&data).ok_or(StatusCode::BadMessage)?;
            let path = path_of(&raw_path)?;
            let digest = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, StatusCode> {
                use std::io::{Read, Seek, SeekFrom};
                let mut opts = std::fs::OpenOptions::new();
                opts.read(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.custom_flags(libc::O_NONBLOCK);
                }
                let mut f = opts.open(&path).map_err(status_of)?;
                let meta = f.metadata().map_err(status_of)?;
                if !meta.is_file() {
                    return Err(StatusCode::Failure);
                }
                let end = offset.checked_add(length).ok_or(StatusCode::BadMessage)?;
                if end > meta.len() {
                    return Err(StatusCode::Eof);
                }
                if offset > 0 {
                    f.seek(SeekFrom::Start(offset)).map_err(status_of)?;
                }
                let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
                let mut buf = vec![0u8; 64 * 1024];
                let mut rem = length;
                while rem > 0 {
                    let want = rem.min(buf.len() as u64) as usize;
                    let n = f.read(&mut buf[..want]).map_err(status_of)?;
                    if n == 0 {
                        return Err(StatusCode::Eof);
                    }
                    ctx.update(&buf[..n]);
                    rem -= n as u64;
                }
                Ok(ctx.finish().as_ref().to_vec())
            })
            .await
            .map_err(|_| StatusCode::Failure)??;
            return Ok(Packet::ExtendedReply(
                russh_sftp::protocol::ExtendedReply { id, data: digest },
            ));
        }
        if request == HASH_HANDLE_EXT {
            let (handle, offset, length) =
                decode_hash_file_req(&data).ok_or(StatusCode::BadMessage)?;
            let f = self.file(&handle)?;
            f.flush().await.map_err(status_of)?;
            let mut std_file = f.try_clone().await.map_err(status_of)?.into_std().await;
            let digest = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, StatusCode> {
                use std::io::{Read, Seek, SeekFrom};
                let meta = std_file.metadata().map_err(status_of)?;
                if !meta.is_file() {
                    return Err(StatusCode::Failure);
                }
                let end = offset.checked_add(length).ok_or(StatusCode::BadMessage)?;
                if end > meta.len() {
                    return Err(StatusCode::Eof);
                }
                std_file
                    .seek(SeekFrom::Start(offset))
                    .map_err(status_of)?;
                let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
                let mut buf = vec![0u8; 64 * 1024];
                let mut rem = length;
                while rem > 0 {
                    let want = rem.min(buf.len() as u64) as usize;
                    let n = std_file.read(&mut buf[..want]).map_err(status_of)?;
                    if n == 0 {
                        return Err(StatusCode::Eof);
                    }
                    ctx.update(&buf[..n]);
                    rem -= n as u64;
                }
                Ok(ctx.finish().as_ref().to_vec())
            })
            .await
            .map_err(|_| StatusCode::Failure)??;
            return Ok(Packet::ExtendedReply(
                russh_sftp::protocol::ExtendedReply { id, data: digest },
            ));
        }
        if request == COMMIT_HANDLE_EXT {
            let (handle, dest_path) = two_strings(&data).ok_or(StatusCode::BadMessage)?;
            let dst = path_of(&dest_path)?;
            let (src_path, std_file) = match self.handles.get_mut(&handle) {
                Some(Entry::File { file, path, .. }) => {
                    file.flush().await.map_err(status_of)?;
                    file.sync_all().await.map_err(status_of)?;
                    let cloned = file.try_clone().await.map_err(status_of)?.into_std().await;
                    (path.clone(), cloned)
                }
                _ => return Err(StatusCode::Failure),
            };
            tokio::task::spawn_blocking(move || commit_open_handle_atomic(std_file, &src_path, &dst))
                .await
                .map_err(|_| StatusCode::Failure)??;
            // Consume the committed handle on success (already flushed, synced, and renamed).
            let _ = self.handles.remove(&handle);
            return Ok(Packet::Status(ok(id)));
        }
        Err(StatusCode::OpUnsupported)
    }
}

/// Read `FileAttributes` for `path`, reflecting real NTFS protected owner-only
/// DACLs as `0700`/`0600`-masked mode bits on Windows instead of `russh_sftp`'s
/// synthetic `0777`/`0555`.
async fn attrs_of_path(path: &Path, follow_symlinks: bool) -> Result<FileAttributes, StatusCode> {
    #[cfg(windows)]
    {
        let p = path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<FileAttributes, StatusCode> {
            let meta = if follow_symlinks {
                std::fs::metadata(&p)
            } else {
                std::fs::symlink_metadata(&p)
            }
            .map_err(status_of)?;
            let mut attrs = attrs_of(&meta);
            if !meta.file_type().is_symlink()
                && windows_path_has_owner_only_protected_dacl(&p, follow_symlinks)
                && let Some(ref mut perms) = attrs.permissions
            {
                *perms &= !0o077;
            }
            Ok(attrs)
        })
        .await
        .map_err(|_| StatusCode::Failure)?
    }
    #[cfg(not(windows))]
    {
        let meta = if follow_symlinks {
            tokio::fs::metadata(path).await
        } else {
            tokio::fs::symlink_metadata(path).await
        }
        .map_err(status_of)?;
        Ok(attrs_of(&meta))
    }
}

async fn attrs_of_file(file: &tokio::fs::File) -> Result<FileAttributes, StatusCode> {
    #[cfg(windows)]
    {
        let std_file = file.try_clone().await.map_err(status_of)?.into_std().await;
        tokio::task::spawn_blocking(move || -> Result<FileAttributes, StatusCode> {
            let meta = std_file.metadata().map_err(status_of)?;
            let mut attrs = attrs_of(&meta);
            if windows_handle_has_owner_only_protected_dacl(&std_file)
                && let Some(ref mut perms) = attrs.permissions
            {
                *perms &= !0o077;
            }
            Ok(attrs)
        })
        .await
        .map_err(|_| StatusCode::Failure)?
    }
    #[cfg(not(windows))]
    {
        let meta = file.metadata().await.map_err(status_of)?;
        Ok(attrs_of(&meta))
    }
}

/// Commit an already-open, verified staging file handle atomically onto `dst`
/// without closing the handle first:
/// - Unix: pins the private `0700` stage directory owned by `geteuid()`, verifies
///   `(dev, ino)` matches the still-open handle before AND after `renameat`, so
///   even in a non-sticky shared parent no other user can substitute the committed
///   file.
/// - Windows: verifies current-user ownership, single link, and non-reparse type
///   on the open handle, then renames directly through the open handle via
///   `SetFileInformationByHandle(FileRenameInfo)`.
fn commit_open_handle_atomic(
    file: std::fs::File,
    src_path: &Path,
    dst: &Path,
) -> Result<(), StatusCode> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata().map_err(status_of)?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(StatusCode::Failure);
        }
        let expected_id = (meta.dev(), meta.ino());
        let stage_dir = src_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or(StatusCode::Failure)?;
        let src_leaf = src_path.file_name().ok_or(StatusCode::Failure)?;
        let dst_parent = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dst_leaf = dst.file_name().ok_or(StatusCode::Failure)?;
        let c_stage = CString::new(stage_dir.as_os_str().as_bytes()).map_err(|_| StatusCode::BadMessage)?;
        let c_src = CString::new(src_leaf.as_bytes()).map_err(|_| StatusCode::BadMessage)?;
        let c_dst_parent = CString::new(dst_parent.as_os_str().as_bytes()).map_err(|_| StatusCode::BadMessage)?;
        let c_dst = CString::new(dst_leaf.as_bytes()).map_err(|_| StatusCode::BadMessage)?;

        struct FdGuard(libc::c_int);
        impl Drop for FdGuard {
            fn drop(&mut self) {
                unsafe {
                    libc::close(self.0);
                }
            }
        }

        let stage_fd = unsafe {
            libc::open(
                c_stage.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if stage_fd < 0 {
            return Err(status_of(std::io::Error::last_os_error()));
        }
        let _stage_guard = FdGuard(stage_fd);
        let mut stage_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(stage_fd, &mut stage_st) } != 0 {
            return Err(status_of(std::io::Error::last_os_error()));
        }
        let my_uid = unsafe { libc::geteuid() };
        if stage_st.st_uid != my_uid || (stage_st.st_mode & 0o077) != 0 {
            return Err(StatusCode::PermissionDenied);
        }

        // Pin the destination directory strictly as `stage_fd`'s own parent (`..`)
        // AND confirm `dst_parent` resolves to that exact same `(dev, ino)`
        // without following a symlink on the parent leaf, so a retargeted
        // ancestor symlink can NEVER redirect commit into a different directory!
        let c_dotdot = CString::new("..").unwrap();
        let stage_parent_fd = unsafe {
            libc::openat(
                stage_fd,
                c_dotdot.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if stage_parent_fd < 0 {
            return Err(status_of(std::io::Error::last_os_error()));
        }
        let _stage_parent_guard = FdGuard(stage_parent_fd);
        let mut stage_parent_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(stage_parent_fd, &mut stage_parent_st) } != 0 {
            return Err(status_of(std::io::Error::last_os_error()));
        }

        let dst_check_fd = unsafe {
            libc::open(
                c_dst_parent.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dst_check_fd < 0 {
            return Err(status_of(std::io::Error::last_os_error()));
        }
        let _dst_check_guard = FdGuard(dst_check_fd);
        let mut dst_check_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dst_check_fd, &mut dst_check_st) } != 0 {
            return Err(status_of(std::io::Error::last_os_error()));
        }
        if (dst_check_st.st_dev, dst_check_st.st_ino)
            != (stage_parent_st.st_dev, stage_parent_st.st_ino)
        {
            return Err(StatusCode::PermissionDenied);
        }
        let dst_fd = stage_parent_fd;

        // Refuse replacing an existing directory with a regular file.
        let mut dst_existing: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dst_fd,
                c_dst.as_ptr(),
                &mut dst_existing,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
            && (dst_existing.st_mode & libc::S_IFMT) == libc::S_IFDIR
        {
            return Err(StatusCode::Failure);
        }

        // Verify the entry inside our pinned 0700 stage_fd is the EXACT open inode.
        let mut st_before: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                stage_fd,
                c_src.as_ptr(),
                &mut st_before,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(status_of(std::io::Error::last_os_error()));
        }
        #[allow(clippy::unnecessary_cast)]
        if (st_before.st_dev as u64, st_before.st_ino as u64) != expected_id {
            return Err(StatusCode::Failure);
        }

        if unsafe { libc::renameat(stage_fd, c_src.as_ptr(), dst_fd, c_dst.as_ptr()) } != 0 {
            return Err(status_of(std::io::Error::last_os_error()));
        }

        let mut st_after: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dst_fd,
                c_dst.as_ptr(),
                &mut st_after,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(status_of(std::io::Error::last_os_error()));
        }
        #[allow(clippy::unnecessary_cast)]
        if (st_after.st_dev as u64, st_after.st_ino as u64) != expected_id {
            return Err(StatusCode::Failure);
        }
        drop(file);
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::AsRawHandle;
        let _ = src_path;
        #[repr(C)]
        #[derive(Default)]
        struct FileTime {
            low: u32,
            high: u32,
        }
        #[repr(C)]
        #[derive(Default)]
        struct ByHandleFileInformation {
            file_attributes: u32,
            creation_time: FileTime,
            last_access_time: FileTime,
            last_write_time: FileTime,
            volume_serial_number: u32,
            file_size_high: u32,
            file_size_low: u32,
            number_of_links: u32,
            file_index_high: u32,
            file_index_low: u32,
        }
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        const FILE_RENAME_INFO_CLASS: i32 = 3;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetFileInformationByHandle(
                hFile: *mut core::ffi::c_void,
                lpFileInformation: *mut ByHandleFileInformation,
            ) -> i32;
            fn SetFileInformationByHandle(
                hFile: *mut core::ffi::c_void,
                FileInformationClass: i32,
                lpFileInformation: *const core::ffi::c_void,
                dwBufferSize: u32,
            ) -> i32;
        }
        let mut info = ByHandleFileInformation::default();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(status_of(std::io::Error::last_os_error()));
        }
        if (info.file_attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0
            || info.number_of_links != 1
        {
            return Err(StatusCode::Failure);
        }
        if !windows_handle_owned_by_current_user(&file) {
            return Err(StatusCode::PermissionDenied);
        }
        if std::fs::symlink_metadata(dst).is_ok_and(|m| m.is_dir()) {
            return Err(StatusCode::Failure);
        }
        let dst_name = dst.file_name().ok_or(StatusCode::BadMessage)?;
        let dst_parent = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_dst_parent = std::fs::canonicalize(dst_parent).map_err(status_of)?;
        // Verify the open handle's grandparent directory (parent of its private
        // stage directory) matches `canon_dst_parent` case-sensitively so a
        // retargeted ancestor cannot redirect commit into a different directory.
        let mut hbuf = vec![0u16; 32768];
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetFinalPathNameByHandleW(
                hFile: *mut core::ffi::c_void,
                lpszFilePath: *mut u16,
                cchFilePath: u32,
                dwFlags: u32,
            ) -> u32;
        }
        let hlen = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                hbuf.as_mut_ptr(),
                hbuf.len() as u32,
                0,
            )
        };
        if hlen == 0 || (hlen as usize) >= hbuf.len() {
            return Err(status_of(std::io::Error::last_os_error()));
        }
        use std::os::windows::ffi::OsStringExt;
        let handle_final = PathBuf::from(std::ffi::OsString::from_wide(
            &hbuf[..hlen as usize],
        ));
        let stage_parent = handle_final
            .parent()
            .and_then(|p| p.parent())
            .ok_or(StatusCode::PermissionDenied)?;
        if stage_parent.as_os_str() != canon_dst_parent.as_os_str() {
            return Err(StatusCode::PermissionDenied);
        }
        let dst_abs = stage_parent.join(dst_name);
        let dst_w: Vec<u16> = dst_abs.as_os_str().encode_wide().collect();
        let name_bytes = dst_w.len().checked_mul(2).ok_or(StatusCode::BadMessage)?;
        #[repr(C)]
        struct FileRenameInfo {
            replace_if_exists: u8,
            root_directory: *mut core::ffi::c_void,
            file_name_length: u32,
            file_name: [u16; 1],
        }
        let name_offset = core::mem::offset_of!(FileRenameInfo, file_name);
        let total_size = name_offset + name_bytes + 2;
        let mut aligned = vec![0u64; total_size.div_ceil(8)];
        let base_ptr = aligned.as_mut_ptr().cast::<u8>();
        unsafe {
            let hdr = base_ptr.cast::<FileRenameInfo>();
            core::ptr::addr_of_mut!((*hdr).replace_if_exists).write(1);
            core::ptr::addr_of_mut!((*hdr).root_directory).write(core::ptr::null_mut());
            core::ptr::addr_of_mut!((*hdr).file_name_length).write(name_bytes as u32);
            core::ptr::copy_nonoverlapping(
                dst_w.as_ptr().cast::<u8>(),
                base_ptr.add(name_offset),
                name_bytes,
            );
        }
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FILE_RENAME_INFO_CLASS,
                base_ptr.cast(),
                total_size as u32,
            )
        };
        drop(file);
        if ok == 0 {
            return Err(status_of(std::io::Error::last_os_error()));
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, src_path, dst);
        Err(StatusCode::OpUnsupported)
    }
}

#[cfg(windows)]
fn build_windows_owner_private_sddl() -> std::io::Result<Vec<u16>> {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut core::ffi::c_void,
        attributes: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn CloseHandle(hObject: *mut core::ffi::c_void) -> i32;
        fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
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
    }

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
    let mut buf = vec![0u8; needed as usize];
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
    // Include explicit `O:{sid}` alongside `D:P(...)` so even under a token
    // whose default `TokenOwner` is a group (e.g. elevated `BUILTIN\Administrators`),
    // newly created private staging dirs/files are owned by `TokenUser` itself.
    Ok(format!("O:{sid_str}D:P(A;;FA;;;{sid_str})")
        .encode_utf16()
        .chain(Some(0))
        .collect())
}

#[cfg(windows)]
fn create_windows_private_dacl_dir(path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const SDDL_REVISION_1: u32 = 1;
    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut core::ffi::c_void,
        b_inherit_handle: i32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateDirectoryW(
            lpPathName: *const u16,
            lpSecurityAttributes: *const SecurityAttributes,
        ) -> i32;
        fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            StringSecurityDescriptor: *const u16,
            StringSDRevision: u32,
            SecurityDescriptor: *mut *mut core::ffi::c_void,
            SecurityDescriptorSize: *mut u32,
        ) -> i32;
    }
    let sddl = build_windows_owner_private_sddl()?;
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
    let sa = SecurityAttributes {
        n_length: core::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd,
        b_inherit_handle: 0,
    };
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let ok = unsafe { CreateDirectoryW(path_w.as_ptr(), &sa) };
    let err = std::io::Error::last_os_error();
    unsafe { LocalFree(sd) };
    if ok == 0 {
        return Err(err);
    }
    Ok(())
}

#[cfg(windows)]
fn open_windows_private_dacl_file(path: &Path, pflags: OpenFlags) -> std::io::Result<std::fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    const SDDL_REVISION_1: u32 = 1;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_APPEND_DATA: u32 = 0x0000_0004;
    const FILE_WRITE_EA: u32 = 0x0000_0010;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    const DELETE: u32 = 0x0001_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_SHARE_READ_WRITE: u32 = 0x0000_0001 | 0x0000_0002;
    const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const CREATE_NEW: u32 = 1;
    const OPEN_ALWAYS: u32 = 4;
    const ERROR_ALREADY_EXISTS: i32 = 183;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut core::ffi::c_void,
        b_inherit_handle: i32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *const SecurityAttributes,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            StringSecurityDescriptor: *const u16,
            StringSDRevision: u32,
            SecurityDescriptor: *mut *mut core::ffi::c_void,
            SecurityDescriptorSize: *mut u32,
        ) -> i32;
    }

    let sddl = build_windows_owner_private_sddl()?;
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
    let sa = SecurityAttributes {
        n_length: core::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd,
        b_inherit_handle: 0,
    };
    let append_only = pflags.contains(OpenFlags::APPEND);
    let mut desired_access = READ_CONTROL | WRITE_DAC;
    if pflags.contains(OpenFlags::READ) {
        desired_access |= GENERIC_READ;
    }
    if append_only && !pflags.contains(OpenFlags::TRUNCATE) {
        desired_access |= FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
    } else if pflags.contains(OpenFlags::WRITE)
        || pflags.contains(OpenFlags::APPEND)
        || pflags.contains(OpenFlags::TRUNCATE)
        || pflags.contains(OpenFlags::CREATE)
    {
        desired_access |= GENERIC_WRITE | DELETE;
    }
    // NEVER pass CREATE_ALWAYS here: truncating on open would erase an
    // existing foreign-owned file BEFORE we verify ownership! Use OPEN_ALWAYS
    // and truncate via `file.set_len(0)` strictly AFTER verifying ownership.
    let disposition = if pflags.contains(OpenFlags::EXCLUDE) {
        CREATE_NEW
    } else {
        OPEN_ALWAYS
    };
    let share_mode = if pflags.contains(OpenFlags::EXCLUDE) {
        FILE_SHARE_READ_WRITE
    } else {
        FILE_SHARE_ALL
    };
    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            desired_access,
            share_mode,
            &sa,
            disposition,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        )
    };
    let last_err = std::io::Error::last_os_error();
    unsafe { LocalFree(sd) };
    let invalid = (-1isize) as *mut core::ffi::c_void;
    if handle.is_null() || handle == invalid {
        return Err(last_err);
    }
    let file = unsafe { std::fs::File::from_raw_handle(handle) };
    if last_err.raw_os_error() == Some(ERROR_ALREADY_EXISTS) {
        if !windows_handle_owned_by_current_user(&file) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "existing private target file is not owned by current user",
            ));
        }
        restrict_windows_sftp_handle_private_dacl(&file)?;
        if pflags.contains(OpenFlags::TRUNCATE) {
            file.set_len(0)?;
        }
    }
    Ok(file)
}

#[cfg(windows)]
fn query_windows_current_user_token_buf() -> std::io::Result<(Vec<u8>, *mut core::ffi::c_void)> {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut core::ffi::c_void,
        attributes: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn CloseHandle(hObject: *mut core::ffi::c_void) -> i32;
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
    }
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
    let mut buf = vec![0u8; needed as usize];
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
    let sid = unsafe { (*(buf.as_ptr() as *const SidAndAttributes)).sid };
    if sid.is_null() {
        return Err(std::io::Error::other("null current user SID"));
    }
    Ok((buf, sid))
}

#[cfg(windows)]
fn windows_handle_owned_by_current_user(file: &std::fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetSecurityInfo(
            handle: *mut core::ffi::c_void,
            ObjectType: u32,
            SecurityInfo: u32,
            ppsidOwner: *mut *mut core::ffi::c_void,
            ppsidGroup: *mut *mut core::ffi::c_void,
            ppDacl: *mut *mut core::ffi::c_void,
            ppSacl: *mut *mut core::ffi::c_void,
            ppSecurityDescriptor: *mut *mut core::ffi::c_void,
        ) -> u32;
        fn EqualSid(pSid1: *mut core::ffi::c_void, pSid2: *mut core::ffi::c_void) -> i32;
    }
    let Ok((_tok_buf, cur_sid)) = query_windows_current_user_token_buf() else {
        return false;
    };
    let mut owner_sid: *mut core::ffi::c_void = core::ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = core::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &mut sd,
        )
    };
    let owned = status == 0 && !owner_sid.is_null() && unsafe { EqualSid(owner_sid, cur_sid) != 0 };
    if !sd.is_null() {
        unsafe { LocalFree(sd) };
    }
    owned
}

#[cfg(windows)]
fn windows_handle_has_owner_only_protected_dacl(file: &std::fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }
    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }
    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetSecurityInfo(
            handle: *mut core::ffi::c_void,
            ObjectType: u32,
            SecurityInfo: u32,
            ppsidOwner: *mut *mut core::ffi::c_void,
            ppsidGroup: *mut *mut core::ffi::c_void,
            ppDacl: *mut *mut core::ffi::c_void,
            ppSacl: *mut *mut core::ffi::c_void,
            ppSecurityDescriptor: *mut *mut core::ffi::c_void,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            pSecurityDescriptor: *mut core::ffi::c_void,
            pControl: *mut u16,
            lpdwRevision: *mut u32,
        ) -> i32;
        fn GetAclInformation(
            pAcl: *mut core::ffi::c_void,
            pAclInformation: *mut core::ffi::c_void,
            nAclInformationLength: u32,
            dwAclInformationClass: u32,
        ) -> i32;
        fn GetAce(
            pAcl: *mut core::ffi::c_void,
            dwAceIndex: u32,
            pAce: *mut *mut core::ffi::c_void,
        ) -> i32;
        fn EqualSid(pSid1: *mut core::ffi::c_void, pSid2: *mut core::ffi::c_void) -> i32;
    }

    let Ok((_tok_buf, cur_sid)) = query_windows_current_user_token_buf() else {
        return false;
    };
    let mut owner_sid: *mut core::ffi::c_void = core::ptr::null_mut();
    let mut dacl: *mut core::ffi::c_void = core::ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = core::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            core::ptr::null_mut(),
            &mut dacl,
            core::ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 || sd.is_null() {
        if !sd.is_null() {
            unsafe { LocalFree(sd) };
        }
        return false;
    }
    let mut result = false;
    let mut control: u16 = 0;
    let mut rev: u32 = 0;
    if !owner_sid.is_null()
        && !dacl.is_null()
        && unsafe { EqualSid(owner_sid, cur_sid) != 0 }
        && unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) != 0 }
        && (control & SE_DACL_PRESENT) != 0
        && (control & SE_DACL_PROTECTED) != 0
    {
        let mut acl_info = AclSizeInformation {
            ace_count: 0,
            acl_bytes_in_use: 0,
            acl_bytes_free: 0,
        };
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut acl_info as *mut AclSizeInformation).cast(),
                core::mem::size_of::<AclSizeInformation>() as u32,
                ACL_SIZE_INFORMATION_CLASS,
            ) != 0
        } {
            let mut all_owner_only = true;
            for idx in 0..acl_info.ace_count {
                let mut ace_ptr: *mut core::ffi::c_void = core::ptr::null_mut();
                if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                    all_owner_only = false;
                    break;
                }
                let hdr = unsafe { &*(ace_ptr as *const AceHeader) };
                match hdr.ace_type {
                    ACCESS_DENIED_ACE_TYPE => {}
                    ACCESS_ALLOWED_ACE_TYPE => {
                        if (hdr.ace_size as usize) < core::mem::size_of::<AccessAllowedAce>() {
                            all_owner_only = false;
                            break;
                        }
                        let ace = ace_ptr as *const AccessAllowedAce;
                        let sid_ptr =
                            unsafe { core::ptr::addr_of!((*ace).sid_start) as *mut core::ffi::c_void };
                        if unsafe { EqualSid(sid_ptr, cur_sid) } == 0 {
                            all_owner_only = false;
                            break;
                        }
                    }
                    _ => {
                        all_owner_only = false;
                        break;
                    }
                }
            }
            result = all_owner_only;
        }
    }
    unsafe { LocalFree(sd) };
    result
}

#[cfg(windows)]
fn windows_path_has_owner_only_protected_dacl(path: &Path, follow_symlinks: bool) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    const READ_CONTROL: u32 = 0x0002_0000;
    const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    #[link(name = "kernel32")]
    unsafe extern "system" {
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
    let flags = if follow_symlinks {
        FILE_FLAG_BACKUP_SEMANTICS
    } else {
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    };
    let pw: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let h = unsafe {
        CreateFileW(
            pw.as_ptr(),
            READ_CONTROL,
            FILE_SHARE_ALL,
            core::ptr::null(),
            OPEN_EXISTING,
            flags,
            core::ptr::null_mut(),
        )
    };
    let invalid = (-1isize) as *mut core::ffi::c_void;
    if h.is_null() || h == invalid {
        return false;
    }
    let file = unsafe { std::fs::File::from_raw_handle(h) };
    windows_handle_has_owner_only_protected_dacl(&file)
}

#[cfg(windows)]
fn restrict_windows_sftp_handle_private_dacl(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(hMem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            StringSecurityDescriptor: *const u16,
            StringSDRevision: u32,
            SecurityDescriptor: *mut *mut core::ffi::c_void,
            SecurityDescriptorSize: *mut u32,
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

    let sddl = build_windows_owner_private_sddl()?;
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
    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut dacl: *mut core::ffi::c_void = core::ptr::null_mut();
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    let status = if got_dacl != 0 && dacl_present != 0 {
        unsafe {
            SetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                dacl,
                core::ptr::null_mut(),
            )
        }
    } else {
        1
    };
    unsafe { LocalFree(sd) };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

/// Entry points for the `sftp-server` subcommand.
#[cfg(test)]
mod tests {
    use super::*;
    use russh_sftp::client::SftpSession;

    /// A server on one end of a pipe, the crate's client on the other.
    async fn session() -> SftpSession {
        let (client, server) = tokio::io::duplex(1 << 20);
        let (r, w) = tokio::io::split(server);
        tokio::spawn(serve(r, w));
        SftpSession::new(client).await.expect("sftp handshake")
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "mh-sftp-builtin-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn p(path: &Path) -> String {
        client_path(path)
    }

    #[tokio::test]
    async fn a_file_goes_up_and_comes_back_byte_for_byte() {
        let dir = tmp("roundtrip");
        let sftp = session().await;
        // Larger than one READ and one WRITE, and not a multiple of either.
        let body: Vec<u8> = (0..(3 * MAX_READ as usize + 12_345))
            .map(|i| (i * 31 % 251) as u8)
            .collect();
        let path = p(&dir.join("payload.bin"));
        let mut f = sftp.create(path.clone()).await.unwrap();
        f.write_all(&body).await.unwrap();
        f.shutdown().await.unwrap();
        drop(f);
        assert_eq!(std::fs::read(dir.join("payload.bin")).unwrap(), body);

        let mut back = Vec::new();
        let mut f = sftp.open(path.clone()).await.unwrap();
        f.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, body);
        assert_eq!(
            sftp.metadata(path).await.unwrap().size,
            Some(body.len() as u64)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn listing_mkdir_rename_and_remove_do_what_they_say() {
        let dir = tmp("ops");
        let sftp = session().await;
        std::fs::write(dir.join("a.txt"), b"a").unwrap();
        sftp.create_dir(p(&dir.join("sub"))).await.unwrap();
        assert!(dir.join("sub").is_dir());

        let names: Vec<String> = sftp
            .read_dir(p(&dir))
            .await
            .unwrap()
            .map(|e| e.file_name())
            .collect();
        assert!(names.contains(&"a.txt".to_string()), "{names:?}");
        assert!(names.contains(&"sub".to_string()), "{names:?}");

        sftp.rename(p(&dir.join("a.txt")), p(&dir.join("b.txt")))
            .await
            .unwrap();
        assert!(dir.join("b.txt").is_file() && !dir.join("a.txt").exists());
        // v3 rename never replaces an existing file.
        std::fs::write(dir.join("c.txt"), b"c").unwrap();
        assert!(
            sftp.rename(p(&dir.join("b.txt")), p(&dir.join("c.txt")))
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(dir.join("c.txt")).unwrap(), b"c");

        sftp.remove_file(p(&dir.join("b.txt"))).await.unwrap();
        sftp.remove_dir(p(&dir.join("sub"))).await.unwrap();
        assert!(!dir.join("b.txt").exists() && !dir.join("sub").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn posix_rename_extension_overwrites_atomically_and_refuses_dir() {
        let dir = tmp("posix-rename");
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));
        let raw = russh_sftp::client::RawSftpSession::new(a);
        let ver = raw.init().await.unwrap();
        assert_eq!(
            ver.extensions.get(POSIX_RENAME).map(String::as_str),
            Some("1"),
            "sftp_builtin must advertise posix-rename@openssh.com"
        );

        let src = dir.join("new.bin");
        let dst = dir.join("existing.bin");
        let sub = dir.join("subdir");
        std::fs::write(&src, b"new-payload").unwrap();
        std::fs::write(&dst, b"old-payload").unwrap();
        std::fs::create_dir(&sub).unwrap();

        let encode_pair = |old: &Path, new: &Path| {
            let old_s = p(old);
            let new_s = p(new);
            let mut buf = Vec::new();
            buf.extend_from_slice(&(old_s.len() as u32).to_be_bytes());
            buf.extend_from_slice(old_s.as_bytes());
            buf.extend_from_slice(&(new_s.len() as u32).to_be_bytes());
            buf.extend_from_slice(new_s.as_bytes());
            buf
        };

        // Atomic overwrite of existing regular file succeeds.
        let reply = raw
            .extended(POSIX_RENAME, encode_pair(&src, &dst))
            .await
            .unwrap();
        assert!(
            matches!(reply, Packet::Status(s) if s.status_code == StatusCode::Ok),
            "posix-rename over existing file must succeed"
        );
        assert!(!src.exists());
        assert_eq!(std::fs::read(&dst).unwrap(), b"new-payload");

        // Attempting to overwrite a directory with a file must be refused without deleting it.
        let reply2 = raw
            .extended(POSIX_RENAME, encode_pair(&dst, &sub))
            .await
            .unwrap();
        assert!(
            matches!(reply2, Packet::Status(ref s) if s.status_code == StatusCode::Failure),
            "posix-rename file over directory must return StatusCode::Failure, got {reply2:?}"
        );
        assert!(sub.is_dir());
        assert_eq!(std::fs::read(&dst).unwrap(), b"new-payload");

        // Replacing an empty directory with another directory MUST succeed under POSIX rename!
        #[cfg(unix)]
        {
            let src_dir = dir.join("src_dir");
            let dst_empty_dir = dir.join("dst_empty_dir");
            std::fs::create_dir(&src_dir).unwrap();
            std::fs::write(src_dir.join("inside.txt"), b"ok").unwrap();
            std::fs::create_dir(&dst_empty_dir).unwrap();
            let reply3 = raw
                .extended(POSIX_RENAME, encode_pair(&src_dir, &dst_empty_dir))
                .await
                .unwrap();
            assert!(
                matches!(reply3, Packet::Status(ref s) if s.status_code == StatusCode::Ok),
                "posix-rename dir over empty dir must succeed, got {reply3:?}"
            );
            assert!(!src_dir.exists());
            assert_eq!(std::fs::read(dst_empty_dir.join("inside.txt")).unwrap(), b"ok");
        }

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn hash_file_extension_computes_exact_prefix_and_whole_file_sha256() {
        let dir = tmp("hash-file");
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));
        let raw = russh_sftp::client::RawSftpSession::new(a);
        let ver = raw.init().await.unwrap();
        assert_eq!(
            ver.extensions.get(HASH_FILE_EXT).map(String::as_str),
            Some("1"),
            "sftp_builtin must advertise hash-file@meshharbor.net"
        );

        let file_path = dir.join("sample.bin");
        let body: Vec<u8> = (0..200_000usize).map(|i| ((i * 73 + 11) % 251) as u8).collect();
        std::fs::write(&file_path, &body).unwrap();

        let encode_hash = |target: &Path, off: u64, len: u64| {
            let s = p(target);
            let mut buf = Vec::with_capacity(4 + s.len() + 16);
            buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
            buf.extend_from_slice(&off.to_be_bytes());
            buf.extend_from_slice(&len.to_be_bytes());
            buf
        };

        // 1. Prefix hash [0..77_777)
        let r1 = raw
            .extended(HASH_FILE_EXT, encode_hash(&file_path, 0, 77_777))
            .await
            .unwrap();
        let expected_prefix = ring::digest::digest(&ring::digest::SHA256, &body[..77_777]);
        assert!(
            matches!(r1, Packet::ExtendedReply(ref er) if er.data.as_slice() == expected_prefix.as_ref()),
            "prefix SHA-256 mismatch: {r1:?}"
        );

        // 2. Whole-file hash
        let r2 = raw
            .extended(HASH_FILE_EXT, encode_hash(&file_path, 0, body.len() as u64))
            .await
            .unwrap();
        let expected_whole = ring::digest::digest(&ring::digest::SHA256, &body);
        assert!(
            matches!(r2, Packet::ExtendedReply(ref er) if er.data.as_slice() == expected_whole.as_ref()),
            "whole-file SHA-256 mismatch: {r2:?}"
        );

        // 3. Out-of-range length returns StatusCode::Eof
        let r3 = raw
            .extended(HASH_FILE_EXT, encode_hash(&file_path, 0, body.len() as u64 + 1))
            .await
            .unwrap();
        assert!(
            matches!(r3, Packet::Status(ref s) if s.status_code == StatusCode::Eof),
            "out-of-range hash must return Eof, got {r3:?}"
        );

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_missing_file_is_no_such_file_not_a_hang() {
        let dir = tmp("missing");
        let sftp = session().await;
        let opened = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            sftp.open(p(&dir.join("nope"))),
        )
        .await
        .expect("the server answers a missing file instead of hanging");
        assert!(opened.is_err(), "opening a missing file must fail");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r3_v3_rename_no_replace_and_hash_rejects_fifo_and_streaming_readdir() {
        use russh_sftp::protocol::Packet;
        let dir = tmp("r3-sftp");
        let a = dir.join("a.txt");
        let b = dir.join("b.txt");
        std::fs::write(&a, b"aaa").unwrap();
        std::fs::write(&b, b"bbb").unwrap();

        // Create > READDIR_BATCH files to exercise lazy multi-batch streaming readdir.
        let many_dir = dir.join("many");
        std::fs::create_dir_all(&many_dir).unwrap();
        for i in 0..(READDIR_BATCH + 25) {
            std::fs::write(many_dir.join(format!("f-{i:03}.txt")), b"x").unwrap();
        }

        // Create FIFO with no writer to verify HASH_FILE_EXT uses O_NONBLOCK.
        let fifo = dir.join("nowriter.fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            russh_sftp::server::run(server, Fs::new()).await;
        });
        let raw = russh_sftp::client::RawSftpSession::new(client);
        raw.init().await.unwrap();

        // 1. SFTP v3 rename MUST NOT overwrite existing `b.txt`.
        let rename_res = raw.rename(p(&a), p(&b)).await;
        assert!(rename_res.is_err(), "v3 rename must refuse overwriting existing file");
        assert_eq!(std::fs::read(&b).unwrap(), b"bbb");

        // 2. HASH_FILE_EXT on FIFO must fail immediately without blocking.
        let s = p(&fifo);
        let mut req = Vec::with_capacity(4 + s.len() + 16);
        req.extend_from_slice(&(s.len() as u32).to_be_bytes());
        req.extend_from_slice(s.as_bytes());
        req.extend_from_slice(&0u64.to_be_bytes());
        req.extend_from_slice(&1u64.to_be_bytes());
        let hres = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            raw.extended(HASH_FILE_EXT, req),
        )
        .await
        .expect("HASH_FILE_EXT on FIFO must not block")
        .unwrap();
        assert!(
            matches!(hres, Packet::Status(ref st) if st.status_code != StatusCode::Ok),
            "HASH_FILE_EXT on FIFO must return error status, got {hres:?}"
        );

        // 3. Streaming readdir yields all files across multiple batches.
        let dh = raw.opendir(p(&many_dir)).await.unwrap().handle;
        let mut names = Vec::new();
        let mut batches = 0usize;
        loop {
            match raw.readdir(&dh).await {
                Ok(batch) => {
                    batches += 1;
                    for f in batch.files {
                        names.push(f.filename);
                    }
                }
                Err(russh_sftp::client::error::Error::Status(s))
                    if s.status_code == StatusCode::Eof =>
                {
                    break;
                }
                Err(e) => panic!("unexpected readdir err: {e}"),
            }
        }
        raw.close(&dh).await.unwrap();
        assert!(batches >= 2, "expected >=2 readdir batches, got {batches}");
        assert!(
            names.iter().filter(|n| n.starts_with("f-")).count() == READDIR_BATCH + 25,
            "expected all {} entries, got {}",
            READDIR_BATCH + 25,
            names.len()
        );

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn realpath_resolves_a_path_that_does_not_exist_yet_lexically() {
        let dir = tmp("realpath");
        let canon = std::fs::canonicalize(&dir).unwrap();
        // Existing intermediate dir `x` + `..` + non-existent leaf resolves cleanly.
        std::fs::create_dir(dir.join("x")).unwrap();
        let p = resolve(&dir.join("x").join("..").join("new.bin")).unwrap();
        assert_eq!(p, canon.join("new.bin"));
        // Missing intermediate dir before `..` MUST NOT be lexically collapsed!
        assert!(resolve(&dir.join("missing").join("..")).is_err());
        assert!(resolve(&dir.join("missing").join("..").join("new.bin")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tilde_is_this_accounts_home_and_no_one_elses() {
        let h = home().unwrap();
        assert_eq!(expand("~").unwrap(), h);
        assert_eq!(expand("~/a/b").unwrap(), h.join("a/b"));
        assert!(expand("~root/x").is_err());
    }

    #[test]
    fn the_subcommand_is_the_whole_argv_or_nothing() {
        // The test binary's own argv is not `sftp-server`.
        assert!(!requested());
    }

    #[test]
    fn an_extended_requests_one_string_is_read_by_its_length() {
        let mut data = 5u32.to_be_bytes().to_vec();
        data.extend_from_slice(b"~/abc-trailing");
        assert_eq!(first_string(&data).as_deref(), Some("~/abc"));
        assert_eq!(first_string(&[0, 0, 0, 9, b'x']), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_take_the_openssh_for_windows_form() {
        assert!(matches!(target("/"), Target::Drives));
        assert!(matches!(target("/C:/Users"), Target::Path(p) if p == Path::new(r"C:\Users")));
        assert!(matches!(target("C:/Users"), Target::Path(p) if p == Path::new(r"C:\Users")));
        assert!(matches!(target("/C:"), Target::Path(p) if p == Path::new(r"C:\")));
        assert_eq!(client_path(Path::new(r"\\?\C:\Users\x")), "/C:/Users/x");
    }

    #[tokio::test]
    async fn r4_open_at_handle_limit_refuses_without_truncating_existing_file() {
        let dir = tmp("handle_limit_trunc");
        let victim = dir.join("victim.bin");
        let original = b"precious-untouched-payload-1234567890";
        std::fs::write(&victim, original).unwrap();
        let seed = dir.join("seed.bin");
        std::fs::write(&seed, b"x").unwrap();

        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            russh_sftp::server::run(server, Fs::new()).await;
        });
        let raw = russh_sftp::client::RawSftpSession::new(client);
        raw.init().await.unwrap();
        let mut held = Vec::with_capacity(MAX_HANDLES);
        for _ in 0..MAX_HANDLES {
            let h = raw
                .open(
                    seed.to_string_lossy().into_owned(),
                    OpenFlags::READ,
                    FileAttributes::empty(),
                )
                .await
                .expect("open within MAX_HANDLES");
            held.push(h.handle);
        }

        // At capacity: OPEN with CREATE|TRUNCATE|WRITE MUST fail AND MUST NOT truncate `victim`!
        let err = raw
            .open(
                victim.to_string_lossy().into_owned(),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
            .expect_err("OPEN beyond MAX_HANDLES must fail");
        assert!(
            format!("{err:?}").contains("Failure"),
            "expected Failure status at handle limit, got {err:?}"
        );
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            original,
            "victim file must NOT be truncated when OPEN fails at handle limit"
        );

        for h in held {
            let _ = raw.close(&h).await;
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn r6_append_flag_never_overwrites_existing_bytes_and_handle_extensions_work() {
        let dir = tmp("r6-append-and-commit");
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(b);
        tokio::spawn(serve(r, w));
        let raw = russh_sftp::client::RawSftpSession::new(a);
        let ver = raw.init().await.unwrap();
        assert_eq!(
            ver.extensions.get(HASH_HANDLE_EXT).map(String::as_str),
            Some("1")
        );
        assert_eq!(
            ver.extensions.get(COMMIT_HANDLE_EXT).map(String::as_str),
            Some("1")
        );

        // 1. Open with WRITE | APPEND and write at offset 0 -> MUST append, NOT overwrite!
        let log_path = dir.join("append.log");
        std::fs::write(&log_path, b"HEAD:").unwrap();
        let ah = raw
            .open(
                p(&log_path),
                OpenFlags::WRITE | OpenFlags::APPEND,
                FileAttributes::empty(),
            )
            .await
            .unwrap()
            .handle;
        raw.write(&ah, 0, b"TAIL".to_vec()).await.unwrap();
        raw.close(&ah).await.unwrap();
        assert_eq!(
            std::fs::read(&log_path).unwrap(),
            b"HEAD:TAIL",
            "APPEND open must append to EOF even when client passes offset=0"
        );

        // 2. HASH_HANDLE_EXT + COMMIT_HANDLE_EXT from private 0700 stage dir succeed.
        let stage_dir = dir.join(".stage-private");
        let mut dir_attrs = FileAttributes::empty();
        dir_attrs.permissions = Some(0o700);
        raw.mkdir(p(&stage_dir), dir_attrs).await.unwrap();
        let part = stage_dir.join("data.part");
        let dst = dir.join("final.bin");
        std::fs::write(&dst, b"old-destination").unwrap();

        let mut file_attrs = FileAttributes::empty();
        file_attrs.permissions = Some(0o600);
        let sh = raw
            .open(
                p(&part),
                OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::READ | OpenFlags::WRITE,
                file_attrs,
            )
            .await
            .unwrap()
            .handle;
        let payload = b"verified-handle-bound-payload-0123456789";
        raw.write(&sh, 0, payload.to_vec()).await.unwrap();

        let mut hash_req = Vec::new();
        hash_req.extend_from_slice(&(sh.len() as u32).to_be_bytes());
        hash_req.extend_from_slice(sh.as_bytes());
        hash_req.extend_from_slice(&0u64.to_be_bytes());
        hash_req.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        let hreply = raw.extended(HASH_HANDLE_EXT, hash_req).await.unwrap();
        let expected_sha = ring::digest::digest(&ring::digest::SHA256, payload);
        assert!(
            matches!(hreply, Packet::ExtendedReply(ref er) if er.data.as_slice() == expected_sha.as_ref()),
            "HASH_HANDLE_EXT mismatch: {hreply:?}"
        );

        let dst_s = p(&dst);
        let mut commit_req = Vec::new();
        commit_req.extend_from_slice(&(sh.len() as u32).to_be_bytes());
        commit_req.extend_from_slice(sh.as_bytes());
        commit_req.extend_from_slice(&(dst_s.len() as u32).to_be_bytes());
        commit_req.extend_from_slice(dst_s.as_bytes());
        let creply = raw.extended(COMMIT_HANDLE_EXT, commit_req).await.unwrap();
        assert!(
            matches!(creply, Packet::Status(ref st) if st.status_code == StatusCode::Ok),
            "COMMIT_HANDLE_EXT must succeed from 0700 stage dir, got {creply:?}"
        );
        assert_eq!(std::fs::read(&dst).unwrap(), payload);
        assert!(!part.exists());

        // 3. On Unix, COMMIT_HANDLE_EXT MUST refuse an open handle inside a non-0700 dir.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let loose_dir = dir.join("loose-stage");
            std::fs::create_dir(&loose_dir).unwrap();
            std::fs::set_permissions(&loose_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            let loose_part = loose_dir.join("data.part");
            let lh = raw
                .open(
                    p(&loose_part),
                    OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::READ | OpenFlags::WRITE,
                    FileAttributes::empty(),
                )
                .await
                .unwrap()
                .handle;
            raw.write(&lh, 0, b"nope".to_vec()).await.unwrap();
            let dst2 = p(&dir.join("never.bin"));
            let mut req2 = Vec::new();
            req2.extend_from_slice(&(lh.len() as u32).to_be_bytes());
            req2.extend_from_slice(lh.as_bytes());
            req2.extend_from_slice(&(dst2.len() as u32).to_be_bytes());
            req2.extend_from_slice(dst2.as_bytes());
            let r2 = raw.extended(COMMIT_HANDLE_EXT, req2).await.unwrap();
            assert!(
                matches!(r2, Packet::Status(ref st) if st.status_code == StatusCode::PermissionDenied),
                "COMMIT_HANDLE_EXT must refuse non-0700 stage dir, got {r2:?}"
            );
            raw.close(&lh).await.unwrap();
        }

        std::fs::remove_dir_all(dir).unwrap();
    }
}
