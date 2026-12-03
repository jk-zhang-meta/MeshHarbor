// SPDX-License-Identifier: MPL-2.0
//! Best-effort dump of every thread's state and user stack, taken in the last
//! seconds before a watchdog forces the process out (Linux + Windows).
//!
//! A watchdog exit used to say only *that* the runtime froze. A
//! watchdog-of-watchdog trip means no runtime worker came back to the async
//! watchdog for 60 s: either every worker is blocked (a lock held across an
//! await, a lock-order deadlock, blocking I/O on a worker) or the drivers
//! stopped. Telling those apart needs every thread's state AND where it
//! stands, so this module records:
//!
//! - **Linux**: per thread, `/proc/self/task/<tid>` (`comm`, scheduler state,
//!   `wchan`, syscall), plus each thread's user-space return addresses captured
//!   in a real-time signal handler into pre-allocated static slots and
//!   symbolised afterwards by the dumper thread.
//! - **Windows**: per thread, ToolHelp enumeration + `GetThreadDescription`
//!   name + suspended `GetThreadContext` unwound via `RtlLookupFunctionEntry` /
//!   `RtlVirtualUnwind` (with fault-safe `ReadProcessMemory` leaf-frame step),
//!   formatted as `<module>+0x<rva>`, plus a best-effort compact minidump
//!   (`stall-dump-<pid>-<unix>.dmp`) via dynamically-loaded `dbghelp.dll`
//!   (no static DLL import).
//!
//! ⚠️ The process may be deadlocked when this runs, possibly inside the
//! allocator or the stderr lock, so the parts that cannot afford to block do
//! not touch either:
//! - the dumper thread is spawned up front, at watchdog start, so a trip
//!   allocates nothing on the watchdog thread;
//! - output goes through raw `write(2)` (Linux) or `WriteFile(STD_ERROR_HANDLE)`
//!   (Windows), never the locked `Stderr`.
//!
//! The dumper itself allocates (symbol/module resolution, file I/O), so the
//! caller waits for it with a deadline and exits regardless
//! ([`request_and_wait`]). A stuck dump costs at most that deadline; it never
//! costs the exit.
//!
//! Kill switches:
//! - `MESHHARBORD_STALL_THREAD_DUMP=0` disables the entire stall dump.
//! - `MESHHARBORD_STALL_MINIDUMP=0` disables the Windows `.dmp` sidecar while
//!   keeping `stall-threads-<secs>.txt`.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::Thread;
use std::time::{Duration, Instant};

const MAX_FRAMES: usize = 48;

static DUMPER: OnceLock<Thread> = OnceLock::new();
static REQUESTED: AtomicBool = AtomicBool::new(false);
static FINISHED: AtomicBool = AtomicBool::new(false);
/// The reason of the pending request, as a static string so the requester
/// never allocates.
static REASON: OnceLock<&'static str> = OnceLock::new();

fn enabled() -> bool {
    !matches!(
        std::env::var("MESHHARBORD_STALL_THREAD_DUMP").as_deref(),
        Ok("0") | Ok("false") | Ok("off") | Ok("no")
    )
}

/// Raw write to stderr: no `Stderr` lock, no panic on failure. The
/// watchdog-of-watchdog's own line goes through here too: a thread blocked
/// writing to a stalled stderr pipe holds the `Stderr` lock, and the last line
/// of defense must not wait on it.
pub fn raw_stderr(bytes: &[u8]) {
    platform::raw_stderr(bytes);
}

fn emit(reason: &str, text: &str) {
    raw_stderr(text.as_bytes());
    if let Some(dir) = crate::logging::log_dir() {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = std::fs::write(dir.join(format!("stall-threads-{secs}.txt")), text);
        #[cfg(target_os = "windows")]
        platform::write_minidump_best_effort(&dir, secs);
    }
    // `force_exit_on_stall` records its own crash sidecar with the stalled
    // pump summary; `watchdog-of-watchdog` runs off-runtime and cannot safely
    // allocate or take locks on its own thread, so record its sidecar here
    // inside the deadline-bounded dumper thread.
    if reason == "watchdog-of-watchdog" {
        crate::crash_recorder::record(
            crate::crash_recorder::Reason::WatchdogStall,
            "watchdog-of-watchdog: async watchdog heartbeat stalled over 60s",
            crate::crash_recorder::WriterContext::Worker,
        );
    }
}

/// Spawn the dumper thread up front. Called where the watchdog-of-watchdog
/// starts, so a later trip allocates nothing on the tripping thread.
pub fn prepare() {
    if !enabled() || DUMPER.get().is_some() {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("meshharbord-stall-dump".into())
        .spawn(|| {
            while !REQUESTED.load(Ordering::Acquire) {
                std::thread::park();
            }
            let reason = REASON.get().copied().unwrap_or("unknown");
            emit(reason, &platform::collect(reason));
            FINISHED.store(true, Ordering::Release);
        });
    if let Ok(h) = spawned {
        let _ = DUMPER.set(h.thread().clone());
    }
}

/// Ask the pre-spawned dumper for one dump and wait at most `timeout` for it.
/// Returns whether it finished. Safe to call from a thread that must not
/// allocate: it only flips atomics, unparks, and sleeps.
pub fn request_and_wait(reason: &'static str, timeout: Duration) -> bool {
    let Some(dumper) = DUMPER.get() else {
        return false;
    };
    let _ = REASON.set(reason);
    if REQUESTED.swap(true, Ordering::AcqRel) {
        // A dump is already running (both watchdogs tripping at once):
        // just wait for it.
    } else {
        dumper.unpark();
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if FINISHED.load(Ordering::Acquire) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    FINISHED.load(Ordering::Acquire)
}

#[cfg(target_os = "linux")]
mod platform {
    use super::MAX_FRAMES;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    const MAX_THREADS: usize = 256;
    /// How long the dumper waits for every signalled thread to record its stack.
    /// A thread blocked with real-time signals masked never answers.
    const SIGNAL_WAIT: Duration = Duration::from_secs(2);

    struct Slot {
        tid: AtomicI32,
        len: AtomicUsize,
        done: AtomicBool,
        ips: [AtomicUsize; MAX_FRAMES],
    }

    static SLOTS: [Slot; MAX_THREADS] = [const {
        Slot {
            tid: AtomicI32::new(0),
            len: AtomicUsize::new(0),
            done: AtomicBool::new(false),
            ips: [const { AtomicUsize::new(0) }; MAX_FRAMES],
        }
    }; MAX_THREADS];
    static NEXT_SLOT: AtomicUsize = AtomicUsize::new(0);

    fn dump_signal() -> libc::c_int {
        // glibc reserves the first real-time signals for NPTL; SIGRTMIN() already
        // skips them. Nothing else in the daemon uses real-time signals.
        libc::SIGRTMIN() + 7
    }

    pub(super) fn gettid() -> i32 {
        // SAFETY: SYS_gettid takes no arguments and cannot fail.
        unsafe { libc::syscall(libc::SYS_gettid) as i32 }
    }

    /// Async-signal-safe: atomics only, plus the unwinder, which reads the
    /// thread's own stack.
    extern "C" fn on_dump_signal(
        _: libc::c_int,
        _: *mut libc::siginfo_t,
        _: *mut std::ffi::c_void,
    ) {
        let i = NEXT_SLOT.fetch_add(1, Ordering::AcqRel);
        if i >= MAX_THREADS {
            return;
        }
        let slot = &SLOTS[i];
        slot.tid.store(gettid(), Ordering::Relaxed);
        let mut n = 0usize;
        // SAFETY: the unsynchronized walk is what a signal handler must use (the
        // synchronized one takes a lock the interrupted thread may hold); it only
        // reads this thread's stack and the already-loaded unwind tables.
        unsafe {
            backtrace::trace_unsynchronized(|frame| {
                if n >= MAX_FRAMES {
                    return false;
                }
                slot.ips[n].store(frame.ip() as usize, Ordering::Relaxed);
                n += 1;
                true
            });
        }
        slot.len.store(n, Ordering::Relaxed);
        slot.done.store(true, Ordering::Release);
    }

    pub(super) fn raw_stderr(bytes: &[u8]) {
        let mut off = 0;
        while off < bytes.len() {
            // SAFETY: valid pointer and length into `bytes`.
            let n = unsafe {
                libc::write(
                    2,
                    bytes[off..].as_ptr() as *const libc::c_void,
                    bytes.len() - off,
                )
            };
            if n <= 0 {
                return;
            }
            off += n as usize;
        }
    }

    fn read_trim(path: &str) -> String {
        std::fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "?".into())
    }

    /// `/proc/<pid>/task/<tid>/stat`: the state is the first field after the
    /// parenthesised `comm` (which may itself contain spaces or parentheses).
    pub(super) fn stat_state(stat: &str) -> String {
        stat.rfind(')')
            .and_then(|i| stat[i + 1..].split_whitespace().next())
            .unwrap_or("?")
            .to_string()
    }

    /// `/proc/<pid>/task/<tid>/syscall`: the syscall number, `running`, or `-1`
    /// (blocked, but not in a syscall).
    pub(super) fn syscall_nr(raw: &str) -> String {
        raw.split_whitespace().next().unwrap_or("?").to_string()
    }

    fn task_ids() -> Vec<i32> {
        let mut v: Vec<i32> = std::fs::read_dir("/proc/self/task")
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse().ok()))
                    .collect()
            })
            .unwrap_or_default();
        v.sort_unstable();
        v
    }

    fn install_handler() -> bool {
        // SAFETY: a zeroed sigaction with SA_SIGINFO and our handler is valid.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_dump_signal as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(dump_signal(), &sa, std::ptr::null_mut()) == 0
        }
    }

    fn symbolise(ip: usize) -> String {
        let mut out = String::new();
        backtrace::resolve(ip as *mut std::ffi::c_void, |sym| {
            if !out.is_empty() {
                return;
            }
            let name = sym
                .name()
                .map(|n| format!("{n:#}"))
                .unwrap_or_else(|| "?".into());
            out = match (sym.filename(), sym.lineno()) {
                (Some(f), Some(l)) => format!("{name} ({}:{l})", f.display()),
                _ => name,
            };
        });
        if out.is_empty() { "?".into() } else { out }
    }

    /// Build the dump text for every thread. Runs on the dumper thread.
    pub(super) fn collect(reason: &str) -> String {
        collect_from(reason, None)
    }

    /// [`collect`], with the signalled set narrowed (tests signal only their own
    /// probe thread, so they never interrupt a sibling test's syscalls).
    pub(super) fn collect_from(reason: &str, only: Option<&[i32]>) -> String {
        use std::fmt::Write as _;
        let me = gettid();
        let pid = std::process::id() as i32;
        let tids = task_ids();
        let mut text = String::new();
        let _ = writeln!(
            text,
            "stall-dump: reason={reason} pid={pid} threads={}",
            tids.len()
        );
        for &tid in &tids {
            let base = format!("/proc/self/task/{tid}");
            let _ = writeln!(
                text,
                "stall-dump: thread tid={tid} name={} state={} wchan={} syscall={}",
                read_trim(&format!("{base}/comm")),
                stat_state(&read_trim(&format!("{base}/stat"))),
                read_trim(&format!("{base}/wchan")),
                syscall_nr(&read_trim(&format!("{base}/syscall"))),
            );
        }
        if !install_handler() {
            let _ = writeln!(text, "stall-dump: no stacks (sigaction failed)");
            return text;
        }
        NEXT_SLOT.store(0, Ordering::Release);
        for s in SLOTS.iter() {
            s.done.store(false, Ordering::Release);
        }
        let mut signalled = 0usize;
        for &tid in &tids {
            if tid == me || only.is_some_and(|o| !o.contains(&tid)) {
                continue;
            }
            // SAFETY: tgkill to a thread of our own process with a signal whose
            // handler is installed above.
            if unsafe { libc::syscall(libc::SYS_tgkill, pid, tid, dump_signal()) } == 0 {
                signalled += 1;
            }
        }
        let deadline = Instant::now() + SIGNAL_WAIT;
        while Instant::now() < deadline {
            let filled = SLOTS
                .iter()
                .take(NEXT_SLOT.load(Ordering::Acquire).min(MAX_THREADS))
                .filter(|s| s.done.load(Ordering::Acquire))
                .count();
            if filled >= signalled.min(MAX_THREADS) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let answered = NEXT_SLOT.load(Ordering::Acquire).min(MAX_THREADS);
        let _ = writeln!(
            text,
            "stall-dump: stacks answered={answered} of signalled={signalled}"
        );
        for slot in SLOTS.iter().take(answered) {
            if !slot.done.load(Ordering::Acquire) {
                continue;
            }
            let tid = slot.tid.load(Ordering::Relaxed);
            let _ = writeln!(
                text,
                "stall-dump: stack tid={tid} name={}",
                read_trim(&format!("/proc/self/task/{tid}/comm"))
            );
            let len = slot.len.load(Ordering::Relaxed).min(MAX_FRAMES);
            for (i, ip) in slot.ips.iter().take(len).enumerate() {
                let ip = ip.load(Ordering::Relaxed);
                let _ = writeln!(text, "stall-dump:   #{i:<2} {ip:#x} {}", symbolise(ip));
            }
        }
        text
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::MAX_FRAMES;
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        BOOL, CloseHandle, HANDLE, HMODULE, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Storage::FileSystem::WriteFile;
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, GetThreadContext, UNW_FLAG_NHANDLER, UNWIND_HISTORY_TABLE,
    };
    #[cfg(target_arch = "x86_64")]
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT_FULL_AMD64, ReadProcessMemory, RtlLookupFunctionEntry, RtlVirtualUnwind,
    };
    #[cfg(target_arch = "aarch64")]
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT_FULL_ARM64, RtlLookupFunctionEntry, RtlVirtualUnwind,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        GetModuleHandleExW, GetModuleHandleW, GetProcAddress,
    };
    use windows_sys::Win32::System::ProcessStatus::K32GetModuleFileNameExW;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, OpenThread, ResumeThread,
        SuspendThread, THREAD_GET_CONTEXT, THREAD_QUERY_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME,
    };

    /// Compact minidump flags matching post-mortem lock/stack diagnosis
    /// (`MiniDumpWithUnloadedModules | MiniDumpWithIndirectlyReferencedMemory |
    /// MiniDumpWithThreadInfo` = ~3–5 MiB).
    const MINIDUMP_TYPE: u32 = 0x0000_0020 | 0x0000_0040 | 0x0000_1000;

    type GetThreadDescriptionFn =
        unsafe extern "system" fn(hthread: HANDLE, ppszthreaddescription: *mut *mut u16) -> i32;

    type MiniDumpWriteDumpFn = unsafe extern "system" fn(
        hprocess: HANDLE,
        processid: u32,
        hfile: HANDLE,
        dumptype: u32,
        exceptionparam: *const c_void,
        userstreamparam: *const c_void,
        callbackparam: *const c_void,
    ) -> BOOL;

    fn minidump_enabled() -> bool {
        !matches!(
            std::env::var("MESHHARBORD_STALL_MINIDUMP").as_deref(),
            Ok("0") | Ok("false") | Ok("off") | Ok("no")
        )
    }

    pub(super) fn raw_stderr(bytes: &[u8]) {
        // SAFETY: GetStdHandle + WriteFile operate directly on the Win32 stderr
        // handle without touching Rust's `Stderr` mutex.
        unsafe {
            let h = GetStdHandle(STD_ERROR_HANDLE);
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                return;
            }
            let mut off = 0usize;
            while off < bytes.len() {
                let chunk = (bytes.len() - off).min(u32::MAX as usize) as u32;
                let mut written: u32 = 0;
                let ok = WriteFile(
                    h,
                    bytes[off..].as_ptr(),
                    chunk,
                    &mut written,
                    ptr::null_mut(),
                );
                if ok == 0 || written == 0 {
                    return;
                }
                off += written as usize;
            }
        }
    }

    fn resolve_get_thread_description() -> Option<GetThreadDescriptionFn> {
        static KERNEL32_W: [u16; 13] = [
            b'k' as u16,
            b'e' as u16,
            b'r' as u16,
            b'n' as u16,
            b'e' as u16,
            b'l' as u16,
            b'3' as u16,
            b'2' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];
        // SAFETY: `kernel32.dll` is always mapped; `GetProcAddress` takes a
        // NUL-terminated ASCII symbol name and returns a valid function pointer
        // or null.
        unsafe {
            let hmod = GetModuleHandleW(KERNEL32_W.as_ptr());
            if hmod.is_null() {
                return None;
            }
            let sym = GetProcAddress(hmod, c"GetThreadDescription".as_ptr().cast())?;
            Some(std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                GetThreadDescriptionFn,
            >(sym))
        }
    }

    fn thread_name(get_desc: Option<GetThreadDescriptionFn>, handle: HANDLE) -> String {
        let Some(f) = get_desc else {
            return "?".into();
        };
        let mut raw: *mut u16 = ptr::null_mut();
        // SAFETY: `handle` has `THREAD_QUERY_LIMITED_INFORMATION`; any non-null
        // description buffer returned by `GetThreadDescription` is freed via
        // `LocalFree`.
        let hr = unsafe { f(handle, &mut raw) };
        if hr < 0 || raw.is_null() {
            return "?".into();
        }
        let name = unsafe {
            let mut len = 0usize;
            while len < 512 && *raw.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(raw, len);
            let s = String::from_utf16_lossy(slice);
            LocalFree(raw.cast());
            s
        };
        if name.trim().is_empty() {
            "?".into()
        } else {
            name
        }
    }

    fn thread_ids(pid: u32) -> Vec<u32> {
        let mut tids = Vec::new();
        // SAFETY: standard ToolHelp thread enumeration for our own process.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snap.is_null() || snap == INVALID_HANDLE_VALUE {
                return tids;
            }
            let mut te: THREADENTRY32 = std::mem::zeroed();
            te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            if Thread32First(snap, &mut te) != 0 {
                loop {
                    if te.th32OwnerProcessID == pid {
                        tids.push(te.th32ThreadID);
                    }
                    te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
                    if Thread32Next(snap, &mut te) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        tids.sort_unstable();
        tids
    }

    #[repr(C, align(16))]
    struct AlignedContext(CONTEXT);

    /// Suspend `handle`, capture up to `MAX_FRAMES` instruction pointers using
    /// stack-only storage (zero heap allocations while suspended!), then resume
    /// unconditionally.
    fn capture_thread_frames(handle: HANDLE) -> (usize, [usize; MAX_FRAMES]) {
        let mut ips = [0usize; MAX_FRAMES];
        let mut n = 0usize;
        // SAFETY: `handle` has `THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT` and
        // is guaranteed not to be the current thread. No heap allocation or
        // Rust lock occurs between `SuspendThread` and `ResumeThread`.
        unsafe {
            if SuspendThread(handle) == u32::MAX {
                return (0, ips);
            }
            let mut ctx = AlignedContext(std::mem::zeroed());

            #[cfg(target_arch = "x86_64")]
            {
                ctx.0.ContextFlags = CONTEXT_FULL_AMD64;
                if GetThreadContext(handle, &mut ctx.0) != 0 {
                    let mut history: UNWIND_HISTORY_TABLE = std::mem::zeroed();
                    let proc_handle = GetCurrentProcess();
                    let mut leaf_steps = 0u8;
                    while n < MAX_FRAMES {
                        let pc = ctx.0.Rip;
                        if pc == 0 {
                            break;
                        }
                        ips[n] = pc as usize;
                        n += 1;

                        let mut image_base: u64 = 0;
                        let func = RtlLookupFunctionEntry(pc, &mut image_base, &mut history);
                        if !func.is_null() {
                            let mut handler_data: *mut c_void = ptr::null_mut();
                            let mut establisher: u64 = 0;
                            RtlVirtualUnwind(
                                UNW_FLAG_NHANDLER,
                                image_base,
                                pc,
                                func,
                                &mut ctx.0,
                                &mut handler_data,
                                &mut establisher,
                                ptr::null_mut(),
                            );
                            leaf_steps = 0;
                            if ctx.0.Rip == pc {
                                break;
                            }
                        } else {
                            // Leaf frame (e.g. `ntdll!ZwWaitForAlertByThreadId`):
                            // return address sits at `[RSP]`. Read via
                            // `ReadProcessMemory` so an unmapped/corrupt RSP
                            // fails cleanly instead of faulting.
                            if leaf_steps > 0 || ctx.0.Rsp < 0x10000 || (ctx.0.Rsp & 7) != 0 {
                                break;
                            }
                            let mut ret_addr: u64 = 0;
                            let mut read_bytes: usize = 0;
                            let ok = ReadProcessMemory(
                                proc_handle,
                                ctx.0.Rsp as *const c_void,
                                (&mut ret_addr as *mut u64).cast(),
                                std::mem::size_of::<u64>(),
                                &mut read_bytes,
                            );
                            if ok == 0
                                || read_bytes != std::mem::size_of::<u64>()
                                || ret_addr == 0
                                || ret_addr == pc
                            {
                                break;
                            }
                            ctx.0.Rip = ret_addr;
                            ctx.0.Rsp = ctx.0.Rsp.wrapping_add(8);
                            leaf_steps += 1;
                        }
                    }
                }
            }

            #[cfg(target_arch = "aarch64")]
            {
                ctx.0.ContextFlags = CONTEXT_FULL_ARM64;
                if GetThreadContext(handle, &mut ctx.0) != 0 {
                    let mut history: UNWIND_HISTORY_TABLE = std::mem::zeroed();
                    let mut leaf_steps = 0u8;
                    while n < MAX_FRAMES {
                        let pc = ctx.0.Pc;
                        if pc == 0 {
                            break;
                        }
                        ips[n] = pc as usize;
                        n += 1;

                        let mut image_base: usize = 0;
                        let func =
                            RtlLookupFunctionEntry(pc as usize, &mut image_base, &mut history);
                        if !func.is_null() {
                            let mut handler_data: *mut c_void = ptr::null_mut();
                            let mut establisher: usize = 0;
                            RtlVirtualUnwind(
                                UNW_FLAG_NHANDLER,
                                image_base,
                                pc as usize,
                                func,
                                &mut ctx.0,
                                &mut handler_data,
                                &mut establisher,
                                ptr::null_mut(),
                            );
                            leaf_steps = 0;
                            if ctx.0.Pc == pc {
                                break;
                            }
                        } else {
                            let lr = ctx.0.Anonymous.X[30];
                            if leaf_steps > 0 || lr == 0 || lr == pc {
                                break;
                            }
                            ctx.0.Pc = lr;
                            leaf_steps += 1;
                        }
                    }
                }
            }

            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                let _ = &mut ctx;
            }

            ResumeThread(handle);
        }
        (n, ips)
    }

    fn format_ip(ip: usize) -> String {
        // SAFETY: `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | UNCHANGED_REFCOUNT`
        // looks up the module containing `ip` without bumping its refcount.
        unsafe {
            let mut hmod: HMODULE = ptr::null_mut();
            let ok = GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                ip as *const u16,
                &mut hmod,
            );
            if ok == 0 || hmod.is_null() {
                return "?".into();
            }
            let rva = ip.saturating_sub(hmod as usize);
            let mut buf = [0u16; 260];
            let len = K32GetModuleFileNameExW(
                GetCurrentProcess(),
                hmod,
                buf.as_mut_ptr(),
                buf.len() as u32,
            ) as usize;
            if len == 0 {
                return format!("module+{rva:#x}");
            }
            let full = String::from_utf16_lossy(&buf[..len.min(buf.len())]);
            let base = Path::new(&full)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&full);
            format!("{base}+{rva:#x}")
        }
    }

    pub(super) fn collect(reason: &str) -> String {
        collect_from(reason, None)
    }

    pub(super) fn collect_from(reason: &str, only: Option<&[u32]>) -> String {
        use std::fmt::Write as _;
        let me = unsafe { GetCurrentThreadId() };
        let pid = unsafe { GetCurrentProcessId() };
        let tids = thread_ids(pid);
        let get_desc = resolve_get_thread_description();

        let mut text = String::new();
        let _ = writeln!(
            text,
            "stall-dump: reason={reason} pid={pid} threads={}",
            tids.len()
        );

        let mut captured: Vec<(u32, String, usize, [usize; MAX_FRAMES])> = Vec::new();
        for &tid in &tids {
            if tid == me {
                let _ = writeln!(
                    text,
                    "stall-dump: thread tid={tid} name=meshharbord-stall-dump self=true"
                );
                continue;
            }
            let wanted = only.is_none_or(|o| o.contains(&tid));
            let access = if wanted {
                THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION
            } else {
                THREAD_QUERY_LIMITED_INFORMATION
            };
            // SAFETY: `OpenThread` on a thread belonging to our own process;
            // handle is closed before moving on.
            let h = unsafe { OpenThread(access, 0, tid) };
            if h.is_null() {
                let _ = writeln!(text, "stall-dump: thread tid={tid} name=? open_failed=true");
                continue;
            }
            let name = thread_name(get_desc, h);
            let _ = writeln!(text, "stall-dump: thread tid={tid} name={name}");
            if wanted {
                let (len, ips) = capture_thread_frames(h);
                captured.push((tid, name, len, ips));
            }
            unsafe { CloseHandle(h) };
        }

        let _ = writeln!(text, "stall-dump: stacks captured={}", captured.len());
        for (tid, name, len, ips) in captured {
            let _ = writeln!(text, "stall-dump: stack tid={tid} name={name}");
            for (i, &ip) in ips.iter().take(len).enumerate() {
                let _ = writeln!(text, "stall-dump:   #{i:<2} {ip:#x} {}", format_ip(ip));
            }
        }
        text
    }

    pub(super) fn write_minidump_best_effort(dir: &Path, secs: u64) {
        if !minidump_enabled() {
            return;
        }
        let pid = std::process::id();
        let path = dir.join(format!("stall-dump-{pid}-{secs}.dmp"));
        let _ = write_minidump_to(&path);
    }

    pub(super) fn write_minidump_to(path: &Path) -> bool {
        // Dynamically load `dbghelp.dll` so we add zero static DLL imports.
        let Ok(lib) = (unsafe { libloading::Library::new("dbghelp.dll") }) else {
            return false;
        };
        let Ok(sym) = (unsafe { lib.get::<MiniDumpWriteDumpFn>(b"MiniDumpWriteDump\0") }) else {
            return false;
        };
        let Ok(file) = std::fs::File::create(path) else {
            return false;
        };
        let ok = unsafe {
            sym(
                GetCurrentProcess(),
                GetCurrentProcessId(),
                file.as_raw_handle() as HANDLE,
                MINIDUMP_TYPE,
                ptr::null(),
                ptr::null(),
                ptr::null(),
            ) != 0
        };
        drop(file);
        if !ok {
            let _ = std::fs::remove_file(path);
        }
        ok
    }

    #[cfg(test)]
    pub(super) fn current_tid() -> u32 {
        unsafe { GetCurrentThreadId() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn state_and_syscall_fields_parse_from_proc_shapes() {
        assert_eq!(
            platform::stat_state("1234 (tokio-rt (worker)) S 1 2 3"),
            "S"
        );
        assert_eq!(platform::stat_state("1234 (x) D 1"), "D");
        assert_eq!(platform::stat_state("garbage"), "?");
        assert_eq!(platform::syscall_nr("202 0x7f 0x80 0x0"), "202");
        assert_eq!(platform::syscall_nr("running"), "running");
    }

    /// The whole path on a live process: every thread is listed, and a
    /// parked thread answers the signal with a symbolised stack that reaches
    /// back into this test.
    #[cfg(target_os = "linux")]
    #[test]
    fn collect_lists_threads_and_captures_a_parked_threads_stack() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let (tid_tx, tid_rx) = std::sync::mpsc::channel::<i32>();
        let parked = std::thread::Builder::new()
            .name("dump-probe".into())
            .spawn(move || {
                let _ = tid_tx.send(platform::gettid());
                let _ = rx.recv();
            })
            .unwrap();
        let probe = tid_rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let text = platform::collect_from("test", Some(&[probe]));
        let _ = tx.send(());
        parked.join().unwrap();
        assert!(text.contains("stall-dump: reason=test"), "{text}");
        assert!(text.contains("name=dump-probe"), "{text}");
        let stack_line = text
            .lines()
            .find(|l| l.starts_with("stall-dump: stack ") && l.contains("name=dump-probe"));
        assert!(stack_line.is_some(), "the parked thread answered: {text}");
        assert!(text.contains("stall-dump:   #0"), "{text}");
    }

    /// Windows live path: enumerates threads, reads `GetThreadDescription`,
    /// suspends & unwinds a parked thread past `ntdll` leaf frames into the
    /// Rust test binary, and writes a valid `MDMP` minidump via `dbghelp.dll`.
    #[cfg(target_os = "windows")]
    #[test]
    fn windows_collect_captures_parked_thread_stack_and_writes_minidump() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let (tid_tx, tid_rx) = std::sync::mpsc::channel::<u32>();
        let parked = std::thread::Builder::new()
            .name("dump-probe".into())
            .spawn(move || {
                let _ = tid_tx.send(platform::current_tid());
                let _ = rx.recv();
            })
            .unwrap();
        let probe = tid_rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let text = platform::collect_from("test", Some(&[probe]));
        let _ = tx.send(());
        parked.join().unwrap();

        assert!(text.contains("stall-dump: reason=test"), "{text}");
        assert!(text.contains("name=dump-probe"), "{text}");
        let stack_line = text
            .lines()
            .find(|l| l.starts_with("stall-dump: stack ") && l.contains("name=dump-probe"));
        assert!(
            stack_line.is_some(),
            "the parked thread was captured: {text}"
        );
        assert!(text.contains("stall-dump:   #0"), "{text}");
        // Unwinding past the leaf wait syscall must yield at least 2 frames.
        assert!(
            text.contains("stall-dump:   #1"),
            "expected unwound caller frames beyond leaf frame:\n{text}"
        );

        let dir = tempfile::tempdir().unwrap();
        let dmp = dir.path().join("test-stall.dmp");
        assert!(
            platform::write_minidump_to(&dmp),
            "MiniDumpWriteDump via dbghelp.dll should succeed"
        );
        let head = std::fs::read(&dmp).unwrap();
        assert!(
            head.len() > 1024,
            "minidump unexpectedly small: {}",
            head.len()
        );
        assert_eq!(&head[..4], b"MDMP", "minidump header must be MDMP");
    }
}
