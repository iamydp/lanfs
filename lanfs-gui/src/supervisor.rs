#![cfg(windows)]

use crate::config::{build_win32_command_line, ClientConfig, MountProfile};
use crate::stats::{LanfsStatsLine, MountState, RuntimeStore};
use crate::win32_util::{local_time_hms, to_wide, OwnedHandle};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use windows::core::{BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, SetHandleInformation, DUPLICATE_SAME_ACCESS, FALSE, HANDLE,
    HANDLE_FLAG_INHERIT, HWND, INVALID_HANDLE_VALUE, TRUE, WAIT_OBJECT_0,
};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::System::Console::{
    AttachConsole, FreeConsole, GenerateConsoleCtrlEvent, SetConsoleCtrlHandler, CTRL_BREAK_EVENT,
    CTRL_C_EVENT,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CreateProcessW, GetCurrentProcess, GetExitCodeProcess, ResumeThread, TerminateProcess,
    WaitForSingleObject, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::PostMessageW;

pub const WM_APP_STATE_DIRTY: u32 = 0x8000 + 10;

/// Serializes `AttachConsole` + `GenerateConsoleCtrlEvent` calls because a Win32 process
/// can only be attached to one console at a time.
static CONSOLE_CTRL_LOCK: Mutex<()> = Mutex::new(());

unsafe extern "system" fn ignore_ctrl_signal(ctrl_type: u32) -> BOOL {
    if ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_C_EVENT {
        TRUE
    } else {
        FALSE
    }
}

/// Sends `CTRL_BREAK_EVENT` to a child spawned with `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`.
/// Works reliably from a `#![windows_subsystem = "windows"]` GUI by temporarily attaching
/// to the child's headless console with a no-op Ctrl handler installed.
fn send_ctrl_break_to_child(pid: u32) -> bool {
    let _guard = CONSOLE_CTRL_LOCK.lock();
    unsafe {
        let _ = FreeConsole();
        if AttachConsole(pid).is_err() {
            return false;
        }
        let _ = SetConsoleCtrlHandler(Some(ignore_ctrl_signal), true);
        let sent = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid).is_ok();
        // Brief window for conhost to dispatch the break event into the child before detaching.
        thread::sleep(Duration::from_millis(60));
        let _ = FreeConsole();
        let _ = SetConsoleCtrlHandler(Some(ignore_ctrl_signal), false);
        sent
    }
}

fn duplicate_handle(h: HANDLE) -> Option<OwnedHandle> {
    unsafe {
        let cur = GetCurrentProcess();
        let mut dup = HANDLE::default();
        if DuplicateHandle(cur, h, cur, &mut dup, 0, false, DUPLICATE_SAME_ACCESS).is_ok() {
            Some(OwnedHandle(dup))
        } else {
            None
        }
    }
}

struct ActiveChild {
    generation: u64,
    pid: u32,
    process_handle: OwnedHandle,
    user_stopped: Arc<AtomicBool>,
}

// SAFETY: Win32 kernel HANDLEs (`HANDLE`) are process-global opaque handles safe to transfer across threads.
unsafe impl Send for ActiveChild {}
unsafe impl Sync for ActiveChild {}

struct JobGuard(HANDLE);
unsafe impl Send for JobGuard {}
unsafe impl Sync for JobGuard {}

impl Drop for JobGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub struct Supervisor {
    pub store: Arc<Mutex<RuntimeStore>>,
    children: Arc<Mutex<HashMap<String, ActiveChild>>>,
    next_gen: AtomicU64,
    job: Option<JobGuard>,
    notify_hwnd: Arc<AtomicIsize>,
    dirty_posted: Arc<AtomicBool>,
}

impl Supervisor {
    pub fn new(store: Arc<Mutex<RuntimeStore>>) -> Self {
        let job = create_kill_on_close_job();
        Self {
            store,
            children: Arc::new(Mutex::new(HashMap::new())),
            next_gen: AtomicU64::new(1),
            job,
            notify_hwnd: Arc::new(AtomicIsize::new(0)),
            dirty_posted: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_notify_hwnd(&self, hwnd: HWND) {
        self.notify_hwnd.store(hwnd.0 as isize, Ordering::SeqCst);
    }

    pub fn clear_notify_hwnd(&self) {
        self.notify_hwnd.store(0, Ordering::SeqCst);
    }

    pub fn clear_dirty_flag(&self) {
        self.dirty_posted.store(false, Ordering::SeqCst);
    }

    fn notify_ui(notify_hwnd: &AtomicIsize, dirty_posted: &AtomicBool) {
        let raw = notify_hwnd.load(Ordering::Acquire);
        if raw == 0 {
            return;
        }
        if !dirty_posted.swap(true, Ordering::AcqRel) {
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(raw as *mut std::ffi::c_void)),
                    WM_APP_STATE_DIRTY,
                    windows::Win32::Foundation::WPARAM(0),
                    windows::Win32::Foundation::LPARAM(0),
                );
            }
        }
    }

    pub fn log_info(&self, msg: &str) {
        self.store.lock().logs.push(&local_time_hms(), "INFO", msg);
        Self::notify_ui(&self.notify_hwnd, &self.dirty_posted);
    }

    pub fn log_warn(&self, msg: &str) {
        self.store.lock().logs.push(&local_time_hms(), "WARN", msg);
        Self::notify_ui(&self.notify_hwnd, &self.dirty_posted);
    }

    pub fn log_error(&self, msg: &str) {
        self.store.lock().logs.push(&local_time_hms(), "ERROR", msg);
        Self::notify_ui(&self.notify_hwnd, &self.dirty_posted);
    }

    pub fn is_running(&self, mount_id: &str) -> bool {
        self.children.lock().contains_key(mount_id)
    }

    /// Spawns a supervised `lanfs-win.exe` child process for the given mount profile.
    pub fn start_mount(&self, cfg: &ClientConfig, profile: &MountProfile) -> Result<(), String> {
        let mount_id = profile.id.clone();
        {
            let kids = self.children.lock();
            if kids.contains_key(&mount_id) {
                return Err(format!("挂载 [{}] 已在运行中", profile.name));
            }
        }

        let exe_path = cfg.find_lanfs_win_exe()?;
        let args = profile.build_lanfs_win_args(cfg.stats_interval_ms)?;
        let cmdline_str = build_win32_command_line(&exe_path, &args)?;

        let launch_gen = self.next_gen.fetch_add(1, Ordering::SeqCst);
        let (h_proc, h_thread, pid, stdout_file, stderr_file) =
            spawn_child_process_suspended(&exe_path, &cmdline_str)?;

        // Assign suspended child to kill-on-close Job Object BEFORE resuming its primary thread
        // so it can never run uncontained even briefly.
        if let Some(ref job) = self.job {
            unsafe {
                let _ = AssignProcessToJobObject(job.0, h_proc.raw());
            }
        }
        let resume_rc = unsafe { ResumeThread(h_thread.raw()) };
        drop(h_thread);
        if resume_rc == u32::MAX {
            unsafe {
                let _ = TerminateProcess(h_proc.raw(), 1);
            }
            return Err("恢复 lanfs-win.exe 主线程失败".to_string());
        }

        let user_stopped = Arc::new(AtomicBool::new(false));
        let wait_handle = duplicate_handle(h_proc.raw());

        {
            let mut kids = self.children.lock();
            kids.insert(
                mount_id.clone(),
                ActiveChild {
                    generation: launch_gen,
                    pid,
                    process_handle: h_proc,
                    user_stopped: user_stopped.clone(),
                },
            );
        }

        {
            let mut st = self.store.lock();
            let rt = st.ensure_mount(&mount_id);
            rt.generation = launch_gen;
            rt.state = MountState::Connecting;
            rt.pid = Some(pid);
            rt.stopping = false;
            rt.last_error.clear();
            rt.active_transport = Some((profile.network_profile, profile.transport));
            rt.stats.server = profile.server.clone();
            rt.stats.target = profile.target.clone();
            rt.stats.mount = profile.mount.clone();
            st.logs.push(
                &local_time_hms(),
                "INFO",
                &format!(
                    "正在挂载 [{}] -> {} ({} / 目标:{}, 协议:{}/{}, 缓存:{}, PID={})",
                    profile.name,
                    profile.mount,
                    profile.server,
                    profile.display_target(),
                    profile.transport.as_cli_str(),
                    profile.network_profile.as_cli_str(),
                    profile.cache_mode.as_cli_str(),
                    pid
                ),
            );
        }
        Self::notify_ui(&self.notify_hwnd, &self.dirty_posted);

        // 1. Stdout reader thread: parses `LANFS_STATS {...}` telemetry lines.
        let store_out = self.store.clone();
        let notify_out = self.notify_hwnd.clone();
        let dirty_out = self.dirty_posted.clone();
        let id_out = mount_id.clone();
        let name_out = profile.name.clone();
        thread::Builder::new()
            .name(format!("lanfs-out-{pid}"))
            .spawn(move || {
                let reader = BufReader::new(stdout_file);
                let mut prev_state = MountState::Connecting;
                for line in reader.lines().map_while(Result::ok) {
                    if let Some(stats) = LanfsStatsLine::parse_stdout_line(&line) {
                        let new_state = MountState::from_telemetry_str(&stats.state);
                        let mut st = store_out.lock();
                        if st
                            .mounts
                            .get(&id_out)
                            .map(|r| r.generation != launch_gen)
                            .unwrap_or(true)
                        {
                            continue;
                        }
                        if new_state != prev_state {
                            let msg = match new_state {
                                MountState::Mounted => format!(
                                    "[{}] 已成功挂载到 {} (目标:{}{})",
                                    name_out,
                                    stats.mount,
                                    stats.target,
                                    if stats.read_only { ", 只读" } else { "" }
                                ),
                                MountState::Reconnecting => {
                                    format!("[{}] 连接中断，正在自动重连...", name_out)
                                }
                                MountState::CircuitOpen => format!(
                                    "[{}] 触发断网熔断保护 ({})",
                                    name_out,
                                    if stats.last_error.is_empty() {
                                        "服务端无响应"
                                    } else {
                                        &stats.last_error
                                    }
                                ),
                                MountState::Stopped => format!("[{}] 已安全卸载", name_out),
                                _ => format!("[{}] 状态变更: {}", name_out, new_state.label_zh()),
                            };
                            let lvl = if matches!(new_state, MountState::CircuitOpen) {
                                "WARN"
                            } else {
                                "INFO"
                            };
                            st.logs.push(&local_time_hms(), lvl, &msg);
                            prev_state = new_state;
                        }
                        st.ensure_mount(&id_out).apply_telemetry(stats);
                        drop(st);
                        Self::notify_ui(&notify_out, &dirty_out);
                    }
                }
            })
            .ok();

        // 2. Stderr reader thread: captures tracing logs from `lanfs-win.exe` (never leaks tokens).
        let store_err = self.store.clone();
        let notify_err = self.notify_hwnd.clone();
        let dirty_err = self.dirty_posted.clone();
        let id_err = mount_id.clone();
        let name_err = profile.name.clone();
        let last_err_line = Arc::new(Mutex::new(String::new()));
        let last_err_for_wait = last_err_line.clone();
        thread::Builder::new()
            .name(format!("lanfs-err-{pid}"))
            .spawn(move || {
                let reader = BufReader::new(stderr_file);
                for line in reader.lines().map_while(Result::ok) {
                    let clean = strip_ansi_escapes(&line);
                    let trimmed = clean.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let is_err = trimmed.contains("ERROR") || trimmed.contains("Failed");
                    let is_warn = trimmed.contains("WARN");
                    if is_err {
                        *last_err_line.lock() = trimmed.chars().take(220).collect();
                    }
                    let lvl = if is_err {
                        "ERROR"
                    } else if is_warn {
                        "WARN"
                    } else {
                        "INFO"
                    };
                    let mut st = store_err.lock();
                    st.logs
                        .push(&local_time_hms(), lvl, &format!("[{name_err}] {trimmed}"));
                    if is_err {
                        if let Some(rt) = st.mounts.get_mut(&id_err) {
                            if rt.generation == launch_gen {
                                rt.last_error = trimmed.chars().take(180).collect();
                            }
                        }
                    }
                    drop(st);
                    Self::notify_ui(&notify_err, &dirty_err);
                }
            })
            .ok();

        // 3. Process lifecycle monitor thread: cleans up on unexpected or graceful exit.
        let store_wait = self.store.clone();
        let kids_wait = self.children.clone();
        let notify_wait = self.notify_hwnd.clone();
        let dirty_wait = self.dirty_posted.clone();
        let id_wait = mount_id;
        let name_wait = profile.name.clone();
        if let Some(wait_h) = wait_handle {
            thread::Builder::new()
                .name(format!("lanfs-wait-{pid}"))
                .spawn(move || {
                    unsafe {
                        let _ = WaitForSingleObject(wait_h.raw(), u32::MAX);
                    }
                    let mut exit_code = 0u32;
                    unsafe {
                        let _ = GetExitCodeProcess(wait_h.raw(), &mut exit_code);
                    }
                    // Give stderr reader a brief moment to flush final error line.
                    thread::sleep(Duration::from_millis(50));

                    {
                        let mut kids = kids_wait.lock();
                        if let Some(existing) = kids.get(&id_wait) {
                            if existing.generation == launch_gen {
                                kids.remove(&id_wait);
                            }
                        }
                    }

                    let stopped_by_user = user_stopped.load(Ordering::Acquire);
                    let mut st = store_wait.lock();
                    let is_current_gen = st
                        .mounts
                        .get(&id_wait)
                        .map(|r| r.generation == launch_gen)
                        .unwrap_or(false);
                    if stopped_by_user || exit_code == 0 {
                        if is_current_gen {
                            if let Some(rt) = st.mounts.get_mut(&id_wait) {
                                rt.mark_stopped(None);
                            }
                        }
                        st.logs.push(
                            &local_time_hms(),
                            "INFO",
                            &format!("[{name_wait}] 进程已退出 (PID={pid}, exit={exit_code})"),
                        );
                    } else {
                        let detail = last_err_for_wait.lock().clone();
                        let err_msg = if detail.is_empty() {
                            format!("子进程异常退出 (exit={exit_code})")
                        } else {
                            detail
                        };
                        if is_current_gen {
                            if let Some(rt) = st.mounts.get_mut(&id_wait) {
                                rt.mark_stopped(Some(err_msg.clone()));
                            }
                        }
                        st.logs.push(
                            &local_time_hms(),
                            "ERROR",
                            &format!("[{name_wait}] 挂载失败/异常退出 (exit={exit_code}): {err_msg}"),
                        );
                    }
                    drop(st);
                    Self::notify_ui(&notify_wait, &dirty_wait);
                })
                .ok();
        }

        Ok(())
    }

    /// Initiates asynchronous graceful unmount (`CTRL_BREAK_EVENT`) for a single mount
    /// so the Win32 UI thread stays 100% responsive.
    pub fn stop_mount_async(&self, mount_id: &str, name: &str) {
        let target = {
            let kids = self.children.lock();
            kids.get(mount_id).and_then(|c| {
                c.user_stopped.store(true, Ordering::Release);
                duplicate_handle(c.process_handle.raw()).map(|h| (c.pid, h))
            })
        };
        let Some((pid, proc_h)) = target else {
            return;
        };

        {
            let mut st = self.store.lock();
            st.ensure_mount(mount_id).stopping = true;
            st.logs.push(
                &local_time_hms(),
                "INFO",
                &format!("正在安全卸载 [{name}] (PID={pid})..."),
            );
        }
        Self::notify_ui(&self.notify_hwnd, &self.dirty_posted);

        let store = self.store.clone();
        let notify = self.notify_hwnd.clone();
        let dirty = self.dirty_posted.clone();
        let name_owned = name.to_string();

        thread::Builder::new()
            .name(format!("lanfs-stop-{pid}"))
            .spawn(move || {
                let sent = send_ctrl_break_to_child(pid);
                let wait_ms = if sent { 4000 } else { 500 };
                let waited = unsafe { WaitForSingleObject(proc_h.raw(), wait_ms) };
                if waited != WAIT_OBJECT_0 {
                    unsafe {
                        let _ = TerminateProcess(proc_h.raw(), 1);
                        let _ = WaitForSingleObject(proc_h.raw(), 1000);
                    }
                    store.lock().logs.push(
                        &local_time_hms(),
                        "WARN",
                        &format!("[{name_owned}] 安全卸载超时，已强制结束进程 (PID={pid})"),
                    );
                    Self::notify_ui(&notify, &dirty);
                }
            })
            .ok();
    }

    /// Gracefully unmounts ALL active drives synchronously (used on Tray Exit & `WM_ENDSESSION`).
    pub fn stop_all_blocking(&self) {
        let targets: Vec<(String, u32, OwnedHandle)> = {
            let kids = self.children.lock();
            kids.iter()
                .filter_map(|(id, c)| {
                    c.user_stopped.store(true, Ordering::Release);
                    duplicate_handle(c.process_handle.raw()).map(|h| (id.clone(), c.pid, h))
                })
                .collect()
        };
        if targets.is_empty() {
            return;
        }

        // Send CTRL_BREAK_EVENT to every active process group first so they unmount in parallel.
        for (_, pid, _) in &targets {
            let _ = send_ctrl_break_to_child(*pid);
        }

        // Wait concurrently up to 4.5s total for all WinFsp drives to flush and detach cleanly.
        let deadline = Instant::now() + Duration::from_millis(4500);
        for (_, _, h) in &targets {
            let rem = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u32;
            let res = unsafe { WaitForSingleObject(h.raw(), rem.max(10)) };
            if res != WAIT_OBJECT_0 {
                unsafe {
                    let _ = TerminateProcess(h.raw(), 1);
                    let _ = WaitForSingleObject(h.raw(), 500);
                }
            }
        }
    }

    pub fn mount_all(&self, cfg: &ClientConfig) {
        for p in &cfg.mounts {
            if !self.is_running(&p.id) {
                if let Err(e) = self.start_mount(cfg, p) {
                    self.log_error(&format!("启动挂载 [{}] 失败: {e}", p.name));
                }
            }
        }
    }

    pub fn mount_auto_targets(&self, cfg: &ClientConfig) {
        for p in &cfg.mounts {
            if p.auto_mount && !self.is_running(&p.id) {
                if let Err(e) = self.start_mount(cfg, p) {
                    self.log_error(&format!("自动挂载 [{}] 失败: {e}", p.name));
                }
            }
        }
    }

    pub fn unmount_all_async(&self, cfg: &ClientConfig) {
        for p in &cfg.mounts {
            if self.is_running(&p.id) {
                self.stop_mount_async(&p.id, &p.name);
            }
        }
    }
}

/// Strips ANSI CSI escape sequences (e.g. `\x1b[32m`, `\x1b[0m`) emitted by `tracing_subscriber`
/// so Win32 Event Log text displays cleanly with zero control-character boxes.
fn strip_ansi_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for ch in chars.by_ref() {
                    if ('@'..='~').contains(&ch) {
                        break;
                    }
                }
            }
        } else if !c.is_control() || c == '\t' {
            out.push(c);
        }
    }
    out
}

fn create_kill_on_close_job() -> Option<JobGuard> {
    unsafe {
        let job = CreateJobObjectW(None, None).ok()?;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .is_err()
        {
            let _ = CloseHandle(job);
            return None;
        }
        Some(JobGuard(job))
    }
}

fn spawn_child_process_suspended(
    exe_path: &Path,
    cmdline_str: &str,
) -> Result<(OwnedHandle, OwnedHandle, u32, File, File), String> {
    unsafe {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: TRUE,
        };

        let mut out_read_raw = HANDLE::default();
        let mut out_write_raw = HANDLE::default();
        CreatePipe(&mut out_read_raw, &mut out_write_raw, Some(&sa), 0)
            .map_err(|e| format!("创建 stdout 管道失败: {e}"))?;
        let out_read = OwnedHandle(out_read_raw);
        let out_write = OwnedHandle(out_write_raw);
        let _ = SetHandleInformation(out_read.raw(), HANDLE_FLAG_INHERIT.0, Default::default());

        let mut err_read_raw = HANDLE::default();
        let mut err_write_raw = HANDLE::default();
        CreatePipe(&mut err_read_raw, &mut err_write_raw, Some(&sa), 0)
            .map_err(|e| format!("创建 stderr 管道失败: {e}"))?;
        let err_read = OwnedHandle(err_read_raw);
        let err_write = OwnedHandle(err_write_raw);
        let _ = SetHandleInformation(err_read.raw(), HANDLE_FLAG_INHERIT.0, Default::default());

        // Open inheritable NUL device for child stdin.
        let nul_w = to_wide("NUL");
        let nul_stdin = CreateFileW(
            PCWSTR(nul_w.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            Some(&sa),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()
        .map(OwnedHandle);

        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: nul_stdin
                .as_ref()
                .map(|h| h.raw())
                .unwrap_or(INVALID_HANDLE_VALUE),
            hStdOutput: out_write.raw(),
            hStdError: err_write.raw(),
            ..Default::default()
        };

        let app_w = to_wide(
            exe_path
                .to_str()
                .ok_or_else(|| "可执行文件路径无效".to_string())?,
        );
        let mut cmd_w = to_wide(cmdline_str);
        let mut pi = PROCESS_INFORMATION::default();

        CreateProcessW(
            PCWSTR(app_w.as_ptr()),
            Some(PWSTR(cmd_w.as_mut_ptr())),
            None,
            None,
            true,
            CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED,
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        )
        .map_err(|e| format!("启动 lanfs-win.exe 失败: {e}"))?;

        // Drop child write ends & NUL stdin in parent so reader pipes hit clean EOF on child exit.
        drop(out_write);
        drop(err_write);
        drop(nul_stdin);

        // Transfer read pipe HANDLE ownership to `std::fs::File`.
        let out_raw = out_read.0 .0;
        std::mem::forget(out_read);
        let err_raw = err_read.0 .0;
        std::mem::forget(err_read);

        let stdout_file = File::from_raw_handle(out_raw);
        let stderr_file = File::from_raw_handle(err_raw);

        Ok((
            OwnedHandle(pi.hProcess),
            OwnedHandle(pi.hThread),
            pi.dwProcessId,
            stdout_file,
            stderr_file,
        ))
    }
}
