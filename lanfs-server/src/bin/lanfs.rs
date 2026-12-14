//! `lanfs` — lightweight Ubuntu terminal administration/status utility (`lanfs -status`).
//!
//! Queries the local `lanfs-server` daemon over its strictly read-only Unix domain socket
//! (`/run/lanfs/admin.sock` by default) and renders live mount targets, connected client IPs,
//! transport protocols (TCP/QUIC), real-time bandwidth (↓/↑), and IOPS (Read/Write/Meta).

#[cfg(not(unix))]
fn main() {
    eprintln!("lanfs status CLI is a Linux utility designed to query lanfs-server.");
    std::process::exit(1);
}

#[cfg(unix)]
#[allow(dead_code)]
#[path = "../status_schema.rs"]
mod status_schema;

#[cfg(unix)]
fn main() {
    if let Err(code) = unix_cli::run() {
        std::process::exit(code);
    }
}

#[cfg(unix)]
mod unix_cli {
    use std::collections::HashSet;
    use std::env;
    use std::ffi::OsString;
    use std::fmt::Write as _;
    use std::io::{self, IsTerminal, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use crate::status_schema::{
        ServerStatusSnapshot, DEFAULT_ADMIN_SOCKET, MAX_ADMIN_RESPONSE_BYTES,
        STATUS_SCHEMA_VERSION,
    };

    const QUERY_OVERALL_TIMEOUT: Duration = Duration::from_secs(3);
    const POLL_SLICE_MS: u128 = 100;
    const MAX_STATUS_PAGES: usize = 64;

    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_signal(_sig: libc::c_int) {
        STOP_REQUESTED.store(true, Ordering::SeqCst);
    }

    fn install_signal_handlers() {
        // SAFETY: `handle_signal` only performs an async-signal-safe atomic store.
        // Using `sigaction` with `sa_flags = 0` (no `SA_RESTART`) ensures `SIGINT`/`SIGTERM`
        // wake blocking/polling I/O immediately.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handle_signal as *const () as libc::sighandler_t;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;
            libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
            libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        }
    }

    #[derive(Debug, PartialEq)]
    enum Action {
        Status,
        Help,
        Version,
    }

    #[derive(Debug, PartialEq)]
    struct CliOpts {
        action: Action,
        socket: PathBuf,
        json: bool,
        watch_secs: Option<f64>,
        no_color: bool,
    }

    #[derive(Debug)]
    enum QueryError {
        Interrupted,
        Message(String),
    }

    /// A10: Escape all ASCII/C0/DEL/C1 control characters (`< 0x20`, `0x7F`, `0x80..=0x9F`,
    /// including ESC `\x1b`, `\r`, `\n`, `\t`, and 8-bit CSI `\u{009B}`) into safe printable
    /// sequences so untrusted server strings cannot inject terminal escape sequences.
    pub(crate) fn sanitize_terminal_text(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            let u = c as u32;
            if u < 0x20 || u == 0x7F || (0x80..=0x9F).contains(&u) {
                match c {
                    '\x1b' => out.push_str("\\x1b"),
                    '\r' => out.push_str("\\r"),
                    '\n' => out.push_str("\\n"),
                    '\t' => out.push_str("\\t"),
                    _ if u <= 0xFF => {
                        let _ = write!(&mut out, "\\x{:02x}", u);
                    }
                    _ => {
                        let _ = write!(&mut out, "\\u{{{:04x}}}", u);
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    /// Sanitize each intentional `\n`-separated line of an error message for safe stderr/stdout display.
    fn sanitize_multiline_error(msg: &str) -> String {
        msg.split('\n')
            .map(sanitize_terminal_text)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// A13: Fallible stdout write + flush helper.
    /// Returns `Ok(false)` on `BrokenPipe` (caller exits cleanly with code 0).
    fn write_stdout_checked(out: &mut impl Write, data: &str) -> io::Result<bool> {
        match out.write_all(data.as_bytes()).and_then(|_| out.flush()) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn write_stderr_sanitized(msg: &str) {
        let clean = sanitize_multiline_error(msg);
        let mut err = io::stderr();
        let _ = writeln!(err, "{clean}");
    }

    fn default_socket_path() -> PathBuf {
        env::var_os("LANFS_ADMIN_SOCKET")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_ADMIN_SOCKET))
    }

    /// A14: Parse raw `OsString` arguments so non-UTF-8 Unix socket paths work without panicking,
    /// and reject `-s`/`--socket` followed by an option flag starting with `-` (use `--socket=-path`
    /// for literal leading-hyphen paths).
    fn parse_args<I: IntoIterator<Item = OsString>>(args: I) -> Result<CliOpts, String> {
        let mut iter = args.into_iter().peekable();
        let _bin = iter.next(); // program name

        let mut action: Option<Action> = None;
        let mut socket = default_socket_path();
        let mut json = false;
        let mut watch_secs: Option<f64> = None;
        let mut no_color = env::var_os("NO_COLOR").is_some();

        while let Some(arg) = iter.next() {
            let bytes = arg.as_os_str().as_bytes();
            if let Some(val_bytes) = bytes.strip_prefix(b"--socket=") {
                if val_bytes.is_empty() || val_bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    return Err("socket 路径不能为空".to_string());
                }
                socket = PathBuf::from(OsString::from_vec(val_bytes.to_vec()));
                continue;
            }

            let Some(arg_str) = arg.to_str() else {
                return Err(format!(
                    "未知参数: {}\n用法: lanfs -status [-w [秒]] [--json] [--socket <路径>]",
                    sanitize_terminal_text(&arg.to_string_lossy())
                ));
            };

            match arg_str {
                "-status" | "--status" | "status" => {
                    action = Some(Action::Status);
                }
                "-h" | "--help" | "help" => {
                    action = Some(Action::Help);
                }
                "-V" | "--version" | "version" => {
                    action = Some(Action::Version);
                }
                "--json" | "-j" => {
                    json = true;
                }
                "--no-color" => {
                    no_color = true;
                }
                "-w" | "--watch" => {
                    let secs = if let Some(next) = iter.peek() {
                        if let Some(next_str) = next.to_str() {
                            if let Ok(v) = next_str.parse::<f64>() {
                                let _ = iter.next();
                                v
                            } else {
                                1.0
                            }
                        } else {
                            1.0
                        }
                    } else {
                        1.0
                    };
                    watch_secs = Some(validate_watch_secs(secs)?);
                }
                s if s.starts_with("--watch=") => {
                    let v = s["--watch=".len()..]
                        .parse::<f64>()
                        .map_err(|_| format!("无效的刷新间隔: {}", sanitize_terminal_text(s)))?;
                    watch_secs = Some(validate_watch_secs(v)?);
                }
                "-s" | "--socket" => {
                    let p = iter
                        .next()
                        .ok_or_else(|| format!("{arg_str} 需要指定 Unix socket 路径"))?;
                    let p_bytes = p.as_os_str().as_bytes();
                    if p_bytes.is_empty() || p_bytes.iter().all(|b| b.is_ascii_whitespace()) {
                        return Err("socket 路径不能为空".to_string());
                    }
                    if p_bytes.starts_with(b"-") {
                        let disp = sanitize_terminal_text(&p.to_string_lossy());
                        return Err(format!(
                            "{arg_str} 需要有效的 Unix socket 路径，但收到了选项 {disp}（若路径确实以 '-' 开头请使用 --socket={disp}）"
                        ));
                    }
                    socket = PathBuf::from(p);
                }
                other => {
                    return Err(format!(
                        "未知参数: {}\n用法: lanfs -status [-w [秒]] [--json] [--socket <路径>]",
                        sanitize_terminal_text(other)
                    ));
                }
            }
        }

        Ok(CliOpts {
            action: action.unwrap_or(Action::Help),
            socket,
            json,
            watch_secs,
            no_color,
        })
    }

    fn validate_watch_secs(v: f64) -> Result<f64, String> {
        if !v.is_finite() || v < 0.2 || v > 60.0 {
            return Err("刷新间隔必须为 0.2 到 60 秒之间的数字".to_string());
        }
        Ok(v)
    }

    fn help_text() -> String {
        format!(
            "LanFS 服务端状态工具 v{}\n\
             \n\
             用法:\n\
               lanfs -status [选项]\n\
               lanfs status  [选项]\n\
             \n\
             选项:\n\
               -status, --status, status   展示挂载目标、活跃客户端 IP、实时带宽与 IOPS\n\
               -w, --watch [秒]            持续动态刷新（默认 1 秒，支持 0.2–60 秒，Ctrl+C 退出）\n\
               --json, -j                  输出原始 JSON 状态快照（适合脚本/jq）\n\
               -s, --socket <路径>         指定管理 Socket 路径（默认 {}）\n\
               --no-color                  禁用终端 ANSI 颜色\n\
               -V, --version               显示版本号\n\
               -h, --help                  显示此帮助信息\n\
             \n\
             示例:\n\
               lanfs -status\n\
               lanfs -status -w\n\
               lanfs -status --json\n",
            env!("CARGO_PKG_VERSION"),
            DEFAULT_ADMIN_SOCKET
        )
    }

    fn build_unix_sockaddr(path: &Path) -> Result<(libc::sockaddr_un, libc::socklen_t), String> {
        let path_bytes = path.as_os_str().as_bytes();
        if path_bytes.is_empty() || path_bytes.contains(&0) {
            return Err("无效的 Unix socket 路径".to_string());
        }
        // SAFETY: `sockaddr_un` is a plain C struct.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        if path_bytes.len() >= addr.sun_path.len() {
            return Err(format!(
                "Unix socket 路径过长（{} >= {} 字节）",
                path_bytes.len(),
                addr.sun_path.len()
            ));
        }
        for (dst, &src) in addr.sun_path.iter_mut().zip(path_bytes.iter()) {
            *dst = src as libc::c_char;
        }
        let sun_path_offset = (&addr.sun_path as *const _ as usize) - (&addr as *const _ as usize);
        let addr_len = (sun_path_offset + path_bytes.len() + 1) as libc::socklen_t;
        Ok((addr, addr_len))
    }

    fn format_connect_error(socket_path: &Path, e: io::Error) -> String {
        let disp = socket_path.display();
        match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => format!(
                "无法连接到 lanfs-server ({disp})：{e}\n提示：请确认服务正在运行（systemctl status lanfs-server），或通过 --socket 指定路径。"
            ),
            io::ErrorKind::PermissionDenied => format!(
                "无权限访问管理 Socket ({disp})：{e}\n提示：请确认当前用户已加入配置的 admin_socket_group（如 adm），或使用 sudo lanfs -status。"
            ),
            _ => format!("连接 {disp} 失败：{e}"),
        }
    }

    /// A11: Poll a nonblocking fd in <=100ms slices under one shared overall deadline, checking
    /// `STOP_REQUESTED` immediately so Ctrl+C exits promptly even on a stalled socket.
    fn poll_fd(fd: RawFd, events: libc::c_short, deadline: Instant) -> Result<(), QueryError> {
        loop {
            if STOP_REQUESTED.load(Ordering::Acquire) {
                return Err(QueryError::Interrupted);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(QueryError::Message(
                    "查询 lanfs-server 状态超时（3s）".to_string(),
                ));
            }
            let rem_ms = (deadline - now).as_millis().min(POLL_SLICE_MS) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            // SAFETY: `pfd` points to 1 valid `pollfd` struct.
            let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms.max(1)) };
            if rc > 0 {
                return Ok(());
            }
            if rc == 0 {
                continue;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(QueryError::Message(format!("等待管理 Socket I/O 失败：{err}")));
        }
    }

    fn connect_nonblocking(socket_path: &Path, deadline: Instant) -> Result<OwnedFd, QueryError> {
        let (addr, addr_len) =
            build_unix_sockaddr(socket_path).map_err(QueryError::Message)?;
        // SAFETY: Creating a local nonblocking AF_UNIX stream socket.
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw_fd < 0 {
            return Err(QueryError::Message(format!(
                "创建本地 Unix socket 失败：{}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `raw_fd` is newly created and owned.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        loop {
            if STOP_REQUESTED.load(Ordering::Acquire) {
                return Err(QueryError::Interrupted);
            }
            // SAFETY: `fd` is open and `addr` has length `addr_len`.
            let rc = unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                    addr_len,
                )
            };
            if rc == 0 {
                return Ok(fd);
            }
            let err = io::Error::last_os_error();
            #[allow(unreachable_patterns)]
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EINPROGRESS) => {
                    poll_fd(fd.as_raw_fd(), libc::POLLOUT, deadline)?;
                    let mut so_err: libc::c_int = 0;
                    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                    // SAFETY: `so_err` and `len` are valid out-pointers for `getsockopt`.
                    let g_rc = unsafe {
                        libc::getsockopt(
                            fd.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_ERROR,
                            (&mut so_err as *mut libc::c_int).cast(),
                            &mut len,
                        )
                    };
                    if g_rc != 0 {
                        return Err(QueryError::Message(format_connect_error(
                            socket_path,
                            io::Error::last_os_error(),
                        )));
                    }
                    if so_err != 0 {
                        return Err(QueryError::Message(format_connect_error(
                            socket_path,
                            io::Error::from_raw_os_error(so_err),
                        )));
                    }
                    return Ok(fd);
                }
                // On Linux AF_UNIX, a full listen backlog returns EAGAIN on nonblocking connect.
                Some(libc::EAGAIN | libc::EWOULDBLOCK) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(QueryError::Message(
                            "连接 lanfs-server 管理 Socket 超时（监听队列繁忙）".to_string(),
                        ));
                    }
                    let wait_ms = (deadline - now).as_millis().min(50) as libc::c_int;
                    // Interruptible sleep via poll with 0 fds so SIGINT wakes immediately.
                    // SAFETY: `poll(null, 0, timeout)` sleeps safely without dereferencing fds.
                    unsafe {
                        libc::poll(std::ptr::null_mut(), 0, wait_ms.max(1));
                    }
                }
                _ => {
                    return Err(QueryError::Message(format_connect_error(socket_path, err)));
                }
            }
        }
    }

    fn write_all_nonblocking(
        fd: RawFd,
        data: &[u8],
        deadline: Instant,
    ) -> Result<(), QueryError> {
        let mut written = 0usize;
        while written < data.len() {
            if STOP_REQUESTED.load(Ordering::Acquire) {
                return Err(QueryError::Interrupted);
            }
            // SAFETY: `fd` is open and slice pointer/len are valid.
            let n = unsafe {
                libc::send(
                    fd,
                    data[written..].as_ptr().cast(),
                    data.len() - written,
                    libc::MSG_NOSIGNAL,
                )
            };
            if n > 0 {
                written += n as usize;
                continue;
            }
            if n == 0 {
                return Err(QueryError::Message("发送状态查询时连接已关闭".to_string()));
            }
            let err = io::Error::last_os_error();
            #[allow(unreachable_patterns)]
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN | libc::EWOULDBLOCK) => {
                    poll_fd(fd, libc::POLLOUT, deadline)?;
                }
                _ => {
                    return Err(QueryError::Message(format!("发送状态查询失败：{err}")));
                }
            }
        }
        Ok(())
    }

    /// A11 + A12: Read response nonblockingly with shared deadline, framing strictly at the first `\n`.
    fn read_first_line_nonblocking(fd: RawFd, deadline: Instant) -> Result<Vec<u8>, QueryError> {
        let mut raw = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            if STOP_REQUESTED.load(Ordering::Acquire) {
                return Err(QueryError::Interrupted);
            }
            poll_fd(fd, libc::POLLIN, deadline)?;
            // SAFETY: `fd` is open and `chunk` is a valid writable buffer.
            let n = unsafe { libc::recv(fd, chunk.as_mut_ptr().cast(), chunk.len(), 0) };
            if n == 0 {
                break;
            }
            if n > 0 {
                let slice = &chunk[..n as usize];
                if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
                    if raw.len().saturating_add(nl_pos + 1) > MAX_ADMIN_RESPONSE_BYTES {
                        return Err(QueryError::Message(
                            "服务端返回的状态数据超出 4 MiB 上限".to_string(),
                        ));
                    }
                    raw.extend_from_slice(&slice[..nl_pos]);
                    break;
                }
                if raw.len().saturating_add(slice.len()) > MAX_ADMIN_RESPONSE_BYTES {
                    return Err(QueryError::Message(
                        "服务端返回的状态数据超出 4 MiB 上限".to_string(),
                    ));
                }
                raw.extend_from_slice(slice);
                continue;
            }
            let err = io::Error::last_os_error();
            #[allow(unreachable_patterns)]
            match err.raw_os_error() {
                Some(libc::EINTR | libc::EAGAIN | libc::EWOULDBLOCK) => continue,
                _ => {
                    return Err(QueryError::Message(format!("读取服务端状态响应失败：{err}")));
                }
            }
        }
        Ok(raw)
    }

    fn query_status_page(
        socket_path: &Path,
        offset: usize,
        deadline: Instant,
    ) -> Result<ServerStatusSnapshot, QueryError> {
        let fd = connect_nonblocking(socket_path, deadline)?;
        let req = if offset == 0 {
            "STATUS\n".to_string()
        } else {
            format!("STATUS {offset}\n")
        };
        write_all_nonblocking(fd.as_raw_fd(), req.as_bytes(), deadline)?;
        let raw = read_first_line_nonblocking(fd.as_raw_fd(), deadline)?;
        drop(fd);

        let text = String::from_utf8(raw)
            .map_err(|e| QueryError::Message(format!("服务端状态响应不是有效 UTF-8：{e}")))?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(QueryError::Message("服务端返回空响应".to_string()));
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(err_msg) = val.get("error").and_then(|v| v.as_str()) {
                return Err(QueryError::Message(format!("服务端返回错误：{err_msg}")));
            }
            if let Some(ver) = val.get("schema_version").and_then(|v| v.as_u64()) {
                if ver != STATUS_SCHEMA_VERSION as u64 {
                    return Err(QueryError::Message(format!(
                        "不兼容的状态协议版本：服务端 schema_version={ver}，当前客户端仅支持 {STATUS_SCHEMA_VERSION}"
                    )));
                }
            }
        }
        let snap = serde_json::from_str::<ServerStatusSnapshot>(trimmed)
            .map_err(|e| QueryError::Message(format!("解析状态 JSON 失败：{e}")))?;

        // A22: Enforce status protocol schema_version compatibility explicitly.
        if snap.schema_version != STATUS_SCHEMA_VERSION {
            return Err(QueryError::Message(format!(
                "不兼容的状态协议版本：服务端 schema_version={}，当前客户端仅支持 {}",
                snap.schema_version, STATUS_SCHEMA_VERSION
            )));
        }
        Ok(snap)
    }

    /// A9 + A11 + A12 + A22: Query `lanfs-server` status across all paginated session pages
    /// under a single overall 3-second deadline.
    fn query_status(socket_path: &Path) -> Result<ServerStatusSnapshot, QueryError> {
        let deadline = Instant::now() + QUERY_OVERALL_TIMEOUT;
        let mut merged = query_status_page(socket_path, 0, deadline)?;
        let mut next_offset = merged.next_session_offset;
        if next_offset.is_none() {
            return Ok(merged);
        }

        let mut seen_ids: HashSet<u64> = merged.sessions.iter().map(|s| s.session_id).collect();
        let mut pages = 1usize;
        while let Some(offset) = next_offset {
            if pages >= MAX_STATUS_PAGES {
                break;
            }
            if STOP_REQUESTED.load(Ordering::Acquire) {
                return Err(QueryError::Interrupted);
            }
            let page = query_status_page(socket_path, offset, deadline)?;
            pages += 1;
            for s in page.sessions {
                if seen_ids.insert(s.session_id) {
                    merged.sessions.push(s);
                }
            }
            next_offset = page.next_session_offset;
            if next_offset.map(|n| n <= offset).unwrap_or(false) {
                break;
            }
        }
        merged.sessions_offset = 0;
        merged.next_session_offset = next_offset;
        Ok(merged)
    }

    pub fn run() -> Result<(), i32> {
        install_signal_handlers();

        let opts = match parse_args(env::args_os()) {
            Ok(o) => o,
            Err(e) => {
                write_stderr_sanitized(&format!("错误：{e}"));
                return Err(2);
            }
        };

        let mut out = io::stdout();
        match opts.action {
            Action::Help => {
                return match write_stdout_checked(&mut out, &help_text()) {
                    Ok(_) => Ok(()),
                    Err(e) => {
                        write_stderr_sanitized(&format!("写入标准输出失败：{e}"));
                        Err(1)
                    }
                };
            }
            Action::Version => {
                let ver = format!("lanfs {}\n", env!("CARGO_PKG_VERSION"));
                return match write_stdout_checked(&mut out, &ver) {
                    Ok(_) => Ok(()),
                    Err(e) => {
                        write_stderr_sanitized(&format!("写入标准输出失败：{e}"));
                        Err(1)
                    }
                };
            }
            Action::Status => {}
        }

        let is_tty = out.is_terminal();
        let use_color = is_tty && !opts.no_color && !opts.json;

        if let Some(interval_secs) = opts.watch_secs {
            let interval = Duration::from_secs_f64(interval_secs);
            let mut first = true;
            while !STOP_REQUESTED.load(Ordering::Acquire) {
                let t0 = Instant::now();
                let rendered = match query_status(&opts.socket) {
                    Ok(snap) => {
                        if opts.json {
                            match serde_json::to_string(&snap) {
                                Ok(mut s) => {
                                    s.push('\n');
                                    s
                                }
                                Err(e) => {
                                    serde_json::json!({ "error": format!("JSON 序列化失败：{e}") })
                                        .to_string()
                                        + "\n"
                                }
                            }
                        } else {
                            render_status(&snap, use_color, Some(interval_secs))
                        }
                    }
                    Err(QueryError::Interrupted) => break,
                    Err(QueryError::Message(e)) => {
                        if opts.json {
                            serde_json::json!({ "error": e }).to_string() + "\n"
                        } else {
                            format!("错误：{}\n", sanitize_multiline_error(&e))
                        }
                    }
                };
                if !opts.json && is_tty {
                    let ctrl = if first {
                        first = false;
                        "\x1b[2J\x1b[H"
                    } else {
                        "\x1b[H\x1b[J"
                    };
                    match write_stdout_checked(&mut out, ctrl) {
                        Ok(true) => {}
                        Ok(false) => return Ok(()),
                        Err(e) => {
                            write_stderr_sanitized(&format!("写入标准输出失败：{e}"));
                            return Err(1);
                        }
                    }
                }
                match write_stdout_checked(&mut out, &rendered) {
                    Ok(true) => {}
                    Ok(false) => return Ok(()),
                    Err(e) => {
                        write_stderr_sanitized(&format!("写入标准输出失败：{e}"));
                        return Err(1);
                    }
                }

                while !STOP_REQUESTED.load(Ordering::Acquire) {
                    let elapsed = t0.elapsed();
                    if elapsed >= interval {
                        break;
                    }
                    let rem = (interval - elapsed).min(Duration::from_millis(100));
                    let ms = rem.as_millis().max(1) as libc::c_int;
                    // Interruptible wait so Ctrl+C wakes immediately.
                    // SAFETY: `poll(null, 0, ms)` sleeps safely without reading any fd slice.
                    unsafe {
                        libc::poll(std::ptr::null_mut(), 0, ms);
                    }
                }
            }
            return Ok(());
        }

        let snap = match query_status(&opts.socket) {
            Ok(s) => s,
            Err(QueryError::Interrupted) => return Ok(()),
            Err(QueryError::Message(e)) => {
                write_stderr_sanitized(&e);
                return Err(1);
            }
        };

        let output = if opts.json {
            match serde_json::to_string_pretty(&snap) {
                Ok(mut s) => {
                    s.push('\n');
                    s
                }
                Err(e) => {
                    write_stderr_sanitized(&format!("JSON 序列化失败：{e}"));
                    return Err(1);
                }
            }
        } else {
            render_status(&snap, use_color, None)
        };

        match write_stdout_checked(&mut out, &output) {
            Ok(_) => Ok(()),
            Err(e) => {
                write_stderr_sanitized(&format!("写入标准输出失败：{e}"));
                Err(1)
            }
        }
    }

    // ---- ANSI styling & Unicode/CJK-accurate terminal table formatting ----

    struct Style {
        color: bool,
    }

    impl Style {
        fn wrap(&self, code: &str, text: &str) -> String {
            if self.color {
                format!("\x1b[{code}m{text}\x1b[0m")
            } else {
                text.to_string()
            }
        }
        fn bold(&self, s: &str) -> String {
            self.wrap("1", s)
        }
        fn dim(&self, s: &str) -> String {
            self.wrap("2", s)
        }
        fn green(&self, s: &str) -> String {
            self.wrap("1;32", s)
        }
        fn cyan(&self, s: &str) -> String {
            self.wrap("1;36", s)
        }
        fn yellow(&self, s: &str) -> String {
            self.wrap("33", s)
        }
        fn magenta(&self, s: &str) -> String {
            self.wrap("1;35", s)
        }
        fn blue(&self, s: &str) -> String {
            self.wrap("1;34", s)
        }
    }

    /// A21: Combining marks, zero-width joiners/spaces, variation selectors, and control chars.
    fn is_zero_width_char(c: char) -> bool {
        let u = c as u32;
        c.is_control()
            || matches!(
                u,
                0x0300..=0x036F
                    | 0x1AB0..=0x1AFF
                    | 0x1DC0..=0x1DFF
                    | 0x200B..=0x200F
                    | 0x20D0..=0x20FF
                    | 0xFE00..=0xFE0F
                    | 0xFE20..=0xFE2F
                    | 0xE0100..=0xE01EF
            )
    }

    /// A21: East Asian / CJK fullwidth characters and common emoji blocks occupying 2 terminal cells.
    fn is_wide_char(c: char) -> bool {
        let u = c as u32;
        matches!(
            u,
            0x1100..=0x115F
                | 0x2329..=0x232A
                | 0x2600..=0x27BF
                | 0x2E80..=0x303E
                | 0x3040..=0xA4CF
                | 0xAC00..=0xD7A3
                | 0xF900..=0xFAFF
                | 0xFE10..=0xFE19
                | 0xFE30..=0xFE6F
                | 0xFF00..=0xFF60
                | 0xFFE0..=0xFFE6
                | 0x1F300..=0x1FAFF
                | 0x20000..=0x3FFFD
        )
    }

    fn char_display_width(c: char) -> usize {
        if is_zero_width_char(c) {
            0
        } else if is_wide_char(c) {
            2
        } else {
            1
        }
    }

    /// Compute monospace terminal display width, ignoring ANSI CSI escape sequences, counting
    /// combining/zero-width characters as 0 cells, and East Asian / CJK / emoji characters as 2 cells.
    pub(crate) fn display_width(s: &str) -> usize {
        let mut width = 0usize;
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' && chars.peek() == Some(&'[') {
                let _ = chars.next();
                for esc in chars.by_ref() {
                    if ('@'..='~').contains(&esc) {
                        break;
                    }
                }
                continue;
            }
            width += char_display_width(c);
        }
        width
    }

    fn pad_right(s: &str, width: usize) -> String {
        let w = display_width(s);
        if w >= width {
            s.to_string()
        } else {
            format!("{s}{}", " ".repeat(width - w))
        }
    }

    fn pad_left(s: &str, width: usize) -> String {
        let w = display_width(s);
        if w >= width {
            s.to_string()
        } else {
            format!("{}{s}", " ".repeat(width - w))
        }
    }

    /// A21: Truncate display string without splitting trailing zero-width combining marks from
    /// their base character.
    fn truncate_display(s: &str, max_w: usize) -> String {
        if display_width(s) <= max_w {
            return s.to_string();
        }
        if max_w <= 3 {
            return ".".repeat(max_w);
        }
        let mut out = String::new();
        let mut cur = 0usize;
        let limit = max_w - 1;
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            let cw = char_display_width(c);
            if cw > 0 && cur + cw > limit {
                break;
            }
            out.push(c);
            cur += cw;
            if cw > 0 {
                while let Some(&next_c) = chars.peek() {
                    if is_zero_width_char(next_c) {
                        out.push(chars.next().expect("peeked"));
                    } else {
                        break;
                    }
                }
            }
        }
        out.push('…');
        out
    }

    pub(crate) fn format_rate_bps(bps: u64) -> String {
        if bps == 0 {
            return "0 B/s".to_string();
        }
        const KIB: f64 = 1024.0;
        const MIB: f64 = 1024.0 * 1024.0;
        const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
        let b = bps as f64;
        if b >= GIB {
            format!("{:.2} GB/s", b / GIB)
        } else if b >= MIB {
            format!("{:.2} MB/s", b / MIB)
        } else if b >= KIB {
            format!("{:.1} KB/s", b / KIB)
        } else {
            format!("{bps} B/s")
        }
    }

    pub(crate) fn format_rate_with_mbps(bps: u64) -> String {
        if bps == 0 {
            return "0 B/s".to_string();
        }
        let mbps = (bps as f64) * 8.0 / 1_000_000.0;
        if mbps >= 1.0 {
            format!("{} ({:.1} Mbps)", format_rate_bps(bps), mbps)
        } else {
            format_rate_bps(bps)
        }
    }

    pub(crate) fn format_bytes(bytes: u64) -> String {
        const KIB: f64 = 1024.0;
        const MIB: f64 = 1024.0 * 1024.0;
        const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
        const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
        let b = bytes as f64;
        if b >= TIB {
            format!("{:.2} TiB", b / TIB)
        } else if b >= GIB {
            format!("{:.2} GiB", b / GIB)
        } else if b >= MIB {
            format!("{:.1} MiB", b / MIB)
        } else if b >= KIB {
            format!("{:.1} KiB", b / KIB)
        } else {
            format!("{bytes} B")
        }
    }

    pub(crate) fn format_duration(secs: u64) -> String {
        let days = secs / 86400;
        let hours = (secs % 86400) / 3600;
        let mins = (secs % 3600) / 60;
        let s = secs % 60;
        if days > 0 {
            format!("{days}d {hours:02}h{mins:02}m")
        } else if hours > 0 {
            format!("{hours}h{mins:02}m{s:02}s")
        } else if mins > 0 {
            format!("{mins}m{s:02}s")
        } else {
            format!("{s}s")
        }
    }

    fn format_iops(r: u64, w: u64, m: u64) -> String {
        let total = r.saturating_add(w).saturating_add(m);
        if total == 0 {
            "0".to_string()
        } else {
            format!("{total} ({r}/{w}/{m})")
        }
    }

    fn render_table(
        headers: &[&str],
        align_right: &[bool],
        rows: &[Vec<String>],
        st: &Style,
    ) -> String {
        let cols = headers.len();
        let mut widths: Vec<usize> = headers.iter().map(|h| display_width(h)).collect();
        for row in rows {
            for (i, cell) in row.iter().enumerate().take(cols) {
                widths[i] = widths[i].max(display_width(cell));
            }
        }

        let mut out = String::new();
        out.push_str("  ");
        for (i, h) in headers.iter().enumerate() {
            let padded = if align_right[i] {
                pad_left(h, widths[i])
            } else {
                pad_right(h, widths[i])
            };
            out.push_str(&st.bold(&padded));
            if i + 1 < cols {
                out.push_str("  ");
            }
        }
        out.push('\n');

        let total_w: usize = widths.iter().sum::<usize>() + cols.saturating_sub(1) * 2;
        out.push_str("  ");
        out.push_str(&st.dim(&"─".repeat(total_w)));
        out.push('\n');

        for row in rows {
            out.push_str("  ");
            for (i, cell) in row.iter().enumerate().take(cols) {
                let padded = if align_right[i] {
                    pad_left(cell, widths[i])
                } else {
                    pad_right(cell, widths[i])
                };
                out.push_str(&padded);
                if i + 1 < cols {
                    out.push_str("  ");
                }
            }
            out.push('\n');
        }
        out
    }

    pub(crate) fn render_status(
        snap: &ServerStatusSnapshot,
        use_color: bool,
        watch_secs: Option<f64>,
    ) -> String {
        let st = Style { color: use_color };
        let mut out = String::new();

        // A10: Sanitize EVERY server-supplied string before terminal rendering.
        let safe_version = sanitize_terminal_text(&snap.version);
        let safe_tcp_bind = sanitize_terminal_text(&snap.tcp_bind);
        let safe_sync_mode = sanitize_terminal_text(&snap.sync_mode);

        // Header Banner
        let watch_tag = watch_secs
            .map(|s| format!("  [动态刷新 {:.1}s · Ctrl+C 退出]", s))
            .unwrap_or_default();
        out.push_str(&format!(
            "{}  {}  PID {}  运行 {}  Epoch {:016x}{}\n",
            st.bold(&format!("LanFS Server v{safe_version}")),
            st.green("● 运行中"),
            snap.pid,
            format_duration(snap.uptime_secs),
            snap.server_epoch,
            st.dim(&watch_tag),
        ));

        let quic_desc = match &snap.quic_bind {
            Some(qb) => format!("QUIC {} (TLS 1.3 + BBR)", sanitize_terminal_text(qb)),
            None => "QUIC 未启用".to_string(),
        };
        let auth_desc = if snap.auth_enabled {
            "令牌认证"
        } else {
            "免认证"
        };
        out.push_str(&format!(
            "监听: TCP {safe_tcp_bind}  |  {quic_desc}  |  同步: {safe_sync_mode}  |  认证: {auth_desc}\n"
        ));

        if let Some(ref fp) = snap.quic_cert_sha256 {
            let safe_fp = sanitize_terminal_text(fp);
            out.push_str(&format!("QUIC 证书指纹 (SHA-256): {}\n", st.dim(&safe_fp)));
        }

        let total_iops = snap
            .total_read_iops
            .saturating_add(snap.total_write_iops)
            .saturating_add(snap.total_meta_iops);
        out.push_str(&format!(
            "总览: 活跃挂载 {} 个 ({} 个客户端 IP)  |  实时带宽 ↓ {}  ↑ {}  |  IOPS {} (读{}/写{}/元{})  |  累计 ↓{} / ↑{}\n\n",
            st.cyan(&snap.total_sessions.to_string()),
            snap.unique_client_ips,
            st.green(&format_rate_with_mbps(snap.total_tx_bps)),
            st.yellow(&format_rate_with_mbps(snap.total_rx_bps)),
            st.cyan(&total_iops.to_string()),
            snap.total_read_iops,
            snap.total_write_iops,
            snap.total_meta_iops,
            format_bytes(snap.total_tx_bytes),
            format_bytes(snap.total_rx_bytes),
        ));

        // Table 1: Export Targets (Per-Mount Bandwidth & IOPS)
        out.push_str(&format!("{}\n", st.bold("挂载目标 (按挂载项统计实时带宽与 IOPS)")));
        let target_headers = [
            "目标",
            "本地路径",
            "模式/监控",
            "连接(IP)",
            "下行带宽 (↓)",
            "上行带宽 (↑)",
            "IOPS (读/写/元)",
            "累计流量 (↓/↑)",
        ];
        let target_align = [false, false, false, true, true, true, true, true];
        let mut target_rows = Vec::with_capacity(snap.targets.len());
        for t in &snap.targets {
            let safe_name = sanitize_terminal_text(&t.name);
            let safe_path = sanitize_terminal_text(&t.path);
            let safe_watcher = sanitize_terminal_text(&t.watcher);
            let name_cell = if t.is_default {
                st.cyan(&format!("{safe_name}*"))
            } else {
                safe_name
            };
            let mode_str = if t.read_only { "只读" } else { "读写" };
            let conn_str = if t.active_sessions == 0 {
                st.dim("0")
            } else {
                st.green(&format!("{} ({})", t.active_sessions, t.unique_client_ips))
            };
            target_rows.push(vec![
                name_cell,
                truncate_display(&safe_path, 34),
                format!("{mode_str}/{safe_watcher}"),
                conn_str,
                format_rate_with_mbps(t.tx_bps),
                format_rate_with_mbps(t.rx_bps),
                format_iops(t.read_iops, t.write_iops, t.meta_iops),
                format!(
                    "{} / {}",
                    format_bytes(t.total_tx_bytes),
                    format_bytes(t.total_rx_bytes)
                ),
            ]);
        }
        out.push_str(&render_table(&target_headers, &target_align, &target_rows, &st));
        out.push('\n');

        // Table 2: Active Connected Clients (Client IP, Target, Protocol, Lanes, BW & IOPS)
        out.push_str(&format!("{}\n", st.bold("活跃客户端连接")));
        if snap.sessions.is_empty() {
            out.push_str(&format!("  {}\n", st.dim("(当前无活跃客户端挂载连接)")));
        } else {
            let sess_headers = [
                "SID",
                "客户端 IP",
                "挂载目标",
                "协议",
                "通道",
                "在线",
                "下行 (↓)",
                "上行 (↑)",
                "IOPS (读/写/元)",
                "累计 (↓/↑)",
            ];
            let sess_align = [true, false, false, false, true, true, true, true, true, true];
            let mut sess_rows = Vec::with_capacity(snap.sessions.len());
            for s in &snap.sessions {
                let safe_ip = sanitize_terminal_text(&s.client_ip);
                let safe_target = sanitize_terminal_text(&s.target);
                let proto_cell = match s.transport {
                    crate::status_schema::ClientTransport::Quic => st.magenta("QUIC"),
                    crate::status_schema::ClientTransport::Tcp => st.blue("TCP"),
                };
                sess_rows.push(vec![
                    format!("#{}", s.session_id),
                    safe_ip,
                    safe_target,
                    proto_cell,
                    format!("1+{}", s.data_streams),
                    format_duration(s.connected_secs),
                    format_rate_bps(s.tx_bps),
                    format_rate_bps(s.rx_bps),
                    format_iops(s.read_iops, s.write_iops, s.meta_iops),
                    format!(
                        "{} / {}",
                        format_bytes(s.total_tx_bytes),
                        format_bytes(s.total_rx_bytes)
                    ),
                ]);
            }
            out.push_str(&render_table(&sess_headers, &sess_align, &sess_rows, &st));
        }

        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Read as _;
        use std::os::unix::net::UnixListener as StdUnixListener;

        use crate::status_schema::{
            ClientTransport, SessionStatusSnapshot, TargetStatusSnapshot, STATUS_SCHEMA_VERSION,
        };

        fn os(s: &str) -> OsString {
            OsString::from(s)
        }

        fn sample_session(id: u64) -> SessionStatusSnapshot {
            SessionStatusSnapshot {
                session_id: id,
                target: "desktop".into(),
                client_ip: format!("192.168.0.{}", 100 + id),
                peer_addr: format!("192.168.0.{}:54321", 100 + id),
                transport: ClientTransport::Quic,
                data_streams: 4,
                connected_secs: 605,
                idle_secs: 0,
                tx_bps: 12 * 1024 * 1024,
                rx_bps: 2 * 1024 * 1024,
                read_iops: 150,
                write_iops: 30,
                meta_iops: 20,
                total_tx_bytes: 512 * 1024 * 1024,
                total_rx_bytes: 64 * 1024 * 1024,
                total_read_ops: 1000,
                total_write_ops: 200,
                total_meta_ops: 50,
            }
        }

        fn sample_snapshot(sessions: Vec<SessionStatusSnapshot>) -> ServerStatusSnapshot {
            ServerStatusSnapshot {
                schema_version: STATUS_SCHEMA_VERSION,
                version: "0.1.0".into(),
                pid: 1234,
                server_epoch: 0xdead_beef,
                uptime_secs: 3725,
                captured_at_unix_ms: 1_700_000_000_000,
                tcp_bind: "0.0.0.0:7700".into(),
                quic_bind: Some("0.0.0.0:7700".into()),
                quic_cert_sha256: Some("AA:BB:CC".into()),
                sync_mode: "relaxed".into(),
                auth_enabled: true,
                default_target: "desktop".into(),
                total_sessions: sessions.len(),
                unique_client_ips: 1,
                total_tx_bps: 12 * 1024 * 1024,
                total_rx_bps: 2 * 1024 * 1024,
                total_read_iops: 150,
                total_write_iops: 30,
                total_meta_iops: 20,
                total_tx_bytes: 512 * 1024 * 1024,
                total_rx_bytes: 64 * 1024 * 1024,
                sessions_offset: 0,
                next_session_offset: None,
                targets: vec![TargetStatusSnapshot {
                    name: "desktop".into(),
                    path: "/home/iamydp/Desktop".into(),
                    description: "Desktop".into(),
                    read_only: false,
                    is_default: true,
                    watcher: "fanotify".into(),
                    active_sessions: sessions.len(),
                    unique_client_ips: 1,
                    client_ips: vec!["192.168.0.105".into()],
                    open_cached_fds: 42,
                    tx_bps: 12 * 1024 * 1024,
                    rx_bps: 2 * 1024 * 1024,
                    read_iops: 150,
                    write_iops: 30,
                    meta_iops: 20,
                    total_tx_bytes: 512 * 1024 * 1024,
                    total_rx_bytes: 64 * 1024 * 1024,
                    total_read_ops: 1000,
                    total_write_ops: 200,
                    total_meta_ops: 50,
                }],
                sessions,
            }
        }

        #[test]
        fn parse_args_supports_dash_status_osstring_and_rejects_flag_as_socket_a14() {
            let o1 = parse_args([os("lanfs"), os("-status")]).unwrap();
            assert_eq!(o1.action, Action::Status);
            assert!(!o1.json);
            assert_eq!(o1.watch_secs, None);

            let o2 = parse_args([
                os("lanfs"),
                os("-status"),
                os("-w"),
                os("2"),
                os("--socket"),
                os("/tmp/custom.sock"),
            ])
            .unwrap();
            assert_eq!(o2.action, Action::Status);
            assert_eq!(o2.watch_secs, Some(2.0));
            assert_eq!(o2.socket, PathBuf::from("/tmp/custom.sock"));

            let o3 = parse_args([os("lanfs"), os("status"), os("--json")]).unwrap();
            assert_eq!(o3.action, Action::Status);
            assert!(o3.json);

            // A14: `-s --json` must be rejected instead of swallowing `--json` as socket path!
            assert!(parse_args([os("lanfs"), os("-status"), os("-s"), os("--json")]).is_err());
            assert!(parse_args([os("lanfs"), os("-status"), os("--socket"), os("--json")]).is_err());

            // Literal leading-hyphen socket path works via `--socket=-path`
            let o_dash = parse_args([os("lanfs"), os("-status"), os("--socket=-weird.sock")]).unwrap();
            assert_eq!(o_dash.socket, PathBuf::from("-weird.sock"));

            // Non-UTF-8 Unix socket path works via OsString without panicking
            let non_utf8 = OsString::from_vec(b"/tmp/lanfs_\xff_admin.sock".to_vec());
            let o_raw =
                parse_args([os("lanfs"), os("-status"), os("-s"), non_utf8.clone()]).unwrap();
            assert_eq!(o_raw.socket.as_os_str().as_bytes(), non_utf8.as_bytes());

            let mut eq_non_utf8 = b"--socket=".to_vec();
            eq_non_utf8.extend_from_slice(non_utf8.as_bytes());
            let o_raw_eq = parse_args([
                os("lanfs"),
                os("-status"),
                OsString::from_vec(eq_non_utf8),
            ])
            .unwrap();
            assert_eq!(o_raw_eq.socket.as_os_str().as_bytes(), non_utf8.as_bytes());

            assert!(parse_args([os("lanfs"), os("-status"), os("--watch=0.01")]).is_err());
            assert!(parse_args([os("lanfs"), os("--bogus")]).is_err());
        }

        #[test]
        fn terminal_sanitization_neutralizes_escapes_while_preserving_raw_json_a10() {
            let malicious = "desk\x1b[31mRED\x1b]0;pwn\x07\r\n\t\x7f\u{009b}2J";
            let clean = sanitize_terminal_text(malicious);
            assert!(!clean.contains('\x1b'));
            assert!(!clean.contains('\r'));
            assert!(!clean.contains('\n'));
            assert!(!clean.contains('\x07'));
            assert!(!clean.contains('\x7f'));
            assert!(!clean.contains('\u{009b}'));
            assert!(clean.contains("\\x1b"));

            let mut snap = sample_snapshot(vec![sample_session(1)]);
            snap.version = "0.1.0\x1b[2J".into();
            snap.targets[0].path = "/srv/share\x1b[31m/evil\u{009b}H".into();
            snap.sessions[0].client_ip = "1.2.3.4\r\nFAKE".into();

            // Human output (no-color) must contain ZERO raw control escapes
            let rendered = render_status(&snap, false, None);
            assert!(
                !rendered.contains('\x1b') && !rendered.contains('\u{009b}') && !rendered.contains('\r'),
                "human output leaked control bytes: {rendered:?}"
            );
            assert!(rendered.contains("\\x1b"));

            // Raw JSON preserves original untampered field values
            let json_text = serde_json::to_string(&snap).unwrap();
            let roundtrip: ServerStatusSnapshot = serde_json::from_str(&json_text).unwrap();
            assert_eq!(roundtrip.version, "0.1.0\x1b[2J");
            assert_eq!(roundtrip.targets[0].path, "/srv/share\x1b[31m/evil\u{009b}H");
        }

        #[test]
        fn unicode_display_width_and_combining_safe_truncation_a21() {
            assert_eq!(display_width("hello"), 5);
            assert_eq!(display_width("中文"), 4);
            assert_eq!(display_width("\x1b[1;32m运行中\x1b[0m"), 6);
            // Combining accent & variation selector have width 0
            assert_eq!(display_width("e\u{0301}"), 1);
            assert_eq!(display_width("a\u{200b}b\u{fe0f}"), 2);
            // Emoji blocks have width 2
            assert_eq!(display_width("🚀"), 2);
            assert_eq!(display_width("⚡"), 2);

            // Truncation keeps combining mark attached to its base character
            assert_eq!(truncate_display("abc\u{0301}def", 4), "abc\u{0301}…");
            // Truncation does NOT leak combining mark of a dropped wide base char
            assert_eq!(truncate_display("ab中\u{0301}z", 4), "ab…");
        }

        #[test]
        fn cjk_display_width_and_render_smoke() {
            let snap = sample_snapshot(vec![sample_session(7)]);
            let text = render_status(&snap, false, None);
            assert!(text.contains("192.168.0.107"));
            assert!(text.contains("desktop*"));
            assert!(text.contains("QUIC"));
            assert!(text.contains("12.00 MB/s"));
            assert!(text.contains("200 (150/30/20)"));
        }

        #[test]
        fn broken_pipe_exits_cleanly_a13() {
            struct PipeClosed;
            impl Write for PipeClosed {
                fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
                }
                fn flush(&mut self) -> io::Result<()> {
                    Ok(())
                }
            }
            assert_eq!(write_stdout_checked(&mut PipeClosed, "hello\n").unwrap(), false);
        }

        #[test]
        fn query_status_paginates_frames_first_newline_and_checks_schema_version_a9_a12_a22() {
            let tmp = tempfile::tempdir().unwrap();
            let sock = tmp.path().join("mock_admin.sock");
            let listener = StdUnixListener::bind(&sock).unwrap();

            // 1. Mock paginated server (2 pages of 2 sessions each) + trailing bytes after first '\n'
            let server_handle = std::thread::spawn(move || {
                for _ in 0..2 {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut req = [0u8; 128];
                    let n = stream.read(&mut req).unwrap();
                    let line = String::from_utf8_lossy(&req[..n]).trim().to_string();
                    let mut snap = if line == "STATUS" {
                        let mut s = sample_snapshot(vec![sample_session(1), sample_session(2)]);
                        s.total_sessions = 4;
                        s.sessions_offset = 0;
                        s.next_session_offset = Some(2);
                        s
                    } else if line == "STATUS 2" {
                        let mut s = sample_snapshot(vec![sample_session(3), sample_session(4)]);
                        s.total_sessions = 4;
                        s.sessions_offset = 2;
                        s.next_session_offset = None;
                        s
                    } else {
                        panic!("unexpected command: {line:?}");
                    };
                    snap.unique_client_ips = 4;
                    let mut payload = serde_json::to_string(&snap).unwrap();
                    // A12: Append trailing garbage after first '\n' in same write to prove strict first-'\n' framing!
                    payload.push_str("\nTRAILING_GARBAGE_IGNORED");
                    stream.write_all(payload.as_bytes()).unwrap();
                }

                // 2. Third request returns incompatible schema_version (A22)
                let (mut stream, _) = listener.accept().unwrap();
                let mut req = [0u8; 64];
                let _ = stream.read(&mut req);
                let mut bad = sample_snapshot(vec![]);
                bad.schema_version = STATUS_SCHEMA_VERSION + 99;
                let payload = serde_json::to_string(&bad).unwrap() + "\n";
                stream.write_all(payload.as_bytes()).unwrap();
            });

            let merged = query_status(&sock).expect("paginated query should succeed");
            assert_eq!(merged.total_sessions, 4);
            assert_eq!(merged.sessions.len(), 4);
            assert_eq!(merged.next_session_offset, None);
            assert_eq!(
                merged.sessions.iter().map(|s| s.session_id).collect::<Vec<_>>(),
                vec![1, 2, 3, 4]
            );

            // A22: schema_version mismatch returns clear error
            let err = query_status(&sock).unwrap_err();
            match err {
                QueryError::Message(m) => {
                    assert!(m.contains("schema_version"), "unexpected error: {m}");
                }
                QueryError::Interrupted => panic!("unexpected interruption"),
            }

            server_handle.join().unwrap();
        }
    }
}
