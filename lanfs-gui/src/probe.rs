use crate::config::TransportMode;
use lanfs_proto::{
    DecodedFrame, ListTargetsReq, ListTargetsResp, OpCode, Request, Response, TargetInfo,
    WireFrame,
};
use serde::Deserialize;
use std::io::Read;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;

/// Options controlling transport & TLS verification during a `LIST_TARGETS` probe.
#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub transport: TransportMode,
    pub tls_fingerprint: String,
    pub tls_insecure: bool,
    /// Resolved trusted `lanfs-win.exe` path or the exact discovery/policy error message (G9).
    pub lanfs_win_exe: Result<PathBuf, String>,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            transport: TransportMode::Tcp,
            tls_fingerprint: String::new(),
            tls_insecure: false,
            lanfs_win_exe: Err(
                "未找到 lanfs-win.exe，无法执行 QUIC 探测（请确认其位于 lanfs-gui.exe 同目录）"
                    .to_string(),
            ),
        }
    }
}

#[derive(Deserialize)]
struct CliTargetJson {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    read_only: bool,
}

#[derive(Deserialize)]
struct CliListTargetsJson {
    #[serde(default)]
    default_target: String,
    // G9: Require explicit `"targets"` array so `{}` is never accepted as valid response.
    targets: Vec<CliTargetJson>,
}

/// Probes a `lanfs-server` using either direct TCP or QUIC (delegated cleanly to trusted
/// `lanfs-win.exe --list-targets --transport=quic` so `lanfs-gui.exe` stays dependency-free).
pub fn probe_server_targets_with_options(
    server: &str,
    auth_token: &str,
    timeout_ms: u64,
    opts: &ProbeOptions,
) -> Result<ProbedTargets, String> {
    match opts.transport {
        TransportMode::Tcp => probe_server_targets(server, auth_token, timeout_ms),
        TransportMode::Quic => probe_quic_via_cli(server, auth_token, timeout_ms, opts),
    }
}

struct ChildRunOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stdout_truncated: bool,
    stderr: Vec<u8>,
}

struct BoundedPipeReader {
    buf: Arc<Mutex<(Vec<u8>, bool)>>,
    done_rx: mpsc::Receiver<()>,
}

impl BoundedPipeReader {
    fn spawn<R: Read + Send + 'static>(pipe: Option<R>, cap: usize) -> Self {
        let buf = Arc::new(Mutex::new((Vec::new(), false)));
        let buf_bg = Arc::clone(&buf);
        let (done_tx, done_rx) = mpsc::channel();
        thread::spawn(move || {
            if let Some(mut reader) = pipe {
                let mut chunk = [0u8; 4096];
                loop {
                    match reader.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Ok(mut g) = buf_bg.lock() {
                                let (ref mut out, ref mut truncated) = *g;
                                if out.len() < cap {
                                    let take = n.min(cap - out.len());
                                    out.extend_from_slice(&chunk[..take]);
                                    if take < n {
                                        *truncated = true;
                                    }
                                } else {
                                    *truncated = true;
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            }
            let _ = done_tx.send(());
        });
        Self { buf, done_rx }
    }

    fn finish_bounded(self, wait: Duration) -> (Vec<u8>, bool) {
        let _ = self.done_rx.recv_timeout(wait);
        match self.buf.lock() {
            Ok(mut g) => (std::mem::take(&mut g.0), g.1),
            Err(poisoned) => {
                let mut g = poisoned.into_inner();
                (std::mem::take(&mut g.0), g.1)
            }
        }
    }
}

fn reap_killed_child(child: &mut std::process::Child) {
    let reap_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => break,
            Ok(None) => {
                if Instant::now() >= reap_deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn run_child_bounded(
    cmd: &mut Command,
    timeout: Duration,
    server_label: &str,
) -> Result<ChildRunOutput, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 QUIC 探测子进程失败: {e}"))?;

    // G2: Drain stdout and stderr concurrently BEFORE polling `try_wait` so a chatty child
    // can never deadlock on full OS pipe buffers.
    let stdout_reader = BoundedPipeReader::spawn(child.stdout.take(), MAX_PROBE_PAYLOAD_BYTES);
    let stderr_reader = BoundedPipeReader::spawn(child.stderr.take(), MAX_PROBE_PAYLOAD_BYTES);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    reap_killed_child(&mut child);
                    let _ = stdout_reader.finish_bounded(Duration::from_millis(100));
                    let (stderr_bytes, _) =
                        stderr_reader.finish_bounded(Duration::from_millis(150));
                    let excerpt = format_stderr_excerpt(&stderr_bytes);
                    return Err(if excerpt.is_empty() {
                        format!("QUIC 探测 {server_label} 超时")
                    } else {
                        format!("QUIC 探测 {server_label} 超时: {excerpt}")
                    });
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                reap_killed_child(&mut child);
                let _ = stdout_reader.finish_bounded(Duration::from_millis(100));
                let _ = stderr_reader.finish_bounded(Duration::from_millis(100));
                return Err(format!("等待 QUIC 探测结果失败: {e}"));
            }
        }
    };

    let (stdout, stdout_truncated) = stdout_reader.finish_bounded(Duration::from_secs(2));
    let (stderr, _) = stderr_reader.finish_bounded(Duration::from_secs(2));

    Ok(ChildRunOutput {
        status,
        stdout,
        stdout_truncated,
        stderr,
    })
}

/// Formats up to the last 4 non-empty stderr lines, bounded safely to 400 characters (G9).
fn format_stderr_excerpt(stderr: &[u8]) -> String {
    let raw = String::from_utf8_lossy(stderr);
    let non_empty: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty.is_empty() {
        return String::new();
    }
    let start = non_empty.len().saturating_sub(4);
    let joined = non_empty[start..].join(" | ");
    let mut chars = joined.chars();
    let truncated: String = chars.by_ref().take(400).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

fn parse_cli_list_targets_json(bytes: &[u8]) -> Result<ProbedTargets, String> {
    let parsed: CliListTargetsJson = serde_json::from_slice(bytes)
        .map_err(|e| format!("解析 QUIC 探测 JSON 失败: {e}"))?;
    Ok(ProbedTargets {
        default_target: parsed.default_target,
        targets: parsed
            .targets
            .into_iter()
            .map(|t| TargetInfo {
                name: t.name,
                description: t.description,
                read_only: t.read_only,
            })
            .collect(),
    })
}

fn probe_quic_via_cli(
    server: &str,
    auth_token: &str,
    timeout_ms: u64,
    opts: &ProbeOptions,
) -> Result<ProbedTargets, String> {
    let exe = match &opts.lanfs_win_exe {
        Ok(p) => p,
        Err(msg) if !msg.trim().is_empty() => return Err(msg.clone()),
        Err(_) => {
            return Err(
                "未找到 lanfs-win.exe，无法执行 QUIC 探测（请确认其位于 lanfs-gui.exe 同目录）"
                    .to_string(),
            );
        }
    };
    let server = server.trim();
    if server.is_empty() {
        return Err("服务端地址不能为空".to_string());
    }
    let timeout_clamped = timeout_ms.clamp(1500, 15_000);
    let mut cmd = Command::new(exe);
    cmd.arg("--list-targets")
        .arg(format!("--server={server}"))
        .arg("--transport=quic")
        .arg(format!("--timeout-ms={timeout_clamped}"));
    if !auth_token.is_empty() {
        cmd.arg(format!("--token={auth_token}"));
    }
    if !opts.tls_fingerprint.trim().is_empty() {
        cmd.arg(format!("--tls-fingerprint={}", opts.tls_fingerprint.trim()));
    } else if opts.tls_insecure {
        cmd.arg("--tls-insecure");
    }
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW_FLAG);

    let output = run_child_bounded(
        &mut cmd,
        Duration::from_millis(timeout_clamped + 2000),
        server,
    )?;

    if !output.status.success() {
        let code_str = output
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        let excerpt = format_stderr_excerpt(&output.stderr);
        return Err(if excerpt.is_empty() {
            format!("QUIC 探测失败 (exit={code_str})")
        } else {
            format!("QUIC 探测失败 (exit={code_str}): {excerpt}")
        });
    }
    if output.stdout_truncated {
        return Err("QUIC 探测输出超过 256 KiB 上限".to_string());
    }
    parse_cli_list_targets_json(&output.stdout)
}

/// Upper bound on a `ListTargets` probe response payload (256 KiB).
pub const MAX_PROBE_PAYLOAD_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct ProbedTargets {
    pub default_target: String,
    pub targets: Vec<TargetInfo>,
}

/// Directly probes a `lanfs-server` over TCP using `OpCode::ListTargets`
/// without establishing a session or mounting any drive.
/// Enforces an overall end-to-end deadline and bounded 256 KiB pre-alloc response cap.
pub fn probe_server_targets(
    server: &str,
    auth_token: &str,
    timeout_ms: u64,
) -> Result<ProbedTargets, String> {
    let server = server.trim();
    if server.is_empty() {
        return Err("服务端地址不能为空".to_string());
    }
    let total_budget = Duration::from_millis(timeout_ms.clamp(500, 15_000));
    let deadline = Instant::now() + total_budget;

    let addrs: Vec<_> = server
        .to_socket_addrs()
        .map_err(|e| format!("无法解析服务端地址 {server}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("未解析到有效 IP 地址: {server}"));
    }

    let mut stream_opt = None;
    let mut last_conn_err = format!("连接 {server} 超时");
    let total_addrs = addrs.len();
    for (i, addr) in addrs.into_iter().enumerate() {
        let rem_connect = deadline.saturating_duration_since(Instant::now());
        if rem_connect.is_zero() {
            last_conn_err = format!("连接 {server} 超时");
            break;
        }
        let step = (rem_connect / (total_addrs - i) as u32)
            .max(Duration::from_millis(400))
            .min(rem_connect);
        match TcpStream::connect_timeout(&addr, step) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => {
                last_conn_err = format!("连接 {server} 失败: {e}");
            }
        }
    }
    let mut stream = stream_opt.ok_or(last_conn_err)?;
    let _ = stream.set_nodelay(true);

    let rem_io = deadline.saturating_duration_since(Instant::now());
    if rem_io.is_zero() {
        return Err(format!("探测 {server} 超时"));
    }
    stream
        .set_write_timeout(Some(rem_io))
        .map_err(|e| format!("设置写入超时失败: {e}"))?;
    stream
        .set_read_timeout(Some(rem_io))
        .map_err(|e| format!("设置读取超时失败: {e}"))?;

    let req = Request::ListTargets(ListTargetsReq {
        auth_token: auth_token.to_string(),
    });
    let frame = req
        .encode_frame(1, false)
        .map_err(|e| format!("编码 ListTargets 请求失败: {e}"))?;
    frame
        .write_to(&mut stream)
        .map_err(|e| format!("发送探测请求失败: {e}"))?;

    let rem_read = deadline.saturating_duration_since(Instant::now());
    if rem_read.is_zero() {
        return Err(format!("等待 {server} 响应超时"));
    }
    let _ = stream.set_read_timeout(Some(rem_read));

    let resp_frame = WireFrame::read_from_opt_limited(&mut stream, MAX_PROBE_PAYLOAD_BYTES, true)
        .map_err(|e| format!("读取服务端响应失败: {e}"))?
        .ok_or_else(|| "服务端在返回探测结果前关闭了连接".to_string())?;

    if resp_frame.header.req_id != 1 || resp_frame.header.op != OpCode::ListTargets {
        return Err(format!(
            "服务端返回了不匹配的响应帧 (op={:?}, req_id={})",
            resp_frame.header.op, resp_frame.header.req_id
        ));
    }

    let decoded =
        DecodedFrame::decode(&resp_frame).map_err(|e| format!("解析服务端响应失败: {e}"))?;

    match decoded {
        DecodedFrame::Response {
            req_id: 1,
            op: OpCode::ListTargets,
            result: Ok(Response::ListTargets(ListTargetsResp { default_target, targets })),
        } => Ok(ProbedTargets {
            default_target,
            targets,
        }),
        DecodedFrame::Response {
            result: Err(error),
            ..
        } => Err(format!("服务端拒绝探测 ({:?}): {}", error.code, error.message)),
        other => Err(format!("收到意外的协议响应: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanfs_proto::{frame_flags, FrameHeader, ListTargetsResp, TargetInfo};
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn probe_roundtrips_with_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let req = WireFrame::read_from(&mut sock).unwrap();
            let DecodedFrame::Request {
                req_id,
                request: Request::ListTargets(lt),
            } = DecodedFrame::decode(&req).unwrap()
            else {
                panic!("expected ListTargets");
            };
            assert_eq!(lt.auth_token, "tok123");
            let resp = Response::ListTargets(ListTargetsResp {
                default_target: "desktop".into(),
                targets: vec![
                    TargetInfo {
                        name: "desktop".into(),
                        description: "Ubuntu Desktop".into(),
                        read_only: false,
                    },
                    TargetInfo {
                        name: "hdd".into(),
                        description: "Archive HDD".into(),
                        read_only: true,
                    },
                ],
            });
            resp.encode_frame(req_id, false)
                .unwrap()
                .write_to(&mut sock)
                .unwrap();
        });

        let probed = probe_server_targets(&addr.to_string(), "tok123", 2000).unwrap();
        assert_eq!(probed.default_target, "desktop");
        assert_eq!(probed.targets.len(), 2);
        assert_eq!(probed.targets[0].name, "desktop");
        assert!(probed.targets[1].read_only);
        srv.join().unwrap();
    }

    #[test]
    fn probe_rejects_oversized_response_frame_before_allocating() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = WireFrame::read_from(&mut sock).unwrap();
            // Send a valid header claiming 1 MiB payload (> 256 KiB probe cap) without payload bytes.
            let hdr = FrameHeader::new(
                OpCode::ListTargets,
                frame_flags::RESPONSE,
                1,
                1024 * 1024,
            )
            .unwrap();
            let _ = sock.write_all(&hdr.encode());
        });

        let err = probe_server_targets(&addr.to_string(), "", 2000).unwrap_err();
        assert!(err.contains("读取服务端响应失败"), "unexpected err: {err}");
        srv.join().unwrap();
    }

    #[test]
    fn cli_json_requires_targets_and_preserves_exe_error_and_stderr_excerpt_g9() {
        // Empty JSON object `{}` MUST be rejected (missing required "targets" array)
        assert!(parse_cli_list_targets_json(b"{}").is_err());

        // Valid JSON with explicit "targets" array succeeds
        let ok = parse_cli_list_targets_json(
            br#"{"default_target":"desktop","targets":[{"name":"desktop","description":"SSD","read_only":false}]}"#,
        )
        .unwrap();
        assert_eq!(ok.default_target, "desktop");
        assert_eq!(ok.targets.len(), 1);

        // Stderr excerpt keeps last 4 non-empty lines and bounds length to 400 chars + "..."
        let stderr = b"line1\nline2\nline3\nline4\nline5\n\nline6\n";
        let ex = format_stderr_excerpt(stderr);
        assert_eq!(ex, "line3 | line4 | line5 | line6");

        let huge_stderr = "x".repeat(1000);
        let ex_long = format_stderr_excerpt(huge_stderr.as_bytes());
        assert_eq!(ex_long.chars().count(), 403);
        assert!(ex_long.ends_with("..."));

        // Actual find_lanfs_win_exe policy error message is preserved verbatim
        let opts = ProbeOptions {
            transport: TransportMode::Quic,
            tls_fingerprint: String::new(),
            tls_insecure: false,
            lanfs_win_exe: Err("安全策略拒绝从网络共享 (UNC) 路径启动 lanfs-win.exe".into()),
        };
        let err = probe_server_targets_with_options("127.0.0.1:7700", "", 2000, &opts).unwrap_err();
        assert!(
            err.contains("UNC"),
            "actual find_lanfs_win_exe error must be preserved: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn bounded_pipe_drain_avoids_deadlock_and_kills_on_timeout_g2() {
        // 1. Child floods >300 KiB to stderr AND writes valid JSON to stdout -> MUST NOT deadlock!
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(
            "head -c 350000 /dev/zero | tr '\\0' 'E' >&2; printf '{\"default_target\":\"a\",\"targets\":[{\"name\":\"a\"}]}'",
        );
        let out = run_child_bounded(&mut cmd, Duration::from_secs(5), "test-flood").unwrap();
        assert!(out.status.success());
        assert!(!out.stdout_truncated);
        assert_eq!(out.stderr.len(), MAX_PROBE_PAYLOAD_BYTES);
        let parsed = parse_cli_list_targets_json(&out.stdout).unwrap();
        assert_eq!(parsed.targets.len(), 1);
        assert_eq!(parsed.targets[0].name, "a");

        // 2. Hanging child MUST be killed and reaped promptly upon timeout
        let mut hang_cmd = Command::new("/bin/sh");
        hang_cmd.arg("-c").arg("echo starting >&2; exec sleep 30");
        let t0 = Instant::now();
        let err = run_child_bounded(&mut hang_cmd, Duration::from_millis(200), "test-hang")
            .err()
            .expect("hanging child must time out");
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "timeout + kill must complete promptly (took {:?})",
            t0.elapsed()
        );
        assert!(err.contains("超时"), "err={err}");
        assert!(err.contains("starting"), "stderr excerpt should be retained: {err}");
    }
}
