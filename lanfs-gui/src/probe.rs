use lanfs_proto::{
    DecodedFrame, ListTargetsReq, ListTargetsResp, OpCode, Request, Response, TargetInfo,
    WireFrame,
};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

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

    let mut addrs = server
        .to_socket_addrs()
        .map_err(|e| format!("无法解析服务端地址 {server}: {e}"))?;
    let first_addr = addrs
        .next()
        .ok_or_else(|| format!("未解析到有效 IP 地址: {server}"))?;

    let rem_connect = deadline.saturating_duration_since(Instant::now());
    if rem_connect.is_zero() {
        return Err(format!("连接 {server} 超时"));
    }
    let mut stream = TcpStream::connect_timeout(&first_addr, rem_connect)
        .map_err(|e| format!("连接 {server} 失败: {e}"))?;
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
}
