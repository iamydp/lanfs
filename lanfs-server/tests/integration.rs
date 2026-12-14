#![cfg(unix)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use lanfs_proto::{
    capabilities, frame_flags, pwrite_flags, ChannelKind, CreateReq, DecodedFrame, ErrorPayload,
    FlushReq, FrameHeader, GetDirPackReq, GetMetaTreeReq, HelloAck, HelloReq, LanError,
    ListTargetsReq, LookupReq, OpCode, PReadReq, PWriteReq, PingReq, ReadDirReq, RenameReq,
    Request, Response, RmdirReq, ServerEvent, SetSizeReq, SetTimesReq, StatFsReq, StatReq,
    UnlinkReq, WireFrame, CAP_READ_ONLY, PROTOCOL_VERSION, ROOT_FID,
};
use lanfs_server::{
    ActiveWatcher, JsonServerConfig, LanFsServer, ServerConfig, SyncMode, TargetConfig, WatcherMode,
};
use tokio::net::TcpStream;

struct TestClient {
    stream: TcpStream,
    next_req_id: u64,
    pending_events: Vec<ServerEvent>,
}

impl TestClient {
    async fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).await.expect("connect");
        stream.set_nodelay(true).expect("nodelay");
        Self {
            stream,
            next_req_id: 1,
            pending_events: Vec::new(),
        }
    }

    async fn rpc(&mut self, req: Request) -> Result<Response, ErrorPayload> {
        let req_id = self.next_req_id;
        self.next_req_id += 1;
        let frame = req.encode_frame(req_id, true).expect("encode req");
        frame.write_async(&mut self.stream).await.expect("write req");
        loop {
            let wf = WireFrame::read_async(&mut self.stream)
                .await
                .expect("read resp");
            match DecodedFrame::decode(&wf).expect("decode frame") {
                DecodedFrame::Response {
                    req_id: got_id,
                    result,
                    ..
                } => {
                    assert_eq!(got_id, req_id);
                    return result;
                }
                DecodedFrame::Event(ev) => {
                    self.pending_events.push(ev);
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    }

    async fn hello_control(&mut self, token: &str) -> HelloAck {
        self.hello_control_target(token, "").await
    }

    async fn hello_control_target(&mut self, token: &str, target: &str) -> HelloAck {
        match self
            .rpc(Request::Hello(HelloReq {
                protocol_version: PROTOCOL_VERSION,
                channel_kind: ChannelKind::Control,
                session_id: 0,
                capabilities: capabilities::DEFAULT_CLIENT,
                auth_token: token.to_string(),
                target: target.to_string(),
            }))
            .await
            .expect("hello control ok")
        {
            Response::HelloAck(ack) => ack,
            other => panic!("expected HelloAck, got {other:?}"),
        }
    }

    async fn hello_data(&mut self, session_id: u64, token: &str) -> HelloAck {
        match self
            .rpc(Request::Hello(HelloReq {
                protocol_version: PROTOCOL_VERSION,
                channel_kind: ChannelKind::Data,
                session_id,
                capabilities: capabilities::DEFAULT_CLIENT,
                auth_token: token.to_string(),
                target: String::new(),
            }))
            .await
            .expect("hello data ok")
        {
            Response::HelloAck(ack) => ack,
            other => panic!("expected HelloAck, got {other:?}"),
        }
    }

    async fn recv_event(&mut self, timeout: Duration) -> Option<ServerEvent> {
        if !self.pending_events.is_empty() {
            return Some(self.pending_events.remove(0));
        }
        match tokio::time::timeout(timeout, WireFrame::read_async(&mut self.stream)).await {
            Ok(Ok(wf)) => match DecodedFrame::decode(&wf).expect("decode evt") {
                DecodedFrame::Event(ev) => Some(ev),
                other => panic!("expected event, got {other:?}"),
            },
            _ => None,
        }
    }
}

async fn start_test_server(
    root: &Path,
    token: Option<&str>,
    fd_cache: usize,
    watcher: WatcherMode,
) -> lanfs_server::ServerHandle {
    start_test_server_with_sync(root, token, fd_cache, watcher, SyncMode::Relaxed).await
}

async fn start_test_server_with_sync(
    root: &Path,
    token: Option<&str>,
    fd_cache: usize,
    watcher: WatcherMode,
    sync_mode: SyncMode,
) -> lanfs_server::ServerHandle {
    LanFsServer::start(ServerConfig {
        root: root.to_path_buf(),
        bind: "127.0.0.1:0".to_string(),
        token: token.map(|s| s.to_string()),
        io_threads: 8,
        fd_cache_capacity: fd_cache,
        watcher,
        sync_mode,
        ..ServerConfig::default()
    })
    .await
    .expect("start lanfs-server")
}

#[tokio::test]
async fn handshake_auth_and_session_validation() {
    let dir = tempfile::tempdir().unwrap();
    let srv = start_test_server(dir.path(), Some("s3cr3t"), 64, WatcherMode::Off).await;

    // 1. Bad token rejected
    let mut bad = TestClient::connect(srv.local_addr).await;
    let err = bad
        .rpc(Request::Hello(HelloReq {
            protocol_version: PROTOCOL_VERSION,
            channel_kind: ChannelKind::Control,
            session_id: 0,
            capabilities: capabilities::DEFAULT_CLIENT,
            auth_token: "wrong".into(),
            target: String::new(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code, LanError::PermissionDenied);

    // 2. Data channel with unknown session_id rejected
    let mut bad_data = TestClient::connect(srv.local_addr).await;
    let err = bad_data
        .rpc(Request::Hello(HelloReq {
            protocol_version: PROTOCOL_VERSION,
            channel_kind: ChannelKind::Data,
            session_id: 99999,
            capabilities: capabilities::DEFAULT_CLIENT,
            auth_token: "s3cr3t".into(),
            target: String::new(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code, LanError::InvalidArg);

    // 3. Valid Control + Data + Ping
    let mut ctrl = TestClient::connect(srv.local_addr).await;
    let ack = ctrl.hello_control("s3cr3t").await;
    assert_ne!(ack.session_id, 0);
    assert_ne!(ack.server_epoch, 0);
    assert_eq!(ack.root_fid, ROOT_FID);

    let mut data = TestClient::connect(srv.local_addr).await;
    let dack = data.hello_data(ack.session_id, "s3cr3t").await;
    assert_eq!(dack.session_id, ack.session_id);
    assert_eq!(dack.server_epoch, ack.server_epoch);

    match ctrl
        .rpc(Request::Ping(PingReq {
            timestamp_ns: 42,
            seq: 7,
        }))
        .await
        .unwrap()
    {
        Response::Pong(p) => {
            assert_eq!(p.timestamp_ns, 42);
            assert_eq!(p.seq, 7);
            assert!(p.server_time_ns > 0);
        }
        other => panic!("expected Pong, got {other:?}"),
    }

    srv.shutdown().await;
}

#[tokio::test]
async fn full_crud_metadata_and_stale_fid() {
    let dir = tempfile::tempdir().unwrap();
    let srv = start_test_server(dir.path(), None, 64, WatcherMode::Off).await;
    let mut c = TestClient::connect(srv.local_addr).await;
    c.hello_control("").await;

    // StatFs
    match c.rpc(Request::StatFs(StatFsReq)).await.unwrap() {
        Response::StatFs(sf) => {
            assert!(sf.total_bytes > 0);
            assert!(sf.block_size >= 512);
        }
        other => panic!("unexpected {other:?}"),
    }

    // Create subdirectory
    let sub_fid = match c
        .rpc(Request::Create(CreateReq {
            parent_fid: ROOT_FID,
            name: "sub".into(),
            is_dir: true,
            mode: 0o755,
            truncate: false,
            exclusive: true,
        }))
        .await
        .unwrap()
    {
        Response::Create(r) => {
            assert!(r.entry.is_dir);
            assert_eq!(r.entry.parent_fid, ROOT_FID);
            r.entry.fid
        }
        other => panic!("unexpected {other:?}"),
    };

    // Create file + PWrite + Flush + PRead
    let file_fid = match c
        .rpc(Request::Create(CreateReq {
            parent_fid: sub_fid,
            name: "a.txt".into(),
            is_dir: false,
            mode: 0o644,
            truncate: true,
            exclusive: true,
        }))
        .await
        .unwrap()
    {
        Response::Create(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };

    let pw = match c
        .rpc(Request::PWrite(PWriteReq {
            fid: file_fid,
            offset: 0,
            flags: pwrite_flags::SYNC,
            data: b"hello lanfs world".to_vec(),
        }))
        .await
        .unwrap()
    {
        Response::PWrite(r) => r,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(pw.written, 17);
    assert_eq!(pw.new_size, 17);

    let fl = match c
        .rpc(Request::Flush(FlushReq {
            fid: file_fid,
            sync_data: true,
        }))
        .await
        .unwrap()
    {
        Response::Flush(r) => r,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(fl.size, 17);

    let pr = match c
        .rpc(Request::PRead(PReadReq {
            fid: file_fid,
            offset: 6,
            len: 5,
        }))
        .await
        .unwrap()
    {
        Response::PRead(r) => r,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(pr.data, b"lanfs");
    assert!(!pr.eof);

    // Exact-size PRead hitting exact file end MUST report eof == true (regression test for #63)
    let pr_exact = match c
        .rpc(Request::PRead(PReadReq {
            fid: file_fid,
            offset: 0,
            len: 17,
        }))
        .await
        .unwrap()
    {
        Response::PRead(r) => r,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(pr_exact.data, b"hello lanfs world");
    assert!(pr_exact.eof, "exact-file-size PRead must return eof == true");

    // Partial read stopping 1 byte before EOF must report eof == false
    let pr_almost = match c
        .rpc(Request::PRead(PReadReq {
            fid: file_fid,
            offset: 0,
            len: 16,
        }))
        .await
        .unwrap()
    {
        Response::PRead(r) => r,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(pr_almost.data.len(), 16);
    assert!(!pr_almost.eof, "read ending before file size must return eof == false");

    // SetSize (truncate to 5)
    match c
        .rpc(Request::SetSize(SetSizeReq {
            fid: file_fid,
            new_size: 5,
        }))
        .await
        .unwrap()
    {
        Response::SetSize(r) => assert_eq!(r.entry.size, 5),
        other => panic!("unexpected {other:?}"),
    }

    // SetTimes
    let target_mtime = 1_700_000_000_000_000_000i64;
    match c
        .rpc(Request::SetTimes(SetTimesReq {
            fid: file_fid,
            atime_ns: None,
            mtime_ns: Some(target_mtime),
            ctime_ns: None,
        }))
        .await
        .unwrap()
    {
        Response::SetTimes(r) => assert_eq!(r.entry.mtime_ns, target_mtime),
        other => panic!("unexpected {other:?}"),
    }

    // Create second file & test Rename no-replace vs replace
    let file2_fid = match c
        .rpc(Request::Create(CreateReq {
            parent_fid: sub_fid,
            name: "b.txt".into(),
            is_dir: false,
            mode: 0o644,
            truncate: true,
            exclusive: true,
        }))
        .await
        .unwrap()
    {
        Response::Create(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };

    let err = c
        .rpc(Request::Rename(RenameReq {
            old_parent_fid: sub_fid,
            old_name: "a.txt".into(),
            new_parent_fid: sub_fid,
            new_name: "b.txt".into(),
            replace_if_exists: false,
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code, LanError::AlreadyExists);

    match c
        .rpc(Request::Rename(RenameReq {
            old_parent_fid: sub_fid,
            old_name: "a.txt".into(),
            new_parent_fid: sub_fid,
            new_name: "b.txt".into(),
            replace_if_exists: true,
        }))
        .await
        .unwrap()
    {
        Response::Rename(r) => {
            assert_eq!(r.entry.fid, file_fid);
            assert_eq!(r.entry.name, "b.txt");
            assert_eq!(r.replaced_fid, Some(file2_fid));
        }
        other => panic!("unexpected {other:?}"),
    }

    // Replaced FID is now permanently stale
    let stale_err = c
        .rpc(Request::Stat(StatReq { fid: file2_fid }))
        .await
        .unwrap_err();
    assert_eq!(stale_err.code, LanError::StaleFid);

    // Rmdir on non-empty dir fails with NotEmpty
    let ne_err = c
        .rpc(Request::Rmdir(RmdirReq {
            parent_fid: ROOT_FID,
            name: "sub".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(ne_err.code, LanError::NotEmpty);

    // Unlink then Rmdir succeeds
    c.rpc(Request::Unlink(UnlinkReq {
        parent_fid: sub_fid,
        name: "b.txt".into(),
    }))
    .await
    .unwrap();
    c.rpc(Request::Rmdir(RmdirReq {
        parent_fid: ROOT_FID,
        name: "sub".into(),
    }))
    .await
    .unwrap();

    // Verify stale FID on removed file
    let stale2 = c
        .rpc(Request::PRead(PReadReq {
            fid: file_fid,
            offset: 0,
            len: 4,
        }))
        .await
        .unwrap_err();
    assert_eq!(stale2.code, LanError::StaleFid);

    srv.shutdown().await;
}

#[tokio::test]
async fn symlink_escape_is_blocked() {
    let outer = tempfile::tempdir().unwrap();
    let secret = outer.path().join("secret.txt");
    std::fs::write(&secret, b"TOP_SECRET").unwrap();

    let root = outer.path().join("exported");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("ok.txt"), b"safe").unwrap();
    symlink(&secret, root.join("escape_link")).unwrap();

    let srv = start_test_server(&root, None, 32, WatcherMode::Off).await;
    let mut c = TestClient::connect(srv.local_addr).await;
    c.hello_control("").await;

    // ReadDir must skip symlink
    let rd = match c
        .rpc(Request::ReadDir(ReadDirReq {
            dir_fid: ROOT_FID,
            cursor: 0,
            max_bytes: 0,
        }))
        .await
        .unwrap()
    {
        Response::ReadDir(r) => r,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(rd.entries.len(), 1);
    assert_eq!(rd.entries[0].name, "ok.txt");

    // Lookup directly on symlink must fail with PermissionDenied
    let err = c
        .rpc(Request::Lookup(LookupReq {
            parent_fid: ROOT_FID,
            name: "escape_link".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code, LanError::PermissionDenied);

    // GetDirPack must only return ok.txt
    let pack = match c
        .rpc(Request::GetDirPack(GetDirPackReq {
            dir_fid: ROOT_FID,
            max_file_size: 4096,
            budget_bytes: 65536,
        }))
        .await
        .unwrap()
    {
        Response::GetDirPack(r) => r,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(pack.entries.len(), 1);
    assert_eq!(pack.entries[0].data, b"safe");

    // Unlink, Rmdir, and Rename on/onto symlink must all be rejected with PermissionDenied
    let err_unlink = c
        .rpc(Request::Unlink(UnlinkReq {
            parent_fid: ROOT_FID,
            name: "escape_link".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err_unlink.code, LanError::PermissionDenied);

    let err_ren_src = c
        .rpc(Request::Rename(RenameReq {
            old_parent_fid: ROOT_FID,
            old_name: "escape_link".into(),
            new_parent_fid: ROOT_FID,
            new_name: "stolen.txt".into(),
            replace_if_exists: true,
        }))
        .await
        .unwrap_err();
    assert_eq!(err_ren_src.code, LanError::PermissionDenied);

    let err_ren_dst = c
        .rpc(Request::Rename(RenameReq {
            old_parent_fid: ROOT_FID,
            old_name: "ok.txt".into(),
            new_parent_fid: ROOT_FID,
            new_name: "escape_link".into(),
            replace_if_exists: true,
        }))
        .await
        .unwrap_err();
    assert_eq!(err_ren_dst.code, LanError::PermissionDenied);
    assert_eq!(std::fs::read(&secret).unwrap(), b"TOP_SECRET");

    srv.shutdown().await;
}

#[tokio::test]
async fn audit_gate2a_control_cancel_dir_identity_and_hardlinks() {
    let dir = tempfile::tempdir().unwrap();
    let srv = start_test_server(dir.path(), None, 32, WatcherMode::Off).await;

    // 1. Disconnecting Control cancels attached Data connections promptly
    let mut ctrl = TestClient::connect(srv.local_addr).await;
    let ack = ctrl.hello_control("").await;
    let mut data = TestClient::connect(srv.local_addr).await;
    data.hello_data(ack.session_id, "").await;

    drop(ctrl);
    let eof_res = tokio::time::timeout(
        Duration::from_secs(2),
        WireFrame::read_async_opt(&mut data.stream),
    )
    .await
    .expect("data stream should close promptly after Control disconnect")
    .expect("clean EOF or closed");
    assert!(eof_res.is_none(), "expected clean EOF on cancelled Data stream");

    // 2. Hard-link same-inode rename is a no-op (both names remain valid)
    let mut c = TestClient::connect(srv.local_addr).await;
    c.hello_control("").await;
    std::fs::write(dir.path().join("hl_a.txt"), b"shared-inode").unwrap();
    std::fs::hard_link(dir.path().join("hl_a.txt"), dir.path().join("hl_b.txt")).unwrap();

    let a_fid = match c
        .rpc(Request::Lookup(LookupReq {
            parent_fid: ROOT_FID,
            name: "hl_a.txt".into(),
        }))
        .await
        .unwrap()
    {
        Response::Lookup(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };
    let b_fid = match c
        .rpc(Request::Lookup(LookupReq {
            parent_fid: ROOT_FID,
            name: "hl_b.txt".into(),
        }))
        .await
        .unwrap()
    {
        Response::Lookup(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };

    match c
        .rpc(Request::Rename(RenameReq {
            old_parent_fid: ROOT_FID,
            old_name: "hl_a.txt".into(),
            new_parent_fid: ROOT_FID,
            new_name: "hl_b.txt".into(),
            replace_if_exists: true,
        }))
        .await
        .unwrap()
    {
        Response::Rename(r) => {
            assert_eq!(r.replaced_fid, None);
            assert_eq!(r.entry.fid, b_fid);
        }
        other => panic!("unexpected {other:?}"),
    }
    // Both hl_a.txt and hl_b.txt must remain valid!
    assert!(c.rpc(Request::Stat(StatReq { fid: a_fid })).await.is_ok());
    assert!(c.rpc(Request::Stat(StatReq { fid: b_fid })).await.is_ok());

    // 3. Dir-FID (dev, ino) verification rejects replaced directory with StaleFid
    std::fs::create_dir(dir.path().join("swapdir")).unwrap();
    let old_dir_fid = match c
        .rpc(Request::Lookup(LookupReq {
            parent_fid: ROOT_FID,
            name: "swapdir".into(),
        }))
        .await
        .unwrap()
    {
        Response::Lookup(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };
    // Externally replace swapdir with a brand-new directory inode
    std::fs::rename(dir.path().join("swapdir"), dir.path().join("swapdir_old")).unwrap();
    std::fs::create_dir(dir.path().join("swapdir")).unwrap();
    std::fs::remove_dir(dir.path().join("swapdir_old")).unwrap();

    let stale_rd = c
        .rpc(Request::ReadDir(ReadDirReq {
            dir_fid: old_dir_fid,
            cursor: 0,
            max_bytes: 0,
        }))
        .await
        .unwrap_err();
    assert_eq!(stale_rd.code, LanError::StaleFid);

    srv.shutdown().await;
}

#[tokio::test]
async fn inotify_moved_out_dir_unwatches_and_failed_syscall_rolls_back_suppression() {
    let outer = tempfile::tempdir().unwrap();
    let root = outer.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(root.join("mvdir")).unwrap();

    let srv = start_test_server(&root, None, 32, WatcherMode::Inotify).await;
    let mut ctrl = TestClient::connect(srv.local_addr).await;
    ctrl.hello_control("").await;
    let _ = ctrl
        .rpc(Request::GetMetaTree(GetMetaTreeReq {
            root_fid: ROOT_FID,
            max_depth: 0,
            cursor: 0,
            max_bytes: 0,
        }))
        .await
        .unwrap();

    // Trigger a failed Unlink on non-existent file (must NOT leave stale suppression behind)
    let _ = ctrl
        .rpc(Request::Unlink(UnlinkReq {
            parent_fid: ROOT_FID,
            name: "rollback_test.txt".into(),
        }))
        .await
        .unwrap_err();

    // External create + immediate delete of rollback_test.txt must STILL push EVT_DELETE!
    let rpath = root.join("rollback_test.txt");
    let st = Command::new("sh")
        .arg("-c")
        .arg("printf 'x' > \"$1\" && rm \"$1\"")
        .arg("sh")
        .arg(&rpath)
        .status()
        .unwrap();
    assert!(st.success());

    let mut saw_del = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Some(ev) = ctrl.recv_event(rem).await {
            if matches!(ev, ServerEvent::Delete(ref d) if d.name == "rollback_test.txt") {
                saw_del = true;
                break;
            }
        }
    }
    assert!(saw_del, "failed daemon unlink suppressed subsequent external delete!");

    // Move mvdir OUTSIDE root -> must emit EVT_DELETE and remove inotify watch so edits outside
    // root produce zero spurious events.
    let outside_dir = outer.path().join("moved_out_dir");
    let st = Command::new("mv")
        .arg(root.join("mvdir"))
        .arg(&outside_dir)
        .status()
        .unwrap();
    assert!(st.success());

    let mut saw_dir_del = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Some(ev) = ctrl.recv_event(rem).await {
            if matches!(ev, ServerEvent::Delete(ref d) if d.name == "mvdir") {
                saw_dir_del = true;
                break;
            }
        }
    }
    assert!(saw_dir_del, "expected EVT_DELETE when dir moved outside root");

    // Writing inside moved_out_dir must emit ZERO events!
    std::fs::write(outside_dir.join("outside.txt"), b"not inside root").unwrap();
    assert!(
        ctrl.recv_event(Duration::from_millis(150)).await.is_none(),
        "stale inotify watch leaked events from directory moved outside root"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn pipelined_concurrent_pread_pwrite_and_fd_cache_pressure() {
    let dir = tempfile::tempdir().unwrap();
    // Small FD cache (16) while concurrently accessing 48 files to stress eviction safety
    let srv = start_test_server(dir.path(), None, 16, WatcherMode::Off).await;

    let mut ctrl = TestClient::connect(srv.local_addr).await;
    let ack = ctrl.hello_control("").await;

    let mut data_stream = TcpStream::connect(srv.local_addr).await.unwrap();
    data_stream.set_nodelay(true).unwrap();
    Request::Hello(HelloReq {
        protocol_version: PROTOCOL_VERSION,
        channel_kind: ChannelKind::Data,
        session_id: ack.session_id,
        capabilities: capabilities::DEFAULT_CLIENT,
        auth_token: String::new(),
        target: String::new(),
    })
    .encode_frame(1, false)
    .unwrap()
    .write_async(&mut data_stream)
    .await
    .unwrap();
    let _ = WireFrame::read_async(&mut data_stream).await.unwrap();

    // Create 48 files
    let mut fids = Vec::with_capacity(48);
    for i in 0..48usize {
        let fid = match ctrl
            .rpc(Request::Create(CreateReq {
                parent_fid: ROOT_FID,
                name: format!("f_{i:03}.bin"),
                is_dir: false,
                mode: 0o644,
                truncate: true,
                exclusive: true,
            }))
            .await
            .unwrap()
        {
            Response::Create(r) => r.entry.fid,
            other => panic!("unexpected {other:?}"),
        };
        fids.push(fid);
    }

    // Pipeline 48 concurrent PWRITE frames onto a single Data stream WITHOUT waiting between writes
    let mut expected: HashMap<u64, Vec<u8>> = HashMap::new();
    for (idx, &fid) in fids.iter().enumerate() {
        let payload: Vec<u8> = (0..4096).map(|b| ((idx * 31 + b * 7) & 0xFF) as u8).collect();
        let req_id = 100 + idx as u64;
        expected.insert(req_id, payload.clone());
        Request::PWrite(PWriteReq {
            fid,
            offset: 0,
            flags: pwrite_flags::NONE,
            data: payload,
        })
        .encode_frame(req_id, false)
        .unwrap()
        .write_async(&mut data_stream)
        .await
        .unwrap();
    }

    // Collect all 48 PWRITE responses (may arrive out of order!)
    let mut got_writes = 0usize;
    while got_writes < 48 {
        let wf = WireFrame::read_async(&mut data_stream).await.unwrap();
        match DecodedFrame::decode(&wf).unwrap() {
            DecodedFrame::Response {
                result: Ok(Response::PWrite(pw)),
                ..
            } => {
                assert_eq!(pw.written, 4096);
                assert_eq!(pw.new_size, 4096);
                got_writes += 1;
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    // Pipeline 48 concurrent PREAD frames onto the same Data stream
    let mut read_expected: HashMap<u64, Vec<u8>> = HashMap::new();
    for (idx, &fid) in fids.iter().enumerate() {
        let req_id = 1000 + idx as u64;
        let orig = expected.get(&(100 + idx as u64)).unwrap().clone();
        read_expected.insert(req_id, orig);
        Request::PRead(PReadReq {
            fid,
            offset: 0,
            len: 4096,
        })
        .encode_frame(req_id, false)
        .unwrap()
        .write_async(&mut data_stream)
        .await
        .unwrap();
    }

    let mut got_reads = 0usize;
    while got_reads < 48 {
        let wf = WireFrame::read_async(&mut data_stream).await.unwrap();
        match DecodedFrame::decode(&wf).unwrap() {
            DecodedFrame::Response {
                req_id,
                result: Ok(Response::PRead(pr)),
                ..
            } => {
                let want = read_expected.remove(&req_id).expect("matching req_id");
                assert_eq!(pr.data, want);
                got_reads += 1;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(read_expected.is_empty());

    srv.shutdown().await;
}

#[tokio::test]
async fn get_meta_tree_pagination_and_get_dir_pack() {
    let dir = tempfile::tempdir().unwrap();
    let mut expected_small: HashMap<String, Vec<u8>> = HashMap::new();

    // 30 compressible 2KB text files
    for i in 0..30usize {
        let name = format!("txt_{i:02}.txt");
        let content = format!("LanFS compressible line {i:02}\n").repeat(80);
        std::fs::write(dir.path().join(&name), content.as_bytes()).unwrap();
        expected_small.insert(name, content.into_bytes());
    }
    // 15 incompressible 4KB random files
    let mut rng: u64 = 0x1234_5678_9ABC_DEF0;
    for i in 0..15usize {
        let name = format!("rnd_{i:02}.bin");
        let mut buf = vec![0u8; 4096];
        for b in &mut buf {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *b = (rng & 0xFF) as u8;
        }
        std::fs::write(dir.path().join(&name), &buf).unwrap();
        expected_small.insert(name, buf);
    }
    // 1 oversized file (> 32KB)
    std::fs::write(dir.path().join("big.dat"), vec![0xAB; 64 * 1024]).unwrap();

    let srv = start_test_server(dir.path(), None, 64, WatcherMode::Off).await;
    let mut c = TestClient::connect(srv.local_addr).await;
    c.hello_control("").await;

    // Paginated GET_META_TREE with tiny 1024-byte page size; delete an unrelated file mid-pagination
    // to verify snapshot-bound cursors keep identical snapshot_seq and never skip entries!
    std::fs::write(dir.path().join("zz_ephemeral.txt"), b"gone mid-page").unwrap();
    let mut all_entries = Vec::new();
    let mut cursor = 0u64;
    let mut pages = 0usize;
    let mut first_snap_seq = None;
    loop {
        let resp = match c
            .rpc(Request::GetMetaTree(GetMetaTreeReq {
                root_fid: ROOT_FID,
                max_depth: 0,
                cursor,
                max_bytes: 1024,
            }))
            .await
            .unwrap()
        {
            Response::GetMetaTree(r) => r,
            other => panic!("unexpected {other:?}"),
        };
        if let Some(seq) = first_snap_seq {
            assert_eq!(resp.snapshot_seq, seq, "snapshot_seq changed across pages");
        } else {
            first_snap_seq = Some(resp.snapshot_seq);
            // Delete a file from disk mid-pagination after page 1
            let _ = std::fs::remove_file(dir.path().join("zz_ephemeral.txt"));
        }
        pages += 1;
        all_entries.extend(resp.entries);
        if resp.next_cursor == 0 {
            break;
        }
        cursor = resp.next_cursor;
    }
    assert!(pages >= 3, "expected multiple pages, got {pages}");
    // Root + 30 + 15 + 1 + zz_ephemeral = 48 entries (zero skips despite concurrent delete!)
    assert_eq!(all_entries.len(), 48);

    let fid_to_name: HashMap<u64, String> = all_entries
        .iter()
        .map(|e| (e.fid, e.name.clone()))
        .collect();

    // Full GET_DIR_PACK (<= 32KB, budget 2MB)
    let pack = match c
        .rpc(Request::GetDirPack(GetDirPackReq {
            dir_fid: ROOT_FID,
            max_file_size: 32 * 1024,
            budget_bytes: 2 * 1024 * 1024,
        }))
        .await
        .unwrap()
    {
        Response::GetDirPack(r) => r,
        other => panic!("unexpected {other:?}"),
    };
    assert!(!pack.truncated);
    assert_eq!(pack.entries.len(), 45);
    for entry in &pack.entries {
        let name = fid_to_name.get(&entry.fid).expect("fid in tree");
        let want = expected_small.get(name).expect("small file");
        assert_eq!(&entry.data, want);
        assert_eq!(entry.size, want.len() as u64);
    }

    // Tight budget GET_DIR_PACK triggers truncation cleanly
    let tight = match c
        .rpc(Request::GetDirPack(GetDirPackReq {
            dir_fid: ROOT_FID,
            max_file_size: 32 * 1024,
            budget_bytes: 10 * 1024,
        }))
        .await
        .unwrap()
    {
        Response::GetDirPack(r) => r,
        other => panic!("unexpected {other:?}"),
    };
    assert!(tight.truncated);
    let total_bytes: usize = tight.entries.iter().map(|e| e.data.len()).sum();
    assert!(total_bytes <= 10 * 1024);

    srv.shutdown().await;
}

async fn run_external_watcher_scenario(mode: WatcherMode) -> ActiveWatcher {
    let dir = tempfile::tempdir().unwrap();
    let srv = start_test_server(dir.path(), None, 64, mode).await;
    let backend = srv.watcher_backend;

    let mut ctrl = TestClient::connect(srv.local_addr).await;
    ctrl.hello_control("").await;

    // Seed initial tree
    let _ = ctrl
        .rpc(Request::GetMetaTree(GetMetaTreeReq {
            root_fid: ROOT_FID,
            max_depth: 0,
            cursor: 0,
            max_bytes: 0,
        }))
        .await
        .unwrap();

    // 1. Daemon-initiated Create + PWrite must NOT echo back as external event
    let dfid = match ctrl
        .rpc(Request::Create(CreateReq {
            parent_fid: ROOT_FID,
            name: "daemon_file.txt".into(),
            is_dir: false,
            mode: 0o644,
            truncate: true,
            exclusive: true,
        }))
        .await
        .unwrap()
    {
        Response::Create(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };
    ctrl.rpc(Request::PWrite(PWriteReq {
        fid: dfid,
        offset: 0,
        flags: pwrite_flags::NONE,
        data: b"written by daemon".to_vec(),
    }))
    .await
    .unwrap();

    // Give watcher a moment to ensure zero self-echo arrives
    assert!(
        ctrl.recv_event(Duration::from_millis(120)).await.is_none(),
        "daemon write unexpectedly echoed back as external event on {backend:?}"
    );

    // 2. External process creates + writes a small file (<= 8KB -> inline payload!)
    let ext_path = dir.path().join("ext_small.txt");
    let status = Command::new("sh")
        .arg("-c")
        .arg("printf 'hello-mode-a' > \"$1\"")
        .arg("sh")
        .arg(&ext_path)
        .status()
        .expect("spawn external sh");
    assert!(status.success());

    // Wait for EVT_UPSERT with inline bytes "hello-mode-a"
    let mut saw_inline_upsert = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Some(ev) = ctrl.recv_event(rem).await {
            if let ServerEvent::Upsert(up) = ev {
                if up.entry.name == "ext_small.txt"
                    && up.inline_data.as_deref() == Some(b"hello-mode-a".as_slice())
                {
                    saw_inline_upsert = true;
                    break;
                }
            }
        }
    }
    assert!(
        saw_inline_upsert,
        "did not receive EVT_UPSERT with inline bytes for ext_small.txt on {backend:?}"
    );

    // 2b. External in-place overwrite of existing file -> EVT_UPSERT with updated inline bytes
    let status = Command::new("sh")
        .arg("-c")
        .arg("printf 'updated-mode-a-v2' > \"$1\"")
        .arg("sh")
        .arg(&ext_path)
        .status()
        .expect("spawn external overwrite");
    assert!(status.success());

    let mut saw_overwrite = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Some(ev) = ctrl.recv_event(rem).await {
            if let ServerEvent::Upsert(up) = ev {
                if up.entry.name == "ext_small.txt"
                    && up.inline_data.as_deref() == Some(b"updated-mode-a-v2".as_slice())
                {
                    saw_overwrite = true;
                    break;
                }
            }
        }
    }
    assert!(
        saw_overwrite,
        "did not receive EVT_UPSERT for in-place overwrite on {backend:?}"
    );

    // 2c. External >8KB file -> EVT_UPSERT with size == 12288 and inline_data == None
    let large_path = dir.path().join("ext_large.bin");
    let status = Command::new("sh")
        .arg("-c")
        .arg("dd if=/dev/zero of=\"$1\" bs=4096 count=3 status=none")
        .arg("sh")
        .arg(&large_path)
        .status()
        .expect("spawn dd");
    assert!(status.success());

    let mut saw_large = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Some(ev) = ctrl.recv_event(rem).await {
            if let ServerEvent::Upsert(up) = ev {
                if up.entry.name == "ext_large.bin"
                    && up.entry.size == 12288
                    && up.inline_data.is_none()
                {
                    saw_large = true;
                    break;
                }
            }
        }
    }
    assert!(
        saw_large,
        "did not receive EVT_UPSERT (inline=None) for >8KB file on {backend:?}"
    );

    // 2d. External nested mkdir -p + file creation
    let nested_file = dir.path().join("nested/sub/leaf.txt");
    let status = Command::new("sh")
        .arg("-c")
        .arg("mkdir -p \"$(dirname \"$1\")\" && printf 'deep-leaf' > \"$1\"")
        .arg("sh")
        .arg(&nested_file)
        .status()
        .expect("spawn nested mkdir+write");
    assert!(status.success());

    let mut saw_nested = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Some(ev) = ctrl.recv_event(rem).await {
            if let ServerEvent::Upsert(up) = ev {
                if up.entry.name == "leaf.txt"
                    && up.inline_data.as_deref() == Some(b"deep-leaf".as_slice())
                {
                    saw_nested = true;
                    break;
                }
            }
        }
    }
    assert!(
        saw_nested,
        "did not receive EVT_UPSERT for nested leaf.txt on {backend:?}"
    );

    // 3. External process renames ext_small.txt -> ext_renamed.txt
    let renamed_path = dir.path().join("ext_renamed.txt");
    let status = Command::new("mv")
        .arg(&ext_path)
        .arg(&renamed_path)
        .status()
        .expect("spawn mv");
    assert!(status.success());

    let mut saw_rename = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Some(ev) = ctrl.recv_event(rem).await {
            if let ServerEvent::Rename(rn) = ev {
                if rn.old_name == "ext_small.txt" && rn.new_name == "ext_renamed.txt" {
                    saw_rename = true;
                    break;
                }
            }
        }
    }
    assert!(
        saw_rename,
        "did not receive EVT_RENAME for ext_small.txt -> ext_renamed.txt on {backend:?}"
    );

    // 4. External process deletes ext_renamed.txt
    let status = Command::new("rm")
        .arg(&renamed_path)
        .status()
        .expect("spawn rm");
    assert!(status.success());

    let mut saw_delete = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Some(ev) = ctrl.recv_event(rem).await {
            if let ServerEvent::Delete(del) = ev {
                if del.name == "ext_renamed.txt" {
                    saw_delete = true;
                    break;
                }
            }
        }
    }
    assert!(
        saw_delete,
        "did not receive EVT_DELETE for ext_renamed.txt on {backend:?}"
    );

    srv.shutdown().await;
    backend
}

#[tokio::test]
async fn mode_a_watcher_inotify_end_to_end() {
    let backend = run_external_watcher_scenario(WatcherMode::Inotify).await;
    assert_eq!(backend, ActiveWatcher::Inotify);
}

#[tokio::test]
async fn mode_a_watcher_auto_end_to_end() {
    let backend = run_external_watcher_scenario(WatcherMode::Auto).await;
    let is_root = unsafe { libc::geteuid() == 0 };
    if is_root {
        assert_eq!(
            backend,
            ActiveWatcher::Fanotify,
            "expected fanotify when running with root privileges"
        );
    } else {
        assert_eq!(
            backend,
            ActiveWatcher::Inotify,
            "expected inotify fallback when running unprivileged"
        );
    }
}

#[tokio::test]
async fn sync_mode_relaxed_and_strict_group_commit() {
    // 1. Relaxed mode: WRITE_THROUGH writes to server page cache (0 fdatasync), SYNC & Flush(sync_data=true) DO sync
    let dir = tempfile::tempdir().unwrap();
    let srv =
        start_test_server_with_sync(dir.path(), None, 32, WatcherMode::Off, SyncMode::Relaxed)
            .await;
    let mut ctrl = TestClient::connect(srv.local_addr).await;
    let ack = ctrl.hello_control("").await;
    let mut data = TestClient::connect(srv.local_addr).await;
    data.hello_data(ack.session_id, "").await;

    let fid = match ctrl
        .rpc(Request::Create(CreateReq {
            parent_fid: ROOT_FID,
            name: "sync_test.bin".into(),
            is_dir: false,
            mode: 0o644,
            truncate: true,
            exclusive: true,
        }))
        .await
        .unwrap()
    {
        Response::Create(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };

    // WRITE_THROUGH in Relaxed mode -> 0 sync_rounds, immediately visible on disk/page cache
    data.rpc(Request::PWrite(PWriteReq {
        fid,
        offset: 0,
        flags: pwrite_flags::WRITE_THROUGH,
        data: vec![0xAA; 4096],
    }))
    .await
    .unwrap();
    let snap = srv.state.registry.get(fid).unwrap();
    assert_eq!(snap.sync_coord.sync_rounds(), 0);
    assert_eq!(
        std::fs::read(dir.path().join("sync_test.bin")).unwrap(),
        vec![0xAA; 4096]
    );

    // Explicit SYNC flag -> triggers fdatasync
    data.rpc(Request::PWrite(PWriteReq {
        fid,
        offset: 4096,
        flags: pwrite_flags::SYNC,
        data: vec![0xBB; 4096],
    }))
    .await
    .unwrap();
    assert_eq!(snap.sync_coord.sync_rounds(), 1);

    // Explicit Flush(sync_data=true) -> triggers fdatasync
    data.rpc(Request::Flush(FlushReq {
        fid,
        sync_data: true,
    }))
    .await
    .unwrap();
    assert_eq!(snap.sync_coord.sync_rounds(), 2);

    // QD=1 inline PRead on Data channel returns exact bytes
    match data
        .rpc(Request::PRead(PReadReq {
            fid,
            offset: 4096,
            len: 4096,
        }))
        .await
        .unwrap()
    {
        Response::PRead(pr) => assert_eq!(pr.data, vec![0xBB; 4096]),
        other => panic!("unexpected {other:?}"),
    }
    srv.shutdown().await;

    // 2. Strict mode: WRITE_THROUGH triggers group-committed fdatasync
    let dir2 = tempfile::tempdir().unwrap();
    let srv2 =
        start_test_server_with_sync(dir2.path(), None, 32, WatcherMode::Off, SyncMode::Strict)
            .await;
    let mut c2 = TestClient::connect(srv2.local_addr).await;
    let ack2 = c2.hello_control("").await;
    let fid2 = match c2
        .rpc(Request::Create(CreateReq {
            parent_fid: ROOT_FID,
            name: "strict.bin".into(),
            is_dir: false,
            mode: 0o644,
            truncate: true,
            exclusive: true,
        }))
        .await
        .unwrap()
    {
        Response::Create(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };

    let mut d2 = TcpStream::connect(srv2.local_addr).await.unwrap();
    d2.set_nodelay(true).unwrap();
    Request::Hello(HelloReq {
        protocol_version: PROTOCOL_VERSION,
        channel_kind: ChannelKind::Data,
        session_id: ack2.session_id,
        capabilities: capabilities::DEFAULT_CLIENT,
        auth_token: String::new(),
        target: String::new(),
    })
    .encode_frame(1, false)
    .unwrap()
    .write_async(&mut d2)
    .await
    .unwrap();
    let _ = WireFrame::read_async(&mut d2).await.unwrap();

    // Pipeline 16 concurrent WRITE_THROUGH writes on the same inode
    for i in 0..16u64 {
        Request::PWrite(PWriteReq {
            fid: fid2,
            offset: i * 4096,
            flags: pwrite_flags::WRITE_THROUGH,
            data: vec![(i as u8) + 1; 4096],
        })
        .encode_frame(100 + i, false)
        .unwrap()
        .write_async(&mut d2)
        .await
        .unwrap();
    }
    for _ in 0..16 {
        let wf = WireFrame::read_async(&mut d2).await.unwrap();
        match DecodedFrame::decode(&wf).unwrap() {
            DecodedFrame::Response {
                result: Ok(Response::PWrite(pw)),
                ..
            } => assert_eq!(pw.written, 4096),
            other => panic!("unexpected {other:?}"),
        }
    }
    let snap2 = srv2.state.registry.get(fid2).unwrap();
    assert!(
        snap2.sync_coord.sync_rounds() >= 1,
        "strict mode must invoke fdatasync on WRITE_THROUGH"
    );
    srv2.shutdown().await;
}

#[tokio::test]
async fn multi_target_json_config_list_targets_read_only_and_fchown() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let base = tempfile::tempdir().unwrap();
    let dir_alpha = base.path().join("alpha");
    let dir_beta = base.path().join("beta");
    std::fs::create_dir(&dir_alpha).unwrap();
    std::fs::create_dir(&dir_beta).unwrap();
    std::fs::write(dir_alpha.join("a_only.txt"), b"alpha-data").unwrap();
    std::fs::write(dir_beta.join("b_only.txt"), b"beta-ro-data").unwrap();

    let is_root = unsafe { libc::geteuid() == 0 };
    let (cfg_uid, cfg_gid) = if is_root {
        // Make base traversable and alpha owned by 1000:1000 so FsCredGuard(fsuid=1000) can
        // operate on alpha normally while being blocked from reading 0600 root:root files (M1)!
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&dir_alpha, std::fs::Permissions::from_mode(0o755)).unwrap();
        for p in [&dir_alpha, &dir_alpha.join("a_only.txt")] {
            let c = CString::new(p.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::chown(c.as_ptr(), 1000, 1000) }, 0);
        }
        // Place a 0600 root:root secret file inside alpha -> MUST be rejected under fsuid=1000!
        let root_secret = dir_alpha.join("root_secret.txt");
        std::fs::write(&root_secret, b"root-only-secret").unwrap();
        std::fs::set_permissions(&root_secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        (1000u32, 1000u32)
    } else {
        (unsafe { libc::geteuid() }, unsafe { libc::getegid() })
    };

    let cfg_path = base.path().join("config.json");
    let cfg_json = format!(
        r#"{{
  "_comment": "Multi-target integration test config",
  "bind": "127.0.0.1:0",
  "token": "multi-tok",
  "io_threads": 8,
  "fd_cache": 128,
  "watcher": "off",
  "sync_mode": "relaxed",
  "default_target": "alpha",
  "targets": {{
    "alpha": {{
      "path": "{}",
      "description": "Primary RW target",
      "read_only": false,
      "uid": {},
      "gid": {}
    }},
    "beta": {{
      "path": "{}",
      "description": "Secondary RO target",
      "read_only": true
    }}
  }}
}}"#,
        dir_alpha.display(),
        cfg_uid,
        cfg_gid,
        dir_beta.display()
    );
    std::fs::write(&cfg_path, cfg_json).unwrap();

    let parsed = JsonServerConfig::load_file(&cfg_path).unwrap();
    let srv_cfg = ServerConfig::from_json(parsed).unwrap();
    let srv = LanFsServer::start(srv_cfg).await.unwrap();

    // 1. Standalone LIST_TARGETS probe: bad token rejected
    let mut bad_probe = TestClient::connect(srv.local_addr).await;
    let err = bad_probe
        .rpc(Request::ListTargets(ListTargetsReq {
            auth_token: "wrong".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code, LanError::PermissionDenied);

    // 2. Standalone LIST_TARGETS probe: valid token returns sorted targets without mounting
    let mut probe = TestClient::connect(srv.local_addr).await;
    match probe
        .rpc(Request::ListTargets(ListTargetsReq {
            auth_token: "multi-tok".into(),
        }))
        .await
        .unwrap()
    {
        Response::ListTargets(lt) => {
            assert_eq!(lt.default_target, "alpha");
            assert_eq!(lt.targets.len(), 2);
            assert_eq!(lt.targets[0].name, "alpha");
            assert_eq!(lt.targets[0].description, "Primary RW target");
            assert!(!lt.targets[0].read_only);
            assert_eq!(lt.targets[1].name, "beta");
            assert_eq!(lt.targets[1].description, "Secondary RO target");
            assert!(lt.targets[1].read_only);
        }
        other => panic!("expected ListTargetsResp, got {other:?}"),
    }

    // 3. Unknown target rejected with NotFound
    let mut bad_tgt = TestClient::connect(srv.local_addr).await;
    let err = bad_tgt
        .rpc(Request::Hello(HelloReq {
            protocol_version: PROTOCOL_VERSION,
            channel_kind: ChannelKind::Control,
            session_id: 0,
            capabilities: capabilities::DEFAULT_CLIENT,
            auth_token: "multi-tok".into(),
            target: "no_such_target".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code, LanError::NotFound);

    // 4. Empty target routes to default_target ("alpha") & isolates from "beta"
    let mut c_alpha = TestClient::connect(srv.local_addr).await;
    let ack_a = c_alpha.hello_control_target("multi-tok", "").await;
    assert_eq!(ack_a.target_name, "alpha");
    assert!(!ack_a.is_read_only());
    assert_eq!(ack_a.capabilities & CAP_READ_ONLY, 0);

    assert!(c_alpha
        .rpc(Request::Lookup(LookupReq {
            parent_fid: ROOT_FID,
            name: "a_only.txt".into(),
        }))
        .await
        .is_ok());
    assert_eq!(
        c_alpha
            .rpc(Request::Lookup(LookupReq {
                parent_fid: ROOT_FID,
                name: "b_only.txt".into(),
            }))
            .await
            .unwrap_err()
            .code,
        LanError::NotFound
    );

    // Cross-target Data channel hijack rejected
    let mut bad_cross = TestClient::connect(srv.local_addr).await;
    let err = bad_cross
        .rpc(Request::Hello(HelloReq {
            protocol_version: PROTOCOL_VERSION,
            channel_kind: ChannelKind::Data,
            session_id: ack_a.session_id,
            capabilities: capabilities::DEFAULT_CLIENT,
            auth_token: "multi-tok".into(),
            target: "beta".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(err.code, LanError::InvalidArg);

    // Create file & dir in alpha with SUID/SGID bits requested -> verify B1 strips SUID/SGID,
    // and when running as root verify M1 blocks 0600 root:root reads + fsuid/fchown gives 1000:1000!
    c_alpha
        .rpc(Request::Create(CreateReq {
            parent_fid: ROOT_FID,
            name: "created_file.txt".into(),
            is_dir: false,
            mode: 0o6755,
            truncate: true,
            exclusive: false,
        }))
        .await
        .unwrap();
    c_alpha
        .rpc(Request::Create(CreateReq {
            parent_fid: ROOT_FID,
            name: "created_dir".into(),
            is_dir: true,
            mode: 0o6755,
            truncate: false,
            exclusive: true,
        }))
        .await
        .unwrap();
    let fm = std::fs::metadata(dir_alpha.join("created_file.txt")).unwrap();
    assert_eq!(fm.mode() & 0o6000, 0, "SUID/SGID bits must be stripped on file create (B1)");
    let dm = std::fs::metadata(dir_alpha.join("created_dir")).unwrap();
    assert_eq!(dm.mode() & 0o6000, 0, "SUID/SGID bits must be stripped on dir create (B1)");
    if is_root {
        assert_eq!((fm.uid(), fm.gid()), (1000, 1000));
        assert_eq!((dm.uid(), dm.gid()), (1000, 1000));

        // M1: fsuid=1000 must NOT be able to read 0600 root:root file inside alpha!
        let secret_fid = match c_alpha
            .rpc(Request::Lookup(LookupReq {
                parent_fid: ROOT_FID,
                name: "root_secret.txt".into(),
            }))
            .await
            .unwrap()
        {
            Response::Lookup(r) => r.entry.fid,
            other => panic!("unexpected {other:?}"),
        };
        let err = c_alpha
            .rpc(Request::PRead(PReadReq {
                fid: secret_fid,
                offset: 0,
                len: 64,
            }))
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            LanError::PermissionDenied,
            "fsuid=1000 must be denied reading 0600 root:root file (M1)"
        );
    }

    // 5. Connect to read-only target "beta" -> CAP_READ_ONLY advertised, reads work, writes rejected
    let mut c_beta = TestClient::connect(srv.local_addr).await;
    let ack_b = c_beta.hello_control_target("multi-tok", "beta").await;
    assert_eq!(ack_b.target_name, "beta");
    assert!(ack_b.read_only);
    assert!(ack_b.is_read_only());
    assert_ne!(ack_b.capabilities & CAP_READ_ONLY, 0);

    let b_fid = match c_beta
        .rpc(Request::Lookup(LookupReq {
            parent_fid: ROOT_FID,
            name: "b_only.txt".into(),
        }))
        .await
        .unwrap()
    {
        Response::Lookup(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };
    match c_beta
        .rpc(Request::PRead(PReadReq {
            fid: b_fid,
            offset: 0,
            len: 64,
        }))
        .await
        .unwrap()
    {
        Response::PRead(r) => assert_eq!(r.data, b"beta-ro-data"),
        other => panic!("unexpected {other:?}"),
    }
    // Flush on RO target succeeds as safe no-op
    assert!(c_beta
        .rpc(Request::Flush(FlushReq {
            fid: b_fid,
            sync_data: true,
        }))
        .await
        .is_ok());

    // All mutating RPCs rejected with PermissionDenied
    assert_eq!(
        c_beta
            .rpc(Request::PWrite(PWriteReq {
                fid: b_fid,
                offset: 0,
                flags: 0,
                data: b"nope".to_vec(),
            }))
            .await
            .unwrap_err()
            .code,
        LanError::PermissionDenied
    );
    assert_eq!(
        c_beta
            .rpc(Request::Create(CreateReq {
                parent_fid: ROOT_FID,
                name: "x.txt".into(),
                is_dir: false,
                mode: 0o644,
                truncate: true,
                exclusive: true,
            }))
            .await
            .unwrap_err()
            .code,
        LanError::PermissionDenied
    );
    assert_eq!(
        c_beta
            .rpc(Request::SetSize(SetSizeReq {
                fid: b_fid,
                new_size: 0,
            }))
            .await
            .unwrap_err()
            .code,
        LanError::PermissionDenied
    );
    assert_eq!(
        c_beta
            .rpc(Request::SetTimes(SetTimesReq {
                fid: b_fid,
                atime_ns: None,
                mtime_ns: Some(1_700_000_000_000_000_000),
                ctime_ns: None,
            }))
            .await
            .unwrap_err()
            .code,
        LanError::PermissionDenied
    );
    assert_eq!(
        c_beta
            .rpc(Request::Unlink(UnlinkReq {
                parent_fid: ROOT_FID,
                name: "b_only.txt".into(),
            }))
            .await
            .unwrap_err()
            .code,
        LanError::PermissionDenied
    );
    assert_eq!(
        c_beta
            .rpc(Request::Rename(RenameReq {
                old_parent_fid: ROOT_FID,
                old_name: "b_only.txt".into(),
                new_parent_fid: ROOT_FID,
                new_name: "moved.txt".into(),
                replace_if_exists: true,
            }))
            .await
            .unwrap_err()
            .code,
        LanError::PermissionDenied
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn security_audit_m2_m3_m5_m7_and_wire_compressibility() {
    use std::io::Write;
    use tokio::io::AsyncWriteExt;

    let base = tempfile::tempdir().unwrap();
    let dir_a = base.path().join("a");
    let dir_nested = dir_a.join("child");
    std::fs::create_dir_all(&dir_nested).unwrap();

    // --- M2: Refuse non-loopback bind without token unless allow_unauthenticated == true ---
    let m2_err = LanFsServer::start(ServerConfig {
        root: dir_a.clone(),
        bind: "0.0.0.0:0".into(),
        token: None,
        allow_unauthenticated: false,
        watcher: WatcherMode::Off,
        ..ServerConfig::default()
    })
    .await
    .err()
    .expect("0.0.0.0 bind without token must fail when allow_unauthenticated is false");
    assert!(
        m2_err.to_string().contains("allow_unauthenticated"),
        "unexpected M2 error message: {m2_err}"
    );

    // M2: Placeholder token must always be rejected (even on loopback)
    let placeholder_err = LanFsServer::start(ServerConfig {
        root: dir_a.clone(),
        bind: "127.0.0.1:0".into(),
        token: Some("REPLACE_WITH_STRONG_RANDOM_TOKEN".into()),
        allow_unauthenticated: false,
        watcher: WatcherMode::Off,
        ..ServerConfig::default()
    })
    .await
    .err()
    .expect("placeholder token must be refused");
    assert!(
        placeholder_err.to_string().contains("placeholder"),
        "unexpected placeholder error: {placeholder_err}"
    );

    // --- M5: Overlapping / nested target roots must be rejected ---
    let mut overlap_targets = std::collections::BTreeMap::new();
    overlap_targets.insert(
        "parent".into(),
        TargetConfig {
            path: dir_a.clone(),
            description: String::new(),
            read_only: false,
            uid: None,
            gid: None,
        },
    );
    overlap_targets.insert(
        "child".into(),
        TargetConfig {
            path: dir_nested.clone(),
            description: String::new(),
            read_only: true,
            uid: None,
            gid: None,
        },
    );
    let m5_err = LanFsServer::start(ServerConfig {
        root: dir_a.clone(),
        bind: "127.0.0.1:0".into(),
        token: None,
        watcher: WatcherMode::Off,
        targets: overlap_targets,
        default_target: "parent".into(),
        ..ServerConfig::default()
    })
    .await
    .err()
    .expect("overlapping target paths must be rejected (M5)");
    assert!(
        m5_err.to_string().contains("overlap"),
        "unexpected M5 error: {m5_err}"
    );

    // Start valid server on dir_a for M3, M7, and compressibility wire tests
    let srv = start_test_server(&dir_a, Some("tok123"), 64, WatcherMode::Off).await;

    // --- M3: Pre-auth oversized frame (> 16 KiB) rejected before allocation ---
    {
        let mut s = TcpStream::connect(srv.local_addr).await.unwrap();
        let big_hdr = FrameHeader::new(OpCode::Hello, frame_flags::NONE, 1, 32 * 1024).unwrap();
        s.write_all(&big_hdr.encode()).await.unwrap();
        s.flush().await.unwrap();
        let res = tokio::time::timeout(Duration::from_secs(2), WireFrame::read_async_opt(&mut s))
            .await
            .expect("server must promptly drop oversized pre-auth connection");
        assert!(
            matches!(res, Ok(None) | Err(_)),
            "expected EOF/drop on oversized pre-auth frame, got {res:?}"
        );
    }

    // --- M3: Pre-auth COMPRESSED_LZ4 frame rejected before decompression ---
    {
        let mut s = TcpStream::connect(srv.local_addr).await.unwrap();
        let comp_hdr =
            FrameHeader::new(OpCode::Hello, frame_flags::COMPRESSED_LZ4, 1, 64).unwrap();
        s.write_all(&comp_hdr.encode()).await.unwrap();
        s.write_all(&[0u8; 64]).await.unwrap();
        s.flush().await.unwrap();
        let res = tokio::time::timeout(Duration::from_secs(2), WireFrame::read_async_opt(&mut s))
            .await
            .expect("server must promptly drop compressed pre-auth connection");
        assert!(
            matches!(res, Ok(None) | Err(_)),
            "expected EOF/drop on compressed pre-auth frame, got {res:?}"
        );
    }

    // --- M7: External open-file write WITHOUT close advances change_seq on PRead ---
    let mut c = TestClient::connect(srv.local_addr).await;
    let ack = c.hello_control("tok123").await;
    let mut data_c = TestClient::connect(srv.local_addr).await;
    data_c.hello_data(ack.session_id, "tok123").await;

    let live_path = dir_a.join("live_open.log");
    let mut ext_writer = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&live_path)
        .unwrap();
    ext_writer.write_all(b"line-one\n").unwrap();
    ext_writer.flush().unwrap();

    let live_fid = match c
        .rpc(Request::Lookup(LookupReq {
            parent_fid: ROOT_FID,
            name: "live_open.log".into(),
        }))
        .await
        .unwrap()
    {
        Response::Lookup(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };

    // First PRead warms fd_cache
    let pr1 = match data_c
        .rpc(Request::PRead(PReadReq {
            fid: live_fid,
            offset: 0,
            len: 64,
        }))
        .await
        .unwrap()
    {
        Response::PRead(r) => r,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(pr1.data, b"line-one\n");

    // External process appends while KEEPING its FD open (no close -> no FAN_CLOSE_WRITE!)
    ext_writer.write_all(b"line-two-live!\n").unwrap();
    ext_writer.flush().unwrap();

    // Second PRead hits cached FD on inline fast path -> fstat detects change & bumps change_seq!
    let pr2 = match data_c
        .rpc(Request::PRead(PReadReq {
            fid: live_fid,
            offset: 0,
            len: 64,
        }))
        .await
        .unwrap()
    {
        Response::PRead(r) => r,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(pr2.data, b"line-one\nline-two-live!\n");
    assert!(
        pr2.change_seq > pr1.change_seq,
        "M7 failed: expected change_seq {} > {} after external open-file write",
        pr2.change_seq,
        pr1.change_seq
    );
    drop(ext_writer);

    // --- Codex Perf #2: Wire-level LZ4 skip on 64KiB random PRead & pure-random GetDirPack ---
    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let mut rnd64k = vec![0u8; 64 * 1024];
    for b in &mut rnd64k {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        *b = (rng & 0xFF) as u8;
    }
    let txt64k = b"LanFS wire compression test line\n".repeat(2048);
    std::fs::write(dir_a.join("rnd64k.bin"), &rnd64k).unwrap();
    std::fs::write(dir_a.join("txt64k.txt"), &txt64k).unwrap();

    let rnd_fid = match c
        .rpc(Request::Lookup(LookupReq {
            parent_fid: ROOT_FID,
            name: "rnd64k.bin".into(),
        }))
        .await
        .unwrap()
    {
        Response::Lookup(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };
    let txt_fid = match c
        .rpc(Request::Lookup(LookupReq {
            parent_fid: ROOT_FID,
            name: "txt64k.txt".into(),
        }))
        .await
        .unwrap()
    {
        Response::Lookup(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };

    // Inspect raw WireFrame flags for random vs text 64KiB PRead
    Request::PRead(PReadReq {
        fid: rnd_fid,
        offset: 0,
        len: 64 * 1024,
    })
    .encode_frame(5001, false)
    .unwrap()
    .write_async(&mut data_c.stream)
    .await
    .unwrap();
    let wf_rnd = WireFrame::read_async(&mut data_c.stream).await.unwrap();
    assert_eq!(
        wf_rnd.header.flags & frame_flags::COMPRESSED_LZ4,
        0,
        "64KiB random PRead must skip LZ4 compression"
    );

    Request::PRead(PReadReq {
        fid: txt_fid,
        offset: 0,
        len: 64 * 1024,
    })
    .encode_frame(5002, false)
    .unwrap()
    .write_async(&mut data_c.stream)
    .await
    .unwrap();
    let wf_txt = WireFrame::read_async(&mut data_c.stream).await.unwrap();
    assert_ne!(
        wf_txt.header.flags & frame_flags::COMPRESSED_LZ4,
        0,
        "64KiB text PRead must use LZ4 compression"
    );

    // Pure-random directory GetDirPack must skip LZ4 on wire
    let rnd_dir = dir_a.join("pure_rnd");
    std::fs::create_dir(&rnd_dir).unwrap();
    for i in 0..8usize {
        std::fs::write(rnd_dir.join(format!("r_{i}.bin")), &rnd64k[i * 4096..(i + 1) * 4096])
            .unwrap();
    }
    let rnd_dir_fid = match c
        .rpc(Request::Lookup(LookupReq {
            parent_fid: ROOT_FID,
            name: "pure_rnd".into(),
        }))
        .await
        .unwrap()
    {
        Response::Lookup(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };
    Request::GetDirPack(GetDirPackReq {
        dir_fid: rnd_dir_fid,
        max_file_size: 8192,
        budget_bytes: 256 * 1024,
    })
    .encode_frame(5003, false)
    .unwrap()
    .write_async(&mut data_c.stream)
    .await
    .unwrap();
    let wf_pack = WireFrame::read_async(&mut data_c.stream).await.unwrap();
    assert_eq!(
        wf_pack.header.flags & frame_flags::COMPRESSED_LZ4,
        0,
        "pure-random GetDirPack must skip LZ4 compression"
    );

    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_status_socket_reports_mounts_client_ips_bandwidth_iops_and_cli_binary() {
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream as StdUnixStream;

    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let dir_desktop = tmp.path().join("desktop");
    let dir_hdd = tmp.path().join("hdd");
    let sock_dir = tmp.path().join("run");
    std::fs::create_dir_all(&dir_desktop).unwrap();
    std::fs::create_dir_all(&dir_hdd).unwrap();
    std::fs::create_dir_all(&sock_dir).unwrap();
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(dir_hdd.join("movie.bin"), vec![0x42u8; 64 * 1024]).unwrap();

    let sock_path = sock_dir.join("admin.sock");
    let mut targets = BTreeMap::new();
    targets.insert(
        "desktop".to_string(),
        TargetConfig {
            path: dir_desktop.clone(),
            description: "Ubuntu Desktop".to_string(),
            read_only: false,
            uid: None,
            gid: None,
        },
    );
    targets.insert(
        "hdd".to_string(),
        TargetConfig {
            path: dir_hdd.clone(),
            description: "Secondary HDD".to_string(),
            read_only: true,
            uid: None,
            gid: None,
        },
    );

    let srv = LanFsServer::start(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        quic_enabled: true,
        quic_bind: Some("127.0.0.1:0".to_string()),
        admin_socket: Some(sock_path.clone()),
        admin_socket_mode: 0o600,
        token: Some("top-secret-token".to_string()),
        io_threads: 4,
        fd_cache_capacity: 64,
        watcher: WatcherMode::Off,
        sync_mode: SyncMode::Relaxed,
        targets: targets.clone(),
        default_target: "desktop".to_string(),
        ..ServerConfig::default()
    })
    .await
    .expect("start server with admin socket");

    assert_eq!(srv.admin_socket_path.as_deref(), Some(sock_path.as_path()));

    // Refuses to clobber a live daemon's admin socket (AddrInUse)
    let dup_err = LanFsServer::start(ServerConfig {
        bind: "127.0.0.1:0".to_string(),
        admin_socket: Some(sock_path.clone()),
        admin_socket_mode: 0o600,
        watcher: WatcherMode::Off,
        targets: targets.clone(),
        default_target: "desktop".to_string(),
        ..ServerConfig::default()
    })
    .await
    .err()
    .expect("live admin socket must reject second server");
    assert_eq!(dup_err.kind(), std::io::ErrorKind::AddrInUse);

    // Connect client 1 to `desktop` (Control + 2 Data lanes) and perform real Write + Read + Stat
    let mut c1_ctrl = TestClient::connect(srv.local_addr).await;
    let ack1 = c1_ctrl.hello_control_target("top-secret-token", "desktop").await;
    let mut c1_d1 = TestClient::connect(srv.local_addr).await;
    c1_d1.hello_data(ack1.session_id, "top-secret-token").await;
    let mut c1_d2 = TestClient::connect(srv.local_addr).await;
    c1_d2.hello_data(ack1.session_id, "top-secret-token").await;

    let created_fid = match c1_ctrl
        .rpc(Request::Create(CreateReq {
            parent_fid: ROOT_FID,
            name: "payload.bin".into(),
            is_dir: false,
            mode: 0o644,
            truncate: true,
            exclusive: false,
        }))
        .await
        .unwrap()
    {
        Response::Create(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };
    let mut rng = 0xD1B5_4A32_D192_ED03u64;
    let mut blob = vec![0u8; 128 * 1024];
    for b in &mut blob {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        *b = (rng & 0xFF) as u8;
    }
    c1_d1
        .rpc(Request::PWrite(PWriteReq {
            fid: created_fid,
            offset: 0,
            flags: pwrite_flags::NONE,
            data: blob.clone(),
        }))
        .await
        .unwrap();
    c1_d2
        .rpc(Request::PRead(PReadReq {
            fid: created_fid,
            offset: 0,
            len: blob.len() as u32,
        }))
        .await
        .unwrap();
    c1_ctrl
        .rpc(Request::Stat(StatReq { fid: created_fid }))
        .await
        .unwrap();

    // Connect client 2 to read-only `hdd` (Control + 1 Data lane) and read movie.bin
    let mut c2_ctrl = TestClient::connect(srv.local_addr).await;
    let ack2 = c2_ctrl.hello_control_target("top-secret-token", "hdd").await;
    let mut c2_d1 = TestClient::connect(srv.local_addr).await;
    c2_d1.hello_data(ack2.session_id, "top-secret-token").await;
    let hdd_fid = match c2_ctrl
        .rpc(Request::Lookup(LookupReq {
            parent_fid: ROOT_FID,
            name: "movie.bin".into(),
        }))
        .await
        .unwrap()
    {
        Response::Lookup(r) => r.entry.fid,
        other => panic!("unexpected {other:?}"),
    };
    c2_d1
        .rpc(Request::PRead(PReadReq {
            fid: hdd_fid,
            offset: 0,
            len: 64 * 1024,
        }))
        .await
        .unwrap();

    // Force a metrics tick so rolling 1-second bandwidth & IOPS rates are populated deterministically
    tokio::time::sleep(Duration::from_millis(120)).await;
    srv.hub.tick_metrics();

    // 1. Unknown/mutating command must be rejected on read-only admin socket
    {
        let mut s = StdUnixStream::connect(&sock_path).unwrap();
        s.write_all(b"SHUTDOWN\n").unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("unsupported command"), "got: {resp}");
    }

    // 2. Raw STATUS JSON never leaks auth token and reports exact mounts, IPs, BW, IOPS, lanes
    let raw_json = {
        let mut s = StdUnixStream::connect(&sock_path).unwrap();
        s.write_all(b"STATUS\n").unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp
    };
    assert!(
        !raw_json.contains("top-secret-token"),
        "admin status must never leak auth token"
    );
    let snap: lanfs_server::ServerStatusSnapshot = serde_json::from_str(raw_json.trim()).unwrap();
    assert_eq!(snap.total_sessions, 2);
    assert_eq!(snap.unique_client_ips, 1);
    assert!(snap.auth_enabled);
    assert!(snap.quic_bind.is_some());
    assert!(snap.quic_cert_sha256.is_some());
    assert!(snap.total_tx_bps > 0 && snap.total_rx_bps > 0);
    assert!(snap.total_read_iops > 0 && snap.total_write_iops > 0);

    let t_desktop = snap.targets.iter().find(|t| t.name == "desktop").unwrap();
    assert!(t_desktop.is_default);
    assert_eq!(t_desktop.active_sessions, 1);
    assert_eq!(t_desktop.client_ips, vec!["127.0.0.1".to_string()]);
    assert!(t_desktop.total_tx_bytes >= 128 * 1024);
    assert!(t_desktop.total_rx_bytes >= 128 * 1024);
    assert!(t_desktop.total_read_ops >= 1);
    assert!(t_desktop.total_write_ops >= 2);
    assert!(t_desktop.total_meta_ops >= 1);

    let s_desktop = snap
        .sessions
        .iter()
        .find(|s| s.session_id == ack1.session_id)
        .unwrap();
    assert_eq!(s_desktop.client_ip, "127.0.0.1");
    assert_eq!(s_desktop.data_streams, 2);
    assert_eq!(s_desktop.transport, lanfs_server::ClientTransport::Tcp);

    let s_hdd = snap
        .sessions
        .iter()
        .find(|s| s.session_id == ack2.session_id)
        .unwrap();
    assert_eq!(s_hdd.target, "hdd");
    assert_eq!(s_hdd.data_streams, 1);

    // 2b. Verify A9/A12 server-side STATUS <offset> <limit> pagination and strict first-'\n' framing
    {
        let mut s = StdUnixStream::connect(&sock_path).unwrap();
        // Send trailing bytes after first '\n' in the same write -> server frames strictly at first '\n'
        s.write_all(b"STATUS 0 1\nIGNORED_SECOND_LINE\n").unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        let page1: lanfs_server::ServerStatusSnapshot = serde_json::from_str(resp.trim()).unwrap();
        assert_eq!(page1.total_sessions, 2);
        assert_eq!(page1.sessions_offset, 0);
        assert_eq!(page1.sessions.len(), 1);
        assert_eq!(page1.next_session_offset, Some(1));

        let mut s2 = StdUnixStream::connect(&sock_path).unwrap();
        s2.write_all(b"STATUS 1 1\n").unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).unwrap();
        let page2: lanfs_server::ServerStatusSnapshot = serde_json::from_str(resp2.trim()).unwrap();
        assert_eq!(page2.total_sessions, 2);
        assert_eq!(page2.sessions_offset, 1);
        assert_eq!(page2.sessions.len(), 1);
        assert_eq!(page2.next_session_offset, None);
        assert_ne!(page1.sessions[0].session_id, page2.sessions[0].session_id);
    }

    // 3. Execute actual `lanfs -status` CLI binary (human table + JSON modes)
    let lanfs_bin = env!("CARGO_BIN_EXE_lanfs");
    let out_human = Command::new(lanfs_bin)
        .args(["-status", "--socket", sock_path.to_str().unwrap(), "--no-color"])
        .output()
        .expect("run lanfs -status");
    assert!(
        out_human.status.success(),
        "lanfs -status failed: {}",
        String::from_utf8_lossy(&out_human.stderr)
    );
    let stdout_human = String::from_utf8(out_human.stdout).unwrap();
    assert!(stdout_human.contains("desktop*"), "missing desktop*: {stdout_human}");
    assert!(stdout_human.contains("hdd"), "missing hdd: {stdout_human}");
    assert!(stdout_human.contains("127.0.0.1"), "missing client IP: {stdout_human}");
    assert!(stdout_human.contains("1+2"), "missing desktop 1+2 lanes: {stdout_human}");

    let out_json = Command::new(lanfs_bin)
        .args(["-status", "--socket", sock_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run lanfs -status --json");
    assert!(out_json.status.success());
    let parsed_cli: lanfs_server::ServerStatusSnapshot =
        serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(parsed_cli.total_sessions, 2);

    // 4. Drop client 2 -> active session count drops cleanly to 1
    drop(c2_d1);
    drop(c2_ctrl);
    let mut dropped = false;
    for _ in 0..40 {
        if srv.hub.status_snapshot().total_sessions == 1 {
            dropped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(dropped, "disconnected session should be removed promptly");

    drop(c1_d1);
    drop(c1_d2);
    drop(c1_ctrl);
    srv.shutdown().await;
    assert!(
        !sock_path.exists(),
        "admin socket file must be cleanly unlinked on server shutdown"
    );
}
