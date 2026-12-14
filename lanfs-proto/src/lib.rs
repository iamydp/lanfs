//! `lanfs-proto`: Shared binary wire protocol for LanFS (`lanfs-server` <-> `lanfs-win`).
//!
//! # Framing & Pipelining
//! Every message on both Control and Data TCP streams is framed with a fixed 24-byte
//! little-endian [`FrameHeader`]:
//! - `magic: u32` (`FRAME_MAGIC = 0x464E_414C`, ASCII `"LANF"`)
//! - `op: u16` ([`OpCode`])
//! - `flags: u16` ([`frame_flags`]: `RESPONSE`, `ERROR`, `EVENT`, `COMPRESSED_LZ4`)
//! - `req_id: u64` (non-zero monotonic ID for pipelined RPCs; `0` reserved for `EVT_*` push events)
//! - `payload_len: u32` (strictly capped at [`MAX_FRAME_PAYLOAD`])
//! - `reserved: u32` (`0`)
//!
//! Multiple RPC requests may be pipelined concurrently on any Control or Data stream and
//! completed out of order by matching `req_id`.
//!
//! # Dual-Channel Session & ABA Safety
//! 1. Client opens a `ChannelKind::Control` TCP stream with `HelloReq { session_id: 0, .. }`.
//! 2. Server responds with `HelloAck { session_id, server_epoch, root_fid: ROOT_FID, .. }`.
//! 3. Client opens N `ChannelKind::Data` TCP streams carrying the same `session_id`.
//! 4. Server assigns never-reused monotonic `fid`s within a `server_epoch` and a server-wide
//!    strictly monotonic `change_seq` / `event_seq` clock. If `server_epoch` changes across
//!    reconnect, clients purge all cached FIDs/data and re-fetch `GET_META_TREE`.

pub mod codec;
pub mod error;
pub mod frame;
pub mod types;

/// ALPN protocol identifier used by LanFS QUIC (TLS 1.3) transport.
pub const LANFS_QUIC_ALPN: &[u8] = b"lanfs/1";

/// Parses a SHA-256 certificate fingerprint string (64 hex chars, optional `sha256:` prefix and
/// optional `:`, `-`, or ASCII whitespace separators) into its 32-byte digest.
pub fn parse_sha256_fingerprint(raw: &str) -> Result<[u8; 32], &'static str> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .or_else(|| trimmed.strip_prefix("sha-256:"))
        .or_else(|| trimmed.strip_prefix("SHA-256:"))
        .unwrap_or(trimmed);

    let mut hex_digits = [0u8; 64];
    let mut n = 0usize;
    for b in body.bytes() {
        if matches!(b, b':' | b'-') || b.is_ascii_whitespace() {
            continue;
        }
        let val = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err("证书指纹包含非十六进制字符"),
        };
        if n >= 64 {
            return Err("证书指纹长度超过 64 位十六进制 (SHA-256)");
        }
        hex_digits[n] = val;
        n += 1;
    }
    if n != 64 {
        return Err("证书指纹必须为完整的 64 位十六进制 SHA-256 摘要");
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (hex_digits[i * 2] << 4) | hex_digits[i * 2 + 1];
    }
    Ok(out)
}

/// Formats a 32-byte SHA-256 digest as standard uppercase colon-separated hex (`AA:BB:...`).
pub fn format_sha256_fingerprint(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(32 * 3 - 1);
    for (i, &b) in digest.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Checks a single 128-byte sample window for ASCII text, zero-runs, adjacent repeats, or
/// 4-byte structured binary repeats. False positive rate on uniform random data is `< 1e-4`.
#[inline]
fn window_looks_compressible(sample: &[u8]) -> bool {
    debug_assert!(sample.len() >= 128);
    let win = &sample[..128];
    let mut ascii = 0u32;
    let mut zeros = 0u32;
    let mut adj_eq = 0u32;
    let mut stride4_eq = 0u32;
    let mut prev = win[0];
    for (i, &b) in win.iter().enumerate() {
        if b < 128 {
            ascii += 1;
        }
        if b == 0 {
            zeros += 1;
        }
        if i > 0 && b == prev {
            adj_eq += 1;
        }
        if i >= 4 && b == win[i - 4] {
            stride4_eq += 1;
        }
        prev = b;
    }
    ascii >= 100 || zeros >= 16 || adj_eq >= 6 || stride4_eq >= 6
}

/// Multi-window compressibility sniff (up to 4 spaced 128-byte windows across any payload size)
/// so incompressible random/encrypted/media payloads skip LZ4 scan & temp allocation.
#[inline]
pub fn looks_compressible_any_len(data: &[u8]) -> bool {
    let len = data.len();
    if len < 128 {
        return false;
    }
    if len < 256 {
        return window_looks_compressible(&data[..128]);
    }
    if len < 512 {
        return window_looks_compressible(&data[..128])
            || window_looks_compressible(&data[len - 128..]);
    }
    let span = len - 128;
    let offsets = [0, span / 3, (span * 2) / 3, span];
    for off in offsets {
        if window_looks_compressible(&data[off..off + 128]) {
            return true;
        }
    }
    false
}

/// Returns `true` when `data` is at least 256 bytes and appears compressible by LZ4.
#[inline]
pub fn looks_compressible_slice(data: &[u8]) -> bool {
    data.len() >= 256 && looks_compressible_any_len(data)
}

pub use codec::{
    validate_entry_name, validate_target_name, BufReader, BufWriter, MAX_NAME_LEN,
    MAX_TARGET_NAME_LEN,
};
pub use error::{ErrorPayload, LanError, ProtoError, ProtoResult};
pub use frame::{
    compress_lz4_bounded, decompress_lz4_bounded, frame_flags, FrameHeader, OpCode, WireFrame,
    FRAME_HEADER_LEN, FRAME_MAGIC, INVALID_FID, LZ4_COMPRESS_THRESHOLD, MAX_DECOMPRESSED_PAYLOAD,
    MAX_FRAME_PAYLOAD, PROTOCOL_VERSION, ROOT_FID,
};
pub use types::{
    capabilities, paginate_meta_entries, pwrite_flags, validate_meta_entry, ChannelKind, CreateReq,
    CreateResp, DecodedFrame, DirPackEntry, EvtDelete, EvtRename, EvtResyncDir, EvtUpsert,
    FlushReq, FlushResp, GetDirPackReq, GetDirPackResp, GetMetaTreeReq, GetMetaTreeResp, HelloAck,
    HelloReq, ListTargetsReq, ListTargetsResp, LookupReq, LookupResp, MetaEntry, PReadReq,
    PReadResp, PWriteReq, PWriteResp, PingReq, PongResp, ReadDirReq, ReadDirResp, RenameReq,
    RenameResp, Request, Response, RmdirReq, RmdirResp, ServerEvent, SetSizeReq, SetSizeResp,
    SetTimesReq, SetTimesResp, StatFsReq, StatFsResp, StatReq, StatResp, TargetInfo, UnlinkReq,
    UnlinkResp, CAP_READ_ONLY, MAX_DIR_PACK_BUDGET, MAX_DIR_PACK_FILES, MAX_DIR_PACK_FILE_SIZE,
    MAX_INLINE_EVENT_BYTES, MAX_META_PAGE_BYTES, MAX_META_TREE_ENTRIES, MAX_PREAD_LEN,
    MAX_PWRITE_LEN, MAX_READ_DIR_ENTRIES, MAX_TARGETS, MAX_TARGET_DESC_LEN,
    META_PAGE_HEADER_BYTES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_root() -> MetaEntry {
        MetaEntry {
            fid: ROOT_FID,
            parent_fid: ROOT_FID,
            name: String::new(),
            size: 0,
            mtime_ns: 1_700_000_000_000_000_000,
            ctime_ns: 1_700_000_000_000_000_000,
            atime_ns: 1_700_000_000_000_000_000,
            mode: 0o040755,
            is_dir: true,
            change_seq: 1,
        }
    }

    fn sample_file(fid: u64, parent_fid: u64, name: &str, size: u64, seq: u64) -> MetaEntry {
        MetaEntry {
            fid,
            parent_fid,
            name: name.to_string(),
            size,
            mtime_ns: 1_700_000_000_123_456_789,
            ctime_ns: 1_700_000_000_123_456_789,
            atime_ns: 1_700_000_000_123_456_789,
            mode: 0o100644,
            is_dir: false,
            change_seq: seq,
        }
    }

    #[test]
    fn header_exact_24_byte_le_layout() {
        let hdr = FrameHeader::new(
            OpCode::PRead,
            frame_flags::RESPONSE | frame_flags::COMPRESSED_LZ4,
            0x0102_0304_0506_0708,
            0x0012_3456,
        )
        .unwrap();
        let raw = hdr.encode();
        assert_eq!(raw.len(), 24);
        assert_eq!(&raw[0..4], b"LANF");
        assert_eq!(&raw[4..6], &(0x0030u16).to_le_bytes());
        assert_eq!(&raw[6..8], &(0x0009u16).to_le_bytes());
        assert_eq!(&raw[8..16], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&raw[16..20], &0x0012_3456u32.to_le_bytes());
        assert_eq!(&raw[20..24], &0u32.to_le_bytes());

        let decoded = FrameHeader::decode(&raw).unwrap();
        assert_eq!(decoded, hdr);
    }

    #[test]
    fn all_requests_and_responses_roundtrip() {
        let root = sample_root();
        let file = sample_file(42, ROOT_FID, "hello.txt", 11, 7);

        let requests = vec![
            Request::Hello(HelloReq {
                protocol_version: PROTOCOL_VERSION,
                channel_kind: ChannelKind::Control,
                session_id: 0,
                capabilities: capabilities::DEFAULT_CLIENT,
                auth_token: "secret-psk".into(),
                target: String::new(),
            }),
            Request::Hello(HelloReq {
                protocol_version: PROTOCOL_VERSION,
                channel_kind: ChannelKind::Data,
                session_id: 99,
                capabilities: capabilities::DEFAULT_CLIENT,
                auth_token: "secret-psk".into(),
                target: "desktop".into(),
            }),
            Request::Ping(PingReq {
                timestamp_ns: 123456,
                seq: 1,
            }),
            Request::ListTargets(ListTargetsReq {
                auth_token: "secret-psk".into(),
            }),
            Request::GetMetaTree(GetMetaTreeReq {
                root_fid: ROOT_FID,
                max_depth: 0,
                cursor: 0,
                max_bytes: 0,
            }),
            Request::ReadDir(ReadDirReq {
                dir_fid: ROOT_FID,
                cursor: 0,
                max_bytes: 0,
            }),
            Request::GetDirPack(GetDirPackReq {
                dir_fid: ROOT_FID,
                max_file_size: 32 * 1024,
                budget_bytes: 2 * 1024 * 1024,
            }),
            Request::Stat(StatReq { fid: 42 }),
            Request::Lookup(LookupReq {
                parent_fid: ROOT_FID,
                name: "hello.txt".into(),
            }),
            Request::StatFs(StatFsReq),
            Request::PRead(PReadReq {
                fid: 42,
                offset: 4096,
                len: 4096,
            }),
            Request::PWrite(PWriteReq {
                fid: 42,
                offset: 0,
                flags: pwrite_flags::SYNC,
                data: b"hello world".to_vec(),
            }),
            Request::Create(CreateReq {
                parent_fid: ROOT_FID,
                name: "new.bin".into(),
                is_dir: false,
                mode: 0o644,
                truncate: true,
                exclusive: false,
            }),
            Request::SetSize(SetSizeReq {
                fid: 42,
                new_size: 8192,
            }),
            Request::SetTimes(SetTimesReq {
                fid: 42,
                atime_ns: None,
                mtime_ns: Some(1_700_000_001_000_000_000),
                ctime_ns: None,
            }),
            Request::Flush(FlushReq {
                fid: 42,
                sync_data: true,
            }),
            Request::Unlink(UnlinkReq {
                parent_fid: ROOT_FID,
                name: "old.txt".into(),
            }),
            Request::Rmdir(RmdirReq {
                parent_fid: ROOT_FID,
                name: "empty_dir".into(),
            }),
            Request::Rename(RenameReq {
                old_parent_fid: ROOT_FID,
                old_name: "a.txt".into(),
                new_parent_fid: 10,
                new_name: "b.txt".into(),
                replace_if_exists: true,
            }),
        ];

        for (idx, req) in requests.into_iter().enumerate() {
            let req_id = (idx as u64) + 1;
            let frame = req.encode_frame(req_id, true).unwrap();
            let mut buf = Vec::new();
            frame.write_to(&mut buf).unwrap();
            let mut cur = Cursor::new(buf);
            let read_back = WireFrame::read_from(&mut cur).unwrap();
            assert_eq!(WireFrame::read_from_opt(&mut cur).unwrap(), None);
            match DecodedFrame::decode(&read_back).unwrap() {
                DecodedFrame::Request {
                    req_id: id,
                    request,
                } => {
                    assert_eq!(id, req_id);
                    assert_eq!(request, req);
                }
                other => panic!("expected request, got {other:?}"),
            }
        }

        let responses = vec![
            Response::HelloAck(HelloAck {
                protocol_version: PROTOCOL_VERSION,
                channel_kind: ChannelKind::Control,
                session_id: 777,
                server_epoch: 0xDEAD_BEEF_CAFE_BABE,
                capabilities: capabilities::DEFAULT_CLIENT | capabilities::FANOTIFY,
                root_fid: ROOT_FID,
                max_frame_payload: MAX_FRAME_PAYLOAD,
                target_name: "desktop".into(),
                read_only: false,
            }),
            Response::HelloAck(HelloAck {
                protocol_version: PROTOCOL_VERSION,
                channel_kind: ChannelKind::Control,
                session_id: 778,
                server_epoch: 0xDEAD_BEEF_CAFE_BABE,
                capabilities: capabilities::DEFAULT_CLIENT | CAP_READ_ONLY,
                root_fid: ROOT_FID,
                max_frame_payload: MAX_FRAME_PAYLOAD,
                target_name: "hdd-ro.1_a".into(),
                read_only: true,
            }),
            Response::Pong(PongResp {
                timestamp_ns: 123456,
                seq: 1,
                server_time_ns: 123999,
            }),
            Response::ListTargets(ListTargetsResp {
                default_target: "desktop".into(),
                targets: vec![
                    TargetInfo {
                        name: "desktop".into(),
                        description: "Ubuntu Desktop (Btrfs SSD)".into(),
                        read_only: false,
                    },
                    TargetInfo {
                        name: "hdd".into(),
                        description: "Secondary Archive HDD".into(),
                        read_only: true,
                    },
                ],
            }),
            Response::GetMetaTree(GetMetaTreeResp {
                root_fid: ROOT_FID,
                snapshot_seq: 100,
                next_cursor: 0,
                entries: vec![root.clone(), file.clone()],
            }),
            Response::ReadDir(ReadDirResp {
                dir_fid: ROOT_FID,
                snapshot_seq: 101,
                next_cursor: 2,
                entries: vec![file.clone()],
            }),
            Response::GetDirPack(GetDirPackResp {
                dir_fid: ROOT_FID,
                truncated: false,
                entries: vec![DirPackEntry {
                    fid: 42,
                    change_seq: 7,
                    size: 11,
                    data: b"hello world".to_vec(),
                }],
            }),
            Response::Stat(StatResp {
                entry: file.clone(),
            }),
            Response::Lookup(LookupResp {
                entry: file.clone(),
            }),
            Response::StatFs(StatFsResp {
                total_bytes: 500_000_000_000,
                free_bytes: 400_000_000_000,
                avail_bytes: 390_000_000_000,
                total_files: 10_000_000,
                free_files: 9_000_000,
                block_size: 4096,
            }),
            Response::PRead(PReadResp {
                change_seq: 7,
                eof: true,
                data: b"hello world".to_vec(),
            }),
            Response::PWrite(PWriteResp {
                written: 11,
                new_size: 11,
                change_seq: 8,
            }),
            Response::Create(CreateResp {
                entry: file.clone(),
            }),
            Response::SetSize(SetSizeResp {
                entry: file.clone(),
            }),
            Response::SetTimes(SetTimesResp {
                entry: file.clone(),
            }),
            Response::Flush(FlushResp {
                change_seq: 9,
                size: 11,
            }),
            Response::Unlink(UnlinkResp {
                fid: 42,
                change_seq: 10,
            }),
            Response::Rmdir(RmdirResp {
                fid: 43,
                change_seq: 11,
            }),
            Response::Rename(RenameResp {
                entry: file.clone(),
                replaced_fid: Some(99),
            }),
        ];

        for (idx, resp) in responses.into_iter().enumerate() {
            let req_id = (idx as u64) + 100;
            let frame = resp.encode_frame(req_id, true).unwrap();
            let decoded = DecodedFrame::decode(&frame).unwrap();
            match decoded {
                DecodedFrame::Response {
                    req_id: id,
                    op,
                    result: Ok(r),
                } => {
                    assert_eq!(id, req_id);
                    assert_eq!(op, resp.op_code());
                    assert_eq!(r, resp);
                }
                other => panic!("expected response, got {other:?}"),
            }
        }
    }

    #[test]
    fn all_events_and_errors_roundtrip() {
        let file = sample_file(55, ROOT_FID, "small.py", 16, 200);
        let events = vec![
            ServerEvent::Upsert(EvtUpsert {
                event_seq: 200,
                entry: file.clone(),
                inline_data: Some(b"print('hi lanfs')".to_vec()[..16].to_vec()),
            }),
            ServerEvent::Upsert(EvtUpsert {
                event_seq: 201,
                entry: sample_file(56, ROOT_FID, "big.bin", 100_000, 201),
                inline_data: None,
            }),
            ServerEvent::Delete(EvtDelete {
                event_seq: 202,
                fid: 55,
                parent_fid: ROOT_FID,
                name: "small.py".into(),
            }),
            ServerEvent::Rename(EvtRename {
                event_seq: 203,
                fid: 56,
                old_parent_fid: ROOT_FID,
                old_name: "big.bin".into(),
                new_parent_fid: ROOT_FID,
                new_name: "bigger.bin".into(),
                replaced_fid: Some(77),
                entry: Some(sample_file(56, ROOT_FID, "bigger.bin", 100_000, 203)),
            }),
            ServerEvent::ResyncDir(EvtResyncDir {
                event_seq: 204,
                dir_fid: ROOT_FID,
                full_tree: true,
            }),
        ];

        for evt in events {
            let frame = evt.encode_frame(true).unwrap();
            assert_eq!(frame.header.req_id, 0);
            assert_ne!(frame.header.flags & frame_flags::EVENT, 0);
            match DecodedFrame::decode(&frame).unwrap() {
                DecodedFrame::Event(e) => assert_eq!(e, evt),
                other => panic!("expected event, got {other:?}"),
            }
        }

        let err_codes = [
            LanError::NotFound,
            LanError::AlreadyExists,
            LanError::NotDir,
            LanError::IsDir,
            LanError::NotEmpty,
            LanError::PermissionDenied,
            LanError::InvalidArg,
            LanError::IoError,
            LanError::StaleFid,
            LanError::Timeout,
            LanError::Internal,
        ];
        for (i, code) in err_codes.into_iter().enumerate() {
            let payload = ErrorPayload::new(code, format!("err {i}"));
            let frame = payload.encode_frame(OpCode::PRead, (i + 1) as u64).unwrap();
            assert_eq!(
                frame.header.flags & (frame_flags::RESPONSE | frame_flags::ERROR),
                frame_flags::RESPONSE | frame_flags::ERROR
            );
            match DecodedFrame::decode(&frame).unwrap() {
                DecodedFrame::Response {
                    req_id,
                    op,
                    result: Err(e),
                } => {
                    assert_eq!(req_id, (i + 1) as u64);
                    assert_eq!(op, OpCode::PRead);
                    assert_eq!(e, payload);
                }
                other => panic!("expected error response, got {other:?}"),
            }
        }
    }

    #[test]
    fn adaptive_lz4_compresses_compressible_and_skips_random() {
        // Highly compressible metadata tree (500 files)
        let mut entries = vec![sample_root()];
        for i in 2..502u64 {
            entries.push(sample_file(i, ROOT_FID, &format!("file_{i:04}.txt"), 2048, i));
        }
        let resp = Response::GetMetaTree(GetMetaTreeResp {
            root_fid: ROOT_FID,
            snapshot_seq: 502,
            next_cursor: 0,
            entries,
        });
        let raw_frame = resp.encode_frame(1, false).unwrap();
        let cmp_frame = resp.encode_frame(1, true).unwrap();
        assert_ne!(cmp_frame.header.flags & frame_flags::COMPRESSED_LZ4, 0);
        assert!(cmp_frame.payload.len() < raw_frame.payload.len() / 2);
        match DecodedFrame::decode(&cmp_frame).unwrap() {
            DecodedFrame::Response {
                result: Ok(decoded),
                ..
            } => assert_eq!(decoded, resp),
            other => panic!("unexpected {other:?}"),
        }

        // Incompressible pseudo-random bytes in GET_DIR_PACK should skip LZ4
        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut random_bytes = vec![0u8; 4096];
        for b in &mut random_bytes {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *b = (rng & 0xFF) as u8;
        }
        let pack = Response::GetDirPack(GetDirPackResp {
            dir_fid: ROOT_FID,
            truncated: false,
            entries: vec![DirPackEntry {
                fid: 10,
                change_seq: 1,
                size: 4096,
                data: random_bytes,
            }],
        });
        let pack_frame = pack.encode_frame(2, true).unwrap();
        assert_eq!(pack_frame.header.flags & frame_flags::COMPRESSED_LZ4, 0);
        match DecodedFrame::decode(&pack_frame).unwrap() {
            DecodedFrame::Response {
                result: Ok(decoded),
                ..
            } => assert_eq!(decoded, pack),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rejects_dos_and_invariant_violations() {
        // 1. LZ4 decompression bomb claiming 1 GiB uncompressed size
        let mut bomb = Vec::new();
        bomb.extend_from_slice(&(1024u32 * 1024 * 1024).to_le_bytes());
        bomb.extend_from_slice(&[0u8; 16]);
        let err = decompress_lz4_bounded(&bomb, MAX_DECOMPRESSED_PAYLOAD).unwrap_err();
        assert!(matches!(err, ProtoError::DecompressedTooLarge { .. }));

        // 2. Oversized frame payload_len > MAX_FRAME_PAYLOAD
        let mut bad_hdr = [0u8; FRAME_HEADER_LEN];
        bad_hdr[0..4].copy_from_slice(&FRAME_MAGIC.to_le_bytes());
        bad_hdr[4..6].copy_from_slice(&OpCode::PRead.as_u16().to_le_bytes());
        bad_hdr[6..8].copy_from_slice(&frame_flags::NONE.to_le_bytes());
        bad_hdr[8..16].copy_from_slice(&1u64.to_le_bytes());
        bad_hdr[16..20].copy_from_slice(&(MAX_FRAME_PAYLOAD + 1).to_le_bytes());
        assert!(matches!(
            FrameHeader::decode(&bad_hdr),
            Err(ProtoError::PayloadTooLarge { .. })
        ));

        // 3. req_id == 0 on RPC request, and req_id != 0 on EVT_*
        assert!(matches!(
            FrameHeader::new(OpCode::Stat, frame_flags::NONE, 0, 8),
            Err(ProtoError::InvalidFlags { .. })
        ));
        assert!(matches!(
            FrameHeader::new(OpCode::EvtUpsert, frame_flags::EVENT, 1, 8),
            Err(ProtoError::InvalidFlags { .. })
        ));
        assert!(matches!(
            FrameHeader::new(OpCode::Stat, frame_flags::ERROR, 1, 8),
            Err(ProtoError::InvalidFlags { .. })
        ));

        // 4. ErrorPayload with LanError::Ok rejected
        assert!(matches!(
            ErrorPayload::new(LanError::Ok, "nope").encode_frame(OpCode::Stat, 1),
            Err(ProtoError::InvalidErrorCodeInErrorFrame)
        ));

        // 5. Path traversal names rejected
        for bad in ["", ".", "..", "a/b", "a\\b", "foo\0bar"] {
            assert!(
                validate_entry_name(bad).is_err(),
                "expected invalid name: {bad:?}"
            );
            let req = Request::Lookup(LookupReq {
                parent_fid: ROOT_FID,
                name: bad.to_string(),
            });
            assert!(req.encode_frame(1, false).is_err());
        }

        // 6. GetDirPack bounds rejected
        assert!(GetDirPackReq {
            dir_fid: ROOT_FID,
            max_file_size: MAX_DIR_PACK_FILE_SIZE + 1,
            budget_bytes: 1024,
        }
        .validate()
        .is_err());
        assert!(GetDirPackReq {
            dir_fid: ROOT_FID,
            max_file_size: 4096,
            budget_bytes: MAX_DIR_PACK_BUDGET + 1,
        }
        .validate()
        .is_err());

        // 7. EvtUpsert inline_data > 8KB or on directory rejected
        assert!(EvtUpsert {
            event_seq: 1,
            entry: sample_file(5, ROOT_FID, "big.txt", (MAX_INLINE_EVENT_BYTES + 1) as u64, 1),
            inline_data: Some(vec![0u8; MAX_INLINE_EVENT_BYTES + 1]),
        }
        .validate()
        .is_err());
        assert!(EvtUpsert {
            event_seq: 2,
            entry: MetaEntry {
                is_dir: true,
                size: 4,
                ..sample_file(6, ROOT_FID, "dir", 4, 2)
            },
            inline_data: Some(vec![1, 2, 3, 4]),
        }
        .validate()
        .is_err());

        // 8. Offset overflow rejected on PRead / PWrite
        assert!(matches!(
            PReadReq {
                fid: 2,
                offset: u64::MAX - 10,
                len: 100,
            }
            .validate(),
            Err(ProtoError::OffsetOverflow)
        ));
        assert!(matches!(
            PWriteReq {
                fid: 2,
                offset: u64::MAX - 2,
                flags: 0,
                data: vec![1, 2, 3, 4],
            }
            .validate(),
            Err(ProtoError::OffsetOverflow)
        ));

        // 9. Trailing garbage bytes rejected
        let mut w = BufWriter::new();
        StatReq { fid: 2 }.encode(&mut w).unwrap();
        w.write_u8(0xFF);
        let frame = WireFrame::build(OpCode::Stat, frame_flags::NONE, 1, w.into_vec(), false)
            .unwrap();
        assert!(matches!(
            DecodedFrame::decode(&frame),
            Err(ProtoError::TrailingBytes(1))
        ));

        // 10. Bogus item count in GetMetaTreeResp rejected before huge allocation
        let mut evil = BufWriter::new();
        evil.write_u64(ROOT_FID);
        evil.write_u64(1); // snapshot_seq
        evil.write_u64(0); // next_cursor
        evil.write_u32(1_000_000); // claims 1M entries in 28 bytes
        let frame = WireFrame::build(
            OpCode::GetMetaTree,
            frame_flags::RESPONSE,
            1,
            evil.into_vec(),
            false,
        )
        .unwrap();
        assert!(matches!(
            DecodedFrame::decode(&frame),
            Err(ProtoError::UnexpectedEof)
        ));

        // 11. HelloReq(Data) session_id == 0, HelloReq(Control) session_id != 0, HelloAck server_epoch == 0
        assert!(matches!(
            HelloReq {
                protocol_version: PROTOCOL_VERSION,
                channel_kind: ChannelKind::Data,
                session_id: 0,
                capabilities: capabilities::DEFAULT_CLIENT,
                auth_token: String::new(),
                target: String::new(),
            }
            .validate(),
            Err(ProtoError::InvalidSessionId(_))
        ));
        assert!(matches!(
            HelloReq {
                protocol_version: PROTOCOL_VERSION,
                channel_kind: ChannelKind::Control,
                session_id: 42,
                capabilities: capabilities::DEFAULT_CLIENT,
                auth_token: String::new(),
                target: String::new(),
            }
            .validate(),
            Err(ProtoError::InvalidSessionId(_))
        ));
        assert!(matches!(
            HelloAck {
                protocol_version: PROTOCOL_VERSION,
                channel_kind: ChannelKind::Control,
                session_id: 1,
                server_epoch: 0,
                capabilities: capabilities::DEFAULT_CLIENT,
                root_fid: ROOT_FID,
                max_frame_payload: MAX_FRAME_PAYLOAD,
                target_name: "desktop".into(),
                read_only: false,
            }
            .validate(),
            Err(ProtoError::InvalidServerEpoch)
        ));

        // 11b. Target name validation & ListTargets bounds
        assert!(validate_target_name("", true).is_ok());
        assert!(validate_target_name("", false).is_err());
        assert!(validate_target_name("desktop_1-test.v2", false).is_ok());
        for bad in [".", "..", "a/b", "a\\b", "bad name", "bad:target", "中文", &"a".repeat(129)] {
            assert!(
                validate_target_name(bad, true).is_err(),
                "expected invalid target name: {bad:?}"
            );
        }
        assert!(matches!(
            HelloReq {
                protocol_version: PROTOCOL_VERSION,
                channel_kind: ChannelKind::Control,
                session_id: 0,
                capabilities: capabilities::DEFAULT_CLIENT,
                auth_token: String::new(),
                target: "../etc".into(),
            }
            .validate(),
            Err(ProtoError::InvalidTargetName(_))
        ));
        assert!(matches!(
            HelloAck {
                protocol_version: PROTOCOL_VERSION,
                channel_kind: ChannelKind::Control,
                session_id: 1,
                server_epoch: 1,
                capabilities: capabilities::DEFAULT_CLIENT,
                root_fid: ROOT_FID,
                max_frame_payload: MAX_FRAME_PAYLOAD,
                target_name: String::new(),
                read_only: false,
            }
            .validate(),
            Err(ProtoError::InvalidTargetName(_))
        ));
        let ro_ack = HelloAck {
            protocol_version: PROTOCOL_VERSION,
            channel_kind: ChannelKind::Control,
            session_id: 1,
            server_epoch: 1,
            capabilities: capabilities::DEFAULT_CLIENT | CAP_READ_ONLY,
            root_fid: ROOT_FID,
            max_frame_payload: MAX_FRAME_PAYLOAD,
            target_name: "hdd".into(),
            read_only: false,
        };
        assert!(ro_ack.is_read_only());

        // Bogus ListTargetsResp count rejected before huge allocation
        let mut evil_targets = BufWriter::new();
        evil_targets.write_str("desktop").unwrap();
        evil_targets.write_u32(1000); // claims 1000 targets in ~15 bytes
        let evil_targets_frame = WireFrame::build(
            OpCode::ListTargets,
            frame_flags::RESPONSE,
            1,
            evil_targets.into_vec(),
            false,
        )
        .unwrap();
        assert!(matches!(
            DecodedFrame::decode(&evil_targets_frame),
            Err(ProtoError::UnexpectedEof)
        ));

        // 12. Self-parent MetaEntry cycle, unknown PWrite flags, invalid replaced_fid rejected
        assert!(validate_meta_entry(&sample_file(5, 5, "loop.txt", 0, 1)).is_err());
        assert!(matches!(
            PWriteReq {
                fid: 2,
                offset: 0,
                flags: 0x0001_0000,
                data: vec![1],
            }
            .validate(),
            Err(ProtoError::InvalidPWriteFlags(0x0001_0000))
        ));
        assert!(RenameResp {
            entry: sample_file(5, ROOT_FID, "a.txt", 1, 2),
            replaced_fid: Some(5),
        }
        .validate()
        .is_err());
        assert!(RenameResp {
            entry: sample_file(5, ROOT_FID, "a.txt", 1, 2),
            replaced_fid: Some(ROOT_FID),
        }
        .validate()
        .is_err());

        // 13. Non-zero header reserved rejected
        let mut bad_res = FrameHeader::new(OpCode::Stat, frame_flags::NONE, 1, 8)
            .unwrap()
            .encode();
        bad_res[20..24].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(
            FrameHeader::decode(&bad_res),
            Err(ProtoError::NonZeroReserved(1))
        ));

        // 14. EvtRename.entry destination parent_fid / name mismatch rejected
        assert!(EvtRename {
            event_seq: 10,
            fid: 56,
            old_parent_fid: ROOT_FID,
            old_name: "a.txt".into(),
            new_parent_fid: 20,
            new_name: "b.txt".into(),
            replaced_fid: None,
            entry: Some(sample_file(56, 99, "b.txt", 1, 10)),
        }
        .validate()
        .is_err());
        assert!(EvtRename {
            event_seq: 10,
            fid: 56,
            old_parent_fid: ROOT_FID,
            old_name: "a.txt".into(),
            new_parent_fid: 20,
            new_name: "b.txt".into(),
            replaced_fid: None,
            entry: Some(sample_file(56, 20, "wrong.txt", 1, 10)),
        }
        .validate()
        .is_err());

        // 15. EvtResyncDir full_tree=true with non-root dir_fid rejected
        assert!(EvtResyncDir {
            event_seq: 11,
            dir_fid: 42,
            full_tree: true,
        }
        .validate()
        .is_err());
        assert!(EvtResyncDir {
            event_seq: 11,
            dir_fid: 42,
            full_tree: false,
        }
        .validate()
        .is_ok());

        // 16. GetMetaTreeResp / ReadDirResp byte-bounded pagination & pre-encode budget rejection
        let mut many = Vec::new();
        for i in 2..22u64 {
            many.push(sample_file(i, ROOT_FID, &format!("item_{i:02}.txt"), 128, i));
        }
        let mut collected = Vec::new();
        let mut cursor = 0u64;
        let mut pages = 0usize;
        loop {
            let (slice, next) = paginate_meta_entries(&many, cursor, 300);
            assert!(!slice.is_empty());
            pages += 1;
            let page_resp = Response::ReadDir(ReadDirResp {
                dir_fid: ROOT_FID,
                snapshot_seq: 1,
                next_cursor: next,
                entries: slice.to_vec(),
            });
            let wire = page_resp.encode_frame(pages as u64, false).unwrap();
            assert!(wire.payload.len() <= 300);
            collected.extend_from_slice(slice);
            if next == 0 {
                break;
            }
            cursor = next;
        }
        assert!(pages > 1);
        assert_eq!(collected, many);

        // Exceeding MAX_META_PAGE_BYTES is rejected BEFORE encoding buffer grows
        let big_name = "x".repeat(4000);
        let big_entries: Vec<MetaEntry> = (2..4300u64)
            .map(|i| sample_file(i, ROOT_FID, &big_name, 0, i))
            .collect();
        let oversized = Response::GetMetaTree(GetMetaTreeResp {
            root_fid: ROOT_FID,
            snapshot_seq: 1,
            next_cursor: 0,
            entries: big_entries,
        });
        assert!(matches!(
            oversized.encode_frame(99, true),
            Err(ProtoError::LimitExceeded {
                what: "GetMetaTreeResp.wire_bytes",
                ..
            })
        ));

        // 17. Oversized ErrorPayload message (including multi-byte UTF-8) safely truncates instead of failing
        let long_utf8 = "中".repeat(2000); // 6000 bytes (> MAX_NAME_LEN = 4096)
        let err_frame = ErrorPayload::new(LanError::InvalidArg, long_utf8)
            .encode_frame(OpCode::Lookup, 7)
            .unwrap();
        match DecodedFrame::decode(&err_frame).unwrap() {
            DecodedFrame::Response {
                req_id: 7,
                op: OpCode::Lookup,
                result: Err(decoded_err),
            } => {
                assert_eq!(decoded_err.code, LanError::InvalidArg);
                assert!(decoded_err.message.len() <= MAX_NAME_LEN);
                assert_eq!(decoded_err.message.len(), 4095); // 1365 * 3-byte UTF-8 chars
            }
            other => panic!("expected truncated error response, got {other:?}"),
        }

        // 18. Pre-auth limited frame reader rejects oversized payload & disallowed LZ4 before alloc
        let big_hdr = FrameHeader::new(OpCode::Hello, frame_flags::NONE, 1, 20_000)
            .unwrap()
            .encode();
        let mut cur = Cursor::new(big_hdr);
        assert!(matches!(
            WireFrame::read_from_opt_limited(&mut cur, 16 * 1024, false),
            Err(ProtoError::PayloadTooLarge {
                len: 20_000,
                max: 16_384
            })
        ));

        let cmp_hdr = FrameHeader::new(
            OpCode::Hello,
            frame_flags::COMPRESSED_LZ4,
            1,
            64,
        )
        .unwrap()
        .encode();
        let mut cur_cmp = Cursor::new(cmp_hdr);
        assert!(matches!(
            WireFrame::read_from_opt_limited(&mut cur_cmp, 16 * 1024, false),
            Err(ProtoError::InvalidFlags { .. })
        ));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn async_read_limited_rejects_oversized_and_compressed() {
        use tokio::io::AsyncWriteExt;

        let (mut tx, mut rx) = tokio::io::duplex(256);
        let big_hdr = FrameHeader::new(OpCode::Hello, frame_flags::NONE, 1, 32_768)
            .unwrap()
            .encode();
        tx.write_all(&big_hdr).await.unwrap();
        assert!(matches!(
            WireFrame::read_async_opt_limited(&mut rx, 16 * 1024, false).await,
            Err(ProtoError::PayloadTooLarge {
                len: 32_768,
                max: 16_384
            })
        ));

        let (mut tx2, mut rx2) = tokio::io::duplex(256);
        let cmp_hdr = FrameHeader::new(OpCode::ListTargets, frame_flags::COMPRESSED_LZ4, 2, 16)
            .unwrap()
            .encode();
        tx2.write_all(&cmp_hdr).await.unwrap();
        assert!(matches!(
            WireFrame::read_async_opt_limited(&mut rx2, 16 * 1024, false).await,
            Err(ProtoError::InvalidFlags { .. })
        ));

        // Valid small uncompressed pre-auth ListTargets passes cleanly
        let (mut tx3, mut rx3) = tokio::io::duplex(256);
        let ok_frame = Request::ListTargets(ListTargetsReq {
            auth_token: "tok".into(),
        })
        .encode_frame(3, false)
        .unwrap();
        ok_frame.write_async(&mut tx3).await.unwrap();
        drop(tx3);
        let got = WireFrame::read_async_opt_limited(&mut rx3, 16 * 1024, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, ok_frame);
        assert_eq!(
            WireFrame::read_async_opt_limited(&mut rx3, 16 * 1024, false)
                .await
                .unwrap(),
            None
        );
    }

    #[test]
    fn borrowed_pwrite_and_pread_frames_match_owned() {
        let payload = b"zero-copy borrowed payload bytes";
        let owned_pw = Request::PWrite(PWriteReq {
            fid: 42,
            offset: 8192,
            flags: pwrite_flags::SYNC,
            data: payload.to_vec(),
        })
        .encode_frame(17, false)
        .unwrap();
        let borrowed_pw =
            PWriteReq::encode_borrowed_frame(17, 42, 8192, pwrite_flags::SYNC, payload, false)
                .unwrap();
        assert_eq!(borrowed_pw, owned_pw);
        assert!(PWriteReq::encode_borrowed_frame(17, INVALID_FID, 0, 0, payload, false).is_err());

        let owned_pr = Response::PRead(PReadResp {
            change_seq: 99,
            eof: true,
            data: payload.to_vec(),
        })
        .encode_frame(18, false)
        .unwrap();
        let borrowed_pr = PReadResp::encode_borrowed_frame(18, 99, true, payload, false).unwrap();
        assert_eq!(borrowed_pr, owned_pr);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn async_pipelined_out_of_order_and_events_mux() {
        let (mut client_stream, mut server_stream) = tokio::io::duplex(64 * 1024);

        // Client pipelines 3 requests concurrently (req_id 10, 11, 12)
        for req_id in [10u64, 11, 12] {
            let f = Request::PRead(PReadReq {
                fid: req_id,
                offset: 0,
                len: 4,
            })
            .encode_frame(req_id, false)
            .unwrap();
            f.write_async(&mut client_stream).await.unwrap();
        }

        // Server reads all 3 requests
        let mut got_ids = Vec::new();
        for _ in 0..3 {
            let f = WireFrame::read_async(&mut server_stream).await.unwrap();
            match DecodedFrame::decode(&f).unwrap() {
                DecodedFrame::Request { req_id, .. } => got_ids.push(req_id),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(got_ids, vec![10, 11, 12]);

        // Server replies OUT OF ORDER (12, then async EVT_DELETE, then 10, then 11)
        Response::PRead(PReadResp {
            change_seq: 120,
            eof: true,
            data: b"r012".to_vec(),
        })
        .encode_frame(12, false)
        .unwrap()
        .write_async(&mut server_stream)
        .await
        .unwrap();

        ServerEvent::Delete(EvtDelete {
            event_seq: 999,
            fid: 55,
            parent_fid: ROOT_FID,
            name: "gone.txt".into(),
        })
        .encode_frame(false)
        .unwrap()
        .write_async(&mut server_stream)
        .await
        .unwrap();

        Response::PRead(PReadResp {
            change_seq: 100,
            eof: true,
            data: b"r010".to_vec(),
        })
        .encode_frame(10, false)
        .unwrap()
        .write_async(&mut server_stream)
        .await
        .unwrap();

        ErrorPayload::new(LanError::StaleFid, "gone")
            .encode_frame(OpCode::PRead, 11)
            .unwrap()
            .write_async(&mut server_stream)
            .await
            .unwrap();

        drop(server_stream);

        // Client demuxes responses + interleaved event + clean EOF
        let mut received = Vec::new();
        while let Some(frame) = WireFrame::read_async_opt(&mut client_stream).await.unwrap() {
            received.push(DecodedFrame::decode(&frame).unwrap());
        }
        assert_eq!(received.len(), 4);
        assert!(matches!(
            &received[0],
            DecodedFrame::Response {
                req_id: 12,
                result: Ok(Response::PRead(r)),
                ..
            } if r.data == b"r012"
        ));
        assert!(matches!(
            &received[1],
            DecodedFrame::Event(ServerEvent::Delete(d)) if d.event_seq == 999
        ));
        assert!(matches!(
            &received[2],
            DecodedFrame::Response {
                req_id: 10,
                result: Ok(Response::PRead(r)),
                ..
            } if r.data == b"r010"
        ));
        assert!(matches!(
            &received[3],
            DecodedFrame::Response {
                req_id: 11,
                result: Err(e),
                ..
            } if e.code == LanError::StaleFid
        ));
    }

    #[test]
    fn sha256_fingerprint_parse_format_and_compressibility() {
        let raw: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
        let formatted = format_sha256_fingerprint(&raw);
        assert_eq!(formatted.len(), 32 * 2 + 31);
        assert_eq!(parse_sha256_fingerprint(&formatted).unwrap(), raw);

        // Accepts lowercase, sha256: prefix, spaces, hyphens, CR/LF/tab whitespace, and bare 64-hex
        let lower_prefixed = format!("sha256:{}", formatted.to_ascii_lowercase().replace(':', "-"));
        assert_eq!(parse_sha256_fingerprint(&lower_prefixed).unwrap(), raw);
        let with_crlf_tab = format!(
            "SHA-256:\t{}\r\n{}\n",
            &formatted[..47],
            &formatted[47..]
        );
        assert_eq!(parse_sha256_fingerprint(&with_crlf_tab).unwrap(), raw);
        let bare = formatted.replace(':', "");
        assert_eq!(parse_sha256_fingerprint(&bare).unwrap(), raw);

        // Rejects wrong length or invalid hex
        assert!(parse_sha256_fingerprint("").is_err());
        assert!(parse_sha256_fingerprint("AA:BB:CC").is_err());
        let mut bad_hex = bare.clone();
        bad_hex.replace_range(0..2, "ZZ");
        assert!(parse_sha256_fingerprint(&bad_hex).is_err());

        // Compressibility probe distinguishes text from pseudorandom noise
        let text = b"LanFS WAN adaptive compression test payload\n".repeat(256);
        assert!(looks_compressible_slice(&text));
        assert!(looks_compressible_any_len(&text[..256]));

        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut rnd = vec![0u8; 8192];
        for b in &mut rnd {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *b = (rng & 0xFF) as u8;
        }
        assert!(!looks_compressible_slice(&rnd));
        assert!(!looks_compressible_any_len(&rnd));
    }
}
