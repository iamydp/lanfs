use crate::codec::{
    validate_entry_name, validate_target_name, BufReader, BufWriter, MAX_NAME_LEN,
    MAX_TARGET_NAME_LEN,
};
use crate::error::{ErrorPayload, LanError, ProtoError, ProtoResult};
use crate::frame::{
    frame_flags, OpCode, WireFrame, INVALID_FID, MAX_FRAME_PAYLOAD, ROOT_FID,
};

/// Maximum metadata entries accepted in a single `GET_META_TREE` page response.
pub const MAX_META_TREE_ENTRIES: usize = 2_000_000;

/// Maximum metadata entries accepted in a single `READ_DIR` page response.
pub const MAX_READ_DIR_ENTRIES: usize = 1_000_000;

/// Maximum serialized uncompressed payload bytes for a single `GET_META_TREE` or `READ_DIR` page (16 MiB).
/// Strictly below `MAX_FRAME_PAYLOAD` (32 MiB) so pages always fit on the wire even without LZ4.
pub const MAX_META_PAGE_BYTES: u32 = 16 * 1024 * 1024;

/// Fixed header overhead in `GetMetaTreeResp` / `ReadDirResp` (`fid:8 + snapshot_seq:8 + next_cursor:8 + count:4`).
pub const META_PAGE_HEADER_BYTES: usize = 28;

/// Maximum byte length of a single `PREAD` request or response payload (16 MiB).
pub const MAX_PREAD_LEN: u32 = 16 * 1024 * 1024;

/// Maximum byte length of a single `PWRITE` request payload (16 MiB).
pub const MAX_PWRITE_LEN: u32 = 16 * 1024 * 1024;

/// Maximum per-file size cap allowed in `GET_DIR_PACK` (1 MiB).
pub const MAX_DIR_PACK_FILE_SIZE: u32 = 1024 * 1024;

/// Maximum aggregate byte budget allowed in `GET_DIR_PACK` (16 MiB).
pub const MAX_DIR_PACK_BUDGET: u32 = 16 * 1024 * 1024;

/// Maximum number of files packed into a single `GET_DIR_PACK` response.
pub const MAX_DIR_PACK_FILES: usize = 65_536;

/// Maximum inline file bytes attached to `EVT_UPSERT` (8 KiB).
pub const MAX_INLINE_EVENT_BYTES: usize = 8 * 1024;

/// Maximum number of export targets returned by `LIST_TARGETS`.
pub const MAX_TARGETS: usize = 1024;

/// Maximum UTF-8 byte length of a `TargetInfo::description`.
pub const MAX_TARGET_DESC_LEN: usize = 512;

const MIN_META_ENTRY_WIRE_BYTES: usize = 8 + 8 + 4 + 8 + 8 + 8 + 8 + 4 + 1 + 8;
const MIN_DIR_PACK_ENTRY_WIRE_BYTES: usize = 8 + 8 + 8 + 4;
const MIN_TARGET_INFO_WIRE_BYTES: usize = 4 + 4 + 1;

/// Capability bitflags negotiated during `HELLO` / `HELLO_ACK`.
pub mod capabilities {
    pub const LZ4: u32 = 1 << 0;
    pub const DIR_PACK: u32 = 1 << 1;
    pub const PUSH_EVENTS: u32 = 1 << 2;
    pub const INLINE_SMALL_EVENTS: u32 = 1 << 3;
    pub const FANOTIFY: u32 = 1 << 4;
    pub const INOTIFY: u32 = 1 << 5;
    /// Resolved mount target is read-only (mutating RPCs will fail with `LanError::PermissionDenied`).
    pub const READ_ONLY: u32 = 1 << 6;

    pub const DEFAULT_CLIENT: u32 = LZ4 | DIR_PACK | PUSH_EVENTS | INLINE_SMALL_EVENTS;
}

/// Top-level alias for `capabilities::READ_ONLY`.
pub const CAP_READ_ONLY: u32 = capabilities::READ_ONLY;

/// Write durability flags for `PWRITE`.
pub mod pwrite_flags {
    pub const NONE: u32 = 0;
    /// Call `fdatasync` / `sync_data` after writing.
    pub const SYNC: u32 = 1 << 0;
    /// Hint write-through semantics to server.
    pub const WRITE_THROUGH: u32 = 1 << 1;
    pub const KNOWN_MASK: u32 = SYNC | WRITE_THROUGH;
}

/// Dual-channel TCP connection role negotiated in `HELLO` / `HELLO_ACK`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelKind {
    Control = 1,
    Data = 2,
}

impl ChannelKind {
    pub fn from_u8(v: u8) -> ProtoResult<Self> {
        match v {
            1 => Ok(Self::Control),
            2 => Ok(Self::Data),
            other => Err(ProtoError::UnknownChannelKind(other)),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Canonical metadata record for a file or directory.
///
/// # FID & `change_seq` ABA-safety contract
/// - `fid`: Server-allocated monotonic 64-bit ID (`ROOT_FID == 1`, `INVALID_FID == 0`).
///   Servers MUST NOT recycle a previously released `fid` within the same `server_epoch`.
/// - `change_seq`: Server-wide strictly monotonic sequence counter incremented on every
///   mutation/event. Clients key cached data by `(server_epoch, fid, change_seq)` and ignore
///   push events whose `event_seq <= cached.change_seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaEntry {
    pub fid: u64,
    pub parent_fid: u64,
    pub name: String,
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub atime_ns: i64,
    pub mode: u32,
    pub is_dir: bool,
    pub change_seq: u64,
}

pub fn validate_meta_entry(entry: &MetaEntry) -> ProtoResult<()> {
    if entry.fid == INVALID_FID {
        return Err(ProtoError::InvalidFid("MetaEntry.fid"));
    }
    if entry.fid == ROOT_FID {
        if !entry.is_dir || !entry.name.is_empty() {
            return Err(ProtoError::InvalidEntryName(entry.name.clone()));
        }
        if entry.parent_fid != ROOT_FID && entry.parent_fid != INVALID_FID {
            return Err(ProtoError::InvalidFid("root MetaEntry.parent_fid"));
        }
    } else {
        if entry.parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("MetaEntry.parent_fid"));
        }
        if entry.fid == entry.parent_fid {
            return Err(ProtoError::InvalidFid("MetaEntry self-parent cycle"));
        }
        validate_entry_name(&entry.name)?;
    }
    Ok(())
}

impl MetaEntry {
    /// Exact serialized byte length of this `MetaEntry` on the wire.
    pub fn wire_len(&self) -> usize {
        MIN_META_ENTRY_WIRE_BYTES + self.name.len()
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        validate_meta_entry(self)?;
        w.write_u64(self.fid);
        w.write_u64(self.parent_fid);
        w.write_str(&self.name)?;
        w.write_u64(self.size);
        w.write_i64(self.mtime_ns);
        w.write_i64(self.ctime_ns);
        w.write_i64(self.atime_ns);
        w.write_u32(self.mode);
        w.write_bool(self.is_dir);
        w.write_u64(self.change_seq);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let fid = r.read_u64()?;
        let parent_fid = r.read_u64()?;
        let name = r.read_str_bounded("MetaEntry.name", MAX_NAME_LEN)?;
        let size = r.read_u64()?;
        let mtime_ns = r.read_i64()?;
        let ctime_ns = r.read_i64()?;
        let atime_ns = r.read_i64()?;
        let mode = r.read_u32()?;
        let is_dir = r.read_bool()?;
        let change_seq = r.read_u64()?;
        let entry = Self {
            fid,
            parent_fid,
            name,
            size,
            mtime_ns,
            ctime_ns,
            atime_ns,
            mode,
            is_dir,
            change_seq,
        };
        validate_meta_entry(&entry)?;
        Ok(entry)
    }
}

// ============================================================================
// Handshake & Heartbeat
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloReq {
    pub protocol_version: u32,
    pub channel_kind: ChannelKind,
    /// `0` when opening a new Control session; existing `session_id` when attaching Data streams.
    pub session_id: u64,
    pub capabilities: u32,
    pub auth_token: String,
    /// Export target name (`""` = server's `default_target`). Validated `<= 128` bytes, ASCII `[A-Za-z0-9._-]`.
    pub target: String,
}

impl HelloReq {
    pub fn validate(&self) -> ProtoResult<()> {
        match self.channel_kind {
            ChannelKind::Control if self.session_id != 0 => {
                return Err(ProtoError::InvalidSessionId(
                    "HelloReq(Control) must use session_id 0",
                ));
            }
            ChannelKind::Data if self.session_id == 0 => {
                return Err(ProtoError::InvalidSessionId("HelloReq(Data)"));
            }
            _ => {}
        }
        validate_target_name(&self.target, true)?;
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.write_u32(self.protocol_version);
        w.write_u8(self.channel_kind.as_u8());
        w.write_u64(self.session_id);
        w.write_u32(self.capabilities);
        w.write_str(&self.auth_token)?;
        w.write_str(&self.target)?;
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let protocol_version = r.read_u32()?;
        let channel_kind = ChannelKind::from_u8(r.read_u8()?)?;
        let session_id = r.read_u64()?;
        let capabilities = r.read_u32()?;
        let auth_token = r.read_str_bounded("HelloReq.auth_token", MAX_NAME_LEN)?;
        let target = r.read_str_bounded("HelloReq.target", MAX_TARGET_NAME_LEN)?;
        let req = Self {
            protocol_version,
            channel_kind,
            session_id,
            capabilities,
            auth_token,
            target,
        };
        req.validate()?;
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloAck {
    pub protocol_version: u32,
    pub channel_kind: ChannelKind,
    pub session_id: u64,
    /// Non-zero unique server instance epoch. Any change across reconnect invalidates all FIDs/caches.
    pub server_epoch: u64,
    pub capabilities: u32,
    pub root_fid: u64,
    pub max_frame_payload: u32,
    /// Resolved non-empty export target name.
    pub target_name: String,
    /// Whether the resolved target is read-only (servers should also set `capabilities::READ_ONLY`).
    pub read_only: bool,
}

impl HelloAck {
    /// Returns true if either `read_only` or `capabilities::READ_ONLY` is set.
    pub const fn is_read_only(&self) -> bool {
        self.read_only || (self.capabilities & capabilities::READ_ONLY) != 0
    }

    pub fn validate(&self) -> ProtoResult<()> {
        if self.session_id == 0 {
            return Err(ProtoError::InvalidSessionId("HelloAck"));
        }
        if self.server_epoch == 0 {
            return Err(ProtoError::InvalidServerEpoch);
        }
        if self.root_fid != ROOT_FID {
            return Err(ProtoError::InvalidFid("HelloAck.root_fid"));
        }
        if self.max_frame_payload == 0 || self.max_frame_payload > MAX_FRAME_PAYLOAD {
            return Err(ProtoError::LimitExceeded {
                what: "HelloAck.max_frame_payload",
                value: self.max_frame_payload as usize,
                max: MAX_FRAME_PAYLOAD as usize,
            });
        }
        validate_target_name(&self.target_name, false)?;
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.write_u32(self.protocol_version);
        w.write_u8(self.channel_kind.as_u8());
        w.write_u64(self.session_id);
        w.write_u64(self.server_epoch);
        w.write_u32(self.capabilities);
        w.write_u64(self.root_fid);
        w.write_u32(self.max_frame_payload);
        w.write_str(&self.target_name)?;
        w.write_bool(self.read_only);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let protocol_version = r.read_u32()?;
        let channel_kind = ChannelKind::from_u8(r.read_u8()?)?;
        let session_id = r.read_u64()?;
        let server_epoch = r.read_u64()?;
        let capabilities = r.read_u32()?;
        let root_fid = r.read_u64()?;
        let max_frame_payload = r.read_u32()?;
        let target_name = r.read_str_bounded("HelloAck.target_name", MAX_TARGET_NAME_LEN)?;
        let read_only = r.read_bool()?;
        let ack = Self {
            protocol_version,
            channel_kind,
            session_id,
            server_epoch,
            capabilities,
            root_fid,
            max_frame_payload,
            target_name,
            read_only,
        };
        ack.validate()?;
        Ok(ack)
    }
}

/// Metadata describing one server-exported mount target returned by `LIST_TARGETS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetInfo {
    pub name: String,
    pub description: String,
    pub read_only: bool,
}

impl TargetInfo {
    pub fn validate(&self) -> ProtoResult<()> {
        validate_target_name(&self.name, false)?;
        if self.description.len() > MAX_TARGET_DESC_LEN {
            return Err(ProtoError::LimitExceeded {
                what: "TargetInfo.description",
                value: self.description.len(),
                max: MAX_TARGET_DESC_LEN,
            });
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.write_str(&self.name)?;
        w.write_str(&self.description)?;
        w.write_bool(self.read_only);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let name = r.read_str_bounded("TargetInfo.name", MAX_TARGET_NAME_LEN)?;
        let description = r.read_str_bounded("TargetInfo.description", MAX_TARGET_DESC_LEN)?;
        let read_only = r.read_bool()?;
        let info = Self {
            name,
            description,
            read_only,
        };
        info.validate()?;
        Ok(info)
    }
}

/// Standalone or in-session target discovery probe (`OpCode::ListTargets`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListTargetsReq {
    pub auth_token: String,
}

impl ListTargetsReq {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        w.write_str(&self.auth_token)?;
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let auth_token = r.read_str_bounded("ListTargetsReq.auth_token", MAX_NAME_LEN)?;
        Ok(Self { auth_token })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListTargetsResp {
    pub default_target: String,
    pub targets: Vec<TargetInfo>,
}

impl ListTargetsResp {
    pub fn validate(&self) -> ProtoResult<()> {
        validate_target_name(&self.default_target, true)?;
        if self.targets.len() > MAX_TARGETS {
            return Err(ProtoError::LimitExceeded {
                what: "ListTargetsResp.targets",
                value: self.targets.len(),
                max: MAX_TARGETS,
            });
        }
        for t in &self.targets {
            t.validate()?;
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.write_str(&self.default_target)?;
        w.write_u32(self.targets.len() as u32);
        for t in &self.targets {
            t.encode(w)?;
        }
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let default_target =
            r.read_str_bounded("ListTargetsResp.default_target", MAX_TARGET_NAME_LEN)?;
        validate_target_name(&default_target, true)?;
        let count = r.read_count_bounded(
            "ListTargetsResp.targets",
            MAX_TARGETS,
            MIN_TARGET_INFO_WIRE_BYTES,
        )?;
        let mut targets = Vec::with_capacity(count);
        for _ in 0..count {
            targets.push(TargetInfo::decode(r)?);
        }
        Ok(Self {
            default_target,
            targets,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingReq {
    pub timestamp_ns: u64,
    pub seq: u64,
}

impl PingReq {
    pub fn encode(&self, w: &mut BufWriter) {
        w.write_u64(self.timestamp_ns);
        w.write_u64(self.seq);
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self {
            timestamp_ns: r.read_u64()?,
            seq: r.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PongResp {
    pub timestamp_ns: u64,
    pub seq: u64,
    pub server_time_ns: u64,
}

impl PongResp {
    pub fn encode(&self, w: &mut BufWriter) {
        w.write_u64(self.timestamp_ns);
        w.write_u64(self.seq);
        w.write_u64(self.server_time_ns);
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self {
            timestamp_ns: r.read_u64()?,
            seq: r.read_u64()?,
            server_time_ns: r.read_u64()?,
        })
    }
}

// ============================================================================
// Metadata & Batch Directory Operations
// ============================================================================

/// Computes the serialized byte size of a `MetaEntry` page (`META_PAGE_HEADER_BYTES + sum(wire_len)`)
/// and verifies it does not exceed `MAX_META_PAGE_BYTES` BEFORE growing the encoder buffer.
fn checked_meta_page_wire_bytes(what: &'static str, entries: &[MetaEntry]) -> ProtoResult<usize> {
    let mut total = META_PAGE_HEADER_BYTES;
    for e in entries {
        total = total
            .checked_add(e.wire_len())
            .ok_or(ProtoError::LimitExceeded {
                what,
                value: usize::MAX,
                max: MAX_META_PAGE_BYTES as usize,
            })?;
        if total > MAX_META_PAGE_BYTES as usize {
            return Err(ProtoError::LimitExceeded {
                what,
                value: total,
                max: MAX_META_PAGE_BYTES as usize,
            });
        }
    }
    Ok(total)
}

/// Paginates `entries` starting at 0-based index `cursor` under a strict wire byte budget
/// (`max_bytes == 0` defaults to `MAX_META_PAGE_BYTES`). Returns `(page_slice, next_cursor)`
/// where `next_cursor == 0` signals the final page.
pub fn paginate_meta_entries(
    entries: &[MetaEntry],
    cursor: u64,
    max_bytes: u32,
) -> (&[MetaEntry], u64) {
    let start = usize::try_from(cursor).unwrap_or(entries.len());
    if start >= entries.len() {
        return (&[], 0);
    }
    let budget = if max_bytes == 0 {
        MAX_META_PAGE_BYTES as usize
    } else {
        (max_bytes.min(MAX_META_PAGE_BYTES) as usize).max(META_PAGE_HEADER_BYTES)
    };
    let mut used = META_PAGE_HEADER_BYTES;
    let mut end = start;
    while end < entries.len() {
        let item_len = entries[end].wire_len();
        if end > start && used.saturating_add(item_len) > budget {
            break;
        }
        if used.saturating_add(item_len) > MAX_META_PAGE_BYTES as usize {
            break;
        }
        used = used.saturating_add(item_len);
        end += 1;
    }
    let next_cursor = if end < entries.len() { end as u64 } else { 0 };
    (&entries[start..end], next_cursor)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetMetaTreeReq {
    pub root_fid: u64,
    /// `0` means unlimited recursion depth.
    pub max_depth: u32,
    /// Pagination cursor (`0` for first page; pass previous `GetMetaTreeResp::next_cursor` to resume).
    pub cursor: u64,
    /// Maximum serialized bytes per page (`0` = default `MAX_META_PAGE_BYTES`).
    pub max_bytes: u32,
}

impl GetMetaTreeReq {
    pub fn validate(&self) -> ProtoResult<()> {
        if self.root_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("GetMetaTreeReq.root_fid"));
        }
        if self.max_bytes > MAX_META_PAGE_BYTES {
            return Err(ProtoError::LimitExceeded {
                what: "GetMetaTreeReq.max_bytes",
                value: self.max_bytes as usize,
                max: MAX_META_PAGE_BYTES as usize,
            });
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.write_u64(self.root_fid);
        w.write_u32(self.max_depth);
        w.write_u64(self.cursor);
        w.write_u32(self.max_bytes);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let req = Self {
            root_fid: r.read_u64()?,
            max_depth: r.read_u32()?,
            cursor: r.read_u64()?,
            max_bytes: r.read_u32()?,
        };
        req.validate()?;
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetMetaTreeResp {
    pub root_fid: u64,
    /// Monotonic server sequence captured BEFORE walking the tree so concurrent events have
    /// `event_seq > snapshot_seq` and can be safely reconciled without gaps.
    pub snapshot_seq: u64,
    /// `0` when all entries have been delivered; non-zero cursor to request the next page.
    pub next_cursor: u64,
    pub entries: Vec<MetaEntry>,
}

impl GetMetaTreeResp {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.root_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("GetMetaTreeResp.root_fid"));
        }
        if self.entries.len() > MAX_META_TREE_ENTRIES {
            return Err(ProtoError::LimitExceeded {
                what: "GetMetaTreeResp.entries",
                value: self.entries.len(),
                max: MAX_META_TREE_ENTRIES,
            });
        }
        let total = checked_meta_page_wire_bytes("GetMetaTreeResp.wire_bytes", &self.entries)?;
        w.reserve(total);
        w.write_u64(self.root_fid);
        w.write_u64(self.snapshot_seq);
        w.write_u64(self.next_cursor);
        w.write_u32(self.entries.len() as u32);
        for e in &self.entries {
            e.encode(w)?;
        }
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        if r.remaining() > MAX_META_PAGE_BYTES as usize {
            return Err(ProtoError::LimitExceeded {
                what: "GetMetaTreeResp.wire_bytes",
                value: r.remaining(),
                max: MAX_META_PAGE_BYTES as usize,
            });
        }
        let root_fid = r.read_u64()?;
        if root_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("GetMetaTreeResp.root_fid"));
        }
        let snapshot_seq = r.read_u64()?;
        let next_cursor = r.read_u64()?;
        let count = r.read_count_bounded(
            "GetMetaTreeResp.entries",
            MAX_META_TREE_ENTRIES,
            MIN_META_ENTRY_WIRE_BYTES,
        )?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(MetaEntry::decode(r)?);
        }
        Ok(Self {
            root_fid,
            snapshot_seq,
            next_cursor,
            entries,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadDirReq {
    pub dir_fid: u64,
    /// Pagination cursor (`0` for first page; pass previous `ReadDirResp::next_cursor` to resume).
    pub cursor: u64,
    /// Maximum serialized bytes per page (`0` = default `MAX_META_PAGE_BYTES`).
    pub max_bytes: u32,
}

impl ReadDirReq {
    pub fn validate(&self) -> ProtoResult<()> {
        if self.dir_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("ReadDirReq.dir_fid"));
        }
        if self.max_bytes > MAX_META_PAGE_BYTES {
            return Err(ProtoError::LimitExceeded {
                what: "ReadDirReq.max_bytes",
                value: self.max_bytes as usize,
                max: MAX_META_PAGE_BYTES as usize,
            });
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.write_u64(self.dir_fid);
        w.write_u64(self.cursor);
        w.write_u32(self.max_bytes);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let req = Self {
            dir_fid: r.read_u64()?,
            cursor: r.read_u64()?,
            max_bytes: r.read_u32()?,
        };
        req.validate()?;
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadDirResp {
    pub dir_fid: u64,
    pub snapshot_seq: u64,
    /// `0` when complete; non-zero cursor to request the next page.
    pub next_cursor: u64,
    pub entries: Vec<MetaEntry>,
}

impl ReadDirResp {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.dir_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("ReadDirResp.dir_fid"));
        }
        if self.entries.len() > MAX_READ_DIR_ENTRIES {
            return Err(ProtoError::LimitExceeded {
                what: "ReadDirResp.entries",
                value: self.entries.len(),
                max: MAX_READ_DIR_ENTRIES,
            });
        }
        let total = checked_meta_page_wire_bytes("ReadDirResp.wire_bytes", &self.entries)?;
        w.reserve(total);
        w.write_u64(self.dir_fid);
        w.write_u64(self.snapshot_seq);
        w.write_u64(self.next_cursor);
        w.write_u32(self.entries.len() as u32);
        for e in &self.entries {
            e.encode(w)?;
        }
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        if r.remaining() > MAX_META_PAGE_BYTES as usize {
            return Err(ProtoError::LimitExceeded {
                what: "ReadDirResp.wire_bytes",
                value: r.remaining(),
                max: MAX_META_PAGE_BYTES as usize,
            });
        }
        let dir_fid = r.read_u64()?;
        if dir_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("ReadDirResp.dir_fid"));
        }
        let snapshot_seq = r.read_u64()?;
        let next_cursor = r.read_u64()?;
        let count = r.read_count_bounded(
            "ReadDirResp.entries",
            MAX_READ_DIR_ENTRIES,
            MIN_META_ENTRY_WIRE_BYTES,
        )?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(MetaEntry::decode(r)?);
        }
        Ok(Self {
            dir_fid,
            snapshot_seq,
            next_cursor,
            entries,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetDirPackReq {
    pub dir_fid: u64,
    pub max_file_size: u32,
    pub budget_bytes: u32,
}

impl GetDirPackReq {
    pub fn validate(&self) -> ProtoResult<()> {
        if self.dir_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("GetDirPackReq.dir_fid"));
        }
        if self.max_file_size > MAX_DIR_PACK_FILE_SIZE {
            return Err(ProtoError::LimitExceeded {
                what: "GetDirPackReq.max_file_size",
                value: self.max_file_size as usize,
                max: MAX_DIR_PACK_FILE_SIZE as usize,
            });
        }
        if self.budget_bytes > MAX_DIR_PACK_BUDGET {
            return Err(ProtoError::LimitExceeded {
                what: "GetDirPackReq.budget_bytes",
                value: self.budget_bytes as usize,
                max: MAX_DIR_PACK_BUDGET as usize,
            });
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.write_u64(self.dir_fid);
        w.write_u32(self.max_file_size);
        w.write_u32(self.budget_bytes);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let req = Self {
            dir_fid: r.read_u64()?,
            max_file_size: r.read_u32()?,
            budget_bytes: r.read_u32()?,
        };
        req.validate()?;
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirPackEntry {
    pub fid: u64,
    pub change_seq: u64,
    pub size: u64,
    pub data: Vec<u8>,
}

impl DirPackEntry {
    pub fn validate(&self) -> ProtoResult<()> {
        if self.fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("DirPackEntry.fid"));
        }
        if self.data.len() > MAX_DIR_PACK_FILE_SIZE as usize {
            return Err(ProtoError::LimitExceeded {
                what: "DirPackEntry.data",
                value: self.data.len(),
                max: MAX_DIR_PACK_FILE_SIZE as usize,
            });
        }
        if self.data.len() as u64 != self.size {
            return Err(ProtoError::LengthMismatch {
                what: "DirPackEntry.size",
                expected: self.size,
                actual: self.data.len(),
            });
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.write_u64(self.fid);
        w.write_u64(self.change_seq);
        w.write_u64(self.size);
        w.write_bytes(&self.data)?;
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let fid = r.read_u64()?;
        let change_seq = r.read_u64()?;
        let size = r.read_u64()?;
        let data = r.read_bytes_bounded("DirPackEntry.data", MAX_DIR_PACK_FILE_SIZE as usize)?;
        let entry = Self {
            fid,
            change_seq,
            size,
            data,
        };
        entry.validate()?;
        Ok(entry)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetDirPackResp {
    pub dir_fid: u64,
    pub truncated: bool,
    pub entries: Vec<DirPackEntry>,
}

impl GetDirPackResp {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.dir_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("GetDirPackResp.dir_fid"));
        }
        if self.entries.len() > MAX_DIR_PACK_FILES {
            return Err(ProtoError::LimitExceeded {
                what: "GetDirPackResp.entries",
                value: self.entries.len(),
                max: MAX_DIR_PACK_FILES,
            });
        }
        let mut total_bytes = 0usize;
        for e in &self.entries {
            e.validate()?;
            total_bytes = total_bytes
                .checked_add(e.data.len())
                .ok_or(ProtoError::LimitExceeded {
                    what: "GetDirPackResp.total_bytes",
                    value: usize::MAX,
                    max: MAX_DIR_PACK_BUDGET as usize,
                })?;
            if total_bytes > MAX_DIR_PACK_BUDGET as usize {
                return Err(ProtoError::LimitExceeded {
                    what: "GetDirPackResp.total_bytes",
                    value: total_bytes,
                    max: MAX_DIR_PACK_BUDGET as usize,
                });
            }
        }
        let wire_bytes = 13usize
            .saturating_add(self.entries.len().saturating_mul(MIN_DIR_PACK_ENTRY_WIRE_BYTES))
            .saturating_add(total_bytes);
        w.reserve(wire_bytes);
        w.write_u64(self.dir_fid);
        w.write_bool(self.truncated);
        w.write_u32(self.entries.len() as u32);
        for e in &self.entries {
            e.encode(w)?;
        }
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let dir_fid = r.read_u64()?;
        if dir_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("GetDirPackResp.dir_fid"));
        }
        let truncated = r.read_bool()?;
        let count = r.read_count_bounded(
            "GetDirPackResp.entries",
            MAX_DIR_PACK_FILES,
            MIN_DIR_PACK_ENTRY_WIRE_BYTES,
        )?;
        let mut entries = Vec::with_capacity(count);
        let mut total_bytes = 0usize;
        for _ in 0..count {
            let entry = DirPackEntry::decode(r)?;
            total_bytes = total_bytes
                .checked_add(entry.data.len())
                .ok_or(ProtoError::LimitExceeded {
                    what: "GetDirPackResp.total_bytes",
                    value: usize::MAX,
                    max: MAX_DIR_PACK_BUDGET as usize,
                })?;
            if total_bytes > MAX_DIR_PACK_BUDGET as usize {
                return Err(ProtoError::LimitExceeded {
                    what: "GetDirPackResp.total_bytes",
                    value: total_bytes,
                    max: MAX_DIR_PACK_BUDGET as usize,
                });
            }
            entries.push(entry);
        }
        Ok(Self {
            dir_fid,
            truncated,
            entries,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatReq {
    pub fid: u64,
}

impl StatReq {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("StatReq.fid"));
        }
        w.write_u64(self.fid);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let fid = r.read_u64()?;
        if fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("StatReq.fid"));
        }
        Ok(Self { fid })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatResp {
    pub entry: MetaEntry,
}

impl StatResp {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.entry.encode(w)
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self {
            entry: MetaEntry::decode(r)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupReq {
    pub parent_fid: u64,
    pub name: String,
}

impl LookupReq {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("LookupReq.parent_fid"));
        }
        validate_entry_name(&self.name)?;
        w.write_u64(self.parent_fid);
        w.write_str(&self.name)?;
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let parent_fid = r.read_u64()?;
        if parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("LookupReq.parent_fid"));
        }
        let name = r.read_str_bounded("LookupReq.name", MAX_NAME_LEN)?;
        validate_entry_name(&name)?;
        Ok(Self { parent_fid, name })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupResp {
    pub entry: MetaEntry,
}

impl LookupResp {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.entry.encode(w)
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self {
            entry: MetaEntry::decode(r)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatFsReq;

impl StatFsReq {
    pub fn encode(&self, _w: &mut BufWriter) {}

    pub fn decode(_r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatFsResp {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub avail_bytes: u64,
    pub total_files: u64,
    pub free_files: u64,
    pub block_size: u32,
}

impl StatFsResp {
    pub fn encode(&self, w: &mut BufWriter) {
        w.write_u64(self.total_bytes);
        w.write_u64(self.free_bytes);
        w.write_u64(self.avail_bytes);
        w.write_u64(self.total_files);
        w.write_u64(self.free_files);
        w.write_u32(self.block_size);
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self {
            total_bytes: r.read_u64()?,
            free_bytes: r.read_u64()?,
            avail_bytes: r.read_u64()?,
            total_files: r.read_u64()?,
            free_files: r.read_u64()?,
            block_size: r.read_u32()?,
        })
    }
}

// ============================================================================
// Data I/O & Filesystem Mutations
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PReadReq {
    pub fid: u64,
    pub offset: u64,
    pub len: u32,
}

impl PReadReq {
    pub fn validate(&self) -> ProtoResult<()> {
        if self.fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("PReadReq.fid"));
        }
        if self.len > MAX_PREAD_LEN {
            return Err(ProtoError::LimitExceeded {
                what: "PReadReq.len",
                value: self.len as usize,
                max: MAX_PREAD_LEN as usize,
            });
        }
        if self.offset.checked_add(self.len as u64).is_none() {
            return Err(ProtoError::OffsetOverflow);
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.write_u64(self.fid);
        w.write_u64(self.offset);
        w.write_u32(self.len);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let req = Self {
            fid: r.read_u64()?,
            offset: r.read_u64()?,
            len: r.read_u32()?,
        };
        req.validate()?;
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PReadResp {
    pub change_seq: u64,
    pub eof: bool,
    pub data: Vec<u8>,
}

impl PReadResp {
    /// Encodes a `PReadResp` frame directly from a borrowed byte slice with a single payload allocation.
    pub fn encode_borrowed_frame(
        req_id: u64,
        change_seq: u64,
        eof: bool,
        data: &[u8],
        try_compress: bool,
    ) -> ProtoResult<WireFrame> {
        if data.len() > MAX_PREAD_LEN as usize {
            return Err(ProtoError::LimitExceeded {
                what: "PReadResp.data",
                value: data.len(),
                max: MAX_PREAD_LEN as usize,
            });
        }
        let mut w = BufWriter::with_capacity(13 + data.len());
        w.write_u64(change_seq);
        w.write_bool(eof);
        w.write_bytes(data)?;
        WireFrame::build(
            OpCode::PRead,
            frame_flags::RESPONSE,
            req_id,
            w.into_vec(),
            try_compress,
        )
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.data.len() > MAX_PREAD_LEN as usize {
            return Err(ProtoError::LimitExceeded {
                what: "PReadResp.data",
                value: self.data.len(),
                max: MAX_PREAD_LEN as usize,
            });
        }
        w.reserve(13 + self.data.len());
        w.write_u64(self.change_seq);
        w.write_bool(self.eof);
        w.write_bytes(&self.data)?;
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let change_seq = r.read_u64()?;
        let eof = r.read_bool()?;
        let data = r.read_bytes_bounded("PReadResp.data", MAX_PREAD_LEN as usize)?;
        Ok(Self {
            change_seq,
            eof,
            data,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PWriteReq {
    pub fid: u64,
    pub offset: u64,
    pub flags: u32,
    pub data: Vec<u8>,
}

impl PWriteReq {
    fn validate_parts(fid: u64, offset: u64, flags: u32, data_len: usize) -> ProtoResult<()> {
        if fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("PWriteReq.fid"));
        }
        if (flags & !pwrite_flags::KNOWN_MASK) != 0 {
            return Err(ProtoError::InvalidPWriteFlags(flags));
        }
        if data_len > MAX_PWRITE_LEN as usize {
            return Err(ProtoError::LimitExceeded {
                what: "PWriteReq.data",
                value: data_len,
                max: MAX_PWRITE_LEN as usize,
            });
        }
        if offset.checked_add(data_len as u64).is_none() {
            return Err(ProtoError::OffsetOverflow);
        }
        Ok(())
    }

    pub fn validate(&self) -> ProtoResult<()> {
        Self::validate_parts(self.fid, self.offset, self.flags, self.data.len())
    }

    /// Encodes a `PWrite` request frame directly from a borrowed byte slice, avoiding any
    /// intermediate `Vec<u8>` clone and pre-reserving the exact payload size (`24 + data.len()`).
    pub fn encode_borrowed_frame(
        req_id: u64,
        fid: u64,
        offset: u64,
        flags: u32,
        data: &[u8],
        try_compress: bool,
    ) -> ProtoResult<WireFrame> {
        Self::validate_parts(fid, offset, flags, data.len())?;
        let mut w = BufWriter::with_capacity(24 + data.len());
        w.write_u64(fid);
        w.write_u64(offset);
        w.write_u32(flags);
        w.write_bytes(data)?;
        WireFrame::build(
            OpCode::PWrite,
            frame_flags::NONE,
            req_id,
            w.into_vec(),
            try_compress,
        )
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.reserve(24 + self.data.len());
        w.write_u64(self.fid);
        w.write_u64(self.offset);
        w.write_u32(self.flags);
        w.write_bytes(&self.data)?;
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let fid = r.read_u64()?;
        let offset = r.read_u64()?;
        let flags = r.read_u32()?;
        let data = r.read_bytes_bounded("PWriteReq.data", MAX_PWRITE_LEN as usize)?;
        let req = Self {
            fid,
            offset,
            flags,
            data,
        };
        req.validate()?;
        Ok(req)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PWriteResp {
    pub written: u32,
    pub new_size: u64,
    pub change_seq: u64,
}

impl PWriteResp {
    pub fn encode(&self, w: &mut BufWriter) {
        w.write_u32(self.written);
        w.write_u64(self.new_size);
        w.write_u64(self.change_seq);
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self {
            written: r.read_u32()?,
            new_size: r.read_u64()?,
            change_seq: r.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateReq {
    pub parent_fid: u64,
    pub name: String,
    pub is_dir: bool,
    pub mode: u32,
    pub truncate: bool,
    pub exclusive: bool,
}

impl CreateReq {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("CreateReq.parent_fid"));
        }
        validate_entry_name(&self.name)?;
        w.write_u64(self.parent_fid);
        w.write_str(&self.name)?;
        w.write_bool(self.is_dir);
        w.write_u32(self.mode);
        w.write_bool(self.truncate);
        w.write_bool(self.exclusive);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let parent_fid = r.read_u64()?;
        if parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("CreateReq.parent_fid"));
        }
        let name = r.read_str_bounded("CreateReq.name", MAX_NAME_LEN)?;
        validate_entry_name(&name)?;
        let is_dir = r.read_bool()?;
        let mode = r.read_u32()?;
        let truncate = r.read_bool()?;
        let exclusive = r.read_bool()?;
        Ok(Self {
            parent_fid,
            name,
            is_dir,
            mode,
            truncate,
            exclusive,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateResp {
    pub entry: MetaEntry,
}

impl CreateResp {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.entry.encode(w)
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self {
            entry: MetaEntry::decode(r)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetSizeReq {
    pub fid: u64,
    pub new_size: u64,
}

impl SetSizeReq {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("SetSizeReq.fid"));
        }
        w.write_u64(self.fid);
        w.write_u64(self.new_size);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let fid = r.read_u64()?;
        if fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("SetSizeReq.fid"));
        }
        let new_size = r.read_u64()?;
        Ok(Self { fid, new_size })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetSizeResp {
    pub entry: MetaEntry,
}

impl SetSizeResp {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.entry.encode(w)
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self {
            entry: MetaEntry::decode(r)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetTimesReq {
    pub fid: u64,
    pub atime_ns: Option<i64>,
    pub mtime_ns: Option<i64>,
    pub ctime_ns: Option<i64>,
}

impl SetTimesReq {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("SetTimesReq.fid"));
        }
        w.write_u64(self.fid);
        w.write_opt_i64(self.atime_ns);
        w.write_opt_i64(self.mtime_ns);
        w.write_opt_i64(self.ctime_ns);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let fid = r.read_u64()?;
        if fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("SetTimesReq.fid"));
        }
        Ok(Self {
            fid,
            atime_ns: r.read_opt_i64()?,
            mtime_ns: r.read_opt_i64()?,
            ctime_ns: r.read_opt_i64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetTimesResp {
    pub entry: MetaEntry,
}

impl SetTimesResp {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.entry.encode(w)
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self {
            entry: MetaEntry::decode(r)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlushReq {
    pub fid: u64,
    pub sync_data: bool,
}

impl FlushReq {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("FlushReq.fid"));
        }
        w.write_u64(self.fid);
        w.write_bool(self.sync_data);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let fid = r.read_u64()?;
        if fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("FlushReq.fid"));
        }
        let sync_data = r.read_bool()?;
        Ok(Self { fid, sync_data })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlushResp {
    pub change_seq: u64,
    pub size: u64,
}

impl FlushResp {
    pub fn encode(&self, w: &mut BufWriter) {
        w.write_u64(self.change_seq);
        w.write_u64(self.size);
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self {
            change_seq: r.read_u64()?,
            size: r.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlinkReq {
    pub parent_fid: u64,
    pub name: String,
}

impl UnlinkReq {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("UnlinkReq.parent_fid"));
        }
        validate_entry_name(&self.name)?;
        w.write_u64(self.parent_fid);
        w.write_str(&self.name)?;
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let parent_fid = r.read_u64()?;
        if parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("UnlinkReq.parent_fid"));
        }
        let name = r.read_str_bounded("UnlinkReq.name", MAX_NAME_LEN)?;
        validate_entry_name(&name)?;
        Ok(Self { parent_fid, name })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlinkResp {
    pub fid: u64,
    pub change_seq: u64,
}

impl UnlinkResp {
    pub fn encode(&self, w: &mut BufWriter) {
        w.write_u64(self.fid);
        w.write_u64(self.change_seq);
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self {
            fid: r.read_u64()?,
            change_seq: r.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RmdirReq {
    pub parent_fid: u64,
    pub name: String,
}

impl RmdirReq {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("RmdirReq.parent_fid"));
        }
        validate_entry_name(&self.name)?;
        w.write_u64(self.parent_fid);
        w.write_str(&self.name)?;
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let parent_fid = r.read_u64()?;
        if parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("RmdirReq.parent_fid"));
        }
        let name = r.read_str_bounded("RmdirReq.name", MAX_NAME_LEN)?;
        validate_entry_name(&name)?;
        Ok(Self { parent_fid, name })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RmdirResp {
    pub fid: u64,
    pub change_seq: u64,
}

impl RmdirResp {
    pub fn encode(&self, w: &mut BufWriter) {
        w.write_u64(self.fid);
        w.write_u64(self.change_seq);
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        Ok(Self {
            fid: r.read_u64()?,
            change_seq: r.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameReq {
    pub old_parent_fid: u64,
    pub old_name: String,
    pub new_parent_fid: u64,
    pub new_name: String,
    pub replace_if_exists: bool,
}

impl RenameReq {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.old_parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("RenameReq.old_parent_fid"));
        }
        if self.new_parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("RenameReq.new_parent_fid"));
        }
        validate_entry_name(&self.old_name)?;
        validate_entry_name(&self.new_name)?;
        w.write_u64(self.old_parent_fid);
        w.write_str(&self.old_name)?;
        w.write_u64(self.new_parent_fid);
        w.write_str(&self.new_name)?;
        w.write_bool(self.replace_if_exists);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let old_parent_fid = r.read_u64()?;
        if old_parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("RenameReq.old_parent_fid"));
        }
        let old_name = r.read_str_bounded("RenameReq.old_name", MAX_NAME_LEN)?;
        validate_entry_name(&old_name)?;
        let new_parent_fid = r.read_u64()?;
        if new_parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("RenameReq.new_parent_fid"));
        }
        let new_name = r.read_str_bounded("RenameReq.new_name", MAX_NAME_LEN)?;
        validate_entry_name(&new_name)?;
        let replace_if_exists = r.read_bool()?;
        Ok(Self {
            old_parent_fid,
            old_name,
            new_parent_fid,
            new_name,
            replace_if_exists,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameResp {
    pub entry: MetaEntry,
    /// FID of the destination entry overwritten by rename (if any), so client evicts it immediately.
    pub replaced_fid: Option<u64>,
}

impl RenameResp {
    pub fn validate(&self) -> ProtoResult<()> {
        validate_meta_entry(&self.entry)?;
        if let Some(rfid) = self.replaced_fid {
            if rfid == INVALID_FID || rfid == ROOT_FID || rfid == self.entry.fid {
                return Err(ProtoError::InvalidFid("RenameResp.replaced_fid"));
            }
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        self.entry.encode(w)?;
        w.write_opt_u64(self.replaced_fid);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let entry = MetaEntry::decode(r)?;
        let replaced_fid = r.read_opt_u64()?;
        let resp = Self {
            entry,
            replaced_fid,
        };
        resp.validate()?;
        Ok(resp)
    }
}

// ============================================================================
// Server -> Client Async Push Events (Control Stream, req_id = 0, FLAG_EVENT)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvtUpsert {
    pub event_seq: u64,
    pub entry: MetaEntry,
    /// Optional inline file bytes for regular files `<= MAX_INLINE_EVENT_BYTES` (8 KiB).
    pub inline_data: Option<Vec<u8>>,
}

impl EvtUpsert {
    pub fn validate(&self) -> ProtoResult<()> {
        validate_meta_entry(&self.entry)?;
        if let Some(ref data) = self.inline_data {
            if self.entry.is_dir {
                return Err(ProtoError::LimitExceeded {
                    what: "EvtUpsert.inline_data(dir)",
                    value: data.len(),
                    max: 0,
                });
            }
            if data.len() > MAX_INLINE_EVENT_BYTES {
                return Err(ProtoError::LimitExceeded {
                    what: "EvtUpsert.inline_data",
                    value: data.len(),
                    max: MAX_INLINE_EVENT_BYTES,
                });
            }
            if data.len() as u64 != self.entry.size {
                return Err(ProtoError::LengthMismatch {
                    what: "EvtUpsert.inline_data",
                    expected: self.entry.size,
                    actual: data.len(),
                });
            }
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.write_u64(self.event_seq);
        self.entry.encode(w)?;
        match &self.inline_data {
            None => w.write_bool(false),
            Some(bytes) => {
                w.write_bool(true);
                w.write_bytes(bytes)?;
            }
        }
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let event_seq = r.read_u64()?;
        let entry = MetaEntry::decode(r)?;
        let has_inline = r.read_bool()?;
        let inline_data = if has_inline {
            Some(r.read_bytes_bounded("EvtUpsert.inline_data", MAX_INLINE_EVENT_BYTES)?)
        } else {
            None
        };
        let evt = Self {
            event_seq,
            entry,
            inline_data,
        };
        evt.validate()?;
        Ok(evt)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvtDelete {
    pub event_seq: u64,
    /// Deleted FID if known (`INVALID_FID` = 0 if unknown; client still removes `(parent_fid, name)`).
    pub fid: u64,
    pub parent_fid: u64,
    pub name: String,
}

impl EvtDelete {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("EvtDelete.parent_fid"));
        }
        validate_entry_name(&self.name)?;
        w.write_u64(self.event_seq);
        w.write_u64(self.fid);
        w.write_u64(self.parent_fid);
        w.write_str(&self.name)?;
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let event_seq = r.read_u64()?;
        let fid = r.read_u64()?;
        let parent_fid = r.read_u64()?;
        if parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("EvtDelete.parent_fid"));
        }
        let name = r.read_str_bounded("EvtDelete.name", MAX_NAME_LEN)?;
        validate_entry_name(&name)?;
        Ok(Self {
            event_seq,
            fid,
            parent_fid,
            name,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvtRename {
    pub event_seq: u64,
    pub fid: u64,
    pub old_parent_fid: u64,
    pub old_name: String,
    pub new_parent_fid: u64,
    pub new_name: String,
    pub replaced_fid: Option<u64>,
    pub entry: Option<MetaEntry>,
}

impl EvtRename {
    pub fn validate(&self) -> ProtoResult<()> {
        if self.fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("EvtRename.fid"));
        }
        if self.old_parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("EvtRename.old_parent_fid"));
        }
        if self.new_parent_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("EvtRename.new_parent_fid"));
        }
        validate_entry_name(&self.old_name)?;
        validate_entry_name(&self.new_name)?;
        if let Some(rfid) = self.replaced_fid {
            if rfid == INVALID_FID || rfid == ROOT_FID || rfid == self.fid {
                return Err(ProtoError::InvalidFid("EvtRename.replaced_fid"));
            }
        }
        if let Some(ref e) = self.entry {
            validate_meta_entry(e)?;
            if e.fid != self.fid {
                return Err(ProtoError::InvalidFid("EvtRename.entry.fid mismatch"));
            }
            if e.parent_fid != self.new_parent_fid {
                return Err(ProtoError::InvalidFid(
                    "EvtRename.entry.parent_fid mismatch",
                ));
            }
            if e.name != self.new_name {
                return Err(ProtoError::InvalidEntryName(e.name.clone()));
            }
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.write_u64(self.event_seq);
        w.write_u64(self.fid);
        w.write_u64(self.old_parent_fid);
        w.write_str(&self.old_name)?;
        w.write_u64(self.new_parent_fid);
        w.write_str(&self.new_name)?;
        w.write_opt_u64(self.replaced_fid);
        match &self.entry {
            None => w.write_bool(false),
            Some(e) => {
                w.write_bool(true);
                e.encode(w)?;
            }
        }
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let event_seq = r.read_u64()?;
        let fid = r.read_u64()?;
        let old_parent_fid = r.read_u64()?;
        let old_name = r.read_str_bounded("EvtRename.old_name", MAX_NAME_LEN)?;
        let new_parent_fid = r.read_u64()?;
        let new_name = r.read_str_bounded("EvtRename.new_name", MAX_NAME_LEN)?;
        let replaced_fid = r.read_opt_u64()?;
        let entry = if r.read_bool()? {
            Some(MetaEntry::decode(r)?)
        } else {
            None
        };
        let evt = Self {
            event_seq,
            fid,
            old_parent_fid,
            old_name,
            new_parent_fid,
            new_name,
            replaced_fid,
            entry,
        };
        evt.validate()?;
        Ok(evt)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvtResyncDir {
    pub event_seq: u64,
    /// Directory FID to resync (`ROOT_FID` when `full_tree` is true).
    pub dir_fid: u64,
    /// When `true` (e.g. `FAN_Q_OVERFLOW` / `IN_Q_OVERFLOW`), client must re-fetch full `GET_META_TREE`.
    pub full_tree: bool,
}

impl EvtResyncDir {
    pub fn validate(&self) -> ProtoResult<()> {
        if self.dir_fid == INVALID_FID {
            return Err(ProtoError::InvalidFid("EvtResyncDir.dir_fid"));
        }
        if self.full_tree && self.dir_fid != ROOT_FID {
            return Err(ProtoError::InvalidFid(
                "EvtResyncDir.dir_fid must be ROOT_FID when full_tree=true",
            ));
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        self.validate()?;
        w.write_u64(self.event_seq);
        w.write_u64(self.dir_fid);
        w.write_bool(self.full_tree);
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let evt = Self {
            event_seq: r.read_u64()?,
            dir_fid: r.read_u64()?,
            full_tree: r.read_bool()?,
        };
        evt.validate()?;
        Ok(evt)
    }
}

// ============================================================================
// ErrorPayload Codec
// ============================================================================

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl ErrorPayload {
    pub fn encode(&self, w: &mut BufWriter) -> ProtoResult<()> {
        if self.code == LanError::Ok {
            return Err(ProtoError::InvalidErrorCodeInErrorFrame);
        }
        w.write_u32(self.code.as_u32());
        w.write_str(truncate_utf8(&self.message, MAX_NAME_LEN))?;
        Ok(())
    }

    pub fn decode(r: &mut BufReader<'_>) -> ProtoResult<Self> {
        let raw_code = r.read_u32()?;
        let code = LanError::from_u32(raw_code).ok_or(ProtoError::UnknownErrorCode(raw_code))?;
        if code == LanError::Ok {
            return Err(ProtoError::InvalidErrorCodeInErrorFrame);
        }
        let message = r.read_str_bounded("ErrorPayload.message", MAX_NAME_LEN)?;
        Ok(Self { code, message })
    }

    pub fn encode_frame(&self, req_op: OpCode, req_id: u64) -> ProtoResult<WireFrame> {
        let mut w = BufWriter::new();
        self.encode(&mut w)?;
        WireFrame::build(
            req_op.response_op(),
            frame_flags::RESPONSE | frame_flags::ERROR,
            req_id,
            w.into_vec(),
            false,
        )
    }
}

// ============================================================================
// Typed High-Level Request / Response / Event Enums
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Hello(HelloReq),
    Ping(PingReq),
    ListTargets(ListTargetsReq),
    GetMetaTree(GetMetaTreeReq),
    ReadDir(ReadDirReq),
    GetDirPack(GetDirPackReq),
    Stat(StatReq),
    Lookup(LookupReq),
    StatFs(StatFsReq),
    PRead(PReadReq),
    PWrite(PWriteReq),
    Create(CreateReq),
    SetSize(SetSizeReq),
    SetTimes(SetTimesReq),
    Flush(FlushReq),
    Unlink(UnlinkReq),
    Rmdir(RmdirReq),
    Rename(RenameReq),
}

impl Request {
    pub const fn op_code(&self) -> OpCode {
        match self {
            Self::Hello(_) => OpCode::Hello,
            Self::Ping(_) => OpCode::Ping,
            Self::ListTargets(_) => OpCode::ListTargets,
            Self::GetMetaTree(_) => OpCode::GetMetaTree,
            Self::ReadDir(_) => OpCode::ReadDir,
            Self::GetDirPack(_) => OpCode::GetDirPack,
            Self::Stat(_) => OpCode::Stat,
            Self::Lookup(_) => OpCode::Lookup,
            Self::StatFs(_) => OpCode::StatFs,
            Self::PRead(_) => OpCode::PRead,
            Self::PWrite(_) => OpCode::PWrite,
            Self::Create(_) => OpCode::Create,
            Self::SetSize(_) => OpCode::SetSize,
            Self::SetTimes(_) => OpCode::SetTimes,
            Self::Flush(_) => OpCode::Flush,
            Self::Unlink(_) => OpCode::Unlink,
            Self::Rmdir(_) => OpCode::Rmdir,
            Self::Rename(_) => OpCode::Rename,
        }
    }

    pub fn encode_frame(&self, req_id: u64, try_compress: bool) -> ProtoResult<WireFrame> {
        let mut w = BufWriter::new();
        match self {
            Self::Hello(v) => v.encode(&mut w)?,
            Self::Ping(v) => v.encode(&mut w),
            Self::ListTargets(v) => v.encode(&mut w)?,
            Self::GetMetaTree(v) => v.encode(&mut w)?,
            Self::ReadDir(v) => v.encode(&mut w)?,
            Self::GetDirPack(v) => v.encode(&mut w)?,
            Self::Stat(v) => v.encode(&mut w)?,
            Self::Lookup(v) => v.encode(&mut w)?,
            Self::StatFs(v) => v.encode(&mut w),
            Self::PRead(v) => v.encode(&mut w)?,
            Self::PWrite(v) => v.encode(&mut w)?,
            Self::Create(v) => v.encode(&mut w)?,
            Self::SetSize(v) => v.encode(&mut w)?,
            Self::SetTimes(v) => v.encode(&mut w)?,
            Self::Flush(v) => v.encode(&mut w)?,
            Self::Unlink(v) => v.encode(&mut w)?,
            Self::Rmdir(v) => v.encode(&mut w)?,
            Self::Rename(v) => v.encode(&mut w)?,
        }
        WireFrame::build(
            self.op_code(),
            frame_flags::NONE,
            req_id,
            w.into_vec(),
            try_compress,
        )
    }

    pub fn decode_payload(op: OpCode, bytes: &[u8]) -> ProtoResult<Self> {
        let mut r = BufReader::new(bytes);
        let req = match op {
            OpCode::Hello => Self::Hello(HelloReq::decode(&mut r)?),
            OpCode::Ping => Self::Ping(PingReq::decode(&mut r)?),
            OpCode::ListTargets => Self::ListTargets(ListTargetsReq::decode(&mut r)?),
            OpCode::GetMetaTree => Self::GetMetaTree(GetMetaTreeReq::decode(&mut r)?),
            OpCode::ReadDir => Self::ReadDir(ReadDirReq::decode(&mut r)?),
            OpCode::GetDirPack => Self::GetDirPack(GetDirPackReq::decode(&mut r)?),
            OpCode::Stat => Self::Stat(StatReq::decode(&mut r)?),
            OpCode::Lookup => Self::Lookup(LookupReq::decode(&mut r)?),
            OpCode::StatFs => Self::StatFs(StatFsReq::decode(&mut r)?),
            OpCode::PRead => Self::PRead(PReadReq::decode(&mut r)?),
            OpCode::PWrite => Self::PWrite(PWriteReq::decode(&mut r)?),
            OpCode::Create => Self::Create(CreateReq::decode(&mut r)?),
            OpCode::SetSize => Self::SetSize(SetSizeReq::decode(&mut r)?),
            OpCode::SetTimes => Self::SetTimes(SetTimesReq::decode(&mut r)?),
            OpCode::Flush => Self::Flush(FlushReq::decode(&mut r)?),
            OpCode::Unlink => Self::Unlink(UnlinkReq::decode(&mut r)?),
            OpCode::Rmdir => Self::Rmdir(RmdirReq::decode(&mut r)?),
            OpCode::Rename => Self::Rename(RenameReq::decode(&mut r)?),
            _ => {
                return Err(ProtoError::InvalidFlags {
                    op: op.as_u16(),
                    flags: frame_flags::NONE,
                    req_id: 0,
                })
            }
        };
        r.finish()?;
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    HelloAck(HelloAck),
    Pong(PongResp),
    ListTargets(ListTargetsResp),
    GetMetaTree(GetMetaTreeResp),
    ReadDir(ReadDirResp),
    GetDirPack(GetDirPackResp),
    Stat(StatResp),
    Lookup(LookupResp),
    StatFs(StatFsResp),
    PRead(PReadResp),
    PWrite(PWriteResp),
    Create(CreateResp),
    SetSize(SetSizeResp),
    SetTimes(SetTimesResp),
    Flush(FlushResp),
    Unlink(UnlinkResp),
    Rmdir(RmdirResp),
    Rename(RenameResp),
}

impl Response {
    pub const fn op_code(&self) -> OpCode {
        match self {
            Self::HelloAck(_) => OpCode::HelloAck,
            Self::Pong(_) => OpCode::Pong,
            Self::ListTargets(_) => OpCode::ListTargets,
            Self::GetMetaTree(_) => OpCode::GetMetaTree,
            Self::ReadDir(_) => OpCode::ReadDir,
            Self::GetDirPack(_) => OpCode::GetDirPack,
            Self::Stat(_) => OpCode::Stat,
            Self::Lookup(_) => OpCode::Lookup,
            Self::StatFs(_) => OpCode::StatFs,
            Self::PRead(_) => OpCode::PRead,
            Self::PWrite(_) => OpCode::PWrite,
            Self::Create(_) => OpCode::Create,
            Self::SetSize(_) => OpCode::SetSize,
            Self::SetTimes(_) => OpCode::SetTimes,
            Self::Flush(_) => OpCode::Flush,
            Self::Unlink(_) => OpCode::Unlink,
            Self::Rmdir(_) => OpCode::Rmdir,
            Self::Rename(_) => OpCode::Rename,
        }
    }

    pub fn encode_frame(&self, req_id: u64, try_compress: bool) -> ProtoResult<WireFrame> {
        let mut w = BufWriter::new();
        match self {
            Self::HelloAck(v) => v.encode(&mut w)?,
            Self::Pong(v) => v.encode(&mut w),
            Self::ListTargets(v) => v.encode(&mut w)?,
            Self::GetMetaTree(v) => v.encode(&mut w)?,
            Self::ReadDir(v) => v.encode(&mut w)?,
            Self::GetDirPack(v) => v.encode(&mut w)?,
            Self::Stat(v) => v.encode(&mut w)?,
            Self::Lookup(v) => v.encode(&mut w)?,
            Self::StatFs(v) => v.encode(&mut w),
            Self::PRead(v) => v.encode(&mut w)?,
            Self::PWrite(v) => v.encode(&mut w),
            Self::Create(v) => v.encode(&mut w)?,
            Self::SetSize(v) => v.encode(&mut w)?,
            Self::SetTimes(v) => v.encode(&mut w)?,
            Self::Flush(v) => v.encode(&mut w),
            Self::Unlink(v) => v.encode(&mut w),
            Self::Rmdir(v) => v.encode(&mut w),
            Self::Rename(v) => v.encode(&mut w)?,
        }
        WireFrame::build(
            self.op_code(),
            frame_flags::RESPONSE,
            req_id,
            w.into_vec(),
            try_compress,
        )
    }

    pub fn decode_payload(op: OpCode, bytes: &[u8]) -> ProtoResult<Self> {
        let mut r = BufReader::new(bytes);
        let resp = match op {
            OpCode::HelloAck => Self::HelloAck(HelloAck::decode(&mut r)?),
            OpCode::Pong => Self::Pong(PongResp::decode(&mut r)?),
            OpCode::ListTargets => Self::ListTargets(ListTargetsResp::decode(&mut r)?),
            OpCode::GetMetaTree => Self::GetMetaTree(GetMetaTreeResp::decode(&mut r)?),
            OpCode::ReadDir => Self::ReadDir(ReadDirResp::decode(&mut r)?),
            OpCode::GetDirPack => Self::GetDirPack(GetDirPackResp::decode(&mut r)?),
            OpCode::Stat => Self::Stat(StatResp::decode(&mut r)?),
            OpCode::Lookup => Self::Lookup(LookupResp::decode(&mut r)?),
            OpCode::StatFs => Self::StatFs(StatFsResp::decode(&mut r)?),
            OpCode::PRead => Self::PRead(PReadResp::decode(&mut r)?),
            OpCode::PWrite => Self::PWrite(PWriteResp::decode(&mut r)?),
            OpCode::Create => Self::Create(CreateResp::decode(&mut r)?),
            OpCode::SetSize => Self::SetSize(SetSizeResp::decode(&mut r)?),
            OpCode::SetTimes => Self::SetTimes(SetTimesResp::decode(&mut r)?),
            OpCode::Flush => Self::Flush(FlushResp::decode(&mut r)?),
            OpCode::Unlink => Self::Unlink(UnlinkResp::decode(&mut r)?),
            OpCode::Rmdir => Self::Rmdir(RmdirResp::decode(&mut r)?),
            OpCode::Rename => Self::Rename(RenameResp::decode(&mut r)?),
            _ => {
                return Err(ProtoError::InvalidFlags {
                    op: op.as_u16(),
                    flags: frame_flags::RESPONSE,
                    req_id: 0,
                })
            }
        };
        r.finish()?;
        Ok(resp)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    Upsert(EvtUpsert),
    Delete(EvtDelete),
    Rename(EvtRename),
    ResyncDir(EvtResyncDir),
}

impl ServerEvent {
    pub const fn op_code(&self) -> OpCode {
        match self {
            Self::Upsert(_) => OpCode::EvtUpsert,
            Self::Delete(_) => OpCode::EvtDelete,
            Self::Rename(_) => OpCode::EvtRename,
            Self::ResyncDir(_) => OpCode::EvtResyncDir,
        }
    }

    pub const fn event_seq(&self) -> u64 {
        match self {
            Self::Upsert(e) => e.event_seq,
            Self::Delete(e) => e.event_seq,
            Self::Rename(e) => e.event_seq,
            Self::ResyncDir(e) => e.event_seq,
        }
    }

    pub fn encode_frame(&self, try_compress: bool) -> ProtoResult<WireFrame> {
        let mut w = BufWriter::new();
        match self {
            Self::Upsert(v) => v.encode(&mut w)?,
            Self::Delete(v) => v.encode(&mut w)?,
            Self::Rename(v) => v.encode(&mut w)?,
            Self::ResyncDir(v) => v.encode(&mut w)?,
        }
        WireFrame::build(
            self.op_code(),
            frame_flags::EVENT,
            0,
            w.into_vec(),
            try_compress,
        )
    }

    pub fn decode_payload(op: OpCode, bytes: &[u8]) -> ProtoResult<Self> {
        let mut r = BufReader::new(bytes);
        let evt = match op {
            OpCode::EvtUpsert => Self::Upsert(EvtUpsert::decode(&mut r)?),
            OpCode::EvtDelete => Self::Delete(EvtDelete::decode(&mut r)?),
            OpCode::EvtRename => Self::Rename(EvtRename::decode(&mut r)?),
            OpCode::EvtResyncDir => Self::ResyncDir(EvtResyncDir::decode(&mut r)?),
            _ => {
                return Err(ProtoError::InvalidFlags {
                    op: op.as_u16(),
                    flags: frame_flags::EVENT,
                    req_id: 0,
                })
            }
        };
        r.finish()?;
        Ok(evt)
    }
}

/// Decoded high-level protocol message produced from a validated `WireFrame`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedFrame {
    Request {
        req_id: u64,
        request: Request,
    },
    Response {
        req_id: u64,
        op: OpCode,
        result: Result<Response, ErrorPayload>,
    },
    Event(ServerEvent),
}

impl DecodedFrame {
    pub fn decode(frame: &WireFrame) -> ProtoResult<Self> {
        frame.header.validate()?;
        let payload = frame.decompressed_payload()?;
        let flags = frame.header.flags;

        if (flags & frame_flags::EVENT) != 0 {
            let evt = ServerEvent::decode_payload(frame.header.op, &payload)?;
            Ok(Self::Event(evt))
        } else if (flags & frame_flags::RESPONSE) != 0 {
            if (flags & frame_flags::ERROR) != 0 {
                let mut r = BufReader::new(&payload);
                let err = ErrorPayload::decode(&mut r)?;
                r.finish()?;
                Ok(Self::Response {
                    req_id: frame.header.req_id,
                    op: frame.header.op,
                    result: Err(err),
                })
            } else {
                let resp = Response::decode_payload(frame.header.op, &payload)?;
                Ok(Self::Response {
                    req_id: frame.header.req_id,
                    op: frame.header.op,
                    result: Ok(resp),
                })
            }
        } else {
            let req = Request::decode_payload(frame.header.op, &payload)?;
            Ok(Self::Request {
                req_id: frame.header.req_id,
                request: req,
            })
        }
    }
}
