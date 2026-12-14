use std::borrow::Cow;
use std::io::{self, Read, Write};

use crate::error::{ProtoError, ProtoResult};

/// Fixed 4-byte ASCII magic `"LANF"` in little-endian (`[0x4C, 0x41, 0x4E, 0x46]`).
pub const FRAME_MAGIC: u32 = 0x464E_414C;

/// Fixed wire frame header size in bytes.
pub const FRAME_HEADER_LEN: usize = 24;

/// Current LanFS wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Reserved invalid FID sentinel.
pub const INVALID_FID: u64 = 0;

/// Canonical FID for the exported root directory (`--root`).
pub const ROOT_FID: u64 = 1;

/// Maximum wire frame payload size (32 MiB) enforced before allocating receive buffers.
pub const MAX_FRAME_PAYLOAD: u32 = 32 * 1024 * 1024;

/// Maximum uncompressed LZ4 payload size (64 MiB) enforced before allocating decompression buffers.
pub const MAX_DECOMPRESSED_PAYLOAD: usize = 64 * 1024 * 1024;

/// Minimum payload size before attempting adaptive LZ4 compression.
pub const LZ4_COMPRESS_THRESHOLD: usize = 256;

/// Single-write coalescing threshold for combining header + payload into one syscall.
const COALESCE_WRITE_THRESHOLD: usize = 64 * 1024;

/// Frame header flag bits (`FrameHeader::flags`).
pub mod frame_flags {
    pub const NONE: u16 = 0;
    /// Frame is an RPC response carrying a non-zero `req_id` matching the request.
    pub const RESPONSE: u16 = 1 << 0;
    /// Frame is an error response carrying `ErrorPayload` (requires `RESPONSE`).
    pub const ERROR: u16 = 1 << 1;
    /// Frame is a server->client async push event on Control stream (requires `req_id == 0`).
    pub const EVENT: u16 = 1 << 2;
    /// Frame payload is LZ4-block compressed with a 4-byte LE uncompressed length prefix.
    pub const COMPRESSED_LZ4: u16 = 1 << 3;
    /// Mask of all defined flag bits.
    pub const KNOWN_MASK: u16 = RESPONSE | ERROR | EVENT | COMPRESSED_LZ4;
}

/// Wire opcodes carried in the 24-byte `FrameHeader`.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpCode {
    // Session & heartbeat
    Hello = 0x0001,
    HelloAck = 0x0002,
    Ping = 0x0003,
    Pong = 0x0004,
    ListTargets = 0x0005,

    // Metadata & batch prefetch
    GetMetaTree = 0x0010,
    ReadDir = 0x0011,
    GetDirPack = 0x0012,
    Stat = 0x0013,
    Lookup = 0x0014,
    StatFs = 0x0015,

    // Data I/O & mutations
    PRead = 0x0030,
    PWrite = 0x0031,
    Create = 0x0032,
    SetSize = 0x0033,
    SetTimes = 0x0034,
    Flush = 0x0035,
    Unlink = 0x0036,
    Rmdir = 0x0037,
    Rename = 0x0038,

    // Server -> client async push events (Control stream, req_id = 0, FLAG_EVENT)
    EvtUpsert = 0x0100,
    EvtDelete = 0x0101,
    EvtRename = 0x0102,
    EvtResyncDir = 0x0103,
}

impl OpCode {
    pub fn from_u16(v: u16) -> ProtoResult<Self> {
        match v {
            0x0001 => Ok(Self::Hello),
            0x0002 => Ok(Self::HelloAck),
            0x0003 => Ok(Self::Ping),
            0x0004 => Ok(Self::Pong),
            0x0005 => Ok(Self::ListTargets),
            0x0010 => Ok(Self::GetMetaTree),
            0x0011 => Ok(Self::ReadDir),
            0x0012 => Ok(Self::GetDirPack),
            0x0013 => Ok(Self::Stat),
            0x0014 => Ok(Self::Lookup),
            0x0015 => Ok(Self::StatFs),
            0x0030 => Ok(Self::PRead),
            0x0031 => Ok(Self::PWrite),
            0x0032 => Ok(Self::Create),
            0x0033 => Ok(Self::SetSize),
            0x0034 => Ok(Self::SetTimes),
            0x0035 => Ok(Self::Flush),
            0x0036 => Ok(Self::Unlink),
            0x0037 => Ok(Self::Rmdir),
            0x0038 => Ok(Self::Rename),
            0x0100 => Ok(Self::EvtUpsert),
            0x0101 => Ok(Self::EvtDelete),
            0x0102 => Ok(Self::EvtRename),
            0x0103 => Ok(Self::EvtResyncDir),
            other => Err(ProtoError::UnknownOpCode(other)),
        }
    }

    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn is_event(self) -> bool {
        matches!(
            self,
            Self::EvtUpsert | Self::EvtDelete | Self::EvtRename | Self::EvtResyncDir
        )
    }

    pub const fn is_request_only(self) -> bool {
        matches!(self, Self::Hello | Self::Ping)
    }

    pub const fn is_response_only(self) -> bool {
        matches!(self, Self::HelloAck | Self::Pong)
    }

    /// Returns the expected response opcode for a given request opcode.
    pub const fn response_op(self) -> Self {
        match self {
            Self::Hello => Self::HelloAck,
            Self::Ping => Self::Pong,
            other => other,
        }
    }
}

/// Fixed 24-byte little-endian wire frame header.
///
/// Layout:
/// - `0..4`:   `magic: u32` (`FRAME_MAGIC`)
/// - `4..6`:   `op: u16` (`OpCode`)
/// - `6..8`:   `flags: u16` (`frame_flags::*`)
/// - `8..16`:  `req_id: u64` (`0` exclusively for `EVT_*`; non-zero for pipelined RPCs)
/// - `16..20`: `payload_len: u32` (`<= MAX_FRAME_PAYLOAD`)
/// - `20..24`: `reserved: u32` (`0`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub magic: u32,
    pub op: OpCode,
    pub flags: u16,
    pub req_id: u64,
    pub payload_len: u32,
    pub reserved: u32,
}

impl FrameHeader {
    pub fn new(op: OpCode, flags: u16, req_id: u64, payload_len: u32) -> ProtoResult<Self> {
        let hdr = Self {
            magic: FRAME_MAGIC,
            op,
            flags,
            req_id,
            payload_len,
            reserved: 0,
        };
        hdr.validate()?;
        Ok(hdr)
    }

    pub fn validate(&self) -> ProtoResult<()> {
        if self.magic != FRAME_MAGIC {
            return Err(ProtoError::InvalidMagic(self.magic));
        }
        if self.reserved != 0 {
            return Err(ProtoError::NonZeroReserved(self.reserved));
        }
        if (self.flags & !frame_flags::KNOWN_MASK) != 0 {
            return Err(ProtoError::InvalidFlags {
                op: self.op.as_u16(),
                flags: self.flags,
                req_id: self.req_id,
            });
        }
        if self.payload_len > MAX_FRAME_PAYLOAD {
            return Err(ProtoError::PayloadTooLarge {
                len: self.payload_len as usize,
                max: MAX_FRAME_PAYLOAD as usize,
            });
        }

        let is_resp = (self.flags & frame_flags::RESPONSE) != 0;
        let is_err = (self.flags & frame_flags::ERROR) != 0;
        let is_evt = (self.flags & frame_flags::EVENT) != 0;

        if self.op.is_event() || is_evt {
            if !self.op.is_event() || !is_evt || is_resp || is_err || self.req_id != 0 {
                return Err(ProtoError::InvalidFlags {
                    op: self.op.as_u16(),
                    flags: self.flags,
                    req_id: self.req_id,
                });
            }
        } else if is_resp {
            if self.op.is_request_only() || self.req_id == 0 {
                return Err(ProtoError::InvalidFlags {
                    op: self.op.as_u16(),
                    flags: self.flags,
                    req_id: self.req_id,
                });
            }
        } else {
            // Request frame
            if is_err || self.op.is_response_only() || self.req_id == 0 {
                return Err(ProtoError::InvalidFlags {
                    op: self.op.as_u16(),
                    flags: self.flags,
                    req_id: self.req_id,
                });
            }
        }

        Ok(())
    }

    pub fn encode(&self) -> [u8; FRAME_HEADER_LEN] {
        let mut out = [0u8; FRAME_HEADER_LEN];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..6].copy_from_slice(&self.op.as_u16().to_le_bytes());
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.req_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.payload_len.to_le_bytes());
        out[20..24].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8; FRAME_HEADER_LEN]) -> ProtoResult<Self> {
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if magic != FRAME_MAGIC {
            return Err(ProtoError::InvalidMagic(magic));
        }
        let op_raw = u16::from_le_bytes([bytes[4], bytes[5]]);
        let op = OpCode::from_u16(op_raw)?;
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        let req_id = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let payload_len = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let reserved = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);

        let hdr = Self {
            magic,
            op,
            flags,
            req_id,
            payload_len,
            reserved,
        };
        hdr.validate()?;
        Ok(hdr)
    }
}

/// Compress `raw` with a 4-byte little-endian uncompressed length prefix + LZ4 block.
pub fn compress_lz4_bounded(raw: &[u8]) -> ProtoResult<Vec<u8>> {
    if raw.len() > MAX_DECOMPRESSED_PAYLOAD {
        return Err(ProtoError::DecompressedTooLarge {
            len: raw.len(),
            max: MAX_DECOMPRESSED_PAYLOAD,
        });
    }
    Ok(lz4_flex::block::compress_prepend_size(raw))
}

/// Decompresses a 4-byte-LE-size-prefixed LZ4 block, enforcing `max_decompressed` BEFORE allocation.
pub fn decompress_lz4_bounded(compressed: &[u8], max_decompressed: usize) -> ProtoResult<Vec<u8>> {
    if compressed.len() < 4 {
        return Err(ProtoError::DecompressFailed(
            "missing 4-byte uncompressed size prefix".into(),
        ));
    }
    let expected_len = u32::from_le_bytes([
        compressed[0],
        compressed[1],
        compressed[2],
        compressed[3],
    ]) as usize;
    let limit = max_decompressed.min(MAX_DECOMPRESSED_PAYLOAD);
    if expected_len > limit {
        return Err(ProtoError::DecompressedTooLarge {
            len: expected_len,
            max: limit,
        });
    }
    let out = lz4_flex::block::decompress(&compressed[4..], expected_len)
        .map_err(|e| ProtoError::DecompressFailed(e.to_string()))?;
    if out.len() != expected_len {
        return Err(ProtoError::DecompressFailed(format!(
            "decompressed length mismatch: expected {expected_len}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

/// A complete wire-ready frame (validated 24-byte header + wire payload bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireFrame {
    pub header: FrameHeader,
    pub payload: Vec<u8>,
}

impl WireFrame {
    /// Constructs a `WireFrame`, optionally applying adaptive LZ4 compression when `try_compress`
    /// is true and compression shrinks the payload by at least 8%.
    pub fn build(
        op: OpCode,
        mut flags: u16,
        req_id: u64,
        raw_payload: Vec<u8>,
        try_compress: bool,
    ) -> ProtoResult<Self> {
        flags &= !frame_flags::COMPRESSED_LZ4;
        let payload = if try_compress && raw_payload.len() >= LZ4_COMPRESS_THRESHOLD {
            let compressed = compress_lz4_bounded(&raw_payload)?;
            if compressed.len().saturating_add(16) < raw_payload.len()
                && compressed.len().saturating_mul(100) <= raw_payload.len().saturating_mul(92)
            {
                flags |= frame_flags::COMPRESSED_LZ4;
                compressed
            } else {
                raw_payload
            }
        } else {
            raw_payload
        };

        let payload_len = u32::try_from(payload.len()).map_err(|_| ProtoError::PayloadTooLarge {
            len: payload.len(),
            max: MAX_FRAME_PAYLOAD as usize,
        })?;
        let header = FrameHeader::new(op, flags, req_id, payload_len)?;
        Ok(Self { header, payload })
    }

    /// Returns the logical (uncompressed) payload bytes, safely decompressing if `COMPRESSED_LZ4` is set.
    pub fn decompressed_payload(&self) -> ProtoResult<Cow<'_, [u8]>> {
        if (self.header.flags & frame_flags::COMPRESSED_LZ4) != 0 {
            let raw = decompress_lz4_bounded(&self.payload, MAX_DECOMPRESSED_PAYLOAD)?;
            Ok(Cow::Owned(raw))
        } else {
            Ok(Cow::Borrowed(&self.payload))
        }
    }

    /// Encodes the full frame (header + payload) into a single newly allocated byte vector.
    pub fn to_bytes(&self) -> ProtoResult<Vec<u8>> {
        self.header.validate()?;
        if self.payload.len() != self.header.payload_len as usize {
            return Err(ProtoError::LengthMismatch {
                what: "frame_payload",
                expected: self.header.payload_len as u64,
                actual: self.payload.len(),
            });
        }
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.header.encode());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Writes the frame synchronously to `w`, coalescing small frames into a single write call.
    pub fn write_to<W: Write>(&self, w: &mut W) -> ProtoResult<()> {
        self.header.validate()?;
        if self.payload.len() != self.header.payload_len as usize {
            return Err(ProtoError::LengthMismatch {
                what: "frame_payload",
                expected: self.header.payload_len as u64,
                actual: self.payload.len(),
            });
        }
        let hdr = self.header.encode();
        if self.payload.len() <= COALESCE_WRITE_THRESHOLD {
            let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
            buf.extend_from_slice(&hdr);
            buf.extend_from_slice(&self.payload);
            w.write_all(&buf)?;
        } else {
            w.write_all(&hdr)?;
            w.write_all(&self.payload)?;
        }
        Ok(())
    }

    /// Reads one frame synchronously from `r` with explicit payload-size and compression caps
    /// enforced BEFORE allocating the payload buffer. Returns `Ok(None)` on clean EOF at a frame boundary.
    pub fn read_from_opt_limited<R: Read>(
        r: &mut R,
        max_payload: usize,
        allow_compressed: bool,
    ) -> ProtoResult<Option<Self>> {
        let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
        let mut read = 0usize;
        while read < FRAME_HEADER_LEN {
            match r.read(&mut hdr_buf[read..]) {
                Ok(0) => {
                    if read == 0 {
                        return Ok(None);
                    }
                    return Err(ProtoError::UnexpectedEof);
                }
                Ok(n) => read += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(ProtoError::Io(e)),
            }
        }
        let header = FrameHeader::decode(&hdr_buf)?;
        if !allow_compressed && (header.flags & frame_flags::COMPRESSED_LZ4) != 0 {
            return Err(ProtoError::InvalidFlags {
                op: header.op.as_u16(),
                flags: header.flags,
                req_id: header.req_id,
            });
        }
        let cap = max_payload.min(MAX_FRAME_PAYLOAD as usize);
        if (header.payload_len as usize) > cap {
            return Err(ProtoError::PayloadTooLarge {
                len: header.payload_len as usize,
                max: cap,
            });
        }
        let mut payload = vec![0u8; header.payload_len as usize];
        if !payload.is_empty() {
            r.read_exact(&mut payload).map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    ProtoError::UnexpectedEof
                } else {
                    ProtoError::Io(e)
                }
            })?;
        }
        Ok(Some(Self { header, payload }))
    }

    /// Reads one frame synchronously from `r`. Returns `Ok(None)` on clean EOF at a frame boundary.
    pub fn read_from_opt<R: Read>(r: &mut R) -> ProtoResult<Option<Self>> {
        Self::read_from_opt_limited(r, MAX_FRAME_PAYLOAD as usize, true)
    }

    /// Reads one frame synchronously, failing with `UnexpectedEof` if the stream closed.
    pub fn read_from<R: Read>(r: &mut R) -> ProtoResult<Self> {
        Self::read_from_opt(r)?.ok_or(ProtoError::UnexpectedEof)
    }

    /// Writes the frame asynchronously to a Tokio `AsyncWrite`.
    ///
    /// # Cancel Safety
    /// This method is **NOT cancel-safe**. If the future is dropped before completion
    /// (for example via `tokio::time::timeout` or `tokio::select!`), partial header or
    /// payload bytes may already have been written to `w`, desynchronizing the stream.
    /// Callers MUST close and reconnect the underlying TCP stream after cancellation.
    #[cfg(feature = "tokio")]
    pub async fn write_async<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        w: &mut W,
    ) -> ProtoResult<()> {
        use tokio::io::AsyncWriteExt;

        self.header.validate()?;
        if self.payload.len() != self.header.payload_len as usize {
            return Err(ProtoError::LengthMismatch {
                what: "frame_payload",
                expected: self.header.payload_len as u64,
                actual: self.payload.len(),
            });
        }
        let hdr = self.header.encode();
        if self.payload.len() <= COALESCE_WRITE_THRESHOLD {
            let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
            buf.extend_from_slice(&hdr);
            buf.extend_from_slice(&self.payload);
            w.write_all(&buf).await?;
        } else {
            w.write_all(&hdr).await?;
            w.write_all(&self.payload).await?;
        }
        Ok(())
    }

    /// Reads one frame asynchronously from a Tokio `AsyncRead` with explicit `max_payload` and
    /// `allow_compressed` caps enforced BEFORE allocating the payload buffer (intended for
    /// pre-authentication handshake/probe reads). Returns `Ok(None)` on clean EOF at a frame boundary.
    ///
    /// # Cancel Safety
    /// This method is **NOT cancel-safe**. If the future is dropped mid-read (e.g. due to
    /// timeout or `tokio::select!`), already-consumed bytes are lost and the stream is
    /// desynchronized. Callers MUST close and reconnect the underlying TCP stream after
    /// cancellation.
    #[cfg(feature = "tokio")]
    pub async fn read_async_opt_limited<R: tokio::io::AsyncRead + Unpin>(
        r: &mut R,
        max_payload: usize,
        allow_compressed: bool,
    ) -> ProtoResult<Option<Self>> {
        use tokio::io::AsyncReadExt;

        let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
        let mut read = 0usize;
        while read < FRAME_HEADER_LEN {
            let n = r.read(&mut hdr_buf[read..]).await?;
            if n == 0 {
                if read == 0 {
                    return Ok(None);
                }
                return Err(ProtoError::UnexpectedEof);
            }
            read += n;
        }
        let header = FrameHeader::decode(&hdr_buf)?;
        if !allow_compressed && (header.flags & frame_flags::COMPRESSED_LZ4) != 0 {
            return Err(ProtoError::InvalidFlags {
                op: header.op.as_u16(),
                flags: header.flags,
                req_id: header.req_id,
            });
        }
        let cap = max_payload.min(MAX_FRAME_PAYLOAD as usize);
        if (header.payload_len as usize) > cap {
            return Err(ProtoError::PayloadTooLarge {
                len: header.payload_len as usize,
                max: cap,
            });
        }
        let mut payload = vec![0u8; header.payload_len as usize];
        if !payload.is_empty() {
            r.read_exact(&mut payload).await.map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    ProtoError::UnexpectedEof
                } else {
                    ProtoError::Io(e)
                }
            })?;
        }
        Ok(Some(Self { header, payload }))
    }

    /// Reads one frame asynchronously from a Tokio `AsyncRead`.
    /// Returns `Ok(None)` on clean EOF at a frame boundary.
    ///
    /// # Cancel Safety
    /// Not cancel-safe; see [`Self::read_async_opt_limited`].
    #[cfg(feature = "tokio")]
    pub async fn read_async_opt<R: tokio::io::AsyncRead + Unpin>(
        r: &mut R,
    ) -> ProtoResult<Option<Self>> {
        Self::read_async_opt_limited(r, MAX_FRAME_PAYLOAD as usize, true).await
    }

    /// Reads one frame asynchronously with explicit pre-alloc limits, failing with `UnexpectedEof` if closed.
    ///
    /// # Cancel Safety
    /// Not cancel-safe; see [`Self::read_async_opt_limited`].
    #[cfg(feature = "tokio")]
    pub async fn read_async_limited<R: tokio::io::AsyncRead + Unpin>(
        r: &mut R,
        max_payload: usize,
        allow_compressed: bool,
    ) -> ProtoResult<Self> {
        Self::read_async_opt_limited(r, max_payload, allow_compressed)
            .await?
            .ok_or(ProtoError::UnexpectedEof)
    }

    /// Reads one frame asynchronously, failing with `UnexpectedEof` if the stream closed.
    ///
    /// # Cancel Safety
    /// Not cancel-safe; see [`Self::read_async_opt_limited`].
    #[cfg(feature = "tokio")]
    pub async fn read_async<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> ProtoResult<Self> {
        Self::read_async_opt(r).await?.ok_or(ProtoError::UnexpectedEof)
    }
}
