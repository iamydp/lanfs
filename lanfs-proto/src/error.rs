use std::fmt;
use std::io;

/// Wire error codes returned in error response frames (`FLAG_RESPONSE | FLAG_ERROR`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LanError {
    Ok = 0,
    NotFound = 1,
    AlreadyExists = 2,
    NotDir = 3,
    IsDir = 4,
    NotEmpty = 5,
    PermissionDenied = 6,
    InvalidArg = 7,
    IoError = 8,
    StaleFid = 9,
    Timeout = 10,
    Internal = 11,
}

impl LanError {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Ok),
            1 => Some(Self::NotFound),
            2 => Some(Self::AlreadyExists),
            3 => Some(Self::NotDir),
            4 => Some(Self::IsDir),
            5 => Some(Self::NotEmpty),
            6 => Some(Self::PermissionDenied),
            7 => Some(Self::InvalidArg),
            8 => Some(Self::IoError),
            9 => Some(Self::StaleFid),
            10 => Some(Self::Timeout),
            11 => Some(Self::Internal),
            _ => None,
        }
    }

    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Map a standard `std::io::Error` into the closest `LanError` wire code.
    pub fn from_io_error(err: &io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::NotFound => Self::NotFound,
            io::ErrorKind::AlreadyExists => Self::AlreadyExists,
            io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            io::ErrorKind::InvalidInput => Self::InvalidArg,
            io::ErrorKind::TimedOut => Self::Timeout,
            io::ErrorKind::DirectoryNotEmpty => Self::NotEmpty,
            io::ErrorKind::NotADirectory => Self::NotDir,
            io::ErrorKind::IsADirectory => Self::IsDir,
            _ => {
                #[cfg(unix)]
                if let Some(code) = err.raw_os_error() {
                    return match code {
                        2 => Self::NotFound,              // ENOENT
                        13 | 1 => Self::PermissionDenied, // EACCES | EPERM
                        17 => Self::AlreadyExists,        // EEXIST
                        20 => Self::NotDir,               // ENOTDIR
                        21 => Self::IsDir,                // EISDIR
                        22 | 36 => Self::InvalidArg,      // EINVAL | ENAMETOOLONG
                        39 => Self::NotEmpty,             // ENOTEMPTY
                        110 => Self::Timeout,             // ETIMEDOUT
                        116 => Self::StaleFid,            // ESTALE
                        _ => Self::IoError,
                    };
                }
                Self::IoError
            }
        }
    }
}

impl fmt::Display for LanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Ok => "ok",
            Self::NotFound => "not found",
            Self::AlreadyExists => "already exists",
            Self::NotDir => "not a directory",
            Self::IsDir => "is a directory",
            Self::NotEmpty => "directory not empty",
            Self::PermissionDenied => "permission denied",
            Self::InvalidArg => "invalid argument",
            Self::IoError => "i/o error",
            Self::StaleFid => "stale fid",
            Self::Timeout => "timeout",
            Self::Internal => "internal error",
        };
        f.write_str(s)
    }
}

/// Payload carried by frames with `FLAG_RESPONSE | FLAG_ERROR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorPayload {
    pub code: LanError,
    pub message: String,
}

impl ErrorPayload {
    pub fn new(code: LanError, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for ErrorPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            write!(f, "{}", self.code)
        } else {
            write!(f, "{}: {}", self.code, self.message)
        }
    }
}

impl std::error::Error for ErrorPayload {}

/// Protocol framing, serialization, and validation errors.
#[derive(Debug)]
pub enum ProtoError {
    InvalidMagic(u32),
    NonZeroReserved(u32),
    UnknownOpCode(u16),
    UnknownErrorCode(u32),
    UnknownChannelKind(u8),
    InvalidFlags {
        op: u16,
        flags: u16,
        req_id: u64,
    },
    InvalidPWriteFlags(u32),
    InvalidSessionId(&'static str),
    InvalidServerEpoch,
    PayloadTooLarge {
        len: usize,
        max: usize,
    },
    DecompressedTooLarge {
        len: usize,
        max: usize,
    },
    DecompressFailed(String),
    UnexpectedEof,
    TrailingBytes(usize),
    InvalidUtf8,
    InvalidBool(u8),
    InvalidEntryName(String),
    InvalidTargetName(String),
    InvalidFid(&'static str),
    InvalidErrorCodeInErrorFrame,
    LimitExceeded {
        what: &'static str,
        value: usize,
        max: usize,
    },
    LengthMismatch {
        what: &'static str,
        expected: u64,
        actual: usize,
    },
    OffsetOverflow,
    Io(io::Error),
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "invalid frame magic: 0x{m:08x}"),
            Self::NonZeroReserved(r) => write!(f, "non-zero reserved header field: 0x{r:08x}"),
            Self::UnknownOpCode(op) => write!(f, "unknown opcode: 0x{op:04x}"),
            Self::UnknownErrorCode(c) => write!(f, "unknown LanError code: {c}"),
            Self::UnknownChannelKind(k) => write!(f, "unknown channel kind: {k}"),
            Self::InvalidFlags { op, flags, req_id } => write!(
                f,
                "invalid frame header invariants: op=0x{op:04x} flags=0x{flags:04x} req_id={req_id}"
            ),
            Self::InvalidPWriteFlags(fl) => write!(f, "unknown PWrite flags: 0x{fl:08x}"),
            Self::InvalidSessionId(ctx) => write!(f, "invalid session_id (0) in {ctx}"),
            Self::InvalidServerEpoch => write!(f, "invalid server_epoch (0) in HelloAck"),
            Self::PayloadTooLarge { len, max } => {
                write!(f, "frame payload too large: {len} > {max}")
            }
            Self::DecompressedTooLarge { len, max } => {
                write!(f, "decompressed LZ4 payload too large: {len} > {max}")
            }
            Self::DecompressFailed(msg) => write!(f, "LZ4 decompression failed: {msg}"),
            Self::UnexpectedEof => write!(f, "unexpected end of frame/payload"),
            Self::TrailingBytes(n) => write!(f, "unexpected {n} trailing bytes in payload"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 string in payload"),
            Self::InvalidBool(v) => write!(f, "invalid boolean byte: {v}"),
            Self::InvalidEntryName(n) => write!(f, "invalid entry name: {n:?}"),
            Self::InvalidTargetName(n) => write!(f, "invalid target name: {n:?}"),
            Self::InvalidFid(ctx) => write!(f, "invalid fid (0) in {ctx}"),
            Self::InvalidErrorCodeInErrorFrame => {
                write!(f, "error frame must not carry LanError::Ok")
            }
            Self::LimitExceeded { what, value, max } => {
                write!(f, "{what} exceeds protocol limit: {value} > {max}")
            }
            Self::LengthMismatch {
                what,
                expected,
                actual,
            } => write!(f, "{what} length mismatch: expected {expected}, got {actual}"),
            Self::OffsetOverflow => write!(f, "u64 offset + length overflow"),
            Self::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for ProtoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ProtoError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

pub type ProtoResult<T> = Result<T, ProtoError>;
