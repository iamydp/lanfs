use crate::error::{ProtoError, ProtoResult};

/// Maximum length of a single UTF-8 filename, auth token, or error message string.
pub const MAX_NAME_LEN: usize = 4096;

/// Maximum byte length of an export target name.
pub const MAX_TARGET_NAME_LEN: usize = 128;

/// Validates a single directory entry filename component (no path separators, NUL, `.`, `..`, or empty).
pub fn validate_entry_name(name: &str) -> ProtoResult<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > MAX_NAME_LEN
        || name.bytes().any(|b| b == b'/' || b == b'\\' || b == 0)
    {
        return Err(ProtoError::InvalidEntryName(name.to_string()));
    }
    Ok(())
}

/// Validates an export target name: `<= 128` bytes, ASCII alphanumeric or `-`, `_`, `.`,
/// and never `"."` or `".."`. When `allow_empty` is true, `""` is accepted (meaning server default target).
pub fn validate_target_name(name: &str, allow_empty: bool) -> ProtoResult<()> {
    if name.is_empty() {
        return if allow_empty {
            Ok(())
        } else {
            Err(ProtoError::InvalidTargetName(name.to_string()))
        };
    }
    if name.len() > MAX_TARGET_NAME_LEN
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(ProtoError::InvalidTargetName(name.to_string()));
    }
    Ok(())
}

/// Little-endian binary encoder writing into a contiguous `Vec<u8>`.
#[derive(Debug, Default)]
pub struct BufWriter {
    buf: Vec<u8>,
}

impl BufWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    #[inline]
    pub fn reserve(&mut self, additional: usize) {
        self.buf.reserve(additional);
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    #[inline]
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    #[inline]
    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(if v { 1 } else { 0 });
    }

    #[inline]
    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_opt_i64(&mut self, v: Option<i64>) {
        match v {
            None => self.write_u8(0),
            Some(x) => {
                self.write_u8(1);
                self.write_i64(x);
            }
        }
    }

    #[inline]
    pub fn write_opt_u64(&mut self, v: Option<u64>) {
        match v {
            None => self.write_u8(0),
            Some(x) => {
                self.write_u8(1);
                self.write_u64(x);
            }
        }
    }

    pub fn write_bytes(&mut self, data: &[u8]) -> ProtoResult<()> {
        let len = u32::try_from(data.len()).map_err(|_| ProtoError::LimitExceeded {
            what: "bytes_len",
            value: data.len(),
            max: u32::MAX as usize,
        })?;
        self.write_u32(len);
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub fn write_str(&mut self, s: &str) -> ProtoResult<()> {
        if s.len() > MAX_NAME_LEN {
            return Err(ProtoError::LimitExceeded {
                what: "string_len",
                value: s.len(),
                max: MAX_NAME_LEN,
            });
        }
        self.write_bytes(s.as_bytes())
    }
}

/// Bounds-checked little-endian binary decoder over a byte slice.
#[derive(Debug)]
pub struct BufReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BufReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn finish(&self) -> ProtoResult<()> {
        let rem = self.remaining();
        if rem == 0 {
            Ok(())
        } else {
            Err(ProtoError::TrailingBytes(rem))
        }
    }

    fn take(&mut self, n: usize) -> ProtoResult<&'a [u8]> {
        if self.remaining() < n {
            return Err(ProtoError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    #[inline]
    pub fn read_u8(&mut self) -> ProtoResult<u8> {
        Ok(self.take(1)?[0])
    }

    #[inline]
    pub fn read_bool(&mut self) -> ProtoResult<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(ProtoError::InvalidBool(other)),
        }
    }

    #[inline]
    pub fn read_u16(&mut self) -> ProtoResult<u16> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    #[inline]
    pub fn read_u32(&mut self) -> ProtoResult<u32> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    #[inline]
    pub fn read_u64(&mut self) -> ProtoResult<u64> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    #[inline]
    pub fn read_i64(&mut self) -> ProtoResult<i64> {
        let s = self.take(8)?;
        Ok(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    pub fn read_opt_i64(&mut self) -> ProtoResult<Option<i64>> {
        match self.read_bool()? {
            false => Ok(None),
            true => Ok(Some(self.read_i64()?)),
        }
    }

    pub fn read_opt_u64(&mut self) -> ProtoResult<Option<u64>> {
        match self.read_bool()? {
            false => Ok(None),
            true => Ok(Some(self.read_u64()?)),
        }
    }

    /// Reads a length-prefixed byte vector after validating both the protocol cap and remaining slice length.
    pub fn read_bytes_bounded(&mut self, what: &'static str, max_len: usize) -> ProtoResult<Vec<u8>> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(ProtoError::LimitExceeded {
                what,
                value: len,
                max: max_len,
            });
        }
        let s = self.take(len)?;
        Ok(s.to_vec())
    }

    /// Reads a length-prefixed UTF-8 string bounded by `max_len`.
    pub fn read_str_bounded(&mut self, what: &'static str, max_len: usize) -> ProtoResult<String> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(ProtoError::LimitExceeded {
                what,
                value: len,
                max: max_len,
            });
        }
        let s = self.take(len)?;
        let st = std::str::from_utf8(s).map_err(|_| ProtoError::InvalidUtf8)?;
        Ok(st.to_owned())
    }

    /// Reads an item count and validates it against both `max_count` and available payload bytes
    /// (`count * min_item_bytes <= remaining`) before any `Vec::with_capacity` allocation.
    pub fn read_count_bounded(
        &mut self,
        what: &'static str,
        max_count: usize,
        min_item_bytes: usize,
    ) -> ProtoResult<usize> {
        let count = self.read_u32()? as usize;
        if count > max_count {
            return Err(ProtoError::LimitExceeded {
                what,
                value: count,
                max: max_count,
            });
        }
        let min_total = count.checked_mul(min_item_bytes).ok_or(ProtoError::UnexpectedEof)?;
        if min_total > self.remaining() {
            return Err(ProtoError::UnexpectedEof);
        }
        Ok(count)
    }
}
