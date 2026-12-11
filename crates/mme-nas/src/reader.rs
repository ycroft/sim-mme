//! Panic-free slice cursor and length-prefixed L3 encoding helpers (TS 24.007 §11.2.1).

use bytes::{BufMut, BytesMut};

use crate::error::NasError;

/// Zero-copy, bounds-checked byte reader for 3GPP Layer-3 NAS PDUs.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NasReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> NasReader<'a> {
    #[inline]
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub(crate) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    #[inline]
    pub(crate) fn remaining_slice(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    #[inline]
    pub(crate) fn read_u8(&mut self, context: &'static str) -> Result<u8, NasError> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(NasError::Truncated {
                expected: 1,
                actual: 0,
                context,
            });
        };
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    pub(crate) fn read_u16(&mut self, context: &'static str) -> Result<u16, NasError> {
        let arr = self.read_array::<2>(context)?;
        Ok(u16::from_be_bytes(arr))
    }

    #[inline]
    pub(crate) fn read_bytes(&mut self, len: usize, context: &'static str) -> Result<&'a [u8], NasError> {
        let end = self.pos.checked_add(len).ok_or(NasError::Truncated {
            expected: len,
            actual: self.remaining(),
            context,
        })?;
        let Some(slice) = self.buf.get(self.pos..end) else {
            return Err(NasError::Truncated {
                expected: len,
                actual: self.remaining(),
                context,
            });
        };
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    pub(crate) fn read_array<const N: usize>(&mut self, context: &'static str) -> Result<[u8; N], NasError> {
        let slice = self.read_bytes(N, context)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    /// Reads a Type 4 LV value (`1-byte length + value`).
    #[inline]
    pub(crate) fn read_lv(&mut self, context: &'static str) -> Result<&'a [u8], NasError> {
        let len = usize::from(self.read_u8(context)?);
        self.read_bytes(len, context)
    }

    /// Reads a Type 6 LV-E value (`2-byte BE length + value`).
    #[inline]
    pub(crate) fn read_lve(&mut self, context: &'static str) -> Result<&'a [u8], NasError> {
        let len = usize::from(self.read_u16(context)?);
        self.read_bytes(len, context)
    }

    /// Skips an unrecognized optional IE following TS 24.007 §11.2.4 / TS 24.301 §7.5:
    /// - Bit 8 set (`iei & 0x80 != 0`): 1-octet Type 1 TV (half-octet), already consumed.
    /// - `0x70..=0x7F`: Type 6 TLV-E (2-byte BE length + value).
    /// - Otherwise: Type 4 TLV (1-byte length + value).
    pub(crate) fn skip_unknown_ie(&mut self, iei: u8) -> Result<(), NasError> {
        if (iei & 0x80) != 0 {
            Ok(())
        } else if (0x70..=0x7F).contains(&iei) {
            let _ = self.read_lve("unknown TLV-E IE")?;
            Ok(())
        } else {
            let _ = self.read_lv("unknown TLV IE")?;
            Ok(())
        }
    }
}

/// Writes a Type 4 LV field (`1-byte len + data`), checking `u8::MAX` overflow.
pub(crate) fn put_lv(buf: &mut BytesMut, field: &'static str, data: &[u8]) -> Result<(), NasError> {
    let len = u8::try_from(data.len()).map_err(|_| NasError::EncodingOverflow {
        field,
        len: data.len(),
        max: usize::from(u8::MAX),
    })?;
    buf.put_u8(len);
    buf.put_slice(data);
    Ok(())
}

/// Writes a Type 4 TLV field (`iei + 1-byte len + data`).
pub(crate) fn put_tlv(
    buf: &mut BytesMut,
    iei: u8,
    field: &'static str,
    data: &[u8],
) -> Result<(), NasError> {
    let len = u8::try_from(data.len()).map_err(|_| NasError::EncodingOverflow {
        field,
        len: data.len(),
        max: usize::from(u8::MAX),
    })?;
    buf.put_u8(iei);
    buf.put_u8(len);
    buf.put_slice(data);
    Ok(())
}

/// Writes a Type 6 LV-E field (`2-byte BE len + data`), checking `u16::MAX` overflow.
pub(crate) fn put_lve(buf: &mut BytesMut, field: &'static str, data: &[u8]) -> Result<(), NasError> {
    let len = u16::try_from(data.len()).map_err(|_| NasError::EncodingOverflow {
        field,
        len: data.len(),
        max: usize::from(u16::MAX),
    })?;
    buf.put_u16(len);
    buf.put_slice(data);
    Ok(())
}

/// Writes a Type 6 TLV-E field (`iei + 2-byte BE len + data`).
pub(crate) fn put_tlve(
    buf: &mut BytesMut,
    iei: u8,
    field: &'static str,
    data: &[u8],
) -> Result<(), NasError> {
    let len = u16::try_from(data.len()).map_err(|_| NasError::EncodingOverflow {
        field,
        len: data.len(),
        max: usize::from(u16::MAX),
    })?;
    buf.put_u8(iei);
    buf.put_u16(len);
    buf.put_slice(data);
    Ok(())
}
