//! Pure-Rust ITU-T X.691 Aligned Packed Encoding Rules (APER) bit-level reader and writer.
//!
//! Covers the complete ASN.1 APER subset required by 3GPP TS 36.413 (Rel-15/16):
//! - Bit/octet alignment and MSB-first bit fields
//! - Unconstrained & constrained length determinants (`<128`, `128..16383`)
//! - Constrained, extensible constrained, semi-constrained, and normally-small whole numbers
//! - Extensible and non-extensible `ENUMERATED`
//! - Fixed, constrained, extensible, and unconstrained `OCTET STRING` and `BIT STRING`
//! - `PrintableString` (8 bits/char in APER)
//! - Open Types (`ProtocolIE-Field`, `S1AP-PDU`, `CHOICE` extension additions)
//! - Forward-compatible `SEQUENCE` extension addition skipping

use bytes::Bytes;

use crate::error::S1apError;

/// Maximum unfragmented APER length determinant value (`2^14 - 1 = 16383`).
pub const MAX_UNFRAGMENTED_LEN: usize = 16_383;

/// Number of bits required to represent `max_offset` (0 returns 0, 1 returns 1, 2..=3 returns 2, etc.).
#[inline]
const fn bits_needed_for_max(max_offset: u128) -> usize {
    if max_offset == 0 {
        0
    } else {
        (128 - max_offset.leading_zeros()) as usize
    }
}

/// Minimum number of octets (`>= 1`) required to represent an unsigned value `v`.
#[inline]
const fn min_unsigned_bytes(v: u128) -> usize {
    if v == 0 {
        1
    } else {
        ((128 - v.leading_zeros()) as usize).div_ceil(8)
    }
}

/// Bit-level ITU-T X.691 APER encoder.
#[derive(Debug, Default, Clone)]
pub struct AperWriter {
    buf: Vec<u8>,
    /// Number of valid bits currently written into the final byte (`0..8`).
    /// When `0`, the writer is octet-aligned.
    bit_offset: u8,
}

impl AperWriter {
    /// Creates an empty `AperWriter`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an `AperWriter` with pre-allocated byte capacity.
    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(bytes),
            bit_offset: 0,
        }
    }

    /// Returns total number of bits written so far.
    pub fn bit_len(&self) -> usize {
        if self.bit_offset == 0 {
            self.buf.len() * 8
        } else {
            (self.buf.len() - 1) * 8 + (self.bit_offset as usize)
        }
    }

    /// Returns `true` if the current bit cursor is on an octet boundary.
    pub fn is_octet_aligned(&self) -> bool {
        self.bit_offset == 0
    }

    /// Writes a single bit (MSB-first within each octet).
    pub fn write_bit(&mut self, bit: bool) {
        if self.bit_offset == 0 {
            self.buf.push(0);
        }
        if bit {
            let shift = 7 - self.bit_offset;
            if let Some(last) = self.buf.last_mut() {
                *last |= 1u8 << shift;
            }
        }
        self.bit_offset = (self.bit_offset + 1) & 7;
    }

    /// Writes the lowest `count` bits of `value` in MSB-first order (`count <= 64`).
    pub fn write_bits(&mut self, value: u64, count: usize) -> Result<(), S1apError> {
        if count > 64 {
            return Err(S1apError::InvalidBitCount { count });
        }
        if count == 0 {
            return Ok(());
        }
        // Fast path when octet-aligned and writing a whole number of bytes.
        if self.bit_offset == 0 && count.is_multiple_of(8) {
            let num_bytes = count / 8;
            for i in (0..num_bytes).rev() {
                self.buf.push(((value >> (i * 8)) & 0xFF) as u8);
            }
            return Ok(());
        }
        for i in (0..count).rev() {
            self.write_bit(((value >> i) & 1) != 0);
        }
        Ok(())
    }

    /// Pads with zero bits (`0..7`) until octet-aligned.
    pub fn align_to_octet(&mut self) {
        if self.bit_offset != 0 {
            self.bit_offset = 0;
        }
    }

    /// Appends raw bytes, assuming the caller has already aligned if required.
    fn write_raw_bytes_aligned(&mut self, bytes: &[u8]) {
        debug_assert_eq!(self.bit_offset, 0);
        self.buf.extend_from_slice(bytes);
    }

    /// Writes `bytes` bit-by-bit (MSB-first) without changing alignment.
    fn write_raw_bytes_unaligned(&mut self, bytes: &[u8]) {
        if self.bit_offset == 0 {
            self.buf.extend_from_slice(bytes);
            return;
        }
        let shift_r = self.bit_offset;
        let shift_l = 8 - self.bit_offset;
        for &b in bytes {
            if let Some(last) = self.buf.last_mut() {
                *last |= b >> shift_r;
            }
            self.buf.push(b << shift_l);
        }
    }

    /// Writes `bit_len` bits from `bytes` (MSB-first) without modifying initial alignment.
    fn write_bit_slice(&mut self, bytes: &[u8], bit_len: usize) -> Result<(), S1apError> {
        let needed_bytes = bit_len.div_ceil(8);
        if bytes.len() < needed_bytes {
            return Err(S1apError::LengthOutOfRange {
                context: "BIT STRING backing bytes",
                length: bytes.len(),
                min: needed_bytes,
                max: usize::MAX,
            });
        }
        let full_bytes = bit_len / 8;
        let rem_bits = bit_len % 8;
        if full_bytes > 0 {
            self.write_raw_bytes_unaligned(&bytes[..full_bytes]);
        }
        if rem_bits > 0 {
            let last_byte = bytes[full_bytes];
            for i in 0..rem_bits {
                self.write_bit(((last_byte >> (7 - i)) & 1) != 0);
            }
        }
        Ok(())
    }

    /// Writes an APER unconstrained length determinant (ITU-T X.691 §11.9):
    /// - Octet-aligns first
    /// - `< 128`: 1 byte `0xxxxxxx`
    /// - `128..=16383`: 2 bytes `10xxxxxx xxxxxxxx`
    pub fn write_length_determinant(&mut self, len: usize) -> Result<(), S1apError> {
        self.align_to_octet();
        if len < 128 {
            self.buf.push(len as u8);
            Ok(())
        } else if len <= MAX_UNFRAGMENTED_LEN {
            self.buf.push(0x80 | ((len >> 8) as u8));
            self.buf.push((len & 0xFF) as u8);
            Ok(())
        } else {
            Err(S1apError::LengthOutOfRange {
                context: "APER length determinant",
                length: len,
                min: 0,
                max: MAX_UNFRAGMENTED_LEN,
            })
        }
    }

    /// Writes a constrained whole number `INTEGER (lb..ub)` per ITU-T X.691 §11.5:
    /// - `range == 1`: 0 bits
    /// - `2..=255`: unaligned `ceil(log2(range))` bits
    /// - `256`: aligned 1 octet
    /// - `257..=65536`: aligned 2 octets BE
    /// - `> 65536`: indefinite-length (`len` in constrained `1..=max_bytes`, aligned, `len` BE octets)
    pub fn write_constrained_int(&mut self, val: u64, lb: u64, ub: u64) -> Result<(), S1apError> {
        if lb > ub {
            return Err(S1apError::InvalidConstraint { lb, ub });
        }
        if val < lb || val > ub {
            return Err(S1apError::ValueOutOfRange {
                context: "constrained integer",
                value: val,
                min: lb,
                max: ub,
            });
        }

        let range = u128::from(ub) - u128::from(lb) + 1;
        let offset = u128::from(val) - u128::from(lb);

        if range == 1 {
            return Ok(());
        }
        if range < 256 {
            let bits = bits_needed_for_max(range - 1);
            return self.write_bits(offset as u64, bits);
        }
        if range == 256 {
            self.align_to_octet();
            self.buf.push(offset as u8);
            return Ok(());
        }
        if range <= 65_536 {
            self.align_to_octet();
            self.buf.extend_from_slice(&(offset as u16).to_be_bytes());
            return Ok(());
        }

        // Indefinite-length constrained integer (X.691 §11.5.7.4)
        let max_bytes = min_unsigned_bytes(range - 1);
        let actual_bytes = min_unsigned_bytes(offset);
        self.write_constrained_int(actual_bytes as u64, 1, max_bytes as u64)?;
        self.align_to_octet();
        let be = (offset as u64).to_be_bytes();
        self.write_raw_bytes_aligned(&be[8 - actual_bytes..]);
        Ok(())
    }

    /// Writes an extensible constrained integer `INTEGER (lb..ub, ...)` per ITU-T X.691 §12.1.
    pub fn write_extensible_constrained_int(
        &mut self,
        val: u64,
        lb: u64,
        ub: u64,
    ) -> Result<(), S1apError> {
        if lb > ub {
            return Err(S1apError::InvalidConstraint { lb, ub });
        }
        if val >= lb && val <= ub {
            self.write_bit(false);
            self.write_constrained_int(val, lb, ub)
        } else {
            self.write_bit(true);
            self.write_unconstrained_non_neg_int(val)
        }
    }

    /// Writes a semi-constrained whole number `INTEGER (lb..MAX)` per ITU-T X.691 §11.7.
    pub fn write_semi_constrained_int(&mut self, val: u64, lb: u64) -> Result<(), S1apError> {
        if val < lb {
            return Err(S1apError::ValueOutOfRange {
                context: "semi-constrained integer",
                value: val,
                min: lb,
                max: u64::MAX,
            });
        }
        let offset = val - lb;
        let len = min_unsigned_bytes(u128::from(offset));
        self.write_length_determinant(len)?;
        let be = offset.to_be_bytes();
        self.write_raw_bytes_aligned(&be[8 - len..]);
        Ok(())
    }

    /// Writes an unconstrained non-negative whole number as 2's complement minimum octets
    /// (ITU-T X.691 §11.8, used for extension branch of extensible integers).
    pub fn write_unconstrained_non_neg_int(&mut self, val: u64) -> Result<(), S1apError> {
        let be = val.to_be_bytes();
        let raw_len = min_unsigned_bytes(u128::from(val));
        let slice = &be[8 - raw_len..];
        // Prepend 0x00 if MSB is set so signed 2's complement decodes as non-negative.
        if (slice[0] & 0x80) != 0 {
            self.write_length_determinant(raw_len + 1)?;
            self.buf.push(0x00);
            self.write_raw_bytes_aligned(slice);
        } else {
            self.write_length_determinant(raw_len)?;
            self.write_raw_bytes_aligned(slice);
        }
        Ok(())
    }

    /// Writes a normally-small non-negative whole number per ITU-T X.691 §11.6.
    pub fn write_normally_small_non_neg_int(&mut self, val: u64) -> Result<(), S1apError> {
        if val < 64 {
            self.write_bit(false);
            self.write_bits(val, 6)
        } else {
            self.write_bit(true);
            self.write_semi_constrained_int(val, 0)
        }
    }

    /// Writes an `ENUMERATED` value (both extensible and non-extensible) per ITU-T X.691 §14.
    pub fn write_enumerated(
        &mut self,
        val: u32,
        root_count: u32,
        extensible: bool,
    ) -> Result<(), S1apError> {
        if root_count == 0 {
            return Err(S1apError::InvalidConstraint { lb: 0, ub: 0 });
        }
        if !extensible {
            return self.write_constrained_int(u64::from(val), 0, u64::from(root_count - 1));
        }
        if val < root_count {
            self.write_bit(false);
            self.write_constrained_int(u64::from(val), 0, u64::from(root_count - 1))
        } else {
            self.write_bit(true);
            self.write_normally_small_non_neg_int(u64::from(val - root_count))
        }
    }

    /// Writes an `OCTET STRING` with optional size bounds `(lb, ub)` and extensibility flag
    /// per ITU-T X.691 §17.
    pub fn write_octet_string(
        &mut self,
        bytes: &[u8],
        lb: Option<usize>,
        ub: Option<usize>,
        extensible: bool,
    ) -> Result<(), S1apError> {
        match (lb, ub) {
            (Some(lo), Some(hi)) if lo == hi => {
                if extensible {
                    if bytes.len() == lo {
                        self.write_bit(false);
                    } else {
                        self.write_bit(true);
                        self.write_length_determinant(bytes.len())?;
                        self.write_raw_bytes_aligned(bytes);
                        return Ok(());
                    }
                } else if bytes.len() != lo {
                    return Err(S1apError::LengthOutOfRange {
                        context: "fixed OCTET STRING",
                        length: bytes.len(),
                        min: lo,
                        max: hi,
                    });
                }
                if lo == 0 {
                    Ok(())
                } else if lo <= 2 {
                    self.write_raw_bytes_unaligned(bytes);
                    Ok(())
                } else {
                    self.align_to_octet();
                    self.write_raw_bytes_aligned(bytes);
                    Ok(())
                }
            }
            (Some(lo), Some(hi)) => {
                if lo > hi {
                    return Err(S1apError::InvalidConstraint {
                        lb: lo as u64,
                        ub: hi as u64,
                    });
                }
                if extensible {
                    if bytes.len() >= lo && bytes.len() <= hi {
                        self.write_bit(false);
                    } else {
                        self.write_bit(true);
                        self.write_length_determinant(bytes.len())?;
                        self.write_raw_bytes_aligned(bytes);
                        return Ok(());
                    }
                } else if bytes.len() < lo || bytes.len() > hi {
                    return Err(S1apError::LengthOutOfRange {
                        context: "constrained OCTET STRING",
                        length: bytes.len(),
                        min: lo,
                        max: hi,
                    });
                }
                self.write_constrained_int(bytes.len() as u64, lo as u64, hi as u64)?;
                if !bytes.is_empty() {
                    self.align_to_octet();
                    self.write_raw_bytes_aligned(bytes);
                }
                Ok(())
            }
            _ => {
                if let Some(lo) = lb {
                    if !extensible && bytes.len() < lo {
                        return Err(S1apError::LengthOutOfRange {
                            context: "semi-constrained OCTET STRING",
                            length: bytes.len(),
                            min: lo,
                            max: MAX_UNFRAGMENTED_LEN,
                        });
                    }
                }
                self.write_length_determinant(bytes.len())?;
                self.write_raw_bytes_aligned(bytes);
                Ok(())
            }
        }
    }

    /// Writes a `BIT STRING` (MSB-first packed bytes + explicit `bit_len`) with optional size bounds
    /// `(lb, ub)` and extensibility flag per ITU-T X.691 §16.
    pub fn write_bit_string(
        &mut self,
        bytes: &[u8],
        bit_len: usize,
        lb: Option<usize>,
        ub: Option<usize>,
        extensible: bool,
    ) -> Result<(), S1apError> {
        match (lb, ub) {
            (Some(lo), Some(hi)) if lo == hi => {
                if extensible {
                    if bit_len == lo {
                        self.write_bit(false);
                    } else {
                        self.write_bit(true);
                        self.write_length_determinant(bit_len)?;
                        self.write_bit_slice(bytes, bit_len)?;
                        return Ok(());
                    }
                } else if bit_len != lo {
                    return Err(S1apError::LengthOutOfRange {
                        context: "fixed BIT STRING",
                        length: bit_len,
                        min: lo,
                        max: hi,
                    });
                }
                if lo == 0 {
                    Ok(())
                } else if lo <= 16 {
                    self.write_bit_slice(bytes, bit_len)
                } else {
                    self.align_to_octet();
                    self.write_bit_slice(bytes, bit_len)
                }
            }
            (Some(lo), Some(hi)) => {
                if lo > hi {
                    return Err(S1apError::InvalidConstraint {
                        lb: lo as u64,
                        ub: hi as u64,
                    });
                }
                if extensible {
                    if bit_len >= lo && bit_len <= hi {
                        self.write_bit(false);
                    } else {
                        self.write_bit(true);
                        self.write_length_determinant(bit_len)?;
                        self.write_bit_slice(bytes, bit_len)?;
                        return Ok(());
                    }
                } else if bit_len < lo || bit_len > hi {
                    return Err(S1apError::LengthOutOfRange {
                        context: "constrained BIT STRING",
                        length: bit_len,
                        min: lo,
                        max: hi,
                    });
                }
                self.write_constrained_int(bit_len as u64, lo as u64, hi as u64)?;
                if bit_len > 0 {
                    self.align_to_octet();
                    self.write_bit_slice(bytes, bit_len)?;
                }
                Ok(())
            }
            _ => {
                self.write_length_determinant(bit_len)?;
                self.write_bit_slice(bytes, bit_len)
            }
        }
    }

    /// Writes a `PrintableString (SIZE(lb..ub, ...))` using 8 bits/char per ITU-T X.691 §30.
    pub fn write_printable_string(
        &mut self,
        s: &str,
        lb: usize,
        ub: usize,
        extensible: bool,
    ) -> Result<(), S1apError> {
        if lb > ub {
            return Err(S1apError::InvalidConstraint {
                lb: lb as u64,
                ub: ub as u64,
            });
        }
        let raw = s.as_bytes();
        if !raw.iter().all(|b| b.is_ascii()) {
            return Err(S1apError::InvalidString {
                context: "PrintableString",
                reason: "non-ASCII character in PrintableString",
            });
        }
        if extensible {
            if raw.len() >= lb && raw.len() <= ub {
                self.write_bit(false);
            } else {
                self.write_bit(true);
                self.write_length_determinant(raw.len())?;
                self.write_raw_bytes_aligned(raw);
                return Ok(());
            }
        } else if raw.len() < lb || raw.len() > ub {
            return Err(S1apError::LengthOutOfRange {
                context: "PrintableString",
                length: raw.len(),
                min: lb,
                max: ub,
            });
        }
        if lb != ub {
            self.write_constrained_int(raw.len() as u64, lb as u64, ub as u64)?;
        }
        if ub * 8 > 16 && !raw.is_empty() {
            self.align_to_octet();
            self.write_raw_bytes_aligned(raw);
        } else if !raw.is_empty() {
            self.write_raw_bytes_unaligned(raw);
        }
        Ok(())
    }

    /// Writes an APER Open Type (octet-aligned length determinant + raw encoded octets).
    pub fn write_open_type(&mut self, encoded: &[u8]) -> Result<(), S1apError> {
        self.write_length_determinant(encoded.len())?;
        self.write_raw_bytes_aligned(encoded);
        Ok(())
    }

    /// Encodes a closure into a nested `AperWriter` and writes the resulting complete APER encoding
    /// as an Open Type.
    pub fn write_open_type_with<F>(&mut self, f: F) -> Result<(), S1apError>
    where
        F: FnOnce(&mut AperWriter) -> Result<(), S1apError>,
    {
        let mut inner = AperWriter::new();
        f(&mut inner)?;
        // Per X.691 §11.2, an Open Type always has at least 1 octet (if 0 bits were produced, pad to 1 zero octet).
        if inner.buf.is_empty() {
            inner.buf.push(0);
        }
        let bytes = inner.into_bytes();
        self.write_open_type(&bytes)
    }

    /// Finalizes the writer (padding the trailing partial octet with zero bits) and returns `Bytes`.
    pub fn into_bytes(mut self) -> Bytes {
        self.align_to_octet();
        Bytes::from(self.buf)
    }

    /// Finalizes the writer and returns the underlying `Vec<u8>`.
    pub fn into_vec(mut self) -> Vec<u8> {
        self.align_to_octet();
        self.buf
    }
}

/// Bit-level ITU-T X.691 APER decoder.
///
/// Every operation bounds-checks the remaining bits so truncated or corrupted input never panics.
#[derive(Debug, Clone)]
pub struct AperReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> AperReader<'a> {
    /// Creates a new `AperReader` starting at bit offset `0`.
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    /// Current bit offset from the start of the slice.
    pub fn bit_pos(&self) -> usize {
        self.bit_pos
    }

    /// Total number of bits in the underlying slice.
    pub fn total_bits(&self) -> usize {
        self.data.len().saturating_mul(8)
    }

    /// Number of unread bits remaining.
    pub fn remaining_bits(&self) -> usize {
        self.total_bits().saturating_sub(self.bit_pos)
    }

    /// Ensures at least `needed_bits` remain in the buffer.
    #[inline]
    fn ensure_bits(&self, needed_bits: usize) -> Result<(), S1apError> {
        let rem = self.remaining_bits();
        if needed_bits > rem {
            return Err(S1apError::UnexpectedEof {
                bit_offset: self.bit_pos,
                needed_bits,
                remaining_bits: rem,
            });
        }
        Ok(())
    }

    /// Reads a single bit (MSB-first within each octet).
    pub fn read_bit(&mut self) -> Result<bool, S1apError> {
        self.ensure_bits(1)?;
        let byte_idx = self.bit_pos / 8;
        let bit_idx = 7 - (self.bit_pos % 8);
        self.bit_pos += 1;
        Ok(((self.data[byte_idx] >> bit_idx) & 1) != 0)
    }

    /// Reads `count` bits (`0..=64`) MSB-first into the lowest `count` bits of a `u64`.
    pub fn read_bits(&mut self, count: usize) -> Result<u64, S1apError> {
        if count > 64 {
            return Err(S1apError::InvalidBitCount { count });
        }
        self.ensure_bits(count)?;
        if count == 0 {
            return Ok(0);
        }
        // Fast path when octet-aligned and reading a whole number of bytes.
        if self.bit_pos.is_multiple_of(8) && count.is_multiple_of(8) {
            let num_bytes = count / 8;
            let start = self.bit_pos / 8;
            let mut acc = 0u64;
            for &b in &self.data[start..start + num_bytes] {
                acc = (acc << 8) | u64::from(b);
            }
            self.bit_pos += count;
            return Ok(acc);
        }
        let mut acc = 0u64;
        for _ in 0..count {
            acc = (acc << 1) | u64::from(self.read_bit()?);
        }
        Ok(acc)
    }

    /// Advances the bit cursor to the next octet boundary (skipping `0..7` pad bits).
    pub fn align_to_octet(&mut self) -> Result<(), S1apError> {
        let rem = self.bit_pos % 8;
        if rem != 0 {
            let pad = 8 - rem;
            self.ensure_bits(pad)?;
            self.bit_pos += pad;
        }
        Ok(())
    }

    /// Reads `len` raw bytes assuming the reader is currently octet-aligned.
    fn read_raw_bytes_aligned(&mut self, len: usize) -> Result<&'a [u8], S1apError> {
        debug_assert!(self.bit_pos.is_multiple_of(8));
        let needed_bits = len.checked_mul(8).ok_or(S1apError::UnexpectedEof {
            bit_offset: self.bit_pos,
            needed_bits: usize::MAX,
            remaining_bits: self.remaining_bits(),
        })?;
        self.ensure_bits(needed_bits)?;
        let start = self.bit_pos / 8;
        self.bit_pos += needed_bits;
        Ok(&self.data[start..start + len])
    }

    /// Reads `len` bytes without altering initial alignment.
    fn read_raw_bytes_unaligned(&mut self, len: usize) -> Result<Vec<u8>, S1apError> {
        let needed_bits = len.checked_mul(8).ok_or(S1apError::UnexpectedEof {
            bit_offset: self.bit_pos,
            needed_bits: usize::MAX,
            remaining_bits: self.remaining_bits(),
        })?;
        self.ensure_bits(needed_bits)?;
        if self.bit_pos.is_multiple_of(8) {
            let start = self.bit_pos / 8;
            self.bit_pos += needed_bits;
            return Ok(self.data[start..start + len].to_vec());
        }
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(self.read_bits(8)? as u8);
        }
        Ok(out)
    }

    /// Reads `bit_len` bits MSB-first into a byte vector (trailing unused bits in last byte are 0).
    fn read_bit_slice(&mut self, bit_len: usize) -> Result<Vec<u8>, S1apError> {
        self.ensure_bits(bit_len)?;
        let full_bytes = bit_len / 8;
        let rem_bits = bit_len % 8;
        let mut out = self.read_raw_bytes_unaligned(full_bytes)?;
        if rem_bits > 0 {
            let tail = (self.read_bits(rem_bits)? as u8) << (8 - rem_bits);
            out.push(tail);
        }
        Ok(out)
    }

    /// Reads an APER unconstrained length determinant (ITU-T X.691 §11.9).
    pub fn read_length_determinant(&mut self) -> Result<usize, S1apError> {
        self.align_to_octet()?;
        let b0 = self.read_raw_bytes_aligned(1)?[0];
        if (b0 & 0x80) == 0 {
            Ok(usize::from(b0))
        } else if (b0 & 0xC0) == 0x80 {
            let b1 = self.read_raw_bytes_aligned(1)?[0];
            Ok((usize::from(b0 & 0x3F) << 8) | usize::from(b1))
        } else {
            Err(S1apError::UnsupportedFragmentation { header: b0 })
        }
    }

    /// Reads a constrained whole number `INTEGER (lb..ub)` per ITU-T X.691 §11.5.
    pub fn read_constrained_int(&mut self, lb: u64, ub: u64) -> Result<u64, S1apError> {
        if lb > ub {
            return Err(S1apError::InvalidConstraint { lb, ub });
        }
        let range = u128::from(ub) - u128::from(lb) + 1;
        if range == 1 {
            return Ok(lb);
        }
        let offset: u128 = if range < 256 {
            let bits = bits_needed_for_max(range - 1);
            u128::from(self.read_bits(bits)?)
        } else if range == 256 {
            self.align_to_octet()?;
            u128::from(self.read_raw_bytes_aligned(1)?[0])
        } else if range <= 65_536 {
            self.align_to_octet()?;
            let b = self.read_raw_bytes_aligned(2)?;
            u128::from(u16::from_be_bytes([b[0], b[1]]))
        } else {
            let max_bytes = min_unsigned_bytes(range - 1);
            let actual_bytes = self.read_constrained_int(1, max_bytes as u64)? as usize;
            self.align_to_octet()?;
            let raw = self.read_raw_bytes_aligned(actual_bytes)?;
            let mut acc = 0u128;
            for &byte in raw {
                acc = (acc << 8) | u128::from(byte);
            }
            acc
        };

        if offset >= range {
            return Err(S1apError::ValueOutOfRange {
                context: "constrained integer",
                value: lb.saturating_add(offset.min(u128::from(u64::MAX)) as u64),
                min: lb,
                max: ub,
            });
        }
        Ok((u128::from(lb) + offset) as u64)
    }

    /// Reads an extensible constrained integer `INTEGER (lb..ub, ...)` per ITU-T X.691 §12.1.
    pub fn read_extensible_constrained_int(&mut self, lb: u64, ub: u64) -> Result<u64, S1apError> {
        if lb > ub {
            return Err(S1apError::InvalidConstraint { lb, ub });
        }
        let is_ext = self.read_bit()?;
        if !is_ext {
            self.read_constrained_int(lb, ub)
        } else {
            self.read_unconstrained_non_neg_int()
        }
    }

    /// Reads a semi-constrained whole number `INTEGER (lb..MAX)` per ITU-T X.691 §11.7.
    pub fn read_semi_constrained_int(&mut self, lb: u64) -> Result<u64, S1apError> {
        let len = self.read_length_determinant()?;
        if len == 0 || len > 8 {
            return Err(S1apError::LengthOutOfRange {
                context: "semi-constrained integer",
                length: len,
                min: 1,
                max: 8,
            });
        }
        let raw = self.read_raw_bytes_aligned(len)?;
        let mut offset = 0u64;
        for &b in raw {
            offset = (offset << 8) | u64::from(b);
        }
        lb.checked_add(offset)
            .ok_or(S1apError::InvalidUnconstrainedInt {
                context: "semi-constrained integer",
                reason: "overflow adding lower bound",
            })
    }

    /// Reads an unconstrained non-negative whole number (signed 2's complement minimum octets).
    pub fn read_unconstrained_non_neg_int(&mut self) -> Result<u64, S1apError> {
        let len = self.read_length_determinant()?;
        if len == 0 || len > 9 {
            return Err(S1apError::LengthOutOfRange {
                context: "unconstrained integer",
                length: len,
                min: 1,
                max: 9,
            });
        }
        let raw = self.read_raw_bytes_aligned(len)?;
        if (raw[0] & 0x80) != 0 {
            return Err(S1apError::InvalidUnconstrainedInt {
                context: "unconstrained integer",
                reason: "negative value where non-negative integer expected",
            });
        }
        let effective = if len == 9 {
            if raw[0] != 0x00 {
                return Err(S1apError::InvalidUnconstrainedInt {
                    context: "unconstrained integer",
                    reason: "value exceeds 64 bits",
                });
            }
            &raw[1..]
        } else {
            raw
        };
        let mut acc = 0u64;
        for &b in effective {
            acc = (acc << 8) | u64::from(b);
        }
        Ok(acc)
    }

    /// Reads a normally-small non-negative whole number per ITU-T X.691 §11.6.
    pub fn read_normally_small_non_neg_int(&mut self) -> Result<u64, S1apError> {
        if !self.read_bit()? {
            self.read_bits(6)
        } else {
            self.read_semi_constrained_int(0)
        }
    }

    /// Reads a normally-small length (`>= 1`) per ITU-T X.691 §11.9.3.4 (used for SEQUENCE extension bitmaps).
    pub fn read_normally_small_length(&mut self) -> Result<usize, S1apError> {
        if !self.read_bit()? {
            Ok((self.read_bits(6)? as usize) + 1)
        } else {
            self.read_length_determinant()
        }
    }

    /// Reads an `ENUMERATED` value per ITU-T X.691 §14.
    pub fn read_enumerated(&mut self, root_count: u32, extensible: bool) -> Result<u32, S1apError> {
        if root_count == 0 {
            return Err(S1apError::InvalidConstraint { lb: 0, ub: 0 });
        }
        if !extensible {
            return Ok(self.read_constrained_int(0, u64::from(root_count - 1))? as u32);
        }
        let is_ext = self.read_bit()?;
        if !is_ext {
            Ok(self.read_constrained_int(0, u64::from(root_count - 1))? as u32)
        } else {
            let ext_idx = self.read_normally_small_non_neg_int()?;
            let ext_u32 = u32::try_from(ext_idx).map_err(|_| S1apError::InvalidDiscriminant {
                context: "ENUMERATED extension",
                value: ext_idx,
            })?;
            root_count
                .checked_add(ext_u32)
                .ok_or(S1apError::InvalidDiscriminant {
                    context: "ENUMERATED extension",
                    value: ext_idx,
                })
        }
    }

    /// Reads an `OCTET STRING` with optional size bounds `(lb, ub)` and extensibility flag.
    pub fn read_octet_string(
        &mut self,
        lb: Option<usize>,
        ub: Option<usize>,
        extensible: bool,
    ) -> Result<Vec<u8>, S1apError> {
        match (lb, ub) {
            (Some(lo), Some(hi)) if lo == hi => {
                if extensible && self.read_bit()? {
                    let len = self.read_length_determinant()?;
                    return Ok(self.read_raw_bytes_aligned(len)?.to_vec());
                }
                if lo == 0 {
                    Ok(Vec::new())
                } else if lo <= 2 {
                    self.read_raw_bytes_unaligned(lo)
                } else {
                    self.align_to_octet()?;
                    Ok(self.read_raw_bytes_aligned(lo)?.to_vec())
                }
            }
            (Some(lo), Some(hi)) => {
                if lo > hi {
                    return Err(S1apError::InvalidConstraint {
                        lb: lo as u64,
                        ub: hi as u64,
                    });
                }
                if extensible && self.read_bit()? {
                    let len = self.read_length_determinant()?;
                    return Ok(self.read_raw_bytes_aligned(len)?.to_vec());
                }
                let len = self.read_constrained_int(lo as u64, hi as u64)? as usize;
                if len == 0 {
                    Ok(Vec::new())
                } else {
                    self.align_to_octet()?;
                    Ok(self.read_raw_bytes_aligned(len)?.to_vec())
                }
            }
            _ => {
                let len = self.read_length_determinant()?;
                Ok(self.read_raw_bytes_aligned(len)?.to_vec())
            }
        }
    }

    /// Reads a `BIT STRING` returning `(packed_msb_first_bytes, bit_len)`.
    pub fn read_bit_string(
        &mut self,
        lb: Option<usize>,
        ub: Option<usize>,
        extensible: bool,
    ) -> Result<(Vec<u8>, usize), S1apError> {
        match (lb, ub) {
            (Some(lo), Some(hi)) if lo == hi => {
                if extensible && self.read_bit()? {
                    let bit_len = self.read_length_determinant()?;
                    let bytes = self.read_bit_slice(bit_len)?;
                    return Ok((bytes, bit_len));
                }
                if lo == 0 {
                    Ok((Vec::new(), 0))
                } else if lo <= 16 {
                    let bytes = self.read_bit_slice(lo)?;
                    Ok((bytes, lo))
                } else {
                    self.align_to_octet()?;
                    let bytes = self.read_bit_slice(lo)?;
                    Ok((bytes, lo))
                }
            }
            (Some(lo), Some(hi)) => {
                if lo > hi {
                    return Err(S1apError::InvalidConstraint {
                        lb: lo as u64,
                        ub: hi as u64,
                    });
                }
                if extensible && self.read_bit()? {
                    let bit_len = self.read_length_determinant()?;
                    let bytes = self.read_bit_slice(bit_len)?;
                    return Ok((bytes, bit_len));
                }
                let bit_len = self.read_constrained_int(lo as u64, hi as u64)? as usize;
                if bit_len == 0 {
                    Ok((Vec::new(), 0))
                } else {
                    self.align_to_octet()?;
                    let bytes = self.read_bit_slice(bit_len)?;
                    Ok((bytes, bit_len))
                }
            }
            _ => {
                let bit_len = self.read_length_determinant()?;
                let bytes = self.read_bit_slice(bit_len)?;
                Ok((bytes, bit_len))
            }
        }
    }

    /// Reads a `PrintableString (SIZE(lb..ub, ...))` per ITU-T X.691 §30.
    pub fn read_printable_string(
        &mut self,
        lb: usize,
        ub: usize,
        extensible: bool,
    ) -> Result<String, S1apError> {
        if lb > ub {
            return Err(S1apError::InvalidConstraint {
                lb: lb as u64,
                ub: ub as u64,
            });
        }
        let raw = if extensible && self.read_bit()? {
            let len = self.read_length_determinant()?;
            self.read_raw_bytes_aligned(len)?.to_vec()
        } else {
            let len = if lb == ub {
                lb
            } else {
                self.read_constrained_int(lb as u64, ub as u64)? as usize
            };
            if len == 0 {
                Vec::new()
            } else if ub * 8 > 16 {
                self.align_to_octet()?;
                self.read_raw_bytes_aligned(len)?.to_vec()
            } else {
                self.read_raw_bytes_unaligned(len)?
            }
        };
        String::from_utf8(raw).map_err(|_| S1apError::InvalidString {
            context: "PrintableString",
            reason: "invalid UTF-8 bytes",
        })
    }

    /// Reads an APER Open Type (octet-aligned length determinant + raw bytes).
    pub fn read_open_type(&mut self) -> Result<Bytes, S1apError> {
        let len = self.read_length_determinant()?;
        let slice = self.read_raw_bytes_aligned(len)?;
        Ok(Bytes::copy_from_slice(slice))
    }

    /// Skips trailing ASN.1 `SEQUENCE` extension additions when the sequence's extension bit was `1`
    /// (ITU-T X.691 §19.9).
    pub fn skip_extension_additions(&mut self) -> Result<(), S1apError> {
        let count = self.read_normally_small_length()?;
        self.ensure_bits(count)?;
        let mut present = Vec::with_capacity(count);
        for _ in 0..count {
            present.push(self.read_bit()?);
        }
        for is_present in present {
            if is_present {
                let _ = self.read_open_type()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constrained_int_rules_match_x691() {
        // range == 1 -> 0 bits
        let mut w = AperWriter::new();
        w.write_constrained_int(5, 5, 5).unwrap();
        assert_eq!(w.bit_len(), 0);
        let mut r = AperReader::new(&[]);
        assert_eq!(r.read_constrained_int(5, 5).unwrap(), 5);

        // range < 256 -> unaligned bits
        let mut w = AperWriter::new();
        w.write_constrained_int(2, 0, 4).unwrap(); // range 5 -> 3 bits: 010
        w.write_constrained_int(15, 0, 15).unwrap(); // range 16 -> 4 bits: 1111
        assert_eq!(w.bit_len(), 7);
        let bytes = w.into_bytes();
        assert_eq!(&bytes[..], &[0b0101_1110]);
        let mut r = AperReader::new(&bytes);
        assert_eq!(r.read_constrained_int(0, 4).unwrap(), 2);
        assert_eq!(r.read_constrained_int(0, 15).unwrap(), 15);

        // range == 256 -> aligned 1 octet
        let mut w = AperWriter::new();
        w.write_bit(true);
        w.write_constrained_int(17, 0, 255).unwrap();
        let bytes = w.into_bytes();
        assert_eq!(&bytes[..], &[0x80, 0x11]);
        let mut r = AperReader::new(&bytes);
        assert!(r.read_bit().unwrap());
        assert_eq!(r.read_constrained_int(0, 255).unwrap(), 17);

        // range == 65536 -> aligned 2 octets
        let mut w = AperWriter::new();
        w.write_bit(false);
        w.write_constrained_int(0x0102, 0, 65535).unwrap();
        let bytes = w.into_bytes();
        assert_eq!(&bytes[..], &[0x00, 0x01, 0x02]);
        let mut r = AperReader::new(&bytes);
        assert!(!r.read_bit().unwrap());
        assert_eq!(r.read_constrained_int(0, 65535).unwrap(), 0x0102);

        // range > 65536 (MME-UE-S1AP-ID 0..u32::MAX)
        for &val in &[0u64, 1, 255, 256, 65535, 65536, 0x00FF_FFFF, u64::from(u32::MAX)] {
            let mut w = AperWriter::new();
            w.write_constrained_int(val, 0, u64::from(u32::MAX)).unwrap();
            let bytes = w.into_bytes();
            let mut r = AperReader::new(&bytes);
            assert_eq!(r.read_constrained_int(0, u64::from(u32::MAX)).unwrap(), val);
        }

        // BitRate 0..10_000_000_000
        for &br in &[0u64, 1_000_000, 1_000_000_000, 10_000_000_000] {
            let mut w = AperWriter::new();
            w.write_constrained_int(br, 0, 10_000_000_000).unwrap();
            let bytes = w.into_bytes();
            let mut r = AperReader::new(&bytes);
            assert_eq!(r.read_constrained_int(0, 10_000_000_000).unwrap(), br);
        }
    }

    #[test]
    fn extensible_and_semi_constrained_int_round_trip() {
        // ExtendedBitRate (10_000_000_001..4_000_000_000_000, ...)
        let lb = 10_000_000_001u64;
        let ub = 4_000_000_000_000u64;
        for &val in &[lb, 15_000_000_000, ub, 5_000_000_000_000] {
            let mut w = AperWriter::new();
            w.write_extensible_constrained_int(val, lb, ub).unwrap();
            let bytes = w.into_bytes();
            let mut r = AperReader::new(&bytes);
            assert_eq!(r.read_extensible_constrained_int(lb, ub).unwrap(), val);
        }

        // Semi-constrained
        for &val in &[10u64, 11, 500, 1_000_000_000] {
            let mut w = AperWriter::new();
            w.write_semi_constrained_int(val, 10).unwrap();
            let bytes = w.into_bytes();
            let mut r = AperReader::new(&bytes);
            assert_eq!(r.read_semi_constrained_int(10).unwrap(), val);
        }
    }

    #[test]
    fn length_determinant_short_and_long() {
        for &len in &[0usize, 1, 127, 128, 255, 1000, 16383] {
            let mut w = AperWriter::new();
            w.write_length_determinant(len).unwrap();
            let bytes = w.into_bytes();
            if len < 128 {
                assert_eq!(bytes.len(), 1);
            } else {
                assert_eq!(bytes.len(), 2);
                assert_eq!(bytes[0] & 0xC0, 0x80);
            }
            let mut r = AperReader::new(&bytes);
            assert_eq!(r.read_length_determinant().unwrap(), len);
        }
    }

    #[test]
    fn enumerated_root_and_extension_round_trip() {
        for &v in &[0u32, 1, 2, 3, 4, 10, 70] {
            let mut w = AperWriter::new();
            w.write_enumerated(v, 4, true).unwrap();
            let bytes = w.into_bytes();
            let mut r = AperReader::new(&bytes);
            assert_eq!(r.read_enumerated(4, true).unwrap(), v);
        }
    }
}
