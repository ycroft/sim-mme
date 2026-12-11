//! Panic-free RFC 4960 / RFC 9260 SCTP wire packet and chunk codec.
//!
//! Implements:
//! - 12-byte SCTP Common Header with hardware-accelerated CRC32c (Castagnoli, little-endian
//!   wire encoding per RFC 4960 Appendix B / RFC 3309).
//! - 4-byte chunk & TLV parameter padding on encode and safe padding skip on decode.
//! - Complete chunk support for S1-MME control plane: `DATA`, `INIT`, `INIT-ACK`, `SACK`,
//!   `HEARTBEAT`, `HEARTBEAT-ACK`, `ABORT`, `SHUTDOWN`, `SHUTDOWN-ACK`, `ERROR`,
//!   `COOKIE-ECHO`, `COOKIE-ACK`, and `SHUTDOWN-COMPLETE`.
//! - RFC 1982 wrap-safe serial number comparison helpers for TSN (`u32`) and SSN (`u16`).

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::TransportError;

/// SCTP Common Header fixed length in bytes (Section 3.1).
pub const SCTP_COMMON_HEADER_LEN: usize = 12;

/// SCTP Chunk Header fixed length in bytes (Section 3.2).
pub const SCTP_CHUNK_HEADER_LEN: usize = 4;

// --- SCTP Chunk Type identifiers (RFC 4960 Section 3.2) ---

pub const CHUNK_DATA: u8 = 0;
pub const CHUNK_INIT: u8 = 1;
pub const CHUNK_INIT_ACK: u8 = 2;
pub const CHUNK_SACK: u8 = 3;
pub const CHUNK_HEARTBEAT: u8 = 4;
pub const CHUNK_HEARTBEAT_ACK: u8 = 5;
pub const CHUNK_ABORT: u8 = 6;
pub const CHUNK_SHUTDOWN: u8 = 7;
pub const CHUNK_SHUTDOWN_ACK: u8 = 8;
pub const CHUNK_ERROR: u8 = 9;
pub const CHUNK_COOKIE_ECHO: u8 = 10;
pub const CHUNK_COOKIE_ACK: u8 = 11;
pub const CHUNK_SHUTDOWN_COMPLETE: u8 = 14;

// --- DATA Chunk flags (RFC 4960 Section 3.3.1 / RFC 7053) ---

/// Ending fragment bit (`E`).
pub const DATA_FLAG_E: u8 = 0x01;
/// Beginning fragment bit (`B`).
pub const DATA_FLAG_B: u8 = 0x02;
/// Unordered bit (`U`).
pub const DATA_FLAG_U: u8 = 0x04;
/// Immediate SACK bit (`I`, RFC 7053).
pub const DATA_FLAG_I: u8 = 0x08;

/// ABORT / SHUTDOWN-COMPLETE `T` flag (reflected peer verification tag).
pub const FLAG_T_BIT: u8 = 0x01;

// --- Common TLV Parameter Types (RFC 4960 Section 3.3.2.1 / 3.3.5) ---

pub const PARAM_HEARTBEAT_INFO: u16 = 0x0001;
pub const PARAM_IPV4_ADDRESS: u16 = 0x0005;
pub const PARAM_IPV6_ADDRESS: u16 = 0x0006;
pub const PARAM_STATE_COOKIE: u16 = 0x0007;
pub const PARAM_UNRECOGNIZED_PARAM: u16 = 0x0008;
pub const PARAM_COOKIE_PRESERVATIVE: u16 = 0x0009;
pub const PARAM_SUPPORTED_ADDR_TYPES: u16 = 0x000C;

// --- Common Error Cause Codes (RFC 4960 Section 3.3.10) ---

pub const CAUSE_INVALID_STREAM_ID: u16 = 1;
pub const CAUSE_MISSING_MANDATORY_PARAM: u16 = 2;
pub const CAUSE_STALE_COOKIE: u16 = 3;
pub const CAUSE_OUT_OF_RESOURCE: u16 = 4;
pub const CAUSE_UNRECOGNIZED_CHUNK_TYPE: u16 = 6;
pub const CAUSE_INVALID_MANDATORY_PARAM: u16 = 7;
pub const CAUSE_NO_USER_DATA: u16 = 9;
pub const CAUSE_USER_INITIATED_ABORT: u16 = 12;
pub const CAUSE_PROTOCOL_VIOLATION: u16 = 13;

/// Computes the Castagnoli CRC32c checksum (RFC 4960 Appendix B / RFC 3309).
///
/// Self-test vector: `compute_crc32c(b"123456789") == 0xE3069283`.
#[inline]
pub fn compute_crc32c(data: &[u8]) -> u32 {
    crc32c::crc32c(data)
}

/// RFC 1982 wrap-safe strict less-than for 32-bit Transmission Sequence Numbers (TSN).
#[inline]
pub fn tsn_lt(a: u32, b: u32) -> bool {
    a != b && b.wrapping_sub(a) < 0x8000_0000
}

/// RFC 1982 wrap-safe less-than-or-equal for 32-bit TSNs.
#[inline]
pub fn tsn_le(a: u32, b: u32) -> bool {
    a == b || tsn_lt(a, b)
}

/// RFC 1982 wrap-safe strict greater-than for 32-bit TSNs.
#[inline]
pub fn tsn_gt(a: u32, b: u32) -> bool {
    tsn_lt(b, a)
}

/// RFC 1982 wrap-safe greater-than-or-equal for 32-bit TSNs.
#[inline]
pub fn tsn_ge(a: u32, b: u32) -> bool {
    a == b || tsn_gt(a, b)
}

/// RFC 1982 wrap-safe strict less-than for 16-bit Stream Sequence Numbers (SSN).
#[inline]
pub fn ssn_lt(a: u16, b: u16) -> bool {
    a != b && b.wrapping_sub(a) < 0x8000
}

/// RFC 1982 wrap-safe less-than-or-equal for 16-bit SSNs.
#[inline]
pub fn ssn_le(a: u16, b: u16) -> bool {
    a == b || ssn_lt(a, b)
}

/// Generic SCTP TLV parameter (`Type(2) | Length(2) | Value`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlvParam {
    pub param_type: u16,
    pub value: Bytes,
}

/// SCTP Error Cause TLV carried inside `ERROR` or `ABORT` chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorCause {
    pub code: u16,
    pub info: Bytes,
}

/// SACK Gap Ack Block (`start` and `end` offsets relative to `cum_tsn_ack`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GapAckBlock {
    pub start: u16,
    pub end: u16,
}

/// Complete decoded SCTP wire packet (12-byte common header + one or more chunks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SctpPacket {
    pub src_port: u16,
    pub dst_port: u16,
    pub verification_tag: u32,
    pub chunks: Vec<SctpChunk>,
}

/// Supported RFC 4960 / RFC 9260 SCTP chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SctpChunk {
    /// `DATA` chunk (Type 0).
    Data {
        immediate: bool,
        unordered: bool,
        beginning: bool,
        ending: bool,
        tsn: u32,
        stream_id: u16,
        ssn: u16,
        ppid: u32,
        user_data: Bytes,
    },
    /// `INIT` chunk (Type 1).
    Init {
        initiate_tag: u32,
        a_rwnd: u32,
        num_outbound_streams: u16,
        num_inbound_streams: u16,
        initial_tsn: u32,
        params: Vec<TlvParam>,
    },
    /// `INIT-ACK` chunk (Type 2) with mandatory State Cookie parameter (`0x0007`).
    InitAck {
        initiate_tag: u32,
        a_rwnd: u32,
        num_outbound_streams: u16,
        num_inbound_streams: u16,
        initial_tsn: u32,
        state_cookie: Bytes,
        params: Vec<TlvParam>,
    },
    /// `SACK` chunk (Type 3).
    Sack {
        cum_tsn_ack: u32,
        a_rwnd: u32,
        gap_ack_blocks: Vec<GapAckBlock>,
        dup_tsns: Vec<u32>,
    },
    /// `HEARTBEAT` chunk (Type 4) carrying Heartbeat Info TLV (`0x0001`).
    Heartbeat { info: Bytes },
    /// `HEARTBEAT-ACK` chunk (Type 5) echoing Heartbeat Info TLV (`0x0001`).
    HeartbeatAck { info: Bytes },
    /// `ABORT` chunk (Type 6).
    Abort { t_bit: bool, causes: Vec<ErrorCause> },
    /// `SHUTDOWN` chunk (Type 7).
    Shutdown { cum_tsn_ack: u32 },
    /// `SHUTDOWN-ACK` chunk (Type 8).
    ShutdownAck,
    /// `ERROR` chunk (Type 9).
    Error { causes: Vec<ErrorCause> },
    /// `COOKIE-ECHO` chunk (Type 10).
    CookieEcho { cookie: Bytes },
    /// `COOKIE-ACK` chunk (Type 11).
    CookieAck,
    /// `SHUTDOWN-COMPLETE` chunk (Type 14).
    ShutdownComplete { t_bit: bool },
}

impl SctpPacket {
    /// Creates a new SCTP packet with the given header fields and chunks.
    pub fn new(
        src_port: u16,
        dst_port: u16,
        verification_tag: u32,
        chunks: Vec<SctpChunk>,
    ) -> Self {
        Self {
            src_port,
            dst_port,
            verification_tag,
            chunks,
        }
    }

    /// Encodes the packet into wire bytes, including 4-byte chunk padding and
    /// little-endian CRC32c checksum in bytes `8..12`.
    pub fn encode(&self) -> Result<Bytes, TransportError> {
        let mut buf = BytesMut::with_capacity(SCTP_COMMON_HEADER_LEN + self.chunks.len() * 32);

        buf.put_u16(self.src_port);
        buf.put_u16(self.dst_port);
        buf.put_u32(self.verification_tag);
        // Zero checksum field prior to CRC32c computation (RFC 4960 Appendix B).
        buf.put_u32(0);

        for chunk in &self.chunks {
            encode_chunk(chunk, &mut buf)?;
        }

        let crc = compute_crc32c(&buf);
        let crc_le = crc.to_le_bytes();
        if let Some(slot) = buf.get_mut(8..12) {
            slot.copy_from_slice(&crc_le);
        } else {
            return Err(TransportError::InvalidPacket(
                "internal buffer shorter than 12-byte common header".to_string(),
            ));
        }

        Ok(buf.freeze())
    }

    /// Decodes a wire SCTP packet, validating CRC32c checksum and all chunk framings
    /// without panicking on any truncated or malformed input.
    pub fn decode(data: &[u8]) -> Result<Self, TransportError> {
        if data.len() < SCTP_COMMON_HEADER_LEN {
            return Err(TransportError::PacketTooShort {
                expected: SCTP_COMMON_HEADER_LEN,
                actual: data.len(),
            });
        }

        let src_port = read_u16_be(data, 0)?;
        let dst_port = read_u16_be(data, 2)?;
        let verification_tag = read_u32_be(data, 4)?;
        let received_crc = read_u32_le(data, 8)?;

        // Compute CRC32c with checksum field [8..12] treated as zeros (zero-copy).
        let head = data.get(..8).ok_or(TransportError::PacketTooShort {
            expected: SCTP_COMMON_HEADER_LEN,
            actual: data.len(),
        })?;
        let tail = data.get(12..).ok_or(TransportError::PacketTooShort {
            expected: SCTP_COMMON_HEADER_LEN,
            actual: data.len(),
        })?;
        let c1 = crc32c::crc32c(head);
        let c2 = crc32c::crc32c_append(c1, &[0u8; 4]);
        let expected_crc = crc32c::crc32c_append(c2, tail);

        if expected_crc != received_crc {
            return Err(TransportError::InvalidChecksum {
                expected: expected_crc,
                actual: received_crc,
            });
        }

        let mut chunks = Vec::new();
        let mut offset = SCTP_COMMON_HEADER_LEN;

        while offset < data.len() {
            let remaining = data.len().saturating_sub(offset);
            if remaining < SCTP_CHUNK_HEADER_LEN {
                return Err(TransportError::PacketTooShort {
                    expected: offset.saturating_add(SCTP_CHUNK_HEADER_LEN),
                    actual: data.len(),
                });
            }

            let chunk_type = *data.get(offset).ok_or(TransportError::PacketTooShort {
                expected: offset + 1,
                actual: data.len(),
            })?;
            let flags = *data.get(offset + 1).ok_or(TransportError::PacketTooShort {
                expected: offset + 2,
                actual: data.len(),
            })?;
            let chunk_len = read_u16_be(data, offset + 2)? as usize;

            if chunk_len < SCTP_CHUNK_HEADER_LEN {
                return Err(TransportError::InvalidChunk {
                    chunk_type,
                    reason: format!("chunk length {chunk_len} < minimum 4 bytes"),
                });
            }

            let chunk_end = offset.checked_add(chunk_len).ok_or_else(|| {
                TransportError::InvalidChunk {
                    chunk_type,
                    reason: "chunk length overflow".to_string(),
                }
            })?;

            if chunk_end > data.len() {
                return Err(TransportError::PacketTooShort {
                    expected: chunk_end,
                    actual: data.len(),
                });
            }

            let value = data
                .get(offset + SCTP_CHUNK_HEADER_LEN..chunk_end)
                .ok_or(TransportError::PacketTooShort {
                    expected: chunk_end,
                    actual: data.len(),
                })?;

            match decode_chunk(chunk_type, flags, value)? {
                DecodedChunkAction::Chunk(chunk) => chunks.push(chunk),
                DecodedChunkAction::SkipUnknown => {}
                DecodedChunkAction::StopProcessing => break,
            }

            let padded_len = align4(chunk_len)?;
            let next_offset = offset.checked_add(padded_len).ok_or_else(|| {
                TransportError::InvalidPacket("padded chunk offset overflow".to_string())
            })?;

            if next_offset <= data.len() {
                offset = next_offset;
            } else if chunk_end == data.len() {
                // Tolerate final chunk omitting trailing zero-padding bytes.
                offset = data.len();
            } else {
                return Err(TransportError::PacketTooShort {
                    expected: next_offset,
                    actual: data.len(),
                });
            }
        }

        if chunks.is_empty() {
            return Err(TransportError::InvalidPacket(
                "SCTP packet contains no chunks".to_string(),
            ));
        }

        Ok(Self {
            src_port,
            dst_port,
            verification_tag,
            chunks,
        })
    }
}

enum DecodedChunkAction {
    Chunk(SctpChunk),
    SkipUnknown,
    StopProcessing,
}

fn align4(len: usize) -> Result<usize, TransportError> {
    let rem = len % 4;
    if rem == 0 {
        Ok(len)
    } else {
        len.checked_add(4 - rem)
            .ok_or_else(|| TransportError::InvalidPacket("alignment overflow".to_string()))
    }
}

fn put_padding_4(buf: &mut BytesMut, unpadded_len: usize) {
    let pad = (4 - (unpadded_len % 4)) % 4;
    for _ in 0..pad {
        buf.put_u8(0);
    }
}

fn encode_chunk(chunk: &SctpChunk, out: &mut BytesMut) -> Result<(), TransportError> {
    let mut val = BytesMut::new();
    let (chunk_type, flags): (u8, u8) = match chunk {
        SctpChunk::Data {
            immediate,
            unordered,
            beginning,
            ending,
            tsn,
            stream_id,
            ssn,
            ppid,
            user_data,
        } => {
            let mut f = 0u8;
            if *ending {
                f |= DATA_FLAG_E;
            }
            if *beginning {
                f |= DATA_FLAG_B;
            }
            if *unordered {
                f |= DATA_FLAG_U;
            }
            if *immediate {
                f |= DATA_FLAG_I;
            }
            val.put_u32(*tsn);
            val.put_u16(*stream_id);
            val.put_u16(*ssn);
            val.put_u32(*ppid);
            val.put_slice(user_data);
            (CHUNK_DATA, f)
        }
        SctpChunk::Init {
            initiate_tag,
            a_rwnd,
            num_outbound_streams,
            num_inbound_streams,
            initial_tsn,
            params,
        } => {
            val.put_u32(*initiate_tag);
            val.put_u32(*a_rwnd);
            val.put_u16(*num_outbound_streams);
            val.put_u16(*num_inbound_streams);
            val.put_u32(*initial_tsn);
            for param in params {
                encode_tlv(param.param_type, &param.value, &mut val)?;
            }
            (CHUNK_INIT, 0)
        }
        SctpChunk::InitAck {
            initiate_tag,
            a_rwnd,
            num_outbound_streams,
            num_inbound_streams,
            initial_tsn,
            state_cookie,
            params,
        } => {
            val.put_u32(*initiate_tag);
            val.put_u32(*a_rwnd);
            val.put_u16(*num_outbound_streams);
            val.put_u16(*num_inbound_streams);
            val.put_u32(*initial_tsn);
            encode_tlv(PARAM_STATE_COOKIE, state_cookie, &mut val)?;
            for param in params {
                if param.param_type != PARAM_STATE_COOKIE {
                    encode_tlv(param.param_type, &param.value, &mut val)?;
                }
            }
            (CHUNK_INIT_ACK, 0)
        }
        SctpChunk::Sack {
            cum_tsn_ack,
            a_rwnd,
            gap_ack_blocks,
            dup_tsns,
        } => {
            let num_gaps = u16::try_from(gap_ack_blocks.len()).map_err(|_| {
                TransportError::InvalidChunk {
                    chunk_type: CHUNK_SACK,
                    reason: "too many Gap Ack Blocks for u16 count".to_string(),
                }
            })?;
            let num_dups = u16::try_from(dup_tsns.len()).map_err(|_| {
                TransportError::InvalidChunk {
                    chunk_type: CHUNK_SACK,
                    reason: "too many Duplicate TSNs for u16 count".to_string(),
                }
            })?;
            val.put_u32(*cum_tsn_ack);
            val.put_u32(*a_rwnd);
            val.put_u16(num_gaps);
            val.put_u16(num_dups);
            for block in gap_ack_blocks {
                val.put_u16(block.start);
                val.put_u16(block.end);
            }
            for tsn in dup_tsns {
                val.put_u32(*tsn);
            }
            (CHUNK_SACK, 0)
        }
        SctpChunk::Heartbeat { info } => {
            encode_tlv(PARAM_HEARTBEAT_INFO, info, &mut val)?;
            (CHUNK_HEARTBEAT, 0)
        }
        SctpChunk::HeartbeatAck { info } => {
            encode_tlv(PARAM_HEARTBEAT_INFO, info, &mut val)?;
            (CHUNK_HEARTBEAT_ACK, 0)
        }
        SctpChunk::Abort { t_bit, causes } => {
            for cause in causes {
                encode_tlv(cause.code, &cause.info, &mut val)?;
            }
            (CHUNK_ABORT, if *t_bit { FLAG_T_BIT } else { 0 })
        }
        SctpChunk::Shutdown { cum_tsn_ack } => {
            val.put_u32(*cum_tsn_ack);
            (CHUNK_SHUTDOWN, 0)
        }
        SctpChunk::ShutdownAck => (CHUNK_SHUTDOWN_ACK, 0),
        SctpChunk::Error { causes } => {
            for cause in causes {
                encode_tlv(cause.code, &cause.info, &mut val)?;
            }
            (CHUNK_ERROR, 0)
        }
        SctpChunk::CookieEcho { cookie } => {
            val.put_slice(cookie);
            (CHUNK_COOKIE_ECHO, 0)
        }
        SctpChunk::CookieAck => (CHUNK_COOKIE_ACK, 0),
        SctpChunk::ShutdownComplete { t_bit } => (
            CHUNK_SHUTDOWN_COMPLETE,
            if *t_bit { FLAG_T_BIT } else { 0 },
        ),
    };

    let chunk_len = SCTP_CHUNK_HEADER_LEN
        .checked_add(val.len())
        .ok_or_else(|| TransportError::InvalidChunk {
            chunk_type,
            reason: "chunk length overflow".to_string(),
        })?;
    let chunk_len_u16 = u16::try_from(chunk_len).map_err(|_| TransportError::InvalidChunk {
        chunk_type,
        reason: format!("chunk length {chunk_len} exceeds u16::MAX"),
    })?;

    out.put_u8(chunk_type);
    out.put_u8(flags);
    out.put_u16(chunk_len_u16);
    out.put_slice(&val);
    put_padding_4(out, chunk_len);
    Ok(())
}

/// Encodes a single SCTP TLV parameter (`Type(2) | Length(2) | Value`) into a chunk body buffer.
///
/// Per RFC 4960 §3.2.1 / RFC 9260 §3.2.1, padding between consecutive variable-length TLVs is
/// included in `Chunk Length`, while terminating padding after the **final** TLV in a chunk MUST
/// NOT be included in `Chunk Length` (chunk-level [`put_padding_4`] pads the chunk on the wire).
/// Aligning `out` to 4 bytes *before* writing each TLV pads only preceding TLVs and leaves the
/// final TLV at its exact unpadded length.
fn encode_tlv(tlv_type: u16, value: &[u8], out: &mut BytesMut) -> Result<(), TransportError> {
    put_padding_4(out, out.len());
    let tlv_len = 4usize
        .checked_add(value.len())
        .ok_or_else(|| TransportError::InvalidPacket("TLV length overflow".to_string()))?;
    let tlv_len_u16 = u16::try_from(tlv_len).map_err(|_| {
        TransportError::InvalidPacket(format!("TLV length {tlv_len} exceeds u16::MAX"))
    })?;

    out.put_u16(tlv_type);
    out.put_u16(tlv_len_u16);
    out.put_slice(value);
    Ok(())
}

fn decode_tlvs(chunk_type: u8, data: &[u8]) -> Result<Vec<TlvParam>, TransportError> {
    let mut params = Vec::new();
    let mut offset = 0usize;

    while offset < data.len() {
        let remaining = data.len().saturating_sub(offset);
        if remaining < 4 {
            return Err(TransportError::InvalidChunk {
                chunk_type,
                reason: format!("truncated TLV header at offset {offset} ({remaining} bytes left)"),
            });
        }

        let param_type = read_u16_be(data, offset)?;
        let param_len = read_u16_be(data, offset + 2)? as usize;

        if param_len < 4 {
            return Err(TransportError::InvalidChunk {
                chunk_type,
                reason: format!("TLV length {param_len} < minimum 4 bytes"),
            });
        }

        let end = offset
            .checked_add(param_len)
            .ok_or_else(|| TransportError::InvalidChunk {
                chunk_type,
                reason: "TLV length overflow".to_string(),
            })?;

        if end > data.len() {
            return Err(TransportError::InvalidChunk {
                chunk_type,
                reason: format!(
                    "TLV parameter 0x{param_type:04x} length {param_len} exceeds chunk value ({})",
                    data.len()
                ),
            });
        }

        let value = data
            .get(offset + 4..end)
            .ok_or_else(|| TransportError::InvalidChunk {
                chunk_type,
                reason: "TLV value slice out of bounds".to_string(),
            })?;

        params.push(TlvParam {
            param_type,
            value: Bytes::copy_from_slice(value),
        });

        let padded_len = align4(param_len)?;
        let next = offset
            .checked_add(padded_len)
            .ok_or_else(|| TransportError::InvalidChunk {
                chunk_type,
                reason: "TLV padded offset overflow".to_string(),
            })?;

        if next <= data.len() {
            offset = next;
        } else if end == data.len() {
            offset = data.len();
        } else {
            return Err(TransportError::InvalidChunk {
                chunk_type,
                reason: "truncated TLV trailing padding".to_string(),
            });
        }
    }

    Ok(params)
}

fn decode_causes(chunk_type: u8, data: &[u8]) -> Result<Vec<ErrorCause>, TransportError> {
    let tlvs = decode_tlvs(chunk_type, data)?;
    Ok(tlvs
        .into_iter()
        .map(|tlv| ErrorCause {
            code: tlv.param_type,
            info: tlv.value,
        })
        .collect())
}

fn decode_chunk(
    chunk_type: u8,
    flags: u8,
    value: &[u8],
) -> Result<DecodedChunkAction, TransportError> {
    let chunk = match chunk_type {
        CHUNK_DATA => {
            if value.len() < 12 {
                return Err(TransportError::InvalidChunk {
                    chunk_type,
                    reason: format!("DATA value too short: {} < 12", value.len()),
                });
            }
            let tsn = read_u32_be(value, 0)?;
            let stream_id = read_u16_be(value, 4)?;
            let ssn = read_u16_be(value, 6)?;
            let ppid = read_u32_be(value, 8)?;
            let user_slice = value.get(12..).ok_or_else(|| TransportError::InvalidChunk {
                chunk_type,
                reason: "missing DATA payload slice".to_string(),
            })?;
            SctpChunk::Data {
                immediate: (flags & DATA_FLAG_I) != 0,
                unordered: (flags & DATA_FLAG_U) != 0,
                beginning: (flags & DATA_FLAG_B) != 0,
                ending: (flags & DATA_FLAG_E) != 0,
                tsn,
                stream_id,
                ssn,
                ppid,
                user_data: Bytes::copy_from_slice(user_slice),
            }
        }
        CHUNK_INIT => {
            if value.len() < 16 {
                return Err(TransportError::InvalidChunk {
                    chunk_type,
                    reason: format!("INIT value too short: {} < 16", value.len()),
                });
            }
            let initiate_tag = read_u32_be(value, 0)?;
            let a_rwnd = read_u32_be(value, 4)?;
            let num_outbound_streams = read_u16_be(value, 8)?;
            let num_inbound_streams = read_u16_be(value, 10)?;
            let initial_tsn = read_u32_be(value, 12)?;
            let tlv_bytes = value.get(16..).ok_or_else(|| TransportError::InvalidChunk {
                chunk_type,
                reason: "missing INIT optional TLV slice".to_string(),
            })?;
            let params = decode_tlvs(chunk_type, tlv_bytes)?;
            SctpChunk::Init {
                initiate_tag,
                a_rwnd,
                num_outbound_streams,
                num_inbound_streams,
                initial_tsn,
                params,
            }
        }
        CHUNK_INIT_ACK => {
            if value.len() < 16 {
                return Err(TransportError::InvalidChunk {
                    chunk_type,
                    reason: format!("INIT-ACK value too short: {} < 16", value.len()),
                });
            }
            let initiate_tag = read_u32_be(value, 0)?;
            let a_rwnd = read_u32_be(value, 4)?;
            let num_outbound_streams = read_u16_be(value, 8)?;
            let num_inbound_streams = read_u16_be(value, 10)?;
            let initial_tsn = read_u32_be(value, 12)?;
            let tlv_bytes = value.get(16..).ok_or_else(|| TransportError::InvalidChunk {
                chunk_type,
                reason: "missing INIT-ACK TLV slice".to_string(),
            })?;
            let all_params = decode_tlvs(chunk_type, tlv_bytes)?;
            let mut state_cookie: Option<Bytes> = None;
            let mut other_params = Vec::new();
            for p in all_params {
                if p.param_type == PARAM_STATE_COOKIE && state_cookie.is_none() {
                    state_cookie = Some(p.value);
                } else {
                    other_params.push(p);
                }
            }
            let state_cookie = state_cookie.ok_or_else(|| TransportError::InvalidChunk {
                chunk_type,
                reason: "INIT-ACK missing mandatory State Cookie parameter (0x0007)".to_string(),
            })?;
            SctpChunk::InitAck {
                initiate_tag,
                a_rwnd,
                num_outbound_streams,
                num_inbound_streams,
                initial_tsn,
                state_cookie,
                params: other_params,
            }
        }
        CHUNK_SACK => {
            if value.len() < 12 {
                return Err(TransportError::InvalidChunk {
                    chunk_type,
                    reason: format!("SACK value too short: {} < 12", value.len()),
                });
            }
            let cum_tsn_ack = read_u32_be(value, 0)?;
            let a_rwnd = read_u32_be(value, 4)?;
            let num_gaps = read_u16_be(value, 8)? as usize;
            let num_dups = read_u16_be(value, 10)? as usize;

            let required_len = 12usize
                .checked_add(
                    num_gaps
                        .checked_mul(4)
                        .ok_or_else(|| TransportError::InvalidChunk {
                            chunk_type,
                            reason: "SACK gap count overflow".to_string(),
                        })?,
                )
                .and_then(|v| v.checked_add(num_dups.checked_mul(4)?))
                .ok_or_else(|| TransportError::InvalidChunk {
                    chunk_type,
                    reason: "SACK length overflow".to_string(),
                })?;

            if value.len() < required_len {
                return Err(TransportError::InvalidChunk {
                    chunk_type,
                    reason: format!(
                        "SACK truncated: need {required_len} bytes for {num_gaps} gaps & {num_dups} dups, got {}",
                        value.len()
                    ),
                });
            }

            let mut gap_ack_blocks = Vec::with_capacity(num_gaps);
            let mut offset = 12usize;
            for _ in 0..num_gaps {
                let start = read_u16_be(value, offset)?;
                let end = read_u16_be(value, offset + 2)?;
                gap_ack_blocks.push(GapAckBlock { start, end });
                offset += 4;
            }

            let mut dup_tsns = Vec::with_capacity(num_dups);
            for _ in 0..num_dups {
                dup_tsns.push(read_u32_be(value, offset)?);
                offset += 4;
            }

            SctpChunk::Sack {
                cum_tsn_ack,
                a_rwnd,
                gap_ack_blocks,
                dup_tsns,
            }
        }
        CHUNK_HEARTBEAT => {
            let params = decode_tlvs(chunk_type, value)?;
            let info = params
                .into_iter()
                .find(|p| p.param_type == PARAM_HEARTBEAT_INFO)
                .map(|p| p.value)
                .ok_or_else(|| TransportError::InvalidChunk {
                    chunk_type,
                    reason: "HEARTBEAT missing Heartbeat Info parameter (0x0001)".to_string(),
                })?;
            SctpChunk::Heartbeat { info }
        }
        CHUNK_HEARTBEAT_ACK => {
            let params = decode_tlvs(chunk_type, value)?;
            let info = params
                .into_iter()
                .find(|p| p.param_type == PARAM_HEARTBEAT_INFO)
                .map(|p| p.value)
                .ok_or_else(|| TransportError::InvalidChunk {
                    chunk_type,
                    reason: "HEARTBEAT-ACK missing Heartbeat Info parameter (0x0001)".to_string(),
                })?;
            SctpChunk::HeartbeatAck { info }
        }
        CHUNK_ABORT => {
            let causes = decode_causes(chunk_type, value)?;
            SctpChunk::Abort {
                t_bit: (flags & FLAG_T_BIT) != 0,
                causes,
            }
        }
        CHUNK_SHUTDOWN => {
            if value.len() != 4 {
                return Err(TransportError::InvalidChunk {
                    chunk_type,
                    reason: format!("SHUTDOWN value must be 4 bytes, got {}", value.len()),
                });
            }
            let cum_tsn_ack = read_u32_be(value, 0)?;
            SctpChunk::Shutdown { cum_tsn_ack }
        }
        CHUNK_SHUTDOWN_ACK => {
            if !value.is_empty() {
                return Err(TransportError::InvalidChunk {
                    chunk_type,
                    reason: format!("SHUTDOWN-ACK must have empty value, got {}", value.len()),
                });
            }
            SctpChunk::ShutdownAck
        }
        CHUNK_ERROR => {
            let causes = decode_causes(chunk_type, value)?;
            SctpChunk::Error { causes }
        }
        CHUNK_COOKIE_ECHO => SctpChunk::CookieEcho {
            cookie: Bytes::copy_from_slice(value),
        },
        CHUNK_COOKIE_ACK => {
            if !value.is_empty() {
                return Err(TransportError::InvalidChunk {
                    chunk_type,
                    reason: format!("COOKIE-ACK must have empty value, got {}", value.len()),
                });
            }
            SctpChunk::CookieAck
        }
        CHUNK_SHUTDOWN_COMPLETE => {
            if !value.is_empty() {
                return Err(TransportError::InvalidChunk {
                    chunk_type,
                    reason: format!(
                        "SHUTDOWN-COMPLETE must have empty value, got {}",
                        value.len()
                    ),
                });
            }
            SctpChunk::ShutdownComplete {
                t_bit: (flags & FLAG_T_BIT) != 0,
            }
        }
        unknown => {
            // RFC 4960 Section 3.2: top two bits govern unknown chunk handling.
            let action = unknown & 0xC0;
            if action == 0x80 || action == 0xC0 {
                return Ok(DecodedChunkAction::SkipUnknown);
            }
            return Ok(DecodedChunkAction::StopProcessing);
        }
    };

    Ok(DecodedChunkAction::Chunk(chunk))
}

fn read_u16_be(data: &[u8], offset: usize) -> Result<u16, TransportError> {
    let slice = data
        .get(offset..offset + 2)
        .ok_or(TransportError::PacketTooShort {
            expected: offset + 2,
            actual: data.len(),
        })?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32_be(data: &[u8], offset: usize) -> Result<u32, TransportError> {
    let slice = data
        .get(offset..offset + 4)
        .ok_or(TransportError::PacketTooShort {
            expected: offset + 4,
            actual: data.len(),
        })?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, TransportError> {
    let slice = data
        .get(offset..offset + 4)
        .ok_or(TransportError::PacketTooShort {
            expected: offset + 4,
            actual: data.len(),
        })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sctp::{S1AP_PORT, S1AP_PPID};

    #[test]
    fn crc32c_standard_test_vector_and_wire_le_encoding() {
        let crc = compute_crc32c(b"123456789");
        assert_eq!(crc, 0xE306_9283);
        assert_eq!(crc.to_le_bytes(), [0x83, 0x92, 0x06, 0xE3]);

        // Verify wire encoding places LE CRC32c at bytes 8..12.
        let pkt = SctpPacket::new(S1AP_PORT, S1AP_PORT, 0x1122_3344, vec![SctpChunk::CookieAck]);
        let wire = pkt.encode().expect("encode packet");
        let mut zeroed = wire.to_vec();
        zeroed[8..12].copy_from_slice(&[0, 0, 0, 0]);
        let expected = compute_crc32c(&zeroed);
        assert_eq!(&wire[8..12], &expected.to_le_bytes());
    }

    #[test]
    fn packet_checksum_tamper_rejected() {
        let pkt = SctpPacket::new(
            40000,
            S1AP_PORT,
            0xCAFE_BABE,
            vec![SctpChunk::Data {
                immediate: false,
                unordered: false,
                beginning: true,
                ending: true,
                tsn: 42,
                stream_id: 0,
                ssn: 0,
                ppid: S1AP_PPID,
                user_data: Bytes::from_static(b"S1SetupRequest"),
            }],
        );
        let mut wire = pkt.encode().expect("encode").to_vec();
        // Flip one bit in payload.
        let last = wire.len() - 1;
        wire[last] ^= 0x01;

        let err = SctpPacket::decode(&wire).expect_err("tampered packet must fail checksum");
        assert!(matches!(err, TransportError::InvalidChecksum { .. }));
    }

    #[test]
    fn roundtrip_all_chunk_types_with_padding() {
        let chunks = vec![
            SctpChunk::Data {
                immediate: true,
                unordered: false,
                beginning: true,
                ending: true,
                tsn: 1001,
                stream_id: 3,
                ssn: 7,
                ppid: S1AP_PPID,
                // 5 bytes -> requires 3 bytes of 4-byte alignment padding
                user_data: Bytes::from_static(b"hello"),
            },
            SctpChunk::Init {
                initiate_tag: 0x1234_5678,
                a_rwnd: 262_144,
                num_outbound_streams: 16,
                num_inbound_streams: 16,
                initial_tsn: 0x0000_0100,
                params: vec![TlvParam {
                    param_type: PARAM_SUPPORTED_ADDR_TYPES,
                    value: Bytes::from_static(&[0x00, 0x05]),
                }],
            },
            SctpChunk::InitAck {
                initiate_tag: 0x8765_4321,
                a_rwnd: 131_072,
                num_outbound_streams: 16,
                num_inbound_streams: 16,
                initial_tsn: 0x0000_0200,
                state_cookie: Bytes::from_static(b"hmac-cookie-13b"),
                params: vec![],
            },
            SctpChunk::Sack {
                cum_tsn_ack: 1000,
                a_rwnd: 250_000,
                gap_ack_blocks: vec![
                    GapAckBlock { start: 2, end: 4 },
                    GapAckBlock { start: 6, end: 6 },
                ],
                dup_tsns: vec![999, 1002],
            },
            SctpChunk::Heartbeat {
                info: Bytes::from_static(b"hb-nonce-1"),
            },
            SctpChunk::HeartbeatAck {
                info: Bytes::from_static(b"hb-nonce-1"),
            },
            SctpChunk::Abort {
                t_bit: true,
                causes: vec![ErrorCause {
                    code: CAUSE_USER_INITIATED_ABORT,
                    info: Bytes::from_static(b"fault-test"),
                }],
            },
            SctpChunk::Shutdown { cum_tsn_ack: 1050 },
            SctpChunk::ShutdownAck,
            SctpChunk::Error {
                causes: vec![ErrorCause {
                    code: CAUSE_STALE_COOKIE,
                    info: Bytes::from_static(&[0, 0, 0, 5]),
                }],
            },
            SctpChunk::CookieEcho {
                cookie: Bytes::from_static(b"opaque-cookie-7"),
            },
            SctpChunk::CookieAck,
            SctpChunk::ShutdownComplete { t_bit: false },
        ];

        for chunk in chunks {
            let pkt = SctpPacket::new(50000, S1AP_PORT, 0xDEAD_BEEF, vec![chunk.clone()]);
            let wire = pkt.encode().expect("encode single chunk");
            assert_eq!(wire.len() % 4, 0, "wire packet must be 4-byte aligned");
            let decoded = SctpPacket::decode(&wire).expect("decode single chunk");
            assert_eq!(decoded, pkt);
        }

        // Bundled multi-chunk packet roundtrip.
        let bundled = SctpPacket::new(
            50001,
            S1AP_PORT,
            0x0102_0304,
            vec![
                SctpChunk::Sack {
                    cum_tsn_ack: 10,
                    a_rwnd: 65536,
                    gap_ack_blocks: vec![],
                    dup_tsns: vec![],
                },
                SctpChunk::Data {
                    immediate: false,
                    unordered: true,
                    beginning: true,
                    ending: false,
                    tsn: 11,
                    stream_id: 1,
                    ssn: 0,
                    ppid: S1AP_PPID,
                    user_data: Bytes::from_static(b"abc"), // 3 bytes -> 1 byte padding
                },
                SctpChunk::HeartbeatAck {
                    info: Bytes::from_static(b"hb"),
                },
            ],
        );
        let wire = bundled.encode().expect("encode bundled");
        let decoded = SctpPacket::decode(&wire).expect("decode bundled");
        assert_eq!(decoded, bundled);
    }

    #[test]
    fn malformed_and_truncated_buffers_never_panic() {
        // Empty and short common headers.
        for len in 0..SCTP_COMMON_HEADER_LEN {
            let buf = vec![0u8; len];
            assert!(SctpPacket::decode(&buf).is_err());
        }

        // Helper to stamp a valid CRC32c on arbitrary malformed bodies.
        let stamp = |mut raw: Vec<u8>| -> Vec<u8> {
            raw[8..12].copy_from_slice(&[0, 0, 0, 0]);
            let crc = compute_crc32c(&raw);
            raw[8..12].copy_from_slice(&crc.to_le_bytes());
            raw
        };

        // 1. Header with zero chunks.
        assert!(SctpPacket::decode(&stamp(vec![0u8; 12])).is_err());

        // 2. Chunk header truncated (< 4 bytes).
        assert!(SctpPacket::decode(&stamp(vec![0u8; 14])).is_err());

        // 3. Chunk length = 0 (< 4).
        let mut bad_len = vec![0u8; 16];
        bad_len[12] = CHUNK_COOKIE_ACK;
        assert!(SctpPacket::decode(&stamp(bad_len)).is_err());

        // 4. Chunk length exceeds packet length.
        let mut over_len = vec![0u8; 16];
        over_len[12] = CHUNK_DATA;
        over_len[14..16].copy_from_slice(&100u16.to_be_bytes());
        assert!(SctpPacket::decode(&stamp(over_len)).is_err());

        // 5. DATA chunk too short (len=10 < 16).
        let mut short_data = vec![0u8; 24];
        short_data[12] = CHUNK_DATA;
        short_data[14..16].copy_from_slice(&10u16.to_be_bytes());
        assert!(SctpPacket::decode(&stamp(short_data)).is_err());

        // 6. SACK claiming 1000 gap blocks in a tiny buffer.
        let mut huge_sack = vec![0u8; 28];
        huge_sack[12] = CHUNK_SACK;
        huge_sack[14..16].copy_from_slice(&16u16.to_be_bytes());
        huge_sack[24..26].copy_from_slice(&1000u16.to_be_bytes());
        assert!(SctpPacket::decode(&stamp(huge_sack)).is_err());

        // 7. INIT-ACK missing mandatory State Cookie TLV.
        let mut no_cookie = vec![0u8; 32];
        no_cookie[12] = CHUNK_INIT_ACK;
        no_cookie[14..16].copy_from_slice(&20u16.to_be_bytes());
        assert!(SctpPacket::decode(&stamp(no_cookie)).is_err());

        // 8. Truncated TLV inside INIT.
        let mut bad_tlv = vec![0u8; 36];
        bad_tlv[12] = CHUNK_INIT;
        bad_tlv[14..16].copy_from_slice(&24u16.to_be_bytes());
        bad_tlv[32..34].copy_from_slice(&PARAM_IPV4_ADDRESS.to_be_bytes());
        bad_tlv[34..36].copy_from_slice(&50u16.to_be_bytes()); // exceeds chunk
        assert!(SctpPacket::decode(&stamp(bad_tlv)).is_err());
    }

    #[test]
    fn rfc4960_final_tlv_padding_excluded_from_chunk_length() {
        // 1. INIT with single 2-byte Supported Address Types TLV (IPv4 = 0x0005):
        //    Chunk Length = 4 (hdr) + 16 (fixed) + 6 (TLV) = 26 (NOT 28);
        //    Wire packet = 12 (common hdr) + 28 (padded chunk) = 40.
        let init_single = SctpPacket::new(
            40000,
            S1AP_PORT,
            0,
            vec![SctpChunk::Init {
                initiate_tag: 0x1122_3344,
                a_rwnd: 262_144,
                num_outbound_streams: 16,
                num_inbound_streams: 16,
                initial_tsn: 1,
                params: vec![TlvParam {
                    param_type: PARAM_SUPPORTED_ADDR_TYPES,
                    value: Bytes::from_static(&[0x00, 0x05]),
                }],
            }],
        );
        let wire = init_single.encode().expect("encode INIT");
        assert_eq!(u16::from_be_bytes([wire[14], wire[15]]), 26);
        assert_eq!(wire.len(), 12 + 28);
        assert_eq!(&wire[wire.len() - 2..], &[0x00, 0x00]);
        assert_eq!(SctpPacket::decode(&wire).expect("decode INIT"), init_single);

        // 2. INIT with TWO unaligned TLVs:
        //    TLV 1 (2B val -> 6B + 2B inter-TLV padding included in Chunk Length)
        //    TLV 2 (1B val -> 5B, final TLV NOT padded inside Chunk Length)
        //    Chunk Length = 4 + 16 + 6 + 2 + 5 = 33; wire packet = 12 + 36 = 48.
        let init_two = SctpPacket::new(
            40000,
            S1AP_PORT,
            0,
            vec![SctpChunk::Init {
                initiate_tag: 0x1122_3344,
                a_rwnd: 262_144,
                num_outbound_streams: 16,
                num_inbound_streams: 16,
                initial_tsn: 1,
                params: vec![
                    TlvParam {
                        param_type: PARAM_SUPPORTED_ADDR_TYPES,
                        value: Bytes::from_static(&[0x00, 0x05]),
                    },
                    TlvParam {
                        param_type: 0x8001,
                        value: Bytes::from_static(&[0xAB]),
                    },
                ],
            }],
        );
        let wire = init_two.encode().expect("encode INIT two TLVs");
        assert_eq!(u16::from_be_bytes([wire[14], wire[15]]), 33);
        assert_eq!(wire.len(), 12 + 36);
        assert_eq!(&wire[wire.len() - 3..], &[0x00, 0x00, 0x00]);
        assert_eq!(
            SctpPacket::decode(&wire).expect("decode INIT two TLVs"),
            init_two
        );

        // 3. INIT-ACK with 13-byte State Cookie (no extra TLVs):
        //    Chunk Length = 4 + 16 + 4 + 13 = 37; wire packet = 12 + 40 = 52.
        let init_ack = SctpPacket::new(
            S1AP_PORT,
            40000,
            0x1122_3344,
            vec![SctpChunk::InitAck {
                initiate_tag: 0x5566_7788,
                a_rwnd: 262_144,
                num_outbound_streams: 16,
                num_inbound_streams: 16,
                initial_tsn: 2,
                state_cookie: Bytes::from_static(b"1234567890123"),
                params: vec![],
            }],
        );
        let wire = init_ack.encode().expect("encode INIT-ACK");
        assert_eq!(u16::from_be_bytes([wire[14], wire[15]]), 37);
        assert_eq!(wire.len(), 12 + 40);
        assert_eq!(
            SctpPacket::decode(&wire).expect("decode INIT-ACK"),
            init_ack
        );

        // 4. INIT-ACK with 13-byte State Cookie + 2-byte extra TLV:
        //    Chunk Length = 4 + 16 + (4 + 13) + 3 (pad) + (4 + 2) = 46; wire packet = 12 + 48 = 60.
        let init_ack_two = SctpPacket::new(
            S1AP_PORT,
            40000,
            0x1122_3344,
            vec![SctpChunk::InitAck {
                initiate_tag: 0x5566_7788,
                a_rwnd: 262_144,
                num_outbound_streams: 16,
                num_inbound_streams: 16,
                initial_tsn: 2,
                state_cookie: Bytes::from_static(b"1234567890123"),
                params: vec![TlvParam {
                    param_type: PARAM_SUPPORTED_ADDR_TYPES,
                    value: Bytes::from_static(&[0x00, 0x05]),
                }],
            }],
        );
        let wire = init_ack_two.encode().expect("encode INIT-ACK two TLVs");
        assert_eq!(u16::from_be_bytes([wire[14], wire[15]]), 46);
        assert_eq!(wire.len(), 12 + 48);
        assert_eq!(
            SctpPacket::decode(&wire).expect("decode INIT-ACK two TLVs"),
            init_ack_two
        );

        // 5. HEARTBEAT & HEARTBEAT-ACK with 13-byte info:
        //    Chunk Length = 4 + 4 + 13 = 21 (NOT 24); wire packet = 12 + 24 = 36.
        for chunk in [
            SctpChunk::Heartbeat {
                info: Bytes::from_static(b"hb-13-bytes!!"),
            },
            SctpChunk::HeartbeatAck {
                info: Bytes::from_static(b"hb-13-bytes!!"),
            },
        ] {
            let pkt = SctpPacket::new(40000, S1AP_PORT, 0xCAFE_BABE, vec![chunk]);
            let wire = pkt.encode().expect("encode HEARTBEAT");
            assert_eq!(u16::from_be_bytes([wire[14], wire[15]]), 21);
            assert_eq!(wire.len(), 12 + 24);
            assert_eq!(&wire[wire.len() - 3..], &[0x00, 0x00, 0x00]);
            assert_eq!(SctpPacket::decode(&wire).expect("decode HEARTBEAT"), pkt);
        }

        // 6. ABORT & ERROR with single 3-byte cause:
        //    Chunk Length = 4 + 4 + 3 = 11 (NOT 12); wire packet = 12 + 12 = 24.
        for chunk in [
            SctpChunk::Abort {
                t_bit: false,
                causes: vec![ErrorCause {
                    code: CAUSE_USER_INITIATED_ABORT,
                    info: Bytes::from_static(b"bye"),
                }],
            },
            SctpChunk::Error {
                causes: vec![ErrorCause {
                    code: CAUSE_PROTOCOL_VIOLATION,
                    info: Bytes::from_static(b"err"),
                }],
            },
        ] {
            let pkt = SctpPacket::new(40000, S1AP_PORT, 0xCAFE_BABE, vec![chunk]);
            let wire = pkt.encode().expect("encode ABORT/ERROR");
            assert_eq!(u16::from_be_bytes([wire[14], wire[15]]), 11);
            assert_eq!(wire.len(), 12 + 12);
            assert_eq!(wire[wire.len() - 1], 0x00);
            assert_eq!(SctpPacket::decode(&wire).expect("decode ABORT/ERROR"), pkt);
        }

        // 7. ABORT with two unaligned causes (3-byte + 1-byte):
        //    Chunk Length = 4 + (4 + 3) + 1 (pad) + (4 + 1) = 17; wire packet = 12 + 20 = 32.
        let abort_two = SctpPacket::new(
            40000,
            S1AP_PORT,
            0xCAFE_BABE,
            vec![SctpChunk::Abort {
                t_bit: true,
                causes: vec![
                    ErrorCause {
                        code: CAUSE_USER_INITIATED_ABORT,
                        info: Bytes::from_static(b"bye"),
                    },
                    ErrorCause {
                        code: CAUSE_PROTOCOL_VIOLATION,
                        info: Bytes::from_static(b"!"),
                    },
                ],
            }],
        );
        let wire = abort_two.encode().expect("encode ABORT two causes");
        assert_eq!(u16::from_be_bytes([wire[14], wire[15]]), 17);
        assert_eq!(wire.len(), 12 + 20);
        assert_eq!(
            SctpPacket::decode(&wire).expect("decode ABORT two causes"),
            abort_two
        );
    }

    #[test]
    fn tsn_and_ssn_wraparound_comparisons() {
        assert!(tsn_lt(u32::MAX, 0));
        assert!(tsn_gt(0, u32::MAX));
        assert!(tsn_le(u32::MAX, u32::MAX));
        assert!(tsn_lt(u32::MAX - 5, 10));
        assert!(!tsn_lt(10, u32::MAX - 5));

        assert!(ssn_lt(u16::MAX, 0));
        assert!(!ssn_lt(0, u16::MAX));
        assert!(ssn_le(0, 0));
    }
}
