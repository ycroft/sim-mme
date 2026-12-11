//! 3GPP TS 29.281 GTPv1-U packet codec, inner IPv4/UDP/ICMP builders & parsers,
//! RFC 791/792/768 checksum helpers, and 24-byte `"MMET"` traffic probe header.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::{BufMut, Bytes, BytesMut};
use mme_common::Teid;
use serde::{Deserialize, Serialize};

use crate::error::GtpuError;

/// Standard GTPv1-U UDP port (3GPP TS 29.281).
pub const GTPU_PORT: u16 = 2152;
/// GTPv1-U protocol version (`1`).
pub const GTPU_VERSION: u8 = 1;
/// Mandatory GTPv1-U header size in octets.
pub const GTPU_MANDATORY_HEADER_LEN: usize = 8;
/// Optional GTPv1-U header size in octets (present when `E | S | PN != 0`).
pub const GTPU_OPTIONAL_HEADER_LEN: usize = 4;

/// Recovery IE type (TV, 1-byte Restart Counter, TS 29.281 §8.2).
pub const IE_RECOVERY: u8 = 0x0e;
/// Tunnel Endpoint Identifier Data I IE type (TV, 4-byte TEID, TS 29.281 §8.3).
pub const IE_TEID_DATA_I: u8 = 0x10;
/// GTP-U Peer Address IE type (TLV, 4B IPv4 or 16B IPv6, TS 29.281 §8.4).
pub const IE_PEER_ADDRESS: u8 = 0x85;
/// Private Extension IE type (TLV, TS 29.281 §8.6).
pub const IE_PRIVATE_EXTENSION: u8 = 0xff;

/// Next Extension Header Type: no more extension headers.
pub const EXT_NO_MORE: u8 = 0x00;
/// Next Extension Header Type: UDP Port (`0x40`).
pub const EXT_UDP_PORT: u8 = 0x40;
/// Next Extension Header Type: PDU Session Container (`0x85`, 5G NR / EN-DC).
pub const EXT_PDU_SESSION_CONTAINER: u8 = 0x85;
/// Next Extension Header Type: PDCP PDU Number (`0xc0`).
pub const EXT_PDCP_PDU_NUMBER: u8 = 0xc0;

/// IPv4 header minimum length in bytes (no options).
pub const IPV4_HEADER_LEN: usize = 20;
/// UDP header length in bytes.
pub const UDP_HEADER_LEN: usize = 8;
/// ICMP Echo header length in bytes.
pub const ICMP_ECHO_HEADER_LEN: usize = 8;

/// IPv4 protocol number for ICMP (RFC 792).
pub const IP_PROTO_ICMP: u8 = 1;
/// IPv4 protocol number for UDP (RFC 768).
pub const IP_PROTO_UDP: u8 = 17;

/// ICMP Echo Reply type (`0`).
pub const ICMP_TYPE_ECHO_REPLY: u8 = 0;
/// ICMP Echo Request type (`8`).
pub const ICMP_TYPE_ECHO_REQUEST: u8 = 8;

/// Magic number for the built-in 24-byte `"MMET"` traffic probe header (`0x4D4D4554`).
pub const MMET_MAGIC: u32 = 0x4D4D_4554;
/// Fixed length of the `"MMET"` traffic probe header in bytes.
pub const MMET_HEADER_LEN: usize = 24;

/// 3GPP TS 29.281 GTPv1-U Message Type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GtpuMessageType {
    /// Echo Request (`1` / `0x01`).
    EchoRequest,
    /// Echo Response (`2` / `0x02`).
    EchoResponse,
    /// Error Indication (`26` / `0x1a`).
    ErrorIndication,
    /// End Marker (`254` / `0xfe`).
    EndMarker,
    /// G-PDU / T-PDU (`255` / `0xff`).
    GPdu,
    /// Any other message type value.
    Unknown(u8),
}

impl GtpuMessageType {
    /// Converts a wire octet into a `GtpuMessageType`.
    pub const fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::EchoRequest,
            2 => Self::EchoResponse,
            26 => Self::ErrorIndication,
            254 => Self::EndMarker,
            255 => Self::GPdu,
            other => Self::Unknown(other),
        }
    }

    /// Converts this `GtpuMessageType` into its TS 29.281 wire octet.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::EchoRequest => 1,
            Self::EchoResponse => 2,
            Self::ErrorIndication => 26,
            Self::EndMarker => 254,
            Self::GPdu => 255,
            Self::Unknown(v) => v,
        }
    }
}

impl From<u8> for GtpuMessageType {
    fn from(value: u8) -> Self {
        Self::from_u8(value)
    }
}

impl From<GtpuMessageType> for u8 {
    fn from(value: GtpuMessageType) -> Self {
        value.as_u8()
    }
}

/// A single 4-octet-aligned GTPv1-U Extension Header (TS 29.281 §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GtpuExtensionHeader {
    /// Extension Header Type carried in the preceding header's `Next Extension Header Type` field.
    pub ext_type: u8,
    /// Extension Header content bytes (`4 * L - 2` bytes on the wire).
    pub content: Bytes,
}

impl GtpuExtensionHeader {
    /// Creates a new extension header.
    pub fn new(ext_type: u8, content: impl Into<Bytes>) -> Self {
        Self {
            ext_type,
            content: content.into(),
        }
    }

    /// Returns the number of 4-octet units (`L >= 1`) required to encode this extension header.
    pub fn length_units(&self) -> u8 {
        let total = (self.content.len() + 2).div_ceil(4).max(1);
        total.min(u8::MAX as usize) as u8
    }

    /// Returns the encoded wire size in octets (`4 * length_units()`).
    pub fn encoded_len(&self) -> usize {
        self.length_units() as usize * 4
    }
}

/// 3GPP TS 29.281 §5.1 GTPv1-U Header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GtpuHeader {
    /// GTP protocol version (must be `1`).
    pub version: u8,
    /// Protocol Type bit (`true` = `1` for GTP, `false` = `0` for GTP').
    pub protocol_type: bool,
    /// Extension Header flag (`E`).
    pub extension_flag: bool,
    /// Sequence Number flag (`S`).
    pub sequence_flag: bool,
    /// N-PDU Number flag (`PN`).
    pub n_pdu_flag: bool,
    /// GTPv1-U message type.
    pub msg_type: GtpuMessageType,
    /// Payload length excluding the mandatory 8-byte header (includes optional header & extensions).
    pub length: u16,
    /// 32-bit Tunnel Endpoint Identifier.
    pub teid: Teid,
    /// Optional 16-bit Sequence Number (valid when `S == true`).
    pub sequence_number: Option<u16>,
    /// Optional 8-bit N-PDU Number (valid when `PN == true`).
    pub n_pdu_number: Option<u8>,
    /// Optional chain of Extension Headers (present when `E == true`).
    pub extension_headers: Vec<GtpuExtensionHeader>,
}

impl GtpuHeader {
    /// Returns `true` if any of `E`, `S`, or `PN` flags (or corresponding fields) are active.
    pub fn has_optional_header(&self) -> bool {
        self.extension_flag
            || self.sequence_flag
            || self.n_pdu_flag
            || self.sequence_number.is_some()
            || self.n_pdu_number.is_some()
            || !self.extension_headers.is_empty()
    }

    /// Computes the wire Flags octet (`[Ver(3) | PT(1) | 0 | E | S | PN]`).
    pub fn flags_byte(&self) -> u8 {
        let has_ext = self.extension_flag || !self.extension_headers.is_empty();
        let has_seq = self.sequence_flag || self.sequence_number.is_some();
        let has_npdu = self.n_pdu_flag || self.n_pdu_number.is_some();

        ((self.version & 0x07) << 5)
            | (if self.protocol_type { 0x10 } else { 0x00 })
            | (if has_ext { 0x04 } else { 0x00 })
            | (if has_seq { 0x02 } else { 0x00 })
            | (if has_npdu { 0x01 } else { 0x00 })
    }
}

/// Decoded Echo Response fields (TS 29.281 §7.2.2 & §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchoResponseData {
    /// Sequence number matching the Echo Request.
    pub sequence_number: u16,
    /// Recovery IE Restart Counter (`0..=255`).
    pub recovery: u8,
}

/// Decoded Error Indication fields (TS 29.281 §7.3.1, §8.3, §8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorIndicationData {
    /// Tunnel Endpoint Identifier Data I (`0x10`) of the unknown tunnel.
    pub teid_i: Teid,
    /// GTP-U Peer Address (`0x85`) IPv4 or IPv6 source address.
    pub peer_addr: IpAddr,
}

/// Complete GTPv1-U Packet (`GtpuHeader` + raw payload / IEs / T-PDU).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GtpuPacket {
    /// Parsed GTPv1-U header.
    pub header: GtpuHeader,
    /// Payload following the mandatory header, optional header, and any extension headers.
    pub payload: Bytes,
}

impl GtpuPacket {
    /// Constructs a TS 29.281 §7.2.1 `Echo Request` (`Flags = 0x32`, `TEID = 0`, `Seq = seq_num`).
    pub fn echo_request(seq_num: u16) -> Self {
        Self {
            header: GtpuHeader {
                version: GTPU_VERSION,
                protocol_type: true,
                extension_flag: false,
                sequence_flag: true,
                n_pdu_flag: false,
                msg_type: GtpuMessageType::EchoRequest,
                length: GTPU_OPTIONAL_HEADER_LEN as u16,
                teid: Teid::ZERO,
                sequence_number: Some(seq_num),
                n_pdu_number: None,
                extension_headers: Vec::new(),
            },
            payload: Bytes::new(),
        }
    }

    /// Constructs a TS 29.281 §7.2.2 `Echo Response` carrying a Recovery IE (`0x0e <recovery>`).
    pub fn echo_response(seq_num: u16, recovery: u8) -> Self {
        let payload = Bytes::copy_from_slice(&[IE_RECOVERY, recovery]);
        Self {
            header: GtpuHeader {
                version: GTPU_VERSION,
                protocol_type: true,
                extension_flag: false,
                sequence_flag: true,
                n_pdu_flag: false,
                msg_type: GtpuMessageType::EchoResponse,
                length: (GTPU_OPTIONAL_HEADER_LEN + payload.len()) as u16,
                teid: Teid::ZERO,
                sequence_number: Some(seq_num),
                n_pdu_number: None,
                extension_headers: Vec::new(),
            },
            payload,
        }
    }

    /// Constructs a TS 29.281 §7.3.2 `End Marker` (`Flags = 0x30`, `Length = 0`, `TEID = teid`).
    pub fn end_marker(teid: Teid) -> Self {
        Self {
            header: GtpuHeader {
                version: GTPU_VERSION,
                protocol_type: true,
                extension_flag: false,
                sequence_flag: false,
                n_pdu_flag: false,
                msg_type: GtpuMessageType::EndMarker,
                length: 0,
                teid,
                sequence_number: None,
                n_pdu_number: None,
                extension_headers: Vec::new(),
            },
            payload: Bytes::new(),
        }
    }

    /// Constructs a TS 29.281 §7.3.1 `Error Indication` carrying `TEID Data I (0x10)`
    /// and `GTP-U Peer Address (0x85)`.
    pub fn error_indication(teid_i: Teid, peer_addr: IpAddr) -> Self {
        let mut buf = BytesMut::with_capacity(24);
        // TEID Data I (TV: Type 0x10 + 4-byte TEID)
        buf.put_u8(IE_TEID_DATA_I);
        buf.put_u32(teid_i.value());

        // GTP-U Peer Address (TLV: Type 0x85 + u16 length + IP octets)
        buf.put_u8(IE_PEER_ADDRESS);
        match peer_addr {
            IpAddr::V4(v4) => {
                buf.put_u16(4);
                buf.put_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.put_u16(16);
                buf.put_slice(&v6.octets());
            }
        }

        let payload = buf.freeze();
        Self {
            header: GtpuHeader {
                version: GTPU_VERSION,
                protocol_type: true,
                extension_flag: false,
                sequence_flag: false,
                n_pdu_flag: false,
                msg_type: GtpuMessageType::ErrorIndication,
                length: payload.len() as u16,
                teid: Teid::ZERO,
                sequence_number: None,
                n_pdu_number: None,
                extension_headers: Vec::new(),
            },
            payload,
        }
    }

    /// Constructs a TS 29.281 §7.1 `G-PDU` encapsulating user-plane payload (`Flags = 0x30`).
    pub fn g_pdu(teid: Teid, payload: impl Into<Bytes>) -> Self {
        let payload = payload.into();
        let len = payload.len().min(u16::MAX as usize) as u16;
        Self {
            header: GtpuHeader {
                version: GTPU_VERSION,
                protocol_type: true,
                extension_flag: false,
                sequence_flag: false,
                n_pdu_flag: false,
                msg_type: GtpuMessageType::GPdu,
                length: len,
                teid,
                sequence_number: None,
                n_pdu_number: None,
                extension_headers: Vec::new(),
            },
            payload,
        }
    }

    /// Parses the mandatory Recovery IE from an `EchoResponse` packet.
    pub fn parse_echo_response(&self) -> Result<EchoResponseData, GtpuError> {
        if self.header.msg_type != GtpuMessageType::EchoResponse {
            return Err(GtpuError::UnexpectedMessageType {
                expected: GtpuMessageType::EchoResponse.as_u8(),
                actual: self.header.msg_type.as_u8(),
            });
        }

        let seq_num = self.header.sequence_number.unwrap_or(0);
        let mut cursor = 0usize;
        let data = &self.payload;
        let mut recovery: Option<u8> = None;

        while cursor < data.len() {
            let ie_type = data[cursor];
            cursor += 1;
            if ie_type < 0x80 {
                // TV (fixed-length) IE
                match ie_type {
                    IE_RECOVERY => {
                        if cursor >= data.len() {
                            return Err(GtpuError::InvalidIe {
                                ie_type,
                                reason: "truncated Recovery IE".to_string(),
                            });
                        }
                        recovery = Some(data[cursor]);
                        cursor += 1;
                    }
                    IE_TEID_DATA_I => {
                        if cursor + 4 > data.len() {
                            return Err(GtpuError::InvalidIe {
                                ie_type,
                                reason: "truncated TEID Data I IE".to_string(),
                            });
                        }
                        cursor += 4;
                    }
                    other => {
                        return Err(GtpuError::InvalidIe {
                            ie_type: other,
                            reason: "unknown TV IE length in Echo Response".to_string(),
                        });
                    }
                }
            } else {
                // TLV IE
                if cursor + 2 > data.len() {
                    return Err(GtpuError::InvalidIe {
                        ie_type,
                        reason: "truncated TLV length field".to_string(),
                    });
                }
                let ie_len = u16::from_be_bytes([data[cursor], data[cursor + 1]]) as usize;
                cursor += 2;
                if cursor + ie_len > data.len() {
                    return Err(GtpuError::InvalidIe {
                        ie_type,
                        reason: format!("TLV value length {ie_len} exceeds remaining payload"),
                    });
                }
                cursor += ie_len;
            }
        }

        let recovery = recovery.ok_or(GtpuError::MissingMandatoryIe {
            ie_type: IE_RECOVERY,
            name: "Recovery",
        })?;

        Ok(EchoResponseData {
            sequence_number: seq_num,
            recovery,
        })
    }

    /// Parses the mandatory `TEID Data I (0x10)` and `GTP-U Peer Address (0x85)` IEs
    /// from an `ErrorIndication` packet.
    pub fn parse_error_indication(&self) -> Result<ErrorIndicationData, GtpuError> {
        if self.header.msg_type != GtpuMessageType::ErrorIndication {
            return Err(GtpuError::UnexpectedMessageType {
                expected: GtpuMessageType::ErrorIndication.as_u8(),
                actual: self.header.msg_type.as_u8(),
            });
        }

        let mut cursor = 0usize;
        let data = &self.payload;
        let mut teid_i: Option<Teid> = None;
        let mut peer_addr: Option<IpAddr> = None;

        while cursor < data.len() {
            let ie_type = data[cursor];
            cursor += 1;
            if ie_type < 0x80 {
                match ie_type {
                    IE_TEID_DATA_I => {
                        if cursor + 4 > data.len() {
                            return Err(GtpuError::InvalidIe {
                                ie_type,
                                reason: "truncated TEID Data I IE".to_string(),
                            });
                        }
                        let raw = u32::from_be_bytes([
                            data[cursor],
                            data[cursor + 1],
                            data[cursor + 2],
                            data[cursor + 3],
                        ]);
                        teid_i = Some(Teid(raw));
                        cursor += 4;
                    }
                    IE_RECOVERY => {
                        if cursor >= data.len() {
                            return Err(GtpuError::InvalidIe {
                                ie_type,
                                reason: "truncated Recovery IE".to_string(),
                            });
                        }
                        cursor += 1;
                    }
                    other => {
                        return Err(GtpuError::InvalidIe {
                            ie_type: other,
                            reason: "unknown TV IE length in Error Indication".to_string(),
                        });
                    }
                }
            } else {
                if cursor + 2 > data.len() {
                    return Err(GtpuError::InvalidIe {
                        ie_type,
                        reason: "truncated TLV length field".to_string(),
                    });
                }
                let ie_len = u16::from_be_bytes([data[cursor], data[cursor + 1]]) as usize;
                cursor += 2;
                if cursor + ie_len > data.len() {
                    return Err(GtpuError::InvalidIe {
                        ie_type,
                        reason: format!("TLV value length {ie_len} exceeds remaining payload"),
                    });
                }
                if ie_type == IE_PEER_ADDRESS {
                    peer_addr = Some(match ie_len {
                        4 => IpAddr::V4(Ipv4Addr::new(
                            data[cursor],
                            data[cursor + 1],
                            data[cursor + 2],
                            data[cursor + 3],
                        )),
                        16 => {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(&data[cursor..cursor + 16]);
                            IpAddr::V6(Ipv6Addr::from(octets))
                        }
                        other => {
                            return Err(GtpuError::InvalidIe {
                                ie_type,
                                reason: format!(
                                    "GTP-U Peer Address length must be 4 or 16, got {other}"
                                ),
                            });
                        }
                    });
                }
                cursor += ie_len;
            }
        }

        let teid_i = teid_i.ok_or(GtpuError::MissingMandatoryIe {
            ie_type: IE_TEID_DATA_I,
            name: "Tunnel Endpoint Identifier Data I",
        })?;
        let peer_addr = peer_addr.ok_or(GtpuError::MissingMandatoryIe {
            ie_type: IE_PEER_ADDRESS,
            name: "GTP-U Peer Address",
        })?;

        Ok(ErrorIndicationData { teid_i, peer_addr })
    }

    /// Computes the total wire byte length of this packet.
    pub fn encoded_len(&self) -> usize {
        let opt_len = if self.header.has_optional_header() {
            GTPU_OPTIONAL_HEADER_LEN
        } else {
            0
        };
        let ext_len: usize = self
            .header
            .extension_headers
            .iter()
            .map(GtpuExtensionHeader::encoded_len)
            .sum();
        GTPU_MANDATORY_HEADER_LEN + opt_len + ext_len + self.payload.len()
    }

    /// Encodes this GTPv1-U packet into a `Bytes` buffer.
    pub fn encode(&self) -> Bytes {
        let total = self.encoded_len();
        let mut buf = Vec::with_capacity(total);
        self.encode_into(&mut buf);
        Bytes::from(buf)
    }

    /// Appends the wire encoding of this GTPv1-U packet into `dst`.
    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        let has_opt = self.header.has_optional_header();
        let opt_len = if has_opt { GTPU_OPTIONAL_HEADER_LEN } else { 0 };
        let ext_len: usize = self
            .header
            .extension_headers
            .iter()
            .map(GtpuExtensionHeader::encoded_len)
            .sum();
        let length_field = (opt_len + ext_len + self.payload.len()).min(u16::MAX as usize) as u16;

        dst.reserve(GTPU_MANDATORY_HEADER_LEN + length_field as usize);
        dst.push(self.header.flags_byte());
        dst.push(self.header.msg_type.as_u8());
        dst.extend_from_slice(&length_field.to_be_bytes());
        dst.extend_from_slice(&self.header.teid.value().to_be_bytes());

        if has_opt {
            let seq = self.header.sequence_number.unwrap_or(0);
            let npdu = self.header.n_pdu_number.unwrap_or(0);
            let first_ext = self
                .header
                .extension_headers
                .first()
                .map(|eh| eh.ext_type)
                .unwrap_or(EXT_NO_MORE);

            dst.extend_from_slice(&seq.to_be_bytes());
            dst.push(npdu);
            dst.push(first_ext);

            for (idx, eh) in self.header.extension_headers.iter().enumerate() {
                let len_units = eh.length_units();
                let content_slot = (len_units as usize * 4).saturating_sub(2);
                let next_type = self
                    .header
                    .extension_headers
                    .get(idx + 1)
                    .map(|next| next.ext_type)
                    .unwrap_or(EXT_NO_MORE);

                dst.push(len_units);
                let copy_len = eh.content.len().min(content_slot);
                dst.extend_from_slice(&eh.content[..copy_len]);
                for _ in copy_len..content_slot {
                    dst.push(0);
                }
                dst.push(next_type);
            }
        }

        dst.extend_from_slice(&self.payload);
    }

    /// Decodes a GTPv1-U packet from raw wire bytes per 3GPP TS 29.281 §5.
    pub fn decode(buf: &[u8]) -> Result<Self, GtpuError> {
        if buf.len() < GTPU_MANDATORY_HEADER_LEN {
            return Err(GtpuError::PacketTooShort {
                expected: GTPU_MANDATORY_HEADER_LEN,
                actual: buf.len(),
            });
        }

        let flags = buf[0];
        let version = (flags >> 5) & 0x07;
        if version != GTPU_VERSION {
            return Err(GtpuError::UnsupportedVersion { version });
        }

        let protocol_type = (flags & 0x10) != 0;
        if !protocol_type {
            return Err(GtpuError::InvalidProtocolType { protocol_type: 0 });
        }

        let extension_flag = (flags & 0x04) != 0;
        let sequence_flag = (flags & 0x02) != 0;
        let n_pdu_flag = (flags & 0x01) != 0;
        let msg_type = GtpuMessageType::from_u8(buf[1]);
        let length = u16::from_be_bytes([buf[2], buf[3]]);
        let teid = Teid(u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]));

        let available = buf.len() - GTPU_MANDATORY_HEADER_LEN;
        let declared = length as usize;
        if declared > available {
            return Err(GtpuError::LengthMismatch {
                declared,
                available,
            });
        }

        let payload_end = GTPU_MANDATORY_HEADER_LEN + declared;
        let mut cursor = GTPU_MANDATORY_HEADER_LEN;

        let mut sequence_number = None;
        let mut n_pdu_number = None;
        let mut extension_headers = Vec::new();

        if extension_flag || sequence_flag || n_pdu_flag {
            if cursor + GTPU_OPTIONAL_HEADER_LEN > payload_end {
                return Err(GtpuError::PacketTooShort {
                    expected: cursor + GTPU_OPTIONAL_HEADER_LEN,
                    actual: payload_end,
                });
            }

            let raw_seq = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
            let raw_npdu = buf[cursor + 2];
            let mut next_ext = buf[cursor + 3];
            cursor += GTPU_OPTIONAL_HEADER_LEN;

            if sequence_flag {
                sequence_number = Some(raw_seq);
            }
            if n_pdu_flag {
                n_pdu_number = Some(raw_npdu);
            }

            if extension_flag {
                while next_ext != EXT_NO_MORE {
                    if cursor >= payload_end {
                        return Err(GtpuError::InvalidExtensionHeader {
                            ext_type: next_ext,
                            reason: "unexpected end of packet before extension header".to_string(),
                        });
                    }
                    let len_units = buf[cursor] as usize;
                    if len_units == 0 {
                        return Err(GtpuError::InvalidExtensionHeader {
                            ext_type: next_ext,
                            reason: "extension header length cannot be 0".to_string(),
                        });
                    }
                    let ext_bytes = len_units * 4;
                    if cursor + ext_bytes > payload_end {
                        return Err(GtpuError::InvalidExtensionHeader {
                            ext_type: next_ext,
                            reason: format!(
                                "extension header requires {ext_bytes} bytes, only {} remain",
                                payload_end - cursor
                            ),
                        });
                    }

                    let content = Bytes::copy_from_slice(&buf[cursor + 1..cursor + ext_bytes - 1]);
                    let following = buf[cursor + ext_bytes - 1];
                    extension_headers.push(GtpuExtensionHeader {
                        ext_type: next_ext,
                        content,
                    });
                    cursor += ext_bytes;
                    next_ext = following;
                }
            }
        }

        let payload = Bytes::copy_from_slice(&buf[cursor..payload_end]);

        Ok(Self {
            header: GtpuHeader {
                version,
                protocol_type,
                extension_flag,
                sequence_flag,
                n_pdu_flag,
                msg_type,
                length,
                teid,
                sequence_number,
                n_pdu_number,
                extension_headers,
            },
            payload,
        })
    }
}

/// Zero-allocation fast-path encoder for a standard 8-byte `G-PDU` (`Flags = 0x30`).
pub fn encode_g_pdu_into(teid: Teid, payload: &[u8], dst: &mut [u8]) -> Result<usize, GtpuError> {
    if payload.len() > u16::MAX as usize {
        return Err(GtpuError::PayloadTooLarge {
            length: payload.len(),
            max: u16::MAX as usize,
        });
    }
    let total = GTPU_MANDATORY_HEADER_LEN + payload.len();
    if dst.len() < total {
        return Err(GtpuError::PayloadTooLarge {
            length: total,
            max: dst.len(),
        });
    }

    dst[0] = 0x30;
    dst[1] = GtpuMessageType::GPdu.as_u8();
    dst[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    dst[4..8].copy_from_slice(&teid.value().to_be_bytes());
    dst[8..total].copy_from_slice(payload);
    Ok(total)
}

/// Zero-allocation fast-path writer for just the 8-byte `G-PDU` header (`Flags = 0x30`).
pub fn write_g_pdu_header(teid: Teid, payload_len: usize, dst: &mut [u8]) -> Result<(), GtpuError> {
    if payload_len > u16::MAX as usize {
        return Err(GtpuError::PayloadTooLarge {
            length: payload_len,
            max: u16::MAX as usize,
        });
    }
    if dst.len() < GTPU_MANDATORY_HEADER_LEN {
        return Err(GtpuError::PacketTooShort {
            expected: GTPU_MANDATORY_HEADER_LEN,
            actual: dst.len(),
        });
    }
    dst[0] = 0x30;
    dst[1] = GtpuMessageType::GPdu.as_u8();
    dst[2..4].copy_from_slice(&(payload_len as u16).to_be_bytes());
    dst[4..8].copy_from_slice(&teid.value().to_be_bytes());
    Ok(())
}

// ============================================================================
// RFC 1071 / 791 / 792 / 768 Checksum Helpers
// ============================================================================

/// Accumulates the ones'-complement 16-bit word sum over `data` (RFC 1071).
pub fn internet_checksum_sum(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    sum
}

/// Folds carries and complements a 32-bit RFC 1071 checksum accumulator.
pub fn finalize_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Returns `true` if `data` passes ones'-complement checksum verification (result == 0).
pub fn verify_internet_checksum(data: &[u8]) -> bool {
    finalize_checksum(internet_checksum_sum(data)) == 0
}

/// Computes the RFC 791 IPv4 header checksum (automatically ignoring header bytes `10..12`).
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum = internet_checksum_sum(header);
    if header.len() >= 12 {
        let existing = u16::from_be_bytes([header[10], header[11]]) as u32;
        sum = sum.wrapping_sub(existing);
    }
    finalize_checksum(sum)
}

/// Computes the RFC 792 ICMP checksum (automatically ignoring checksum bytes `2..4`).
pub fn icmp_checksum(icmp_packet: &[u8]) -> u16 {
    let mut sum = internet_checksum_sum(icmp_packet);
    if icmp_packet.len() >= 4 {
        let existing = u16::from_be_bytes([icmp_packet[2], icmp_packet[3]]) as u32;
        sum = sum.wrapping_sub(existing);
    }
    finalize_checksum(sum)
}

/// Computes the RFC 768 UDP checksum over the IPv4 pseudo-header and UDP segment
/// (automatically ignoring UDP checksum bytes `6..8`).
pub fn udp_ipv4_checksum(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let src = src_ip.octets();
    let dst = dst_ip.octets();
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += IP_PROTO_UDP as u32;
    sum += udp_segment.len() as u32;

    sum += internet_checksum_sum(udp_segment);
    if udp_segment.len() >= 8 {
        let existing = u16::from_be_bytes([udp_segment[6], udp_segment[7]]) as u32;
        sum = sum.wrapping_sub(existing);
    }

    let csum = finalize_checksum(sum);
    if csum == 0 {
        0xFFFF
    } else {
        csum
    }
}

// ============================================================================
// Inner IPv4 + UDP + ICMP Builders and Parsers
// ============================================================================

/// Parsed inner IPv4 header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedIpv4Header {
    /// Header length in bytes (`>= 20`).
    pub ihl: usize,
    /// 6-bit DSCP field (`tos >> 2`).
    pub dscp: u8,
    /// Total IPv4 packet length in bytes.
    pub total_len: u16,
    /// IPv4 identification field.
    pub identification: u16,
    /// Time To Live.
    pub ttl: u8,
    /// Upper-layer protocol number (`1` = ICMP, `17` = UDP).
    pub protocol: u8,
    /// Header checksum as received on the wire.
    pub checksum: u16,
    /// Source IPv4 address.
    pub src_ip: Ipv4Addr,
    /// Destination IPv4 address.
    pub dst_ip: Ipv4Addr,
}

/// Parsed inner IPv4 + UDP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedUdpPacket<'a> {
    /// Inner IPv4 header.
    pub ipv4: ParsedIpv4Header,
    /// UDP source port.
    pub src_port: u16,
    /// UDP destination port.
    pub dst_port: u16,
    /// UDP checksum as received on the wire.
    pub checksum: u16,
    /// UDP payload bytes.
    pub payload: &'a [u8],
}

/// Parsed inner IPv4 + ICMP Echo Request/Reply packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedIcmpEcho<'a> {
    /// Inner IPv4 header.
    pub ipv4: ParsedIpv4Header,
    /// ICMP type (`8` = Echo Request, `0` = Echo Reply).
    pub icmp_type: u8,
    /// ICMP code (`0`).
    pub code: u8,
    /// ICMP checksum as received on the wire.
    pub checksum: u16,
    /// Echo Identifier.
    pub identifier: u16,
    /// Echo Sequence Number.
    pub sequence: u16,
    /// Echo payload bytes.
    pub payload: &'a [u8],
}

/// Writes an inner IPv4 + UDP packet directly into `dst` with zero heap allocations.
#[allow(clippy::too_many_arguments)]
pub fn write_ipv4_udp_packet_into(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    dscp: u8,
    ip_id: u16,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    dst: &mut [u8],
) -> Result<usize, GtpuError> {
    let udp_len = UDP_HEADER_LEN + payload.len();
    let total_len = IPV4_HEADER_LEN + udp_len;
    if total_len > u16::MAX as usize {
        return Err(GtpuError::PayloadTooLarge {
            length: total_len,
            max: u16::MAX as usize,
        });
    }
    if dst.len() < total_len {
        return Err(GtpuError::PayloadTooLarge {
            length: total_len,
            max: dst.len(),
        });
    }

    // IPv4 Header (20 bytes)
    dst[0] = 0x45; // Version 4, IHL 5
    dst[1] = (dscp & 0x3F) << 2;
    dst[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    dst[4..6].copy_from_slice(&ip_id.to_be_bytes());
    dst[6..8].copy_from_slice(&0u16.to_be_bytes()); // Flags/Frag = 0
    dst[8] = 64; // TTL
    dst[9] = IP_PROTO_UDP;
    dst[10..12].copy_from_slice(&0u16.to_be_bytes());
    dst[12..16].copy_from_slice(&src_ip.octets());
    dst[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = ipv4_header_checksum(&dst[..IPV4_HEADER_LEN]);
    dst[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP Header (8 bytes) + Payload
    let udp_start = IPV4_HEADER_LEN;
    dst[udp_start..udp_start + 2].copy_from_slice(&src_port.to_be_bytes());
    dst[udp_start + 2..udp_start + 4].copy_from_slice(&dst_port.to_be_bytes());
    dst[udp_start + 4..udp_start + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    dst[udp_start + 6..udp_start + 8].copy_from_slice(&0u16.to_be_bytes());
    dst[udp_start + UDP_HEADER_LEN..total_len].copy_from_slice(payload);

    let udp_csum = udp_ipv4_checksum(src_ip, dst_ip, &dst[udp_start..total_len]);
    dst[udp_start + 6..udp_start + 8].copy_from_slice(&udp_csum.to_be_bytes());

    Ok(total_len)
}

/// Builds an inner IPv4 + UDP packet with valid RFC 791 and RFC 768 checksums.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<Bytes, GtpuError> {
    let total_len = IPV4_HEADER_LEN + UDP_HEADER_LEN + payload.len();
    if total_len > u16::MAX as usize {
        return Err(GtpuError::PayloadTooLarge {
            length: total_len,
            max: u16::MAX as usize,
        });
    }
    let mut buf = vec![0u8; total_len];
    write_ipv4_udp_packet_into(src_ip, dst_ip, 0, 1, src_port, dst_port, payload, &mut buf)?;
    Ok(Bytes::from(buf))
}

/// Writes an inner IPv4 + ICMP Echo Request or Echo Reply packet directly into `dst`.
#[allow(clippy::too_many_arguments)]
pub fn write_ipv4_icmp_echo_into(
    icmp_type: u8,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    dscp: u8,
    ip_id: u16,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
    dst: &mut [u8],
) -> Result<usize, GtpuError> {
    let icmp_len = ICMP_ECHO_HEADER_LEN + payload.len();
    let total_len = IPV4_HEADER_LEN + icmp_len;
    if total_len > u16::MAX as usize {
        return Err(GtpuError::PayloadTooLarge {
            length: total_len,
            max: u16::MAX as usize,
        });
    }
    if dst.len() < total_len {
        return Err(GtpuError::PayloadTooLarge {
            length: total_len,
            max: dst.len(),
        });
    }

    // IPv4 Header (20 bytes)
    dst[0] = 0x45;
    dst[1] = (dscp & 0x3F) << 2;
    dst[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    dst[4..6].copy_from_slice(&ip_id.to_be_bytes());
    dst[6..8].copy_from_slice(&0u16.to_be_bytes());
    dst[8] = 64; // TTL
    dst[9] = IP_PROTO_ICMP;
    dst[10..12].copy_from_slice(&0u16.to_be_bytes());
    dst[12..16].copy_from_slice(&src_ip.octets());
    dst[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = ipv4_header_checksum(&dst[..IPV4_HEADER_LEN]);
    dst[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // ICMP Echo Header (8 bytes) + Payload
    let icmp_start = IPV4_HEADER_LEN;
    dst[icmp_start] = icmp_type;
    dst[icmp_start + 1] = 0; // Code = 0
    dst[icmp_start + 2..icmp_start + 4].copy_from_slice(&0u16.to_be_bytes());
    dst[icmp_start + 4..icmp_start + 6].copy_from_slice(&identifier.to_be_bytes());
    dst[icmp_start + 6..icmp_start + 8].copy_from_slice(&sequence.to_be_bytes());
    dst[icmp_start + ICMP_ECHO_HEADER_LEN..total_len].copy_from_slice(payload);

    let icmp_csum = icmp_checksum(&dst[icmp_start..total_len]);
    dst[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_csum.to_be_bytes());

    Ok(total_len)
}

/// Builds an inner IPv4 + ICMP Echo Request (`Type = 8, Code = 0`, `IP ID = 1`, `TTL = 64`).
pub fn build_ipv4_icmp_echo_request(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
) -> Result<Bytes, GtpuError> {
    let total_len = IPV4_HEADER_LEN + ICMP_ECHO_HEADER_LEN + payload.len();
    if total_len > u16::MAX as usize {
        return Err(GtpuError::PayloadTooLarge {
            length: total_len,
            max: u16::MAX as usize,
        });
    }
    let mut buf = vec![0u8; total_len];
    write_ipv4_icmp_echo_into(
        ICMP_TYPE_ECHO_REQUEST,
        src_ip,
        dst_ip,
        0,
        1,
        identifier,
        sequence,
        payload,
        &mut buf,
    )?;
    Ok(Bytes::from(buf))
}

/// Builds an inner IPv4 + ICMP Echo Reply (`Type = 0, Code = 0`, `IP ID = 1`, `TTL = 64`).
pub fn build_ipv4_icmp_echo_reply(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
) -> Result<Bytes, GtpuError> {
    let total_len = IPV4_HEADER_LEN + ICMP_ECHO_HEADER_LEN + payload.len();
    if total_len > u16::MAX as usize {
        return Err(GtpuError::PayloadTooLarge {
            length: total_len,
            max: u16::MAX as usize,
        });
    }
    let mut buf = vec![0u8; total_len];
    write_ipv4_icmp_echo_into(
        ICMP_TYPE_ECHO_REPLY,
        src_ip,
        dst_ip,
        0,
        1,
        identifier,
        sequence,
        payload,
        &mut buf,
    )?;
    Ok(Bytes::from(buf))
}

/// Parses an inner IPv4 header and returns `(header, l4_payload)`.
pub fn parse_ipv4_header(buf: &[u8]) -> Result<(ParsedIpv4Header, &[u8]), GtpuError> {
    if buf.len() < IPV4_HEADER_LEN {
        return Err(GtpuError::InvalidInnerPacket {
            reason: format!(
                "IPv4 packet too short: expected >= {IPV4_HEADER_LEN}, got {}",
                buf.len()
            ),
        });
    }
    let version = buf[0] >> 4;
    if version != 4 {
        return Err(GtpuError::InvalidInnerPacket {
            reason: format!("expected IPv4 version 4, got {version}"),
        });
    }
    let ihl = ((buf[0] & 0x0F) as usize) * 4;
    if ihl < IPV4_HEADER_LEN || ihl > buf.len() {
        return Err(GtpuError::InvalidInnerPacket {
            reason: format!("invalid IPv4 IHL {ihl} for packet length {}", buf.len()),
        });
    }
    let total_len = u16::from_be_bytes([buf[2], buf[3]]);
    if (total_len as usize) < ihl || (total_len as usize) > buf.len() {
        return Err(GtpuError::InvalidInnerPacket {
            reason: format!(
                "invalid IPv4 total_len {total_len} (ihl={ihl}, buf_len={})",
                buf.len()
            ),
        });
    }

    let hdr = ParsedIpv4Header {
        ihl,
        dscp: buf[1] >> 2,
        total_len,
        identification: u16::from_be_bytes([buf[4], buf[5]]),
        ttl: buf[8],
        protocol: buf[9],
        checksum: u16::from_be_bytes([buf[10], buf[11]]),
        src_ip: Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]),
        dst_ip: Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]),
    };

    Ok((hdr, &buf[ihl..total_len as usize]))
}

/// Parses an inner IPv4 + UDP packet.
pub fn parse_ipv4_udp_packet(buf: &[u8]) -> Result<ParsedUdpPacket<'_>, GtpuError> {
    let (ipv4, l4) = parse_ipv4_header(buf)?;
    if ipv4.protocol != IP_PROTO_UDP {
        return Err(GtpuError::InvalidInnerPacket {
            reason: format!("expected UDP protocol (17), got {}", ipv4.protocol),
        });
    }
    if l4.len() < UDP_HEADER_LEN {
        return Err(GtpuError::InvalidInnerPacket {
            reason: format!(
                "UDP segment too short: expected >= {UDP_HEADER_LEN}, got {}",
                l4.len()
            ),
        });
    }
    let src_port = u16::from_be_bytes([l4[0], l4[1]]);
    let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
    let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
    let checksum = u16::from_be_bytes([l4[6], l4[7]]);
    if udp_len < UDP_HEADER_LEN || udp_len > l4.len() {
        return Err(GtpuError::InvalidInnerPacket {
            reason: format!(
                "invalid UDP length {udp_len} for L4 slice length {}",
                l4.len()
            ),
        });
    }

    Ok(ParsedUdpPacket {
        ipv4,
        src_port,
        dst_port,
        checksum,
        payload: &l4[UDP_HEADER_LEN..udp_len],
    })
}

/// Parses an inner IPv4 + ICMP Echo Request or Reply packet.
pub fn parse_ipv4_icmp_echo(buf: &[u8]) -> Result<ParsedIcmpEcho<'_>, GtpuError> {
    let (ipv4, l4) = parse_ipv4_header(buf)?;
    if ipv4.protocol != IP_PROTO_ICMP {
        return Err(GtpuError::InvalidInnerPacket {
            reason: format!("expected ICMP protocol (1), got {}", ipv4.protocol),
        });
    }
    if l4.len() < ICMP_ECHO_HEADER_LEN {
        return Err(GtpuError::InvalidInnerPacket {
            reason: format!(
                "ICMP packet too short: expected >= {ICMP_ECHO_HEADER_LEN}, got {}",
                l4.len()
            ),
        });
    }
    let icmp_type = l4[0];
    let code = l4[1];
    let checksum = u16::from_be_bytes([l4[2], l4[3]]);
    let identifier = u16::from_be_bytes([l4[4], l4[5]]);
    let sequence = u16::from_be_bytes([l4[6], l4[7]]);

    Ok(ParsedIcmpEcho {
        ipv4,
        icmp_type,
        code,
        checksum,
        identifier,
        sequence,
        payload: &l4[ICMP_ECHO_HEADER_LEN..],
    })
}

// ============================================================================
// 24-Byte "MMET" Traffic Probe Header
// ============================================================================

/// 24-byte `"MMET"` traffic probe header embedded in built-in UDP/ICMP traffic flows.
///
/// Wire layout (big-endian):
/// - `0..4`: `magic = 0x4D4D4554` (`"MMET"`)
/// - `4..8`: `flow_id: u32`
/// - `8..16`: `seq_no: u64`
/// - `16..24`: `tx_timestamp_ns: u64`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmetProbeHeader {
    /// Magic marker (`0x4D4D4554`).
    pub magic: u32,
    /// Traffic flow identifier.
    pub flow_id: u32,
    /// Monotonic 64-bit sequence number.
    pub seq_no: u64,
    /// Monotonic transmit timestamp in nanoseconds.
    pub tx_timestamp_ns: u64,
}

impl MmetProbeHeader {
    /// Creates a new `"MMET"` probe header with `magic = MMET_MAGIC`.
    pub const fn new(flow_id: u32, seq_no: u64, tx_timestamp_ns: u64) -> Self {
        Self {
            magic: MMET_MAGIC,
            flow_id,
            seq_no,
            tx_timestamp_ns,
        }
    }

    /// Encodes the 24-byte probe header into a fixed-size array.
    pub fn encode(&self) -> [u8; MMET_HEADER_LEN] {
        let mut out = [0u8; MMET_HEADER_LEN];
        out[0..4].copy_from_slice(&self.magic.to_be_bytes());
        out[4..8].copy_from_slice(&self.flow_id.to_be_bytes());
        out[8..16].copy_from_slice(&self.seq_no.to_be_bytes());
        out[16..24].copy_from_slice(&self.tx_timestamp_ns.to_be_bytes());
        out
    }

    /// Writes the 24-byte probe header into the start of `dst`.
    pub fn encode_into(&self, dst: &mut [u8]) -> Result<(), GtpuError> {
        if dst.len() < MMET_HEADER_LEN {
            return Err(GtpuError::PacketTooShort {
                expected: MMET_HEADER_LEN,
                actual: dst.len(),
            });
        }
        dst[..MMET_HEADER_LEN].copy_from_slice(&self.encode());
        Ok(())
    }

    /// Decodes a 24-byte `"MMET"` probe header from the start of `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, GtpuError> {
        if buf.len() < MMET_HEADER_LEN {
            return Err(GtpuError::PacketTooShort {
                expected: MMET_HEADER_LEN,
                actual: buf.len(),
            });
        }
        let magic = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != MMET_MAGIC {
            return Err(GtpuError::InvalidInnerPacket {
                reason: format!("invalid MMET probe magic {magic:#010x}, expected {MMET_MAGIC:#010x}"),
            });
        }
        let flow_id = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let seq_no = u64::from_be_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let tx_timestamp_ns = u64::from_be_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]);

        Ok(Self {
            magic,
            flow_id,
            seq_no,
            tx_timestamp_ns,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::path::PathBuf;

    #[derive(Debug, Deserialize)]
    struct GoldenFile {
        vectors: Vec<GoldenVector>,
    }

    #[derive(Debug, Deserialize)]
    struct GoldenVector {
        name: String,
        message_type: u8,
        teid: String,
        hex: String,
        length_bytes: usize,
    }

    fn load_golden_vectors() -> GoldenFile {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../kb/vectors/gtpu/gtpu_golden.json");
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        serde_json::from_str(&raw).expect("valid gtpu_golden.json")
    }

    #[test]
    fn golden_vectors_decode_and_roundtrip_bit_for_bit() {
        let golden = load_golden_vectors();
        assert_eq!(golden.vectors.len(), 5, "expected 5 golden GTP-U vectors");

        for vec in &golden.vectors {
            let expected_bytes = hex::decode(&vec.hex).expect("valid hex");
            assert_eq!(
                expected_bytes.len(),
                vec.length_bytes,
                "vector {} length mismatch",
                vec.name
            );

            let decoded = GtpuPacket::decode(&expected_bytes)
                .unwrap_or_else(|e| panic!("vector {} failed decode: {e}", vec.name));

            assert_eq!(decoded.header.msg_type.as_u8(), vec.message_type);
            let expected_teid = u32::from_str_radix(&vec.teid, 16).expect("valid hex teid");
            assert_eq!(decoded.header.teid.value(), expected_teid);

            let reencoded = decoded.encode();
            assert_eq!(
                reencoded.as_ref(),
                expected_bytes.as_slice(),
                "vector {} failed bit-for-bit round-trip: got {}, expected {}",
                vec.name,
                hex::encode(&reencoded),
                vec.hex
            );

            // Also verify typed constructors & parsers produce the exact same golden bytes!
            match vec.name.as_str() {
                "EchoRequest" => {
                    assert_eq!(decoded.header.sequence_number, Some(1));
                    let built = GtpuPacket::echo_request(1);
                    assert_eq!(built.encode().as_ref(), expected_bytes.as_slice());
                }
                "EchoResponse" => {
                    let parsed = decoded.parse_echo_response().expect("parse EchoResponse");
                    assert_eq!(parsed.sequence_number, 1);
                    assert_eq!(parsed.recovery, 0);
                    let built = GtpuPacket::echo_response(1, 0);
                    assert_eq!(built.encode().as_ref(), expected_bytes.as_slice());
                }
                "EndMarker" => {
                    let built = GtpuPacket::end_marker(Teid(0x1234_5678));
                    assert_eq!(built.encode().as_ref(), expected_bytes.as_slice());
                }
                "ErrorIndication" => {
                    let parsed = decoded
                        .parse_error_indication()
                        .expect("parse ErrorIndication");
                    assert_eq!(parsed.teid_i, Teid(0x1234_5678));
                    assert_eq!(parsed.peer_addr, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)));
                    let built = GtpuPacket::error_indication(
                        Teid(0x1234_5678),
                        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)),
                    );
                    assert_eq!(built.encode().as_ref(), expected_bytes.as_slice());
                }
                "GPDU_IPv4_ICMP_EchoRequest" => {
                    let inner =
                        parse_ipv4_icmp_echo(&decoded.payload).expect("parse inner IPv4+ICMP");
                    assert_eq!(inner.ipv4.src_ip, Ipv4Addr::new(10, 45, 0, 2));
                    assert_eq!(inner.ipv4.dst_ip, Ipv4Addr::new(8, 8, 8, 8));
                    assert_eq!(inner.ipv4.checksum, 0x609a);
                    assert!(verify_internet_checksum(&decoded.payload[..20]));
                    assert_eq!(inner.icmp_type, ICMP_TYPE_ECHO_REQUEST);
                    assert_eq!(inner.code, 0);
                    assert_eq!(inner.checksum, 0xc518);
                    assert!(verify_internet_checksum(&decoded.payload[20..]));
                    assert_eq!(inner.identifier, 1);
                    assert_eq!(inner.sequence, 1);
                    assert_eq!(inner.payload, b"MME-SIM!");

                    let rebuilt_inner = build_ipv4_icmp_echo_request(
                        Ipv4Addr::new(10, 45, 0, 2),
                        Ipv4Addr::new(8, 8, 8, 8),
                        1,
                        1,
                        b"MME-SIM!",
                    )
                    .expect("build inner IPv4+ICMP");
                    let built = GtpuPacket::g_pdu(Teid(1), rebuilt_inner);
                    assert_eq!(built.encode().as_ref(), expected_bytes.as_slice());
                }
                other => panic!("unexpected golden vector name: {other}"),
            }
        }
    }

    #[test]
    fn extension_header_chain_roundtrip() {
        let pkt = GtpuPacket {
            header: GtpuHeader {
                version: 1,
                protocol_type: true,
                extension_flag: true,
                sequence_flag: false,
                n_pdu_flag: false,
                msg_type: GtpuMessageType::GPdu,
                length: 0,
                teid: Teid(0xAABB_CCDD),
                sequence_number: None,
                n_pdu_number: None,
                extension_headers: vec![
                    GtpuExtensionHeader::new(EXT_PDCP_PDU_NUMBER, Bytes::from_static(&[0x01, 0x23])),
                    GtpuExtensionHeader::new(
                        EXT_PDU_SESSION_CONTAINER,
                        Bytes::from_static(&[0x00, 0x09]),
                    ),
                ],
            },
            payload: Bytes::from_static(b"hello-5g-nr"),
        };

        let wire = pkt.encode();
        assert_eq!(wire[0], 0x34); // Ver=1, PT=1, E=1
        let decoded = GtpuPacket::decode(&wire).expect("decode ext hdr chain");
        assert!(decoded.header.extension_flag);
        assert_eq!(decoded.header.extension_headers.len(), 2);
        assert_eq!(decoded.header.extension_headers[0].ext_type, EXT_PDCP_PDU_NUMBER);
        assert_eq!(
            decoded.header.extension_headers[0].content.as_ref(),
            &[0x01, 0x23]
        );
        assert_eq!(
            decoded.header.extension_headers[1].ext_type,
            EXT_PDU_SESSION_CONTAINER
        );
        assert_eq!(decoded.payload.as_ref(), b"hello-5g-nr");
        assert_eq!(decoded.encode(), wire);
    }

    #[test]
    fn ipv4_udp_and_mmet_probe_roundtrip() {
        let probe = MmetProbeHeader::new(42, 123_456, 987_654_321_000);
        let mut payload = vec![0xAA; 64];
        probe.encode_into(&mut payload).expect("encode MMET");

        let ip_udp = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 200, 0, 1),
            Ipv4Addr::new(10, 45, 0, 2),
            5201,
            5202,
            &payload,
        )
        .expect("build IPv4+UDP");

        assert!(verify_internet_checksum(&ip_udp[..20]));
        let parsed = parse_ipv4_udp_packet(&ip_udp).expect("parse IPv4+UDP");
        assert_eq!(parsed.ipv4.src_ip, Ipv4Addr::new(10, 200, 0, 1));
        assert_eq!(parsed.ipv4.dst_ip, Ipv4Addr::new(10, 45, 0, 2));
        assert_eq!(parsed.src_port, 5201);
        assert_eq!(parsed.dst_port, 5202);
        assert_eq!(parsed.payload.len(), 64);

        let decoded_probe = MmetProbeHeader::decode(parsed.payload).expect("decode MMET");
        assert_eq!(decoded_probe, probe);
    }

    #[test]
    fn error_indication_ipv6_and_malformed_packet_errors() {
        let ipv6 = IpAddr::V6("2001:db8::1".parse().expect("valid ipv6"));
        let err_ind = GtpuPacket::error_indication(Teid(0xDEAD_BEEF), ipv6);
        let wire = err_ind.encode();
        let decoded = GtpuPacket::decode(&wire).expect("decode ipv6 error indication");
        let parsed = decoded
            .parse_error_indication()
            .expect("parse ipv6 error indication");
        assert_eq!(parsed.teid_i, Teid(0xDEAD_BEEF));
        assert_eq!(parsed.peer_addr, ipv6);

        // Short buffer
        assert!(matches!(
            GtpuPacket::decode(&[0x30, 0xff, 0x00]),
            Err(GtpuError::PacketTooShort { .. })
        ));
        // Wrong version (v2 = 0x50)
        assert!(matches!(
            GtpuPacket::decode(&[0x50, 0xfe, 0x00, 0x00, 0, 0, 0, 1]),
            Err(GtpuError::UnsupportedVersion { version: 2 })
        ));
        // PT = 0 (GTP' = 0x20)
        assert!(matches!(
            GtpuPacket::decode(&[0x20, 0xfe, 0x00, 0x00, 0, 0, 0, 1]),
            Err(GtpuError::InvalidProtocolType { protocol_type: 0 })
        ));
        // Declared length exceeds available bytes
        assert!(matches!(
            GtpuPacket::decode(&[0x30, 0xff, 0x00, 0x10, 0, 0, 0, 1, 0xAA]),
            Err(GtpuError::LengthMismatch {
                declared: 16,
                available: 1
            })
        ));
        // Extension header with length = 0
        assert!(matches!(
            GtpuPacket::decode(&[
                0x34, 0xff, 0x00, 0x08, 0, 0, 0, 1, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00
            ]),
            Err(GtpuError::InvalidExtensionHeader { ext_type: 0xc0, .. })
        ));
    }
}
