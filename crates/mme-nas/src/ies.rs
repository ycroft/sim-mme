//! Strongly-typed 3GPP TS 24.301 / TS 24.008 NAS Information Elements (IEs).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use mme_common::{CipheringAlgorithm, Guti, Imsi, IntegrityAlgorithm, PlmnId, Tai};
use serde::{Deserialize, Serialize};

use crate::error::NasError;
use crate::reader::NasReader;

/// Well-known PCO / ePCO container IDs (TS 24.008 Table 10.5.154).
pub mod pco_ids {
    /// P-CSCF IPv6 Address Request / Address (`0x0001`).
    pub const PCSCF_IPV6: u16 = 0x0001;
    /// DNS Server IPv6 Address (`0x0003`).
    pub const DNS_IPV6: u16 = 0x0003;
    /// P-CSCF IPv4 Address (`0x000c`).
    pub const PCSCF_IPV4: u16 = 0x000c;
    /// DNS Server IPv4 Address (`0x000d`).
    pub const DNS_IPV4: u16 = 0x000d;
    /// IPv4 Link MTU (`0x0010`, 2-byte big-endian unsigned integer).
    pub const IPV4_LINK_MTU: u16 = 0x0010;
    /// Internet Protocol Control Protocol (IPCP, RFC 1332, `0x8021`).
    pub const IPCP: u16 = 0x8021;
}

/// NAS Protocol Discriminator (TS 24.007 §11.2.3.1.1, low nibble of octet 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ProtocolDiscriminator {
    /// EPS Session Management (`0x2`).
    Esm = 0x2,
    /// EPS Mobility Management (`0x7`).
    Emm = 0x7,
}

impl ProtocolDiscriminator {
    /// Converts to the 4-bit protocol discriminator wire value.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a 4-bit protocol discriminator value.
    pub fn from_u8(val: u8) -> Result<Self, NasError> {
        match val & 0x0F {
            0x2 => Ok(Self::Esm),
            0x7 => Ok(Self::Emm),
            other => Err(NasError::InvalidProtocolDiscriminator(other)),
        }
    }
}

/// NAS Security Header Type (TS 24.301 §9.3.1, high nibble of octet 1 for EMM messages).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SecurityHeaderType {
    /// Plain NAS message, not security protected (`0x0`).
    Plain = 0,
    /// Integrity protected (`0x1`).
    IntegrityProtected = 1,
    /// Integrity protected and ciphered (`0x2`).
    IntegrityProtectedAndCiphered = 2,
    /// Integrity protected with new EPS security context — e.g. Security Mode Command (`0x3`).
    IntegrityProtectedNewSecCtx = 3,
    /// Integrity protected and ciphered with new EPS security context — e.g. Security Mode Complete (`0x4`).
    IntegrityProtectedAndCipheredNewSecCtx = 4,
    /// Special short security header for Service Request (`0xc` / 12).
    ServiceRequest = 12,
}

impl SecurityHeaderType {
    /// Converts to the 4-bit security header type wire value.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a 4-bit security header type value.
    pub fn from_u8(val: u8) -> Result<Self, NasError> {
        match val & 0x0F {
            0 => Ok(Self::Plain),
            1 => Ok(Self::IntegrityProtected),
            2 => Ok(Self::IntegrityProtectedAndCiphered),
            3 => Ok(Self::IntegrityProtectedNewSecCtx),
            4 => Ok(Self::IntegrityProtectedAndCipheredNewSecCtx),
            12 => Ok(Self::ServiceRequest),
            other => Err(NasError::InvalidSecurityHeaderType(other)),
        }
    }

    /// Returns `true` for standard security-protected envelopes (`SecHdr = 1..=4`).
    pub const fn is_protected_envelope(self) -> bool {
        matches!(
            self,
            Self::IntegrityProtected
                | Self::IntegrityProtectedAndCiphered
                | Self::IntegrityProtectedNewSecCtx
                | Self::IntegrityProtectedAndCipheredNewSecCtx
        )
    }

    /// Returns `true` if the inner NAS payload is ciphered (`SecHdr = 2` or `4`).
    pub const fn is_ciphered(self) -> bool {
        matches!(
            self,
            Self::IntegrityProtectedAndCiphered | Self::IntegrityProtectedAndCipheredNewSecCtx
        )
    }

    /// Returns `true` if this header activates a new EPS security context (`SecHdr = 3` or `4`).
    pub const fn is_new_security_context(self) -> bool {
        matches!(
            self,
            Self::IntegrityProtectedNewSecCtx | Self::IntegrityProtectedAndCipheredNewSecCtx
        )
    }
}

/// EPS Attach Type (TS 24.301 §9.9.3.11, 3-bit value in low nibble).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum EpsAttachType {
    /// EPS attach (`1`).
    EpsAttach = 1,
    /// Combined EPS/IMSI attach (`2`).
    CombinedEpsImsiAttach = 2,
    /// EPS emergency attach (`6`).
    EpsEmergencyAttach = 6,
}

impl EpsAttachType {
    /// Returns the 3-bit wire representation.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes from a 3-bit / half-octet value.
    pub fn from_u8(val: u8) -> Result<Self, NasError> {
        match val & 0x07 {
            1 => Ok(Self::EpsAttach),
            2 => Ok(Self::CombinedEpsImsiAttach),
            6 => Ok(Self::EpsEmergencyAttach),
            other => Err(NasError::InvalidIeValue {
                ie: "EPS attach type",
                reason: format!("unsupported attach type {other}"),
            }),
        }
    }
}

/// EPS Attach Result (TS 24.301 §9.9.3.10, 3-bit value in low nibble).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum EpsAttachResult {
    /// EPS only (`1`).
    EpsOnly = 1,
    /// Combined EPS/IMSI attach (`2`).
    Combined = 2,
}

impl EpsAttachResult {
    /// Returns the 3-bit wire representation.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes from a 3-bit / half-octet value.
    pub fn from_u8(val: u8) -> Result<Self, NasError> {
        match val & 0x07 {
            1 => Ok(Self::EpsOnly),
            2 => Ok(Self::Combined),
            other => Err(NasError::InvalidIeValue {
                ie: "EPS attach result",
                reason: format!("unsupported attach result {other}"),
            }),
        }
    }
}

/// EPS Update Type value (TS 24.301 §9.9.3.14, bits 1..3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum EpsUpdateTypeValue {
    /// TA updating (`0`).
    TaUpdating = 0,
    /// Combined TA/LA updating (`1`).
    CombinedTaLaUpdating = 1,
    /// Combined TA/LA updating with IMSI attach (`2`).
    CombinedTaLaUpdatingWithImsiAttach = 2,
    /// Periodic updating (`3`).
    PeriodicUpdating = 3,
}

impl EpsUpdateTypeValue {
    /// Returns the 3-bit wire value.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes from a 3-bit value.
    pub fn from_u8(val: u8) -> Result<Self, NasError> {
        match val & 0x07 {
            0 => Ok(Self::TaUpdating),
            1 => Ok(Self::CombinedTaLaUpdating),
            2 => Ok(Self::CombinedTaLaUpdatingWithImsiAttach),
            3 => Ok(Self::PeriodicUpdating),
            other => Err(NasError::InvalidIeValue {
                ie: "EPS update type",
                reason: format!("unsupported update type {other}"),
            }),
        }
    }
}

/// EPS Update Type IE (TS 24.301 §9.9.3.14, half-octet: `active_flag` bit 4 | 3-bit value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EpsUpdateType {
    /// Active flag (bit 4): `true` requests bearer re-establishment.
    pub active_flag: bool,
    /// 3-bit update type value.
    pub update_type: EpsUpdateTypeValue,
}

impl EpsUpdateType {
    /// Encodes into a 4-bit nibble.
    pub const fn to_nibble(self) -> u8 {
        ((self.active_flag as u8) << 3) | self.update_type.as_u8()
    }

    /// Decodes from a 4-bit nibble.
    pub fn from_nibble(nibble: u8) -> Result<Self, NasError> {
        Ok(Self {
            active_flag: (nibble & 0x08) != 0,
            update_type: EpsUpdateTypeValue::from_u8(nibble & 0x07)?,
        })
    }
}

/// EPS Update Result (TS 24.301 §9.9.3.13, 3-bit value in low nibble).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum EpsUpdateResult {
    /// TA updated (`0`).
    TaUpdated = 0,
    /// Combined TA/LA updated (`1`).
    CombinedTaLaUpdated = 1,
    /// TA updated and ISR activated (`4`).
    TaUpdatedAndIsrActivated = 4,
    /// Combined TA/LA updated and ISR activated (`5`).
    CombinedTaLaUpdatedAndIsrActivated = 5,
}

impl EpsUpdateResult {
    /// Returns the 3-bit wire value.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes from a 3-bit / half-octet value.
    pub fn from_u8(val: u8) -> Result<Self, NasError> {
        match val & 0x07 {
            0 => Ok(Self::TaUpdated),
            1 => Ok(Self::CombinedTaLaUpdated),
            4 => Ok(Self::TaUpdatedAndIsrActivated),
            5 => Ok(Self::CombinedTaLaUpdatedAndIsrActivated),
            other => Err(NasError::InvalidIeValue {
                ie: "EPS update result",
                reason: format!("unsupported update result {other}"),
            }),
        }
    }
}

/// Identity Type 2 (TS 24.301 §9.9.3.17 / TS 24.008 §10.5.3.4, 3-bit value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum IdentityType {
    /// IMSI (`1`).
    Imsi = 1,
    /// IMEI (`2`).
    Imei = 2,
    /// IMEISV (`3`).
    Imeisv = 3,
    /// TMSI (`4`).
    Tmsi = 4,
}

impl IdentityType {
    /// Returns the 3-bit wire value.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes from a 3-bit value.
    pub fn from_u8(val: u8) -> Result<Self, NasError> {
        match val & 0x07 {
            1 => Ok(Self::Imsi),
            2 => Ok(Self::Imei),
            3 => Ok(Self::Imeisv),
            4 => Ok(Self::Tmsi),
            other => Err(NasError::InvalidIeValue {
                ie: "Identity type",
                reason: format!("unsupported identity type {other}"),
            }),
        }
    }
}

/// EPS Mobile Identity (TS 24.301 §9.9.3.12 / TS 24.008 §10.5.1.4).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EpsMobileIdentity {
    /// IMSI (type `0b001`).
    Imsi(Imsi),
    /// GUTI (type `0b110`, 11 value octets).
    Guti(Guti),
    /// IMEI (type `0b010`, 15 decimal digits).
    Imei(String),
    /// IMEISV (type `0b011`, 16 decimal digits, e.g. in Security Mode Complete IEI `0x23`).
    Imeisv(String),
}

impl EpsMobileIdentity {
    /// Encodes the value octets (excluding IEI and length octet).
    pub fn to_bytes(&self) -> Result<Vec<u8>, NasError> {
        match self {
            Self::Imsi(imsi) => Ok(imsi.to_bcd_bytes()),
            Self::Guti(guti) => Ok(guti.to_eps_mobile_identity_bytes().to_vec()),
            Self::Imei(imei) => encode_digit_mobile_id(imei, 0x02, "IMEI", 15, 15),
            Self::Imeisv(imeisv) => encode_digit_mobile_id(imeisv, 0x03, "IMEISV", 16, 16),
        }
    }

    /// Decodes value octets (excluding IEI and length octet).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NasError> {
        let Some(&first) = bytes.first() else {
            return Err(NasError::InvalidLength {
                ie: "EPS mobile identity",
                len: 0,
                min: 1,
                max: 11,
            });
        };
        match first & 0x07 {
            0x01 => Ok(Self::Imsi(Imsi::from_bcd_bytes(bytes)?)),
            0x06 => Ok(Self::Guti(Guti::from_eps_mobile_identity_bytes(bytes)?)),
            0x02 => Ok(Self::Imei(decode_digit_mobile_id(bytes, 0x02, "IMEI")?)),
            0x03 => Ok(Self::Imeisv(decode_digit_mobile_id(bytes, 0x03, "IMEISV")?)),
            other => Err(NasError::InvalidIeValue {
                ie: "EPS mobile identity",
                reason: format!("unsupported identity type {other}"),
            }),
        }
    }
}

fn encode_digit_mobile_id(
    digits_str: &str,
    id_type: u8,
    ie_name: &'static str,
    min_digits: usize,
    max_digits: usize,
) -> Result<Vec<u8>, NasError> {
    if digits_str.len() < min_digits || digits_str.len() > max_digits {
        return Err(NasError::InvalidIeValue {
            ie: ie_name,
            reason: format!(
                "digit length {} outside valid range {min_digits}..={max_digits}",
                digits_str.len()
            ),
        });
    }
    if !digits_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NasError::InvalidIeValue {
            ie: ie_name,
            reason: "must contain only ASCII digits 0..=9".to_string(),
        });
    }
    let digits: Vec<u8> = digits_str.bytes().map(|b| b - b'0').collect();
    let is_odd = digits.len() % 2 == 1;
    let odd_flag: u8 = if is_odd { 0x08 } else { 0x00 };
    let mut out = Vec::with_capacity(1 + digits.len() / 2);
    out.push((digits[0] << 4) | odd_flag | (id_type & 0x07));

    let mut idx = 1;
    while idx < digits.len() {
        let low = digits[idx];
        let high = if idx + 1 < digits.len() {
            digits[idx + 1]
        } else {
            0x0F
        };
        out.push((high << 4) | low);
        idx += 2;
    }
    Ok(out)
}

fn decode_digit_mobile_id(
    bytes: &[u8],
    expected_type: u8,
    ie_name: &'static str,
) -> Result<String, NasError> {
    if bytes.is_empty() || bytes.len() > 11 {
        return Err(NasError::InvalidLength {
            ie: ie_name,
            len: bytes.len(),
            min: 1,
            max: 11,
        });
    }
    let id_type = bytes[0] & 0x07;
    if id_type != expected_type {
        return Err(NasError::InvalidIeValue {
            ie: ie_name,
            reason: format!("expected type {expected_type}, got {id_type}"),
        });
    }
    let is_odd = (bytes[0] & 0x08) != 0;
    let first_digit = (bytes[0] >> 4) & 0x0F;
    if first_digit > 9 {
        return Err(NasError::InvalidIeValue {
            ie: ie_name,
            reason: format!("invalid first BCD digit {first_digit:#x}"),
        });
    }
    let mut s = String::with_capacity(bytes.len() * 2);
    s.push((b'0' + first_digit) as char);

    let tail = &bytes[1..];
    for (i, &octet) in tail.iter().enumerate() {
        let low = octet & 0x0F;
        let high = (octet >> 4) & 0x0F;
        if low > 9 {
            return Err(NasError::InvalidIeValue {
                ie: ie_name,
                reason: format!("invalid low BCD nibble {low:#x} at octet {}", i + 1),
            });
        }
        s.push((b'0' + low) as char);
        let is_last = i + 1 == tail.len();
        if is_last && !is_odd {
            if high != 0x0F {
                return Err(NasError::InvalidIeValue {
                    ie: ie_name,
                    reason: format!("expected 0xF filler on even identity, got {high:#x}"),
                });
            }
        } else if high <= 9 {
            s.push((b'0' + high) as char);
        } else {
            return Err(NasError::InvalidIeValue {
                ie: ie_name,
                reason: format!("invalid high BCD nibble {high:#x} at octet {}", i + 1),
            });
        }
    }
    if (s.len() % 2 == 1) != is_odd {
        return Err(NasError::InvalidIeValue {
            ie: ie_name,
            reason: "odd/even indicator mismatch".to_string(),
        });
    }
    Ok(s)
}

/// UE Network Capability (TS 24.301 §9.9.3.34, value length 2..=13 octets).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UeNetworkCapability {
    /// Raw IE value octets (TS 24.301 Table 9.9.3.34.1 octets 3..=15 -> indices `0..=12`).
    pub raw: Vec<u8>,
}

impl UeNetworkCapability {
    /// Minimum value length in octets (EEA + EIA).
    pub const MIN_LEN: usize = 2;
    /// Maximum value length in octets per TS 24.301 §9.9.3.34.
    pub const MAX_LEN: usize = 13;

    /// Constructs a validated `UeNetworkCapability` from raw value octets (`2..=13` bytes).
    pub fn new(raw: Vec<u8>) -> Result<Self, NasError> {
        if raw.len() < Self::MIN_LEN || raw.len() > Self::MAX_LEN {
            return Err(NasError::InvalidLength {
                ie: "UE network capability",
                len: raw.len(),
                min: Self::MIN_LEN,
                max: Self::MAX_LEN,
            });
        }
        Ok(Self { raw })
    }

    /// Convenience constructor setting the EEA (octet 3) and EIA (octet 4) bitmasks.
    pub fn from_algorithms(eea_mask: u8, eia_mask: u8) -> Self {
        Self {
            raw: vec![eea_mask, eia_mask],
        }
    }

    /// Returns `true` if `EEAn` (`0..=7`) is supported (TS 24.301 Table 9.9.3.34.1 octet 3).
    pub fn eea_supported(&self, algo: u8) -> bool {
        if algo >= 8 {
            return false;
        }
        self.raw
            .first()
            .is_some_and(|&b| (b & (0x80 >> algo)) != 0)
    }

    /// Returns `true` if `EIAn` (`0..=7`) is supported (TS 24.301 Table 9.9.3.34.1 octet 4).
    pub fn eia_supported(&self, algo: u8) -> bool {
        if algo >= 8 {
            return false;
        }
        self.raw
            .get(1)
            .is_some_and(|&b| (b & (0x80 >> algo)) != 0)
    }

    /// Returns `true` if Extended Protocol Configuration Options (`ePCO`) is supported.
    ///
    /// Per TS 24.301 Table 9.9.3.34.1: Octet 8, bit 8 (`raw[5] & 0x80 != 0`).
    pub fn epco(&self) -> bool {
        self.raw.get(5).is_some_and(|&b| (b & 0x80) != 0)
    }

    /// Returns `true` if Dual Connectivity with NR (`DCNR`) is supported.
    ///
    /// Per TS 24.301 Table 9.9.3.34.1: Octet 9, bit 5 (`raw[6] & 0x10 != 0`).
    pub fn dcnr(&self) -> bool {
        self.raw.get(6).is_some_and(|&b| (b & 0x10) != 0)
    }

    /// Returns `true` if N1 mode (5GC) is supported (Octet 9, bit 6 = `raw[6] & 0x20 != 0`).
    pub fn n1_mode(&self) -> bool {
        self.raw.get(6).is_some_and(|&b| (b & 0x20) != 0)
    }

    /// Sets or clears the `ePCO` bit (Octet 8 bit 8 = `raw[5] & 0x80`), extending `raw` if needed.
    pub fn set_epco(&mut self, enabled: bool) {
        if enabled && self.raw.len() < 6 {
            self.raw.resize(6, 0);
        }
        if let Some(b) = self.raw.get_mut(5) {
            if enabled {
                *b |= 0x80;
            } else {
                *b &= !0x80;
            }
        }
    }

    /// Sets or clears the `DCNR` bit (Octet 9 bit 5 = `raw[6] & 0x10`), extending `raw` if needed.
    pub fn set_dcnr(&mut self, enabled: bool) {
        if enabled && self.raw.len() < 7 {
            self.raw.resize(7, 0);
        }
        if let Some(b) = self.raw.get_mut(6) {
            if enabled {
                *b |= 0x10;
            } else {
                *b &= !0x10;
            }
        }
    }

    /// Extracts the `UE Security Capability` (TS 24.301 §9.9.3.36) for replaying in
    /// `Security Mode Command` (EEA, EIA, and optional UEA/UIA octets).
    pub fn to_ue_security_capability(&self) -> UeSecurityCapability {
        let len = if self.raw.len() >= 4 && (self.raw[2] != 0 || self.raw[3] != 0) {
            4
        } else {
            self.raw.len().min(2)
        };
        let mut bytes = self.raw[..len].to_vec();
        if bytes.len() < 2 {
            bytes.resize(2, 0);
        }
        UeSecurityCapability { raw: bytes }
    }
}

/// Replayed UE Security Capability (TS 24.301 §9.9.3.36, value length 2..=5 octets).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UeSecurityCapability {
    /// Raw value octets: `[EEA, EIA]` (2B), `[EEA, EIA, UEA, UIA]` (4B), or `[EEA, EIA, UEA, UIA, GEA]` (5B).
    pub raw: Vec<u8>,
}

impl UeSecurityCapability {
    /// Minimum value length in octets.
    pub const MIN_LEN: usize = 2;
    /// Maximum value length in octets per TS 24.301 §9.9.3.36.
    pub const MAX_LEN: usize = 5;

    /// Constructs a validated `UeSecurityCapability` (`2..=5` bytes).
    pub fn new(raw: Vec<u8>) -> Result<Self, NasError> {
        if raw.len() < Self::MIN_LEN || raw.len() > Self::MAX_LEN {
            return Err(NasError::InvalidLength {
                ie: "UE security capability",
                len: raw.len(),
                min: Self::MIN_LEN,
                max: Self::MAX_LEN,
            });
        }
        Ok(Self { raw })
    }

    /// Returns `true` if `EEAn` (`0..=7`) is set.
    pub fn eea_supported(&self, algo: u8) -> bool {
        algo < 8 && self.raw.first().is_some_and(|&b| (b & (0x80 >> algo)) != 0)
    }

    /// Returns `true` if `EIAn` (`0..=7`) is set.
    pub fn eia_supported(&self, algo: u8) -> bool {
        algo < 8 && self.raw.get(1).is_some_and(|&b| (b & (0x80 >> algo)) != 0)
    }
}

/// UE Additional Security Capability (TS 24.301 §9.9.3.53, IEI `0x6f`, 4 value octets).
///
/// Carries 5G NR encryption (`5G-EA0..15`) and integrity (`5G-IA0..15`) bitmasks for EN-DC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UeAdditionalSecurityCapability {
    /// `[5G-EA0..7, 5G-EA8..15, 5G-IA0..7, 5G-IA8..15]`.
    pub raw: [u8; 4],
}

impl UeAdditionalSecurityCapability {
    /// IEI tag (`0x6f`) for `UE additional security capability` and
    /// `Replayed UE additional security capability`.
    pub const IEI: u8 = 0x6f;

    /// Constructs from 4 raw octets.
    pub const fn new(raw: [u8; 4]) -> Self {
        Self { raw }
    }

    /// Returns `true` if `5G-EAn` (`0..=15`) is supported.
    pub const fn ea_5g_supported(&self, algo: u8) -> bool {
        if algo >= 16 {
            return false;
        }
        let byte = self.raw[(algo / 8) as usize];
        (byte & (0x80 >> (algo % 8))) != 0
    }

    /// Returns `true` if `5G-IAn` (`0..=15`) is supported.
    pub const fn ia_5g_supported(&self, algo: u8) -> bool {
        if algo >= 16 {
            return false;
        }
        let byte = self.raw[2 + (algo / 8) as usize];
        (byte & (0x80 >> (algo % 8))) != 0
    }

    /// Returns the 16-bit big-endian `5G-EA` bitmask (`5G-EA0` = MSB).
    pub const fn nr_encryption_algorithms(&self) -> u16 {
        u16::from_be_bytes([self.raw[0], self.raw[1]])
    }

    /// Returns the 16-bit big-endian `5G-IA` bitmask (`5G-IA0` = MSB).
    pub const fn nr_integrity_algorithms(&self) -> u16 {
        u16::from_be_bytes([self.raw[2], self.raw[3]])
    }
}

/// Selected NAS Security Algorithms (TS 24.301 §9.9.3.23, 1 octet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NasSecurityAlgorithms {
    /// Selected EPS encryption algorithm (`bits 5..7`).
    pub ciphering: CipheringAlgorithm,
    /// Selected EPS integrity algorithm (`bits 1..3`).
    pub integrity: IntegrityAlgorithm,
}

impl NasSecurityAlgorithms {
    /// Encodes into 1 octet: `(ciphering << 4) | integrity`.
    pub const fn to_u8(self) -> u8 {
        (self.ciphering.as_u8() << 4) | self.integrity.as_u8()
    }

    /// Decodes from 1 octet.
    pub fn from_u8(val: u8) -> Result<Self, NasError> {
        let ciphering = CipheringAlgorithm::from_u8((val >> 4) & 0x07)?;
        let integrity = IntegrityAlgorithm::from_u8(val & 0x07)?;
        Ok(Self {
            ciphering,
            integrity,
        })
    }
}

/// PDN Type (TS 24.301 §9.9.4.10, 3-bit value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PdnType {
    /// IPv4 (`1`).
    Ipv4 = 1,
    /// IPv6 (`2`).
    Ipv6 = 2,
    /// Dual-stack IPv4v6 (`3`).
    Ipv4v6 = 3,
}

impl PdnType {
    /// Returns the 3-bit wire value.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes from a 3-bit / half-octet value.
    pub fn from_u8(val: u8) -> Result<Self, NasError> {
        match val & 0x07 {
            1 => Ok(Self::Ipv4),
            2 => Ok(Self::Ipv6),
            3 => Ok(Self::Ipv4v6),
            other => Err(NasError::InvalidIeValue {
                ie: "PDN type",
                reason: format!("unsupported PDN type {other}"),
            }),
        }
    }
}

/// PDN Connectivity Request Type (TS 24.301 §9.9.4.14, 3-bit value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PdnRequestType {
    /// Initial request (`1`).
    InitialRequest = 1,
    /// Handover (`2`).
    Handover = 2,
    /// Emergency (`4`).
    Emergency = 4,
}

impl PdnRequestType {
    /// Returns the 3-bit wire value.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes from a 3-bit / half-octet value.
    pub fn from_u8(val: u8) -> Result<Self, NasError> {
        match val & 0x07 {
            1 => Ok(Self::InitialRequest),
            2 => Ok(Self::Handover),
            4 => Ok(Self::Emergency),
            other => Err(NasError::InvalidIeValue {
                ie: "Request type",
                reason: format!("unsupported PDN request type {other}"),
            }),
        }
    }
}

/// PDN Address (TS 24.301 §9.9.4.9, LV value octets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PdnAddress {
    /// IPv4 address (`PDN type = 1`, 4-byte IPv4).
    Ipv4(Ipv4Addr),
    /// IPv6 interface identifier (`PDN type = 2`, 8-byte IID).
    Ipv6([u8; 8]),
    /// Dual-stack IPv4v6 (`PDN type = 3`, 8-byte IPv6 IID followed by 4-byte IPv4).
    Ipv4v6 {
        ipv6_interface_id: [u8; 8],
        ipv4: Ipv4Addr,
    },
}

impl PdnAddress {
    /// Encodes the value octets (excluding length byte).
    pub fn to_bytes(&self) -> Vec<u8> {
        match *self {
            Self::Ipv4(ip) => {
                let mut v = Vec::with_capacity(5);
                v.push(PdnType::Ipv4.as_u8());
                v.extend_from_slice(&ip.octets());
                v
            }
            Self::Ipv6(iid) => {
                let mut v = Vec::with_capacity(9);
                v.push(PdnType::Ipv6.as_u8());
                v.extend_from_slice(&iid);
                v
            }
            Self::Ipv4v6 {
                ipv6_interface_id,
                ipv4,
            } => {
                let mut v = Vec::with_capacity(13);
                v.push(PdnType::Ipv4v6.as_u8());
                v.extend_from_slice(&ipv6_interface_id);
                v.extend_from_slice(&ipv4.octets());
                v
            }
        }
    }

    /// Decodes from value octets (excluding length byte).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NasError> {
        let Some(&first) = bytes.first() else {
            return Err(NasError::InvalidLength {
                ie: "PDN address",
                len: 0,
                min: 5,
                max: 13,
            });
        };
        let pdn_type = PdnType::from_u8(first & 0x07)?;
        let addr = &bytes[1..];
        match pdn_type {
            PdnType::Ipv4 => {
                if addr.len() != 4 {
                    return Err(NasError::InvalidLength {
                        ie: "PDN address (IPv4)",
                        len: bytes.len(),
                        min: 5,
                        max: 5,
                    });
                }
                Ok(Self::Ipv4(Ipv4Addr::new(
                    addr[0], addr[1], addr[2], addr[3],
                )))
            }
            PdnType::Ipv6 => {
                if addr.len() != 8 {
                    return Err(NasError::InvalidLength {
                        ie: "PDN address (IPv6)",
                        len: bytes.len(),
                        min: 9,
                        max: 9,
                    });
                }
                let mut iid = [0u8; 8];
                iid.copy_from_slice(addr);
                Ok(Self::Ipv6(iid))
            }
            PdnType::Ipv4v6 => {
                if addr.len() != 12 {
                    return Err(NasError::InvalidLength {
                        ie: "PDN address (IPv4v6)",
                        len: bytes.len(),
                        min: 13,
                        max: 13,
                    });
                }
                let mut iid = [0u8; 8];
                iid.copy_from_slice(&addr[..8]);
                let ipv4 = Ipv4Addr::new(addr[8], addr[9], addr[10], addr[11]);
                Ok(Self::Ipv4v6 {
                    ipv6_interface_id: iid,
                    ipv4,
                })
            }
        }
    }
}

/// 4-octet bitrate block used in `EpsQualityOfService` (TS 24.301 §9.9.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EpsQosBitrates {
    pub max_ul: u8,
    pub max_dl: u8,
    pub guaranteed_ul: u8,
    pub guaranteed_dl: u8,
}

/// EPS Quality of Service (TS 24.301 §9.9.4.3, value length 1, 5, 9, or 13 octets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EpsQualityOfService {
    /// QoS Class Identifier (`1..=255`).
    pub qci: u8,
    /// Base MBR/GBR octets 4..7 (present for GBR bearers).
    pub bitrates: Option<EpsQosBitrates>,
    /// Extended MBR/GBR octets 8..11.
    pub bitrates_ext: Option<EpsQosBitrates>,
    /// Extended-2 MBR/GBR octets 12..15.
    pub bitrates_ext2: Option<EpsQosBitrates>,
}

impl EpsQualityOfService {
    /// Creates a non-GBR QoS IE carrying only `QCI` (1 value octet).
    pub const fn non_gbr(qci: u8) -> Self {
        Self {
            qci,
            bitrates: None,
            bitrates_ext: None,
            bitrates_ext2: None,
        }
    }

    /// Encodes value octets (1, 5, 9, or 13 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(13);
        out.push(self.qci);
        if let Some(br) = self.bitrates {
            out.extend_from_slice(&[br.max_ul, br.max_dl, br.guaranteed_ul, br.guaranteed_dl]);
            if let Some(ext) = self.bitrates_ext {
                out.extend_from_slice(&[
                    ext.max_ul,
                    ext.max_dl,
                    ext.guaranteed_ul,
                    ext.guaranteed_dl,
                ]);
                if let Some(ext2) = self.bitrates_ext2 {
                    out.extend_from_slice(&[
                        ext2.max_ul,
                        ext2.max_dl,
                        ext2.guaranteed_ul,
                        ext2.guaranteed_dl,
                    ]);
                }
            }
        }
        out
    }

    /// Decodes value octets (1, 5, 9, or 13 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NasError> {
        match bytes.len() {
            1 => Ok(Self::non_gbr(bytes[0])),
            5 => Ok(Self {
                qci: bytes[0],
                bitrates: Some(EpsQosBitrates {
                    max_ul: bytes[1],
                    max_dl: bytes[2],
                    guaranteed_ul: bytes[3],
                    guaranteed_dl: bytes[4],
                }),
                bitrates_ext: None,
                bitrates_ext2: None,
            }),
            9 => Ok(Self {
                qci: bytes[0],
                bitrates: Some(EpsQosBitrates {
                    max_ul: bytes[1],
                    max_dl: bytes[2],
                    guaranteed_ul: bytes[3],
                    guaranteed_dl: bytes[4],
                }),
                bitrates_ext: Some(EpsQosBitrates {
                    max_ul: bytes[5],
                    max_dl: bytes[6],
                    guaranteed_ul: bytes[7],
                    guaranteed_dl: bytes[8],
                }),
                bitrates_ext2: None,
            }),
            13 => Ok(Self {
                qci: bytes[0],
                bitrates: Some(EpsQosBitrates {
                    max_ul: bytes[1],
                    max_dl: bytes[2],
                    guaranteed_ul: bytes[3],
                    guaranteed_dl: bytes[4],
                }),
                bitrates_ext: Some(EpsQosBitrates {
                    max_ul: bytes[5],
                    max_dl: bytes[6],
                    guaranteed_ul: bytes[7],
                    guaranteed_dl: bytes[8],
                }),
                bitrates_ext2: Some(EpsQosBitrates {
                    max_ul: bytes[9],
                    max_dl: bytes[10],
                    guaranteed_ul: bytes[11],
                    guaranteed_dl: bytes[12],
                }),
            }),
            other => Err(NasError::InvalidLength {
                ie: "EPS quality of service",
                len: other,
                min: 1,
                max: 13,
            }),
        }
    }
}

/// APN Aggregate Maximum Bit Rate (TS 24.301 §9.9.4.2, IEI `0x5e`, 2/4/6 value octets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ApnAmbr {
    pub dl: u8,
    pub ul: u8,
    pub dl_ext: Option<u8>,
    pub ul_ext: Option<u8>,
    pub dl_ext2: Option<u8>,
    pub ul_ext2: Option<u8>,
}

impl ApnAmbr {
    /// Encodes value octets (2, 4, or 6 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![self.dl, self.ul];
        if let (Some(dle), Some(ule)) = (self.dl_ext, self.ul_ext) {
            out.push(dle);
            out.push(ule);
            if let (Some(dle2), Some(ule2)) = (self.dl_ext2, self.ul_ext2) {
                out.push(dle2);
                out.push(ule2);
            }
        }
        out
    }

    /// Decodes value octets (2, 4, or 6 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NasError> {
        match bytes.len() {
            2 => Ok(Self {
                dl: bytes[0],
                ul: bytes[1],
                dl_ext: None,
                ul_ext: None,
                dl_ext2: None,
                ul_ext2: None,
            }),
            4 => Ok(Self {
                dl: bytes[0],
                ul: bytes[1],
                dl_ext: Some(bytes[2]),
                ul_ext: Some(bytes[3]),
                dl_ext2: None,
                ul_ext2: None,
            }),
            6 => Ok(Self {
                dl: bytes[0],
                ul: bytes[1],
                dl_ext: Some(bytes[2]),
                ul_ext: Some(bytes[3]),
                dl_ext2: Some(bytes[4]),
                ul_ext2: Some(bytes[5]),
            }),
            other => Err(NasError::InvalidLength {
                ie: "APN-AMBR",
                len: other,
                min: 2,
                max: 6,
            }),
        }
    }
}

/// Traffic Flow Template (TS 24.008 §10.5.6.12, mandatory LV in Activate Dedicated Bearer Req).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TrafficFlowTemplate {
    /// Raw TFT value octets (`1..=255`).
    pub raw: Vec<u8>,
}

impl TrafficFlowTemplate {
    /// Constructs a validated `TrafficFlowTemplate` (`1..=255` octets).
    pub fn new(raw: Vec<u8>) -> Result<Self, NasError> {
        if raw.is_empty() || raw.len() > 255 {
            return Err(NasError::InvalidLength {
                ie: "Traffic flow template",
                len: raw.len(),
                min: 1,
                max: 255,
            });
        }
        Ok(Self { raw })
    }

    /// TFT operation code (bits 8..6 of octet 0, e.g., `1` = Create new TFT).
    pub fn operation_code(&self) -> u8 {
        self.raw.first().map_or(0, |&b| (b >> 5) & 0x07)
    }

    /// Number of packet filters (bits 4..1 of octet 0).
    pub fn num_packet_filters(&self) -> u8 {
        self.raw.first().map_or(0, |&b| b & 0x0F)
    }
}

/// Single protocol/container entry inside PCO (`0x27`) or ePCO (`0x7b`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PcoEntry {
    /// 16-bit Protocol or Container ID (e.g., `0x000d` DNS IPv4, `0x0010` IPv4 Link MTU).
    pub id: u16,
    /// Container payload (`0..=255` bytes).
    pub data: Vec<u8>,
}

/// Protocol Configuration Options (TS 24.008 §10.5.6.3 / TS 24.301 §9.9.4.26).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProtocolConfigurationOptions {
    /// Configuration protocol octet (normally `0x80`: `ext = 1`, PPP = `000`).
    pub configuration_protocol: u8,
    /// Ordered protocol / container entries.
    pub entries: Vec<PcoEntry>,
}

impl Default for ProtocolConfigurationOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtocolConfigurationOptions {
    /// Creates an empty PCO with `configuration_protocol = 0x80` (PPP for IP).
    pub fn new() -> Self {
        Self {
            configuration_protocol: 0x80,
            entries: Vec::new(),
        }
    }

    /// Appends an IPv4 DNS Server entry (`0x000d`, 4 bytes). Call twice for primary + secondary.
    pub fn add_dns_ipv4(&mut self, addr: Ipv4Addr) -> &mut Self {
        self.entries.push(PcoEntry {
            id: pco_ids::DNS_IPV4,
            data: addr.octets().to_vec(),
        });
        self
    }

    /// Appends an IPv6 DNS Server entry (`0x0003`, 16 bytes).
    pub fn add_dns_ipv6(&mut self, addr: Ipv6Addr) -> &mut Self {
        self.entries.push(PcoEntry {
            id: pco_ids::DNS_IPV6,
            data: addr.octets().to_vec(),
        });
        self
    }

    /// Appends an IPv4 Link MTU entry (`0x0010`, 2-byte big-endian MTU).
    pub fn add_ipv4_mtu(&mut self, mtu: u16) -> &mut Self {
        self.entries.push(PcoEntry {
            id: pco_ids::IPV4_LINK_MTU,
            data: mtu.to_be_bytes().to_vec(),
        });
        self
    }

    /// Extracts all IPv4 DNS server addresses (`0x000d` with 4-byte payloads).
    pub fn dns_ipv4_servers(&self) -> Vec<Ipv4Addr> {
        self.entries
            .iter()
            .filter(|e| e.id == pco_ids::DNS_IPV4 && e.data.len() == 4)
            .map(|e| Ipv4Addr::new(e.data[0], e.data[1], e.data[2], e.data[3]))
            .collect()
    }

    /// Extracts all IPv6 DNS server addresses (`0x0003` with 16-byte payloads).
    pub fn dns_ipv6_servers(&self) -> Vec<Ipv6Addr> {
        self.entries
            .iter()
            .filter(|e| e.id == pco_ids::DNS_IPV6 && e.data.len() == 16)
            .filter_map(|e| <[u8; 16]>::try_from(e.data.as_slice()).ok().map(Ipv6Addr::from))
            .collect()
    }

    /// Extracts the IPv4 Link MTU (`0x0010` with 2-byte big-endian payload), if present.
    pub fn ipv4_mtu(&self) -> Option<u16> {
        self.entries
            .iter()
            .find(|e| e.id == pco_ids::IPV4_LINK_MTU && e.data.len() == 2)
            .map(|e| u16::from_be_bytes([e.data[0], e.data[1]]))
    }

    /// Encodes PCO/ePCO value octets (excluding IEI and outer length).
    pub fn to_bytes(&self) -> Result<Vec<u8>, NasError> {
        let mut out = Vec::with_capacity(1 + self.entries.len() * 8);
        out.push(self.configuration_protocol);
        for entry in &self.entries {
            let len = u8::try_from(entry.data.len()).map_err(|_| NasError::EncodingOverflow {
                field: "PCO container entry",
                len: entry.data.len(),
                max: usize::from(u8::MAX),
            })?;
            out.extend_from_slice(&entry.id.to_be_bytes());
            out.push(len);
            out.extend_from_slice(&entry.data);
        }
        Ok(out)
    }

    /// Decodes PCO/ePCO value octets (excluding IEI and outer length).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NasError> {
        let mut r = NasReader::new(bytes);
        let configuration_protocol = r.read_u8("PCO configuration protocol")?;
        let mut entries = Vec::new();
        while !r.is_empty() {
            let id = r.read_u16("PCO container ID")?;
            let data = r.read_lv("PCO container value")?.to_vec();
            entries.push(PcoEntry { id, data });
        }
        Ok(Self {
            configuration_protocol,
            entries,
        })
    }
}

/// EPS Network Feature Support (TS 24.301 §9.9.3.12A, IEI `0x64`, 1 or 2 value octets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct EpsNetworkFeatureSupport {
    /// Octet 3 flags (`IMS VoPS`, `EMC BS`, `EPC-LCS`, `CS-LCS`, `ESR PS`, `ERwoPDN`, `CP CIoT`).
    pub octet1: u8,
    /// Octet 4 bit 6 (`RestrictDCNR`, mask `0x20` per TS 24.301 Table 9.9.3.12A.1):
    /// `false` (`0`) allows EN-DC with NR, `true` (`1`) restricts it.
    pub restrict_dcnr: bool,
    /// Octet 4 remaining feature bits (mask `!0x20`: `UP CIoT`, `S1-U data`, `HC-CP CIoT`, `ePCO`,
    /// `RestrictEC`, `IWK N26`, `15 bearers`).
    pub octet2_upper: u8,
    /// Whether octet 4 is serialized on the wire (always `true` when `restrict_dcnr` or `octet2_upper != 0`).
    pub has_octet2: bool,
}

impl EpsNetworkFeatureSupport {
    /// IEI tag (`0x64`).
    pub const IEI: u8 = 0x64;

    /// Constructs a Rel-15/16 `EPS Network Feature Support` with explicit `RestrictDCNR` bit in octet 4 (bit 6, `0x20`).
    pub const fn rel15(restrict_dcnr: bool) -> Self {
        Self {
            octet1: 0,
            restrict_dcnr,
            octet2_upper: 0,
            has_octet2: true,
        }
    }

    /// Encodes value octets (1 or 2 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        if self.has_octet2 || self.restrict_dcnr || self.octet2_upper != 0 {
            let o2 = (self.octet2_upper & !0x20) | if self.restrict_dcnr { 0x20 } else { 0x00 };
            vec![self.octet1, o2]
        } else {
            vec![self.octet1]
        }
    }

    /// Decodes value octets (1 or 2 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NasError> {
        match bytes.len() {
            1 => Ok(Self {
                octet1: bytes[0],
                restrict_dcnr: false,
                octet2_upper: 0,
                has_octet2: false,
            }),
            2 => Ok(Self {
                octet1: bytes[0],
                restrict_dcnr: (bytes[1] & 0x20) != 0,
                octet2_upper: bytes[1] & !0x20,
                has_octet2: true,
            }),
            other => Err(NasError::InvalidLength {
                ie: "EPS network feature support",
                len: other,
                min: 1,
                max: 2,
            }),
        }
    }
}

/// EMM Cause (TS 24.301 §9.9.3.9, 1 octet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EmmCause(pub u8);

impl EmmCause {
    pub const IMSI_UNKNOWN_IN_HSS: Self = Self(2);
    pub const ILLEGAL_UE: Self = Self(3);
    pub const IMEI_NOT_ACCEPTED: Self = Self(5);
    pub const ILLEGAL_ME: Self = Self(6);
    pub const EPS_SERVICES_NOT_ALLOWED: Self = Self(7);
    pub const EPS_AND_NON_EPS_SERVICES_NOT_ALLOWED: Self = Self(8);
    pub const UE_IDENTITY_CANNOT_BE_DERIVED: Self = Self(9);
    pub const IMPLICITLY_DETACHED: Self = Self(10);
    pub const PLMN_NOT_ALLOWED: Self = Self(11);
    pub const TRACKING_AREA_NOT_ALLOWED: Self = Self(12);
    pub const ROAMING_NOT_ALLOWED_IN_TA: Self = Self(13);
    pub const EPS_SERVICES_NOT_ALLOWED_IN_PLMN: Self = Self(14);
    pub const NO_SUITABLE_CELLS_IN_TA: Self = Self(15);
    pub const NETWORK_FAILURE: Self = Self(17);
    pub const ESM_FAILURE: Self = Self(19);
    pub const MAC_FAILURE: Self = Self(20);
    pub const SYNCH_FAILURE: Self = Self(21);
    pub const CONGESTION: Self = Self(22);
    pub const UE_SECURITY_CAPABILITIES_MISMATCH: Self = Self(23);
    pub const SECURITY_MODE_REJECTED_UNSPECIFIED: Self = Self(24);
    pub const NO_EPS_BEARER_CONTEXT_ACTIVATED: Self = Self(40);
    pub const SEVERE_NETWORK_FAILURE: Self = Self(42);
    pub const SEMANTICALLY_INCORRECT_MESSAGE: Self = Self(95);
    pub const INVALID_MANDATORY_INFORMATION: Self = Self(96);
    pub const MESSAGE_TYPE_NON_EXISTENT: Self = Self(97);
    pub const MESSAGE_TYPE_NOT_COMPATIBLE: Self = Self(98);
    pub const IE_NON_EXISTENT: Self = Self(99);
    pub const CONDITIONAL_IE_ERROR: Self = Self(100);
    pub const MESSAGE_NOT_COMPATIBLE: Self = Self(101);
    pub const PROTOCOL_ERROR_UNSPECIFIED: Self = Self(111);

    /// Returns the raw 8-bit cause code.
    pub const fn code(self) -> u8 {
        self.0
    }
}

impl fmt::Display for EmmCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            2 => "IMSI unknown in HSS",
            3 => "Illegal UE",
            5 => "IMEI not accepted",
            6 => "Illegal ME",
            7 => "EPS services not allowed",
            8 => "EPS and non-EPS services not allowed",
            9 => "UE identity cannot be derived",
            10 => "Implicitly detached",
            11 => "PLMN not allowed",
            12 => "Tracking Area not allowed",
            13 => "Roaming not allowed in TA",
            14 => "EPS services not allowed in PLMN",
            15 => "No Suitable Cells in TA",
            17 => "Network failure",
            19 => "ESM failure",
            20 => "MAC failure",
            21 => "Synch failure",
            22 => "Congestion",
            23 => "UE security capabilities mismatch",
            24 => "Security mode rejected, unspecified",
            40 => "No EPS bearer context activated",
            111 => "Protocol error, unspecified",
            _ => "EMM cause",
        };
        write!(f, "{name} ({})", self.0)
    }
}

/// ESM Cause (TS 24.301 §9.9.4.4, 1 octet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EsmCause(pub u8);

impl EsmCause {
    pub const OPERATOR_DETERMINED_BARRING: Self = Self(8);
    pub const INSUFFICIENT_RESOURCES: Self = Self(26);
    pub const MISSING_OR_UNKNOWN_APN: Self = Self(27);
    pub const UNKNOWN_PDN_TYPE: Self = Self(28);
    pub const USER_AUTHENTICATION_FAILED: Self = Self(29);
    pub const REQUEST_REJECTED_BY_GW: Self = Self(30);
    pub const REQUEST_REJECTED_UNSPECIFIED: Self = Self(31);
    pub const SERVICE_OPTION_NOT_SUPPORTED: Self = Self(32);
    pub const SERVICE_OPTION_NOT_SUBSCRIBED: Self = Self(33);
    pub const PTI_ALREADY_IN_USE: Self = Self(35);
    pub const REGULAR_DEACTIVATION: Self = Self(36);
    pub const EPS_QOS_NOT_ACCEPTED: Self = Self(37);
    pub const NETWORK_FAILURE: Self = Self(38);
    pub const REACTIVATION_REQUESTED: Self = Self(39);
    pub const INVALID_EPS_BEARER_IDENTITY: Self = Self(43);
    pub const PTI_MISMATCH: Self = Self(47);
    pub const LAST_PDN_DISCONNECTION_NOT_ALLOWED: Self = Self(49);
    pub const PDN_TYPE_IPV4_ONLY_ALLOWED: Self = Self(50);
    pub const PDN_TYPE_IPV6_ONLY_ALLOWED: Self = Self(51);
    pub const SINGLE_ADDRESS_BEARERS_ONLY_ALLOWED: Self = Self(52);
    pub const ESM_INFORMATION_NOT_RECEIVED: Self = Self(53);
    pub const PDN_CONNECTION_DOES_NOT_EXIST: Self = Self(54);
    pub const MULTIPLE_PDN_CONNECTIONS_NOT_ALLOWED: Self = Self(55);
    pub const UNSUPPORTED_QCI: Self = Self(59);
    pub const PROTOCOL_ERROR_UNSPECIFIED: Self = Self(111);

    /// Returns the raw 8-bit cause code.
    pub const fn code(self) -> u8 {
        self.0
    }
}

impl fmt::Display for EsmCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            8 => "Operator Determined Barring",
            26 => "Insufficient resources",
            27 => "Missing or unknown APN",
            28 => "Unknown PDN type",
            29 => "User authentication failed",
            30 => "Request rejected by Serving GW or PDN GW",
            31 => "Request rejected, unspecified",
            36 => "Regular deactivation",
            37 => "EPS QoS not accepted",
            38 => "Network failure",
            39 => "Reactivation requested",
            50 => "PDN type IPv4 only allowed",
            51 => "PDN type IPv6 only allowed",
            111 => "Protocol error, unspecified",
            _ => "ESM cause",
        };
        write!(f, "{name} ({})", self.0)
    }
}

/// Detach Type (TS 24.301 §9.9.3.7, half-octet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DetachType {
    /// MO: `true` = switch-off (no Detach Accept expected), `false` = normal detach.
    /// MT: spare (`false`).
    pub switch_off: bool,
    /// 3-bit type of detach:
    /// - MO: `1` = EPS detach, `2` = IMSI detach, `3` = Combined EPS/IMSI detach.
    /// - MT: `1` = Re-attach required, `2` = Re-attach not required, `3` = IMSI detach.
    pub type_of_detach: u8,
}

impl DetachType {
    /// MO: EPS detach (`1`).
    pub const MO_EPS_DETACH: u8 = 1;
    /// MO: IMSI detach (`2`).
    pub const MO_IMSI_DETACH: u8 = 2;
    /// MO: Combined EPS/IMSI detach (`3`).
    pub const MO_COMBINED_EPS_IMSI_DETACH: u8 = 3;

    /// MT: Re-attach required (`1`).
    pub const MT_REATTACH_REQUIRED: u8 = 1;
    /// MT: Re-attach not required (`2`).
    pub const MT_REATTACH_NOT_REQUIRED: u8 = 2;
    /// MT: IMSI detach (`3`).
    pub const MT_IMSI_DETACH: u8 = 3;

    /// Encodes into a 4-bit nibble.
    pub const fn to_nibble(self) -> u8 {
        ((self.switch_off as u8) << 3) | (self.type_of_detach & 0x07)
    }

    /// Decodes from a 4-bit nibble.
    pub fn from_nibble(nibble: u8) -> Result<Self, NasError> {
        let type_of_detach = nibble & 0x07;
        if type_of_detach == 0 || type_of_detach > 7 {
            return Err(NasError::InvalidIeValue {
                ie: "Detach type",
                reason: format!("invalid type_of_detach {type_of_detach}"),
            });
        }
        Ok(Self {
            switch_off: (nibble & 0x08) != 0,
            type_of_detach,
        })
    }
}

/// GPRS Timer (TS 24.008 §10.5.7.3, 1 octet: 3-bit unit | 5-bit value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GprsTimer(pub u8);

impl GprsTimer {
    /// Timer deactivated (`0b111_00000 = 0xe0`).
    pub const DEACTIVATED: Self = Self(0xe0);

    /// Creates a timer encoded in 2-second units (`0..=31`).
    pub const fn from_2sec_units(val: u8) -> Self {
        Self(val & 0x1F)
    }

    /// Creates a timer encoded in 1-minute units (`0..=31`).
    pub const fn from_minutes(val: u8) -> Self {
        Self((1 << 5) | (val & 0x1F))
    }

    /// Creates a timer encoded in 6-minute (decihour) units (`0..=31`).
    pub const fn from_decihours(val: u8) -> Self {
        Self((2 << 5) | (val & 0x1F))
    }

    /// Returns the raw octet.
    pub const fn raw(self) -> u8 {
        self.0
    }
}

/// Partial Tracking Area Identity list entry (TS 24.301 §9.9.3.33).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PartialTaiList {
    /// Type `00`: One PLMN with non-consecutive TACs (`1..=32` TACs).
    OnePlmnNonConsecutive { plmn: PlmnId, tacs: Vec<u16> },
    /// Type `01`: One PLMN with consecutive TACs (`count` in `1..=32`).
    OnePlmnConsecutive {
        plmn: PlmnId,
        start_tac: u16,
        count: u8,
    },
    /// Type `10`: Multiple PLMNs (`1..=32` TAIs).
    MultiPlmn(Vec<Tai>),
}

/// Tracking Area Identity List (TS 24.301 §9.9.3.33, value length 6..=96 octets).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TaiList {
    /// One or more partial TAI lists concatenated in wire order.
    pub partial_lists: Vec<PartialTaiList>,
}

impl TaiList {
    /// Creates a single-TAI list encoded as Type `00` (`[0x00, PLMN(3), TAC(2)]`, 6 bytes).
    pub fn single(tai: Tai) -> Self {
        Self {
            partial_lists: vec![PartialTaiList::OnePlmnNonConsecutive {
                plmn: tai.plmn,
                tacs: vec![tai.tac],
            }],
        }
    }

    /// Creates a Type `00` partial list for one PLMN and a list of TACs.
    pub fn from_tacs(plmn: PlmnId, tacs: Vec<u16>) -> Self {
        Self {
            partial_lists: vec![PartialTaiList::OnePlmnNonConsecutive { plmn, tacs }],
        }
    }

    /// Creates a Type `01` consecutive TAC list for one PLMN.
    pub fn consecutive(plmn: PlmnId, start_tac: u16, count: u8) -> Self {
        Self {
            partial_lists: vec![PartialTaiList::OnePlmnConsecutive {
                plmn,
                start_tac,
                count,
            }],
        }
    }

    /// Expands all partial lists into a flat list of `Tai` values.
    pub fn expand(&self) -> Vec<Tai> {
        let mut out = Vec::new();
        for p in &self.partial_lists {
            match p {
                PartialTaiList::OnePlmnNonConsecutive { plmn, tacs } => {
                    for &tac in tacs {
                        out.push(Tai::new(*plmn, tac));
                    }
                }
                PartialTaiList::OnePlmnConsecutive {
                    plmn,
                    start_tac,
                    count,
                } => {
                    for i in 0..u16::from(*count) {
                        out.push(Tai::new(*plmn, start_tac.wrapping_add(i)));
                    }
                }
                PartialTaiList::MultiPlmn(tais) => out.extend_from_slice(tais),
            }
        }
        out
    }

    /// Encodes value octets (excluding IEI and length byte).
    pub fn to_bytes(&self) -> Result<Vec<u8>, NasError> {
        if self.partial_lists.is_empty() {
            return Err(NasError::InvalidLength {
                ie: "TAI list",
                len: 0,
                min: 6,
                max: 96,
            });
        }
        let mut out = Vec::with_capacity(6 * self.partial_lists.len());
        for p in &self.partial_lists {
            match p {
                PartialTaiList::OnePlmnNonConsecutive { plmn, tacs } => {
                    if tacs.is_empty() || tacs.len() > 32 {
                        return Err(NasError::InvalidIeValue {
                            ie: "TAI list",
                            reason: format!(
                                "Type 00 partial list must have 1..=32 TACs, got {}",
                                tacs.len()
                            ),
                        });
                    }
                    let hdr = ((tacs.len() - 1) as u8) & 0x1F;
                    out.push(hdr);
                    out.extend_from_slice(&plmn.to_tbcd_bytes());
                    for &tac in tacs {
                        out.extend_from_slice(&tac.to_be_bytes());
                    }
                }
                PartialTaiList::OnePlmnConsecutive {
                    plmn,
                    start_tac,
                    count,
                } => {
                    if *count == 0 || *count > 32 {
                        return Err(NasError::InvalidIeValue {
                            ie: "TAI list",
                            reason: format!(
                                "Type 01 partial list count must be 1..=32, got {count}"
                            ),
                        });
                    }
                    let hdr = 0x20 | ((*count - 1) & 0x1F);
                    out.push(hdr);
                    out.extend_from_slice(&plmn.to_tbcd_bytes());
                    out.extend_from_slice(&start_tac.to_be_bytes());
                }
                PartialTaiList::MultiPlmn(tais) => {
                    if tais.is_empty() || tais.len() > 32 {
                        return Err(NasError::InvalidIeValue {
                            ie: "TAI list",
                            reason: format!(
                                "Type 10 partial list must have 1..=32 TAIs, got {}",
                                tais.len()
                            ),
                        });
                    }
                    let hdr = 0x40 | (((tais.len() - 1) as u8) & 0x1F);
                    out.push(hdr);
                    for tai in tais {
                        out.extend_from_slice(&tai.to_bytes());
                    }
                }
            }
        }
        if out.len() < 6 || out.len() > 96 {
            return Err(NasError::InvalidLength {
                ie: "TAI list",
                len: out.len(),
                min: 6,
                max: 96,
            });
        }
        Ok(out)
    }

    /// Decodes value octets (excluding IEI and length byte).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NasError> {
        if bytes.len() < 6 || bytes.len() > 96 {
            return Err(NasError::InvalidLength {
                ie: "TAI list",
                len: bytes.len(),
                min: 6,
                max: 96,
            });
        }
        let mut r = NasReader::new(bytes);
        let mut partial_lists = Vec::new();
        while !r.is_empty() {
            let hdr = r.read_u8("TAI list header")?;
            let list_type = (hdr >> 5) & 0x03;
            let count = (hdr & 0x1F) + 1;
            match list_type {
                0b00 => {
                    let plmn_bytes = r.read_array::<3>("TAI list PLMN")?;
                    let plmn = PlmnId::from_tbcd_bytes(plmn_bytes)?;
                    let mut tacs = Vec::with_capacity(usize::from(count));
                    for _ in 0..count {
                        tacs.push(r.read_u16("TAI list TAC")?);
                    }
                    partial_lists.push(PartialTaiList::OnePlmnNonConsecutive { plmn, tacs });
                }
                0b01 => {
                    let plmn_bytes = r.read_array::<3>("TAI list PLMN")?;
                    let plmn = PlmnId::from_tbcd_bytes(plmn_bytes)?;
                    let start_tac = r.read_u16("TAI list start TAC")?;
                    partial_lists.push(PartialTaiList::OnePlmnConsecutive {
                        plmn,
                        start_tac,
                        count,
                    });
                }
                0b10 => {
                    let mut tais = Vec::with_capacity(usize::from(count));
                    for _ in 0..count {
                        let tai_bytes = r.read_array::<5>("TAI list entry")?;
                        tais.push(Tai::from_bytes(tai_bytes)?);
                    }
                    partial_lists.push(PartialTaiList::MultiPlmn(tais));
                }
                other => {
                    return Err(NasError::InvalidIeValue {
                        ie: "TAI list",
                        reason: format!("reserved TAI list type {other:#04b}"),
                    });
                }
            }
        }
        Ok(Self { partial_lists })
    }
}

/// Encodes an Access Point Name (APN) string (e.g. `"internet"` or `"ims.mnc001.mcc001.gprs"`)
/// into 3GPP TS 23.003 §9.1 / TS 24.008 §10.5.6.1 DNS-label wire format.
pub fn encode_apn(apn: &str) -> Result<Vec<u8>, NasError> {
    if apn.is_empty() || apn.len() > 100 {
        return Err(NasError::InvalidLength {
            ie: "Access point name",
            len: apn.len(),
            min: 1,
            max: 100,
        });
    }
    let mut out = Vec::with_capacity(apn.len() + 1);
    for label in apn.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(NasError::InvalidIeValue {
                ie: "Access point name",
                reason: format!("invalid APN label '{label}' (length must be 1..=63)"),
            });
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    if out.len() > 100 {
        return Err(NasError::InvalidLength {
            ie: "Access point name",
            len: out.len(),
            min: 1,
            max: 100,
        });
    }
    Ok(out)
}

/// Decodes a 3GPP DNS-label encoded APN value into a dot-separated string.
pub fn decode_apn(bytes: &[u8]) -> Result<String, NasError> {
    if bytes.is_empty() || bytes.len() > 100 {
        return Err(NasError::InvalidLength {
            ie: "Access point name",
            len: bytes.len(),
            min: 1,
            max: 100,
        });
    }
    let mut r = NasReader::new(bytes);
    let mut labels = Vec::new();
    while !r.is_empty() {
        let len = usize::from(r.read_u8("APN label length")?);
        if len == 0 {
            return Err(NasError::InvalidIeValue {
                ie: "Access point name",
                reason: "zero-length APN label".to_string(),
            });
        }
        let label_bytes = r.read_bytes(len, "APN label")?;
        let label = std::str::from_utf8(label_bytes).map_err(|_| NasError::InvalidIeValue {
            ie: "Access point name",
            reason: "APN label is not valid UTF-8/ASCII".to_string(),
        })?;
        labels.push(label);
    }
    Ok(labels.join("."))
}
