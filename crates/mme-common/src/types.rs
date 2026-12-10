//! Core 3GPP LTE / 5G-NSA strongly-typed identifiers and enumerations.
//!
//! All binary encodings follow:
//! - 3GPP TS 24.008 (PLMN TBCD, IMSI Mobile Identity BCD)
//! - 3GPP TS 24.301 (TAI, GUTI EPS Mobile Identity, EPS security algorithms)
//! - 3GPP TS 36.413 (S1AP identifiers: MME-UE-S1AP-ID, eNB-UE-S1AP-ID, ECGI, QCI)

use std::fmt;
use std::str::FromStr;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::CommonError;

/// Public Land Mobile Network Identifier (MCC + 2- or 3-digit MNC).
///
/// Follows 3GPP TS 24.008 §10.5.1.3 and TS 36.413 §9.2.3.8 (`PLMNidentity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlmnId {
    mcc: [u8; 3],
    mnc: [u8; 3],
    mnc_len: u8,
}

impl PlmnId {
    /// Parses a `PlmnId` from ASCII decimal strings `mcc` (3 digits) and `mnc` (2 or 3 digits).
    pub fn parse(mcc: &str, mnc: &str) -> Result<Self, CommonError> {
        if mcc.len() != 3 || !mcc.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CommonError::InvalidPlmn {
                reason: format!("MCC '{mcc}' must be exactly 3 ASCII digits"),
            });
        }
        if !(mnc.len() == 2 || mnc.len() == 3) || !mnc.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CommonError::InvalidPlmn {
                reason: format!("MNC '{mnc}' must be 2 or 3 ASCII digits"),
            });
        }

        let mcc_bytes = mcc.as_bytes();
        let mnc_bytes = mnc.as_bytes();
        let mcc_digits = [mcc_bytes[0] - b'0', mcc_bytes[1] - b'0', mcc_bytes[2] - b'0'];
        let mut mnc_digits = [0u8; 3];
        for (dst, &src) in mnc_digits.iter_mut().zip(mnc_bytes.iter()) {
            *dst = src - b'0';
        }

        Ok(Self {
            mcc: mcc_digits,
            mnc: mnc_digits,
            mnc_len: mnc.len() as u8,
        })
    }

    /// Constructs a `PlmnId` from raw decimal digits (`0..=9`).
    pub fn from_digits(mcc: [u8; 3], mnc: &[u8]) -> Result<Self, CommonError> {
        if mcc.iter().any(|&d| d > 9) {
            return Err(CommonError::InvalidPlmn {
                reason: format!("MCC digits {mcc:?} must each be in 0..=9"),
            });
        }
        if !(mnc.len() == 2 || mnc.len() == 3) || mnc.iter().any(|&d| d > 9) {
            return Err(CommonError::InvalidPlmn {
                reason: format!("MNC digits {mnc:?} must have length 2 or 3 with digits in 0..=9"),
            });
        }
        let mut mnc_arr = [0u8; 3];
        mnc_arr[..mnc.len()].copy_from_slice(mnc);
        Ok(Self {
            mcc,
            mnc: mnc_arr,
            mnc_len: mnc.len() as u8,
        })
    }

    /// Returns the 3 MCC decimal digits.
    pub fn mcc_digits(&self) -> [u8; 3] {
        self.mcc
    }

    /// Returns the 2 or 3 MNC decimal digits.
    pub fn mnc_digits(&self) -> &[u8] {
        &self.mnc[..self.mnc_len as usize]
    }

    /// Returns the MNC digit count (`2` or `3`).
    pub fn mnc_len(&self) -> u8 {
        self.mnc_len
    }

    /// Returns MCC as a 3-character string.
    pub fn mcc_str(&self) -> String {
        format!("{}{}{}", self.mcc[0], self.mcc[1], self.mcc[2])
    }

    /// Returns MNC as a 2- or 3-character string.
    pub fn mnc_str(&self) -> String {
        if self.mnc_len == 2 {
            format!("{}{}", self.mnc[0], self.mnc[1])
        } else {
            format!("{}{}{}", self.mnc[0], self.mnc[1], self.mnc[2])
        }
    }

    /// Encodes this PLMN into 3-octet 3GPP TBCD format per TS 24.008 §10.5.1.3 / TS 36.413 §9.2.3.8:
    /// - Octet 0: `(MCC2 << 4) | MCC1`
    /// - Octet 1: `(MNC3 << 4) | MCC3` (`MNC3 = 0xF` for 2-digit MNC)
    /// - Octet 2: `(MNC2 << 4) | MNC1`
    pub fn to_tbcd_bytes(&self) -> [u8; 3] {
        let mnc3 = if self.mnc_len == 2 { 0x0F } else { self.mnc[2] };
        [
            (self.mcc[1] << 4) | self.mcc[0],
            (mnc3 << 4) | self.mcc[2],
            (self.mnc[1] << 4) | self.mnc[0],
        ]
    }

    /// Decodes a 3-octet 3GPP TBCD PLMN per TS 24.008 §10.5.1.3 / TS 36.413 §9.2.3.8.
    pub fn from_tbcd_bytes(bytes: [u8; 3]) -> Result<Self, CommonError> {
        let mcc1 = bytes[0] & 0x0F;
        let mcc2 = (bytes[0] >> 4) & 0x0F;
        let mcc3 = bytes[1] & 0x0F;
        let mnc3 = (bytes[1] >> 4) & 0x0F;
        let mnc1 = bytes[2] & 0x0F;
        let mnc2 = (bytes[2] >> 4) & 0x0F;

        if mcc1 > 9 || mcc2 > 9 || mcc3 > 9 {
            return Err(CommonError::InvalidPlmnTbcd {
                bytes,
                reason: "MCC nibble out of decimal range 0..=9".to_string(),
            });
        }
        if mnc1 > 9 || mnc2 > 9 {
            return Err(CommonError::InvalidPlmnTbcd {
                bytes,
                reason: "MNC1/MNC2 nibble out of decimal range 0..=9".to_string(),
            });
        }

        if mnc3 == 0x0F {
            Ok(Self {
                mcc: [mcc1, mcc2, mcc3],
                mnc: [mnc1, mnc2, 0],
                mnc_len: 2,
            })
        } else if mnc3 <= 9 {
            Ok(Self {
                mcc: [mcc1, mcc2, mcc3],
                mnc: [mnc1, mnc2, mnc3],
                mnc_len: 3,
            })
        } else {
            Err(CommonError::InvalidPlmnTbcd {
                bytes,
                reason: format!("invalid MNC3 nibble {mnc3:#x}: expected 0..=9 or 0xF filler"),
            })
        }
    }
}

impl fmt::Display for PlmnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.mcc_str(), self.mnc_str())
    }
}

impl FromStr for PlmnId {
    type Err = CommonError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let Some((mcc, mnc)) = trimmed.split_once('-') else {
            return Err(CommonError::InvalidPlmn {
                reason: format!("expected 'MCC-MNC' format (e.g. '001-01'), got '{trimmed}'"),
            });
        };
        Self::parse(mcc, mnc)
    }
}

impl Serialize for PlmnId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PlmnId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PlmnVisitor;

        impl<'de> Visitor<'de> for PlmnVisitor {
            type Value = PlmnId;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a PLMN string like '001-01' or a table { mcc, mnc }")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                PlmnId::from_str(value).map_err(E::custom)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut mcc: Option<String> = None;
                let mut mnc: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "mcc" => mcc = Some(map.next_value()?),
                        "mnc" => mnc = Some(map.next_value()?),
                        other => {
                            return Err(de::Error::unknown_field(other, &["mcc", "mnc"]));
                        }
                    }
                }
                let mcc = mcc.ok_or_else(|| de::Error::missing_field("mcc"))?;
                let mnc = mnc.ok_or_else(|| de::Error::missing_field("mnc"))?;
                PlmnId::parse(&mcc, &mnc).map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_any(PlmnVisitor)
    }
}

/// International Mobile Subscriber Identity (6..=15 ASCII decimal digits).
///
/// BCD encoding follows 3GPP TS 24.008 §10.5.1.4 (Mobile Identity IE, Type of Identity = IMSI).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Imsi(String);

impl Imsi {
    /// Minimum valid IMSI length in digits.
    pub const MIN_LEN: usize = 6;
    /// Maximum valid IMSI length in digits (3GPP TS 23.003).
    pub const MAX_LEN: usize = 15;

    /// Constructs and validates an `Imsi` from an ASCII decimal string.
    pub fn new(value: impl AsRef<str>) -> Result<Self, CommonError> {
        let s = value.as_ref().trim();
        if s.len() < Self::MIN_LEN || s.len() > Self::MAX_LEN {
            return Err(CommonError::InvalidImsi {
                value: s.to_string(),
                reason: format!(
                    "length {} outside valid range {}..={}",
                    s.len(),
                    Self::MIN_LEN,
                    Self::MAX_LEN
                ),
            });
        }
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CommonError::InvalidImsi {
                value: s.to_string(),
                reason: "IMSI must contain only ASCII digits 0..=9".to_string(),
            });
        }
        Ok(Self(s.to_string()))
    }

    /// Returns the IMSI string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the number of digits in this IMSI.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always `false` for a valid IMSI (6..=15 digits).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the IMSI digits as values `0..=9`.
    pub fn digits(&self) -> Vec<u8> {
        self.0.bytes().map(|b| b - b'0').collect()
    }

    /// Increments the numeric value of this IMSI by `offset`, preserving its exact digit width.
    pub fn increment(&self, offset: u64) -> Result<Self, CommonError> {
        let width = self.0.len();
        let base: u64 = self.0.parse().map_err(|_| CommonError::InvalidImsi {
            value: self.0.clone(),
            reason: "failed to parse IMSI as unsigned integer".to_string(),
        })?;
        let next = base.checked_add(offset).ok_or_else(|| CommonError::InvalidImsi {
            value: self.0.clone(),
            reason: format!("overflow adding offset {offset}"),
        })?;
        let formatted = format!("{next:0width$}");
        if formatted.len() != width {
            return Err(CommonError::InvalidImsi {
                value: formatted,
                reason: format!("increment exceeded original {width}-digit width"),
            });
        }
        Self::new(formatted)
    }

    /// Encodes this IMSI as 3GPP TS 24.008 §10.5.1.4 Mobile Identity value octets
    /// (excluding IEI and length octet):
    /// - Octet 0: `(digit1 << 4) | (odd_bit << 3) | 0b001`
    /// - Subsequent octets: `(digit_{2k+1} << 4) | digit_{2k}`
    /// - When digit count is even, the final high nibble is padded with `0xF`.
    pub fn to_bcd_bytes(&self) -> Vec<u8> {
        let digits = self.digits();
        let is_odd = digits.len() % 2 == 1;
        let odd_flag: u8 = if is_odd { 0x08 } else { 0x00 };
        let type_imsi: u8 = 0x01;

        let mut out = Vec::with_capacity(1 + digits.len() / 2);
        out.push((digits[0] << 4) | odd_flag | type_imsi);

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
        out
    }

    /// Decodes a 3GPP TS 24.008 §10.5.1.4 Mobile Identity IMSI value buffer.
    pub fn from_bcd_bytes(bytes: &[u8]) -> Result<Self, CommonError> {
        if bytes.is_empty() {
            return Err(CommonError::InvalidImsiBcd {
                reason: "empty BCD buffer".to_string(),
            });
        }
        // A 15-digit IMSI occupies at most 1 + 14/2 = 8 octets (14-digit: 1 + 14/2 = 8 octets).
        if bytes.len() > 8 {
            return Err(CommonError::InvalidImsiBcd {
                reason: format!(
                    "BCD buffer length {} exceeds maximum 8 octets for 15-digit IMSI",
                    bytes.len()
                ),
            });
        }
        let id_type = bytes[0] & 0x07;
        if id_type != 0x01 {
            return Err(CommonError::InvalidImsiBcd {
                reason: format!("expected Mobile Identity type 1 (IMSI), got {id_type}"),
            });
        }
        let is_odd = (bytes[0] & 0x08) != 0;
        let first_digit = (bytes[0] >> 4) & 0x0F;
        if first_digit > 9 {
            return Err(CommonError::InvalidImsiBcd {
                reason: format!("first IMSI digit nibble {first_digit:#x} out of range 0..=9"),
            });
        }

        let mut s = String::with_capacity(Self::MAX_LEN);
        s.push((b'0' + first_digit) as char);

        let tail = &bytes[1..];
        for (i, &octet) in tail.iter().enumerate() {
            let low = octet & 0x0F;
            let high = (octet >> 4) & 0x0F;
            if low > 9 {
                return Err(CommonError::InvalidImsiBcd {
                    reason: format!("octet {} low nibble {low:#x} out of range 0..=9", i + 1),
                });
            }
            s.push((b'0' + low) as char);

            let is_last = i + 1 == tail.len();
            if is_last && !is_odd {
                if high != 0x0F {
                    return Err(CommonError::InvalidImsiBcd {
                        reason: format!(
                            "even-length IMSI must terminate with 0xF filler, got {high:#x}"
                        ),
                    });
                }
            } else if high <= 9 {
                s.push((b'0' + high) as char);
            } else {
                return Err(CommonError::InvalidImsiBcd {
                    reason: format!("octet {} high nibble {high:#x} out of range 0..=9", i + 1),
                });
            }
        }

        if (s.len() % 2 == 1) != is_odd {
            return Err(CommonError::InvalidImsiBcd {
                reason: "odd/even indicator does not match decoded digit count".to_string(),
            });
        }

        Self::new(s)
    }

    /// Encodes this IMSI as pure TBCD (pairs of digits with `0xF` filler if odd length),
    /// as used on interfaces such as GTPv2-C / S6a.
    pub fn to_tbcd_bytes(&self) -> Vec<u8> {
        let digits = self.digits();
        let mut out = Vec::with_capacity(digits.len().div_ceil(2));
        let mut idx = 0;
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
        out
    }

    /// Decodes pure TBCD IMSI bytes (pairs of digits with optional trailing `0xF` filler).
    pub fn from_tbcd_bytes(bytes: &[u8]) -> Result<Self, CommonError> {
        if bytes.is_empty() {
            return Err(CommonError::InvalidImsiBcd {
                reason: "empty TBCD buffer".to_string(),
            });
        }
        // A 15-digit IMSI occupies at most ceil(15/2) = 8 octets in TBCD.
        if bytes.len() > 8 {
            return Err(CommonError::InvalidImsiBcd {
                reason: format!(
                    "TBCD buffer length {} exceeds maximum 8 octets for 15-digit IMSI",
                    bytes.len()
                ),
            });
        }
        let mut s = String::with_capacity(bytes.len() * 2);
        for (i, &octet) in bytes.iter().enumerate() {
            let low = octet & 0x0F;
            let high = (octet >> 4) & 0x0F;
            if low > 9 {
                return Err(CommonError::InvalidImsiBcd {
                    reason: format!("TBCD octet {i} low nibble {low:#x} out of range 0..=9"),
                });
            }
            s.push((b'0' + low) as char);

            let is_last = i + 1 == bytes.len();
            if high == 0x0F && is_last {
                break;
            } else if high <= 9 {
                s.push((b'0' + high) as char);
            } else {
                return Err(CommonError::InvalidImsiBcd {
                    reason: format!("TBCD octet {i} high nibble {high:#x} invalid"),
                });
            }
        }
        Self::new(s)
    }
}

impl AsRef<str> for Imsi {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Imsi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Imsi {
    type Err = CommonError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl<'de> Deserialize<'de> for Imsi {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::new(s).map_err(de::Error::custom)
    }
}

/// Tracking Area Identity (`PLMN + 16-bit TAC`), per 3GPP TS 24.301 §9.9.3.32.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Tai {
    pub plmn: PlmnId,
    pub tac: u16,
}

impl Tai {
    /// Creates a new `Tai`.
    pub fn new(plmn: PlmnId, tac: u16) -> Self {
        Self { plmn, tac }
    }

    /// Encodes TAI into 5 bytes: 3-byte PLMN TBCD followed by 2-byte big-endian TAC.
    pub fn to_bytes(&self) -> [u8; 5] {
        let plmn = self.plmn.to_tbcd_bytes();
        let tac = self.tac.to_be_bytes();
        [plmn[0], plmn[1], plmn[2], tac[0], tac[1]]
    }

    /// Decodes a 5-byte TAI per TS 24.301 §9.9.3.32.
    pub fn from_bytes(bytes: [u8; 5]) -> Result<Self, CommonError> {
        let plmn = PlmnId::from_tbcd_bytes([bytes[0], bytes[1], bytes[2]])?;
        let tac = u16::from_be_bytes([bytes[3], bytes[4]]);
        Ok(Self { plmn, tac })
    }
}

impl fmt::Display for Tai {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:tac={}", self.plmn, self.tac)
    }
}

/// E-UTRAN Cell Global Identifier (`PLMN + 28-bit Cell Identity`), per 3GPP TS 36.413 §9.2.1.38.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct Ecgi {
    plmn: PlmnId,
    cell_id: u32,
}

impl Ecgi {
    /// Maximum 28-bit E-UTRAN Cell Identity (`0x0FFF_FFFF`).
    pub const MAX_CELL_ID: u32 = 0x0FFF_FFFF;

    /// Creates a validated `Ecgi`, enforcing the 28-bit cell identity bound.
    pub fn new(plmn: PlmnId, cell_id: u32) -> Result<Self, CommonError> {
        if cell_id > Self::MAX_CELL_ID {
            return Err(CommonError::InvalidCellId { cell_id });
        }
        Ok(Self { plmn, cell_id })
    }

    /// Returns the serving PLMN.
    pub fn plmn(&self) -> PlmnId {
        self.plmn
    }

    /// Returns the 28-bit E-UTRAN Cell Identity.
    pub fn cell_id(&self) -> u32 {
        self.cell_id
    }

    /// Returns the upper 20-bit Macro eNB ID portion of the 28-bit cell identity.
    pub fn macro_enb_id(&self) -> u32 {
        self.cell_id >> 8
    }

    /// Returns the lower 8-bit local cell index for a Macro eNB.
    pub fn cell_index(&self) -> u8 {
        (self.cell_id & 0xFF) as u8
    }
}

impl fmt::Display for Ecgi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:eci={:#09x}", self.plmn, self.cell_id)
    }
}

impl<'de> Deserialize<'de> for Ecgi {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawEcgi {
            plmn: PlmnId,
            cell_id: u32,
        }
        let raw = RawEcgi::deserialize(deserializer)?;
        Self::new(raw.plmn, raw.cell_id).map_err(de::Error::custom)
    }
}

/// Globally Unique Temporary Identifier (`PLMN + MMEGI + MMEC + M-TMSI`),
/// per 3GPP TS 23.003 §2.8 and TS 24.301 §9.9.3.12.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Guti {
    pub plmn: PlmnId,
    pub mmegi: u16,
    pub mmec: u8,
    pub m_tmsi: u32,
}

impl Guti {
    /// Extracts the S-TMSI (`MMEC + M-TMSI`) from this GUTI.
    pub fn s_tmsi(&self) -> STmsi {
        STmsi {
            mmec: self.mmec,
            m_tmsi: self.m_tmsi,
        }
    }

    /// Encodes GUTI into 11-byte EPS Mobile Identity value (TS 24.301 §9.9.3.12):
    /// `[0xF6, PLMN(3), MMEGI(2), MMEC(1), M-TMSI(4)]`.
    pub fn to_eps_mobile_identity_bytes(&self) -> [u8; 11] {
        let plmn = self.plmn.to_tbcd_bytes();
        let mmegi = self.mmegi.to_be_bytes();
        let mtmsi = self.m_tmsi.to_be_bytes();
        [
            0xF6, plmn[0], plmn[1], plmn[2], mmegi[0], mmegi[1], self.mmec, mtmsi[0], mtmsi[1],
            mtmsi[2], mtmsi[3],
        ]
    }

    /// Decodes an 11-byte EPS Mobile Identity GUTI value per TS 24.301 §9.9.3.12.
    pub fn from_eps_mobile_identity_bytes(bytes: &[u8]) -> Result<Self, CommonError> {
        if bytes.len() != 11 {
            return Err(CommonError::InvalidGutiBytes {
                reason: format!("expected 11 bytes, got {}", bytes.len()),
            });
        }
        let id_type = bytes[0] & 0x07;
        if id_type != 0x06 {
            return Err(CommonError::InvalidGutiBytes {
                reason: format!("expected EPS Mobile Identity type 6 (GUTI), got {id_type}"),
            });
        }
        let plmn = PlmnId::from_tbcd_bytes([bytes[1], bytes[2], bytes[3]])?;
        let mmegi = u16::from_be_bytes([bytes[4], bytes[5]]);
        let mmec = bytes[6];
        let m_tmsi = u32::from_be_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]);
        Ok(Self {
            plmn,
            mmegi,
            mmec,
            m_tmsi,
        })
    }
}

impl fmt::Display for Guti {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:mmegi={:#06x}:mmec={:#04x}:mtmsi={:#010x}",
            self.plmn, self.mmegi, self.mmec, self.m_tmsi
        )
    }
}

/// SAE Temporary Mobile Subscriber Identity (`MMEC + M-TMSI`), per 3GPP TS 23.003 §2.8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct STmsi {
    pub mmec: u8,
    pub m_tmsi: u32,
}

impl fmt::Display for STmsi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mmec={:#04x}:mtmsi={:#010x}", self.mmec, self.m_tmsi)
    }
}

/// MME-UE-S1AP-ID (`INTEGER (0..4294967295)` per TS 36.413 §9.2.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MmeUeS1apId(pub u32);

impl MmeUeS1apId {
    /// Returns the underlying `u32` value.
    pub const fn value(self) -> u32 {
        self.0
    }
}

impl fmt::Display for MmeUeS1apId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// eNB-UE-S1AP-ID (`INTEGER (0..16777215)`, 24-bit max per TS 36.413 §9.2.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct EnbUeS1apId(u32);

impl EnbUeS1apId {
    /// Maximum 24-bit value allowed by TS 36.413 (`16_777_215` / `0x00FF_FFFF`).
    pub const MAX: u32 = 0x00FF_FFFF;

    /// Constructs a validated 24-bit `EnbUeS1apId`.
    pub fn new(value: u32) -> Result<Self, CommonError> {
        if value > Self::MAX {
            return Err(CommonError::InvalidEnbUeS1apId { value });
        }
        Ok(Self(value))
    }

    /// Returns `true` if the inner value fits in 24 bits.
    pub const fn is_valid(self) -> bool {
        self.0 <= Self::MAX
    }

    /// Returns the underlying `u32` value.
    pub const fn value(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for EnbUeS1apId {
    type Error = CommonError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl fmt::Display for EnbUeS1apId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl<'de> Deserialize<'de> for EnbUeS1apId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u32::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// GTPv1-U 32-bit Tunnel Endpoint Identifier (TS 29.281).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Teid(pub u32);

impl Teid {
    /// Zero TEID (used by GTP-U Echo Request/Response and signaling messages).
    pub const ZERO: Self = Self(0);

    /// Returns the underlying 32-bit TEID.
    pub const fn value(self) -> u32 {
        self.0
    }
}

impl fmt::Display for Teid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#010x}", self.0)
    }
}

/// EPS Bearer Identity (`5..=15` per 3GPP TS 24.007 §11.2.3.1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Ebi(u8);

impl Ebi {
    /// Minimum valid EPS Bearer Identity (`5`).
    pub const MIN: u8 = 5;
    /// Maximum valid EPS Bearer Identity (`15`).
    pub const MAX: u8 = 15;
    /// Default first EPS Bearer Identity (`5`).
    pub const DEFAULT: Self = Self(5);

    /// Creates a validated `Ebi` in range `5..=15`.
    pub fn new(value: u8) -> Result<Self, CommonError> {
        if !(Self::MIN..=Self::MAX).contains(&value) {
            return Err(CommonError::InvalidEbi { value });
        }
        Ok(Self(value))
    }

    /// Returns the underlying EBI value (`5..=15`).
    pub const fn value(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for Ebi {
    type Error = CommonError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl fmt::Display for Ebi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl<'de> Deserialize<'de> for Ebi {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u8::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// QoS Class Identifier (`1..=255` per 3GPP TS 23.203 / TS 36.413; `0` is reserved).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Qci(u8);

impl Qci {
    /// Minimum valid QCI (`1`).
    pub const MIN: u8 = 1;
    /// Maximum valid QCI (`255`).
    pub const MAX: u8 = 255;
    /// QCI 1: Conversational Voice (GBR).
    pub const CONVERSATIONAL_VOICE: Self = Self(1);
    /// QCI 5: IMS Signaling (Non-GBR).
    pub const IMS_SIGNALING: Self = Self(5);
    /// QCI 9: Default Internet / Best-Effort Bearer (Non-GBR).
    pub const DEFAULT_INTERNET: Self = Self(9);

    /// Creates a validated `Qci` (`1..=255`).
    pub fn new(value: u8) -> Result<Self, CommonError> {
        if value == 0 {
            return Err(CommonError::InvalidQci { value });
        }
        Ok(Self(value))
    }

    /// Returns the underlying QCI value.
    pub const fn value(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for Qci {
    type Error = CommonError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl fmt::Display for Qci {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl<'de> Deserialize<'de> for Qci {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u8::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// EPS Encryption Algorithm (3GPP TS 33.401 / TS 24.301 §9.9.3.23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CipheringAlgorithm {
    /// Null ciphering algorithm (`000`).
    #[serde(rename = "EEA0", alias = "eea0", alias = "Eea0")]
    Eea0 = 0,
    /// 128-EEA1 based on SNOW 3G (`001`).
    #[serde(rename = "EEA1", alias = "eea1", alias = "Eea1")]
    Eea1 = 1,
    /// 128-EEA2 based on AES-128-CTR (`010`).
    #[serde(rename = "EEA2", alias = "eea2", alias = "Eea2")]
    Eea2 = 2,
    /// 128-EEA3 based on ZUC-128 (`011`).
    #[serde(rename = "EEA3", alias = "eea3", alias = "Eea3")]
    Eea3 = 3,
}

impl CipheringAlgorithm {
    /// Returns the 3-bit 3GPP algorithm identifier (`0..=3`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes from a 3-bit 3GPP algorithm identifier (`0..=3`).
    pub fn from_u8(code: u8) -> Result<Self, CommonError> {
        match code {
            0 => Ok(Self::Eea0),
            1 => Ok(Self::Eea1),
            2 => Ok(Self::Eea2),
            3 => Ok(Self::Eea3),
            _ => Err(CommonError::InvalidAlgorithm {
                kind: "ciphering",
                value: code.to_string(),
            }),
        }
    }
}

impl fmt::Display for CipheringAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eea0 => f.write_str("EEA0"),
            Self::Eea1 => f.write_str("EEA1"),
            Self::Eea2 => f.write_str("EEA2"),
            Self::Eea3 => f.write_str("EEA3"),
        }
    }
}

impl FromStr for CipheringAlgorithm {
    type Err = CommonError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "EEA0" | "0" => Ok(Self::Eea0),
            "EEA1" | "1" => Ok(Self::Eea1),
            "EEA2" | "2" => Ok(Self::Eea2),
            "EEA3" | "3" => Ok(Self::Eea3),
            other => Err(CommonError::InvalidAlgorithm {
                kind: "ciphering",
                value: other.to_string(),
            }),
        }
    }
}

/// EPS Integrity Algorithm (3GPP TS 33.401 / TS 24.301 §9.9.3.23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IntegrityAlgorithm {
    /// Null integrity protection algorithm (`000`, emergency calls / test mode).
    #[serde(rename = "EIA0", alias = "eia0", alias = "Eia0")]
    Eia0 = 0,
    /// 128-EIA1 based on SNOW 3G (`001`).
    #[serde(rename = "EIA1", alias = "eia1", alias = "Eia1")]
    Eia1 = 1,
    /// 128-EIA2 based on AES-128-CMAC (`010`).
    #[serde(rename = "EIA2", alias = "eia2", alias = "Eia2")]
    Eia2 = 2,
    /// 128-EIA3 based on ZUC-128 (`011`).
    #[serde(rename = "EIA3", alias = "eia3", alias = "Eia3")]
    Eia3 = 3,
}

impl IntegrityAlgorithm {
    /// Returns the 3-bit 3GPP algorithm identifier (`0..=3`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes from a 3-bit 3GPP algorithm identifier (`0..=3`).
    pub fn from_u8(code: u8) -> Result<Self, CommonError> {
        match code {
            0 => Ok(Self::Eia0),
            1 => Ok(Self::Eia1),
            2 => Ok(Self::Eia2),
            3 => Ok(Self::Eia3),
            _ => Err(CommonError::InvalidAlgorithm {
                kind: "integrity",
                value: code.to_string(),
            }),
        }
    }
}

impl fmt::Display for IntegrityAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eia0 => f.write_str("EIA0"),
            Self::Eia1 => f.write_str("EIA1"),
            Self::Eia2 => f.write_str("EIA2"),
            Self::Eia3 => f.write_str("EIA3"),
        }
    }
}

impl FromStr for IntegrityAlgorithm {
    type Err = CommonError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "EIA0" | "0" => Ok(Self::Eia0),
            "EIA1" | "1" => Ok(Self::Eia1),
            "EIA2" | "2" => Ok(Self::Eia2),
            "EIA3" | "3" => Ok(Self::Eia3),
            other => Err(CommonError::InvalidAlgorithm {
                kind: "integrity",
                value: other.to_string(),
            }),
        }
    }
}

/// USIM Authentication and Key Agreement (AKA) algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthAlgorithm {
    /// 3GPP Milenage (TS 35.205~208, AES-128 based).
    #[serde(rename = "milenage", alias = "MILENAGE", alias = "Milenage")]
    Milenage,
    /// 3GPP Test USIM XOR algorithm (TS 34.108 §8.1.2).
    #[serde(rename = "xor", alias = "XOR", alias = "Xor")]
    Xor,
}

impl fmt::Display for AuthAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Milenage => f.write_str("milenage"),
            Self::Xor => f.write_str("xor"),
        }
    }
}

impl FromStr for AuthAlgorithm {
    type Err = CommonError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "milenage" => Ok(Self::Milenage),
            "xor" => Ok(Self::Xor),
            other => Err(CommonError::InvalidAlgorithm {
                kind: "authentication",
                value: other.to_string(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plmn_tbcd_2digit_mnc_roundtrip() {
        let plmn = PlmnId::parse("001", "01").expect("valid 001-01");
        assert_eq!(plmn.to_tbcd_bytes(), [0x00, 0xF1, 0x10]);
        assert_eq!(PlmnId::from_tbcd_bytes([0x00, 0xF1, 0x10]).unwrap(), plmn);
        assert_eq!(plmn.to_string(), "001-01");

        let cmcc = PlmnId::parse("460", "00").expect("valid 460-00");
        assert_eq!(cmcc.to_tbcd_bytes(), [0x64, 0xF0, 0x00]);
        assert_eq!(PlmnId::from_tbcd_bytes([0x64, 0xF0, 0x00]).unwrap(), cmcc);
    }

    #[test]
    fn plmn_tbcd_3digit_mnc_roundtrip() {
        let att = PlmnId::parse("310", "410").expect("valid 310-410");
        assert_eq!(att.to_tbcd_bytes(), [0x13, 0x00, 0x14]);
        assert_eq!(att.mnc_len(), 3);
        assert_eq!(PlmnId::from_tbcd_bytes([0x13, 0x00, 0x14]).unwrap(), att);
        assert_eq!(att.to_string(), "310-410");

        let test_3 = PlmnId::parse("001", "001").expect("valid 001-001");
        assert_eq!(test_3.to_tbcd_bytes(), [0x00, 0x11, 0x00]);
        assert_eq!(PlmnId::from_tbcd_bytes([0x00, 0x11, 0x00]).unwrap(), test_3);
    }

    #[test]
    fn plmn_rejects_invalid_inputs() {
        assert!(PlmnId::parse("01", "01").is_err());
        assert!(PlmnId::parse("001", "1").is_err());
        assert!(PlmnId::parse("001", "1234").is_err());
        assert!(PlmnId::parse("00a", "01").is_err());
        // Invalid MNC3 nibble 0xA
        assert!(PlmnId::from_tbcd_bytes([0x00, 0xA1, 0x10]).is_err());
        // Invalid MCC nibble 0xF
        assert!(PlmnId::from_tbcd_bytes([0x0F, 0xF1, 0x10]).is_err());
    }

    #[test]
    fn imsi_bcd_odd_and_even_roundtrip() {
        let odd = Imsi::new("001010000000001").expect("valid 15-digit IMSI");
        let bcd_odd = odd.to_bcd_bytes();
        assert_eq!(
            bcd_odd,
            vec![0x09, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x10]
        );
        assert_eq!(Imsi::from_bcd_bytes(&bcd_odd).unwrap(), odd);

        let even = Imsi::new("00101000000001").expect("valid 14-digit IMSI");
        let bcd_even = even.to_bcd_bytes();
        assert_eq!(
            bcd_even,
            vec![0x01, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0xF1]
        );
        assert_eq!(Imsi::from_bcd_bytes(&bcd_even).unwrap(), even);

        // Pure TBCD round-trip
        let tbcd = odd.to_tbcd_bytes();
        assert_eq!(Imsi::from_tbcd_bytes(&tbcd).unwrap(), odd);
        assert_eq!(Imsi::from_tbcd_bytes(&even.to_tbcd_bytes()).unwrap(), even);
    }

    #[test]
    fn imsi_validation_and_increment() {
        assert!(Imsi::new("12345").is_err());
        assert!(Imsi::new("1234567890123456").is_err());
        assert!(Imsi::new("00101000000000a").is_err());

        let base = Imsi::new("001010000000001").unwrap();
        let next = base.increment(9).unwrap();
        assert_eq!(next.as_str(), "001010000000010");
    }

    #[test]
    fn tai_ecgi_guti_and_newtypes() {
        let plmn = PlmnId::parse("001", "01").unwrap();
        let tai = Tai::new(plmn, 0x0007);
        assert_eq!(tai.to_bytes(), [0x00, 0xF1, 0x10, 0x00, 0x07]);
        assert_eq!(Tai::from_bytes(tai.to_bytes()).unwrap(), tai);

        let ecgi = Ecgi::new(plmn, 0x0123_4567).unwrap();
        assert_eq!(ecgi.macro_enb_id(), 0x012345);
        assert_eq!(ecgi.cell_index(), 0x67);
        assert!(Ecgi::new(plmn, 0x1000_0000).is_err());

        let guti = Guti {
            plmn,
            mmegi: 0x8000,
            mmec: 0x01,
            m_tmsi: 0xC000_0001,
        };
        let encoded = guti.to_eps_mobile_identity_bytes();
        assert_eq!(
            Guti::from_eps_mobile_identity_bytes(&encoded).unwrap(),
            guti
        );
        assert_eq!(
            guti.s_tmsi(),
            STmsi {
                mmec: 0x01,
                m_tmsi: 0xC000_0001
            }
        );

        assert!(EnbUeS1apId::new(EnbUeS1apId::MAX).is_ok());
        assert!(EnbUeS1apId::new(EnbUeS1apId::MAX + 1).is_err());
        let valid_enb_id: EnbUeS1apId = serde_json::from_str("16777215").unwrap();
        assert_eq!(valid_enb_id.value(), EnbUeS1apId::MAX);
        assert!(serde_json::from_str::<EnbUeS1apId>("16777216").is_err());
        assert!(Ebi::new(4).is_err());
        assert!(Ebi::new(5).is_ok());
        assert!(Ebi::new(15).is_ok());
        assert!(Ebi::new(16).is_err());
        assert!(Qci::new(0).is_err());
        assert!(Qci::new(9).is_ok());
    }

    #[test]
    fn imsi_bcd_rejects_oversized_wire_slices() {
        let nine_bytes = [0x09, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00];
        assert!(matches!(
            Imsi::from_bcd_bytes(&nine_bytes),
            Err(CommonError::InvalidImsiBcd { .. })
        ));
        let huge = vec![0x09u8; 4096];
        assert!(matches!(
            Imsi::from_bcd_bytes(&huge),
            Err(CommonError::InvalidImsiBcd { .. })
        ));
        assert!(matches!(
            Imsi::from_tbcd_bytes(&nine_bytes),
            Err(CommonError::InvalidImsiBcd { .. })
        ));
    }

    #[test]
    fn security_algorithms_roundtrip() {
        for code in 0..=3 {
            let eea = CipheringAlgorithm::from_u8(code).unwrap();
            assert_eq!(eea.as_u8(), code);
            assert_eq!(CipheringAlgorithm::from_str(&eea.to_string()).unwrap(), eea);

            let eia = IntegrityAlgorithm::from_u8(code).unwrap();
            assert_eq!(eia.as_u8(), code);
            assert_eq!(IntegrityAlgorithm::from_str(&eia.to_string()).unwrap(), eia);
        }
        assert!(CipheringAlgorithm::from_u8(4).is_err());
        assert!(IntegrityAlgorithm::from_u8(4).is_err());
        assert_eq!(AuthAlgorithm::from_str("MILENAGE").unwrap(), AuthAlgorithm::Milenage);
        assert_eq!(AuthAlgorithm::from_str("xor").unwrap(), AuthAlgorithm::Xor);
    }
}
