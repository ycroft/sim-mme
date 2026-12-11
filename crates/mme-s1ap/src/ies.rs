//! Strongly-typed 3GPP TS 36.413 (Rel-15/16) S1AP Information Elements and `ProtocolIeField`.
//!
//! Each `ProtocolIeField` carries an [`IeValue`] which is either [`IeValue::Typed(S1apIe)`]
//! or [`IeValue::Raw(Bytes)`], enabling both forward-compatible unknown IE tolerance and
//! surgical `mme-fault` IE tampering/injection.

use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::Bytes;
pub use mme_common::{PlmnId, STmsi, Tai};
use serde::{Deserialize, Serialize};

use crate::aper::{AperReader, AperWriter};
use crate::constants::{Criticality, ProtocolIeId};
use crate::error::S1apError;

/// Serde adapter for `bytes::Bytes` without requiring the optional `bytes/serde` crate feature.
mod bytes_serde {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Bytes, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Bytes, D::Error> {
        let vec = Vec::<u8>::deserialize(deserializer)?;
        Ok(Bytes::from(vec))
    }
}

/// Serde adapter for `Option<Bytes>`.
mod opt_bytes_serde {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        opt: &Option<Bytes>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match opt {
            Some(b) => serializer.serialize_some(b.as_ref()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Bytes>, D::Error> {
        let opt = Option::<Vec<u8>>::deserialize(deserializer)?;
        Ok(opt.map(Bytes::from))
    }
}

// ============================================================================
// Helper APER primitives for common TS 36.413 building blocks
// ============================================================================

/// Maximum BitRate value (`10_000_000_000` bps) per TS 36.413 §9.2.1.19.
pub const MAX_BIT_RATE: u64 = 10_000_000_000;

/// Minimum `ExtendedBitRate` value (`10_000_000_001` bps) per TS 36.413 §9.2.1.19.
pub const MIN_EXTENDED_BIT_RATE: u64 = 10_000_000_001;

/// Maximum root `ExtendedBitRate` value (`4_000_000_000_000` bps) per TS 36.413 §9.2.1.19.
pub const MAX_EXTENDED_BIT_RATE: u64 = 4_000_000_000_000;

/// Maximum 24-bit `ENB-UE-S1AP-ID` value (`16_777_215`).
pub const MAX_ENB_UE_S1AP_ID: u64 = 16_777_215;

fn write_plmn(w: &mut AperWriter, plmn: PlmnId) -> Result<(), S1apError> {
    let tbcd = plmn.to_tbcd_bytes();
    w.write_octet_string(&tbcd, Some(3), Some(3), false)
}

fn read_plmn(r: &mut AperReader<'_>) -> Result<PlmnId, S1apError> {
    let raw = r.read_octet_string(Some(3), Some(3), false)?;
    PlmnId::from_tbcd_bytes([raw[0], raw[1], raw[2]]).map_err(|e| S1apError::InvalidPlmn {
        reason: e.to_string(),
    })
}

fn write_tac(w: &mut AperWriter, tac: u16) -> Result<(), S1apError> {
    w.write_octet_string(&tac.to_be_bytes(), Some(2), Some(2), false)
}

fn read_tac(r: &mut AperReader<'_>) -> Result<u16, S1apError> {
    let raw = r.read_octet_string(Some(2), Some(2), false)?;
    Ok(u16::from_be_bytes([raw[0], raw[1]]))
}

fn write_mme_ue_s1ap_id(w: &mut AperWriter, id: u32) -> Result<(), S1apError> {
    w.write_constrained_int(u64::from(id), 0, u64::from(u32::MAX))
}

fn read_mme_ue_s1ap_id(r: &mut AperReader<'_>) -> Result<u32, S1apError> {
    Ok(r.read_constrained_int(0, u64::from(u32::MAX))? as u32)
}

fn write_enb_ue_s1ap_id(w: &mut AperWriter, id: u32) -> Result<(), S1apError> {
    w.write_constrained_int(u64::from(id), 0, MAX_ENB_UE_S1AP_ID)
}

fn read_enb_ue_s1ap_id(r: &mut AperReader<'_>) -> Result<u32, S1apError> {
    Ok(r.read_constrained_int(0, MAX_ENB_UE_S1AP_ID)? as u32)
}

fn write_e_rab_id(w: &mut AperWriter, id: u8) -> Result<(), S1apError> {
    w.write_extensible_constrained_int(u64::from(id), 0, 15)
}

fn read_e_rab_id(r: &mut AperReader<'_>) -> Result<u8, S1apError> {
    let v = r.read_extensible_constrained_int(0, 15)?;
    u8::try_from(v).map_err(|_| S1apError::ValueOutOfRange {
        context: "E-RAB-ID",
        value: v,
        min: 0,
        max: 255,
    })
}

fn write_bit_rate(w: &mut AperWriter, br: u64) -> Result<(), S1apError> {
    w.write_constrained_int(br, 0, MAX_BIT_RATE)
}

fn read_bit_rate(r: &mut AperReader<'_>) -> Result<u64, S1apError> {
    r.read_constrained_int(0, MAX_BIT_RATE)
}

fn write_extended_bit_rate(w: &mut AperWriter, br: u64) -> Result<(), S1apError> {
    w.write_extensible_constrained_int(br, MIN_EXTENDED_BIT_RATE, MAX_EXTENDED_BIT_RATE)
}

fn read_extended_bit_rate(r: &mut AperReader<'_>) -> Result<u64, S1apError> {
    r.read_extensible_constrained_int(MIN_EXTENDED_BIT_RATE, MAX_EXTENDED_BIT_RATE)
}

fn write_criticality(w: &mut AperWriter, crit: Criticality) -> Result<(), S1apError> {
    w.write_enumerated(u32::from(crit.as_u8()), Criticality::COUNT, false)
}

fn read_criticality(r: &mut AperReader<'_>) -> Result<Criticality, S1apError> {
    let v = r.read_enumerated(Criticality::COUNT, false)? as u8;
    Criticality::from_u8(v)
}

/// Skips an opaque `ProtocolExtensionContainer` (`SEQUENCE (SIZE(1..65535)) OF ProtocolExtensionField`).
fn skip_protocol_extension_container(r: &mut AperReader<'_>) -> Result<(), S1apError> {
    let count = r.read_constrained_int(1, 65_535)? as usize;
    for _ in 0..count {
        let _id = r.read_constrained_int(0, 65_535)?;
        let _crit = read_criticality(r)?;
        let _val = r.read_open_type()?;
    }
    Ok(())
}

/// Reads all `(id, criticality, raw_value)` entries from a `ProtocolExtensionContainer`.
fn read_protocol_extension_container(
    r: &mut AperReader<'_>,
) -> Result<Vec<(u16, Criticality, Bytes)>, S1apError> {
    let count = r.read_constrained_int(1, 65_535)? as usize;
    let mut out = Vec::with_capacity(count.min(16));
    for _ in 0..count {
        let id = r.read_constrained_int(0, 65_535)? as u16;
        let crit = read_criticality(r)?;
        let val = r.read_open_type()?;
        out.push((id, crit, val));
    }
    Ok(out)
}

/// Writes a `ProtocolExtensionContainer` (`SEQUENCE (SIZE(1..65535)) OF ProtocolExtensionField`).
fn write_protocol_extension_container(
    w: &mut AperWriter,
    entries: &[(u16, Criticality, Bytes)],
) -> Result<(), S1apError> {
    w.write_constrained_int(entries.len() as u64, 1, 65_535)?;
    for (id, crit, val) in entries {
        w.write_constrained_int(u64::from(*id), 0, 65_535)?;
        write_criticality(w, *crit)?;
        w.write_open_type(val)?;
    }
    Ok(())
}

/// Writes a `ProtocolIE-SingleContainer` element inside an S1AP list IE.
fn write_single_container<F>(
    w: &mut AperWriter,
    item_id: u16,
    criticality: Criticality,
    encode_item: F,
) -> Result<(), S1apError>
where
    F: FnOnce(&mut AperWriter) -> Result<(), S1apError>,
{
    w.write_constrained_int(u64::from(item_id), 0, 65_535)?;
    write_criticality(w, criticality)?;
    w.write_open_type_with(encode_item)
}

/// Reads a `ProtocolIE-SingleContainer` element and validates `expected_item_id`.
fn read_single_container<T, F>(
    r: &mut AperReader<'_>,
    expected_item_id: u16,
    decode_item: F,
) -> Result<T, S1apError>
where
    F: FnOnce(&mut AperReader<'_>) -> Result<T, S1apError>,
{
    let id = r.read_constrained_int(0, 65_535)? as u16;
    if id != expected_item_id {
        return Err(S1apError::UnexpectedContainerItemId {
            expected: expected_item_id,
            actual: id,
        });
    }
    let _crit = read_criticality(r)?;
    let body = r.read_open_type()?;
    let mut inner = AperReader::new(&body);
    decode_item(&mut inner)
}

fn encode_tai(w: &mut AperWriter, tai: &Tai) -> Result<(), S1apError> {
    w.write_bit(false); // ext
    w.write_bit(false); // opt iE-Extensions
    write_plmn(w, tai.plmn)?;
    write_tac(w, tai.tac)
}

fn decode_tai(r: &mut AperReader<'_>) -> Result<Tai, S1apError> {
    let ext = r.read_bit()?;
    let has_ie_ext = r.read_bit()?;
    let plmn = read_plmn(r)?;
    let tac = read_tac(r)?;
    if has_ie_ext {
        skip_protocol_extension_container(r)?;
    }
    if ext {
        r.skip_extension_additions()?;
    }
    Ok(Tai { plmn, tac })
}

fn encode_s_tmsi(w: &mut AperWriter, stmsi: &STmsi) -> Result<(), S1apError> {
    w.write_bit(false); // ext
    w.write_bit(false); // opt iE-Extensions
    w.write_octet_string(&[stmsi.mmec], Some(1), Some(1), false)?;
    w.write_octet_string(&stmsi.m_tmsi.to_be_bytes(), Some(4), Some(4), false)
}

fn decode_s_tmsi(r: &mut AperReader<'_>) -> Result<STmsi, S1apError> {
    let ext = r.read_bit()?;
    let has_ie_ext = r.read_bit()?;
    let mmec = r.read_octet_string(Some(1), Some(1), false)?[0];
    let mtmsi_bytes = r.read_octet_string(Some(4), Some(4), false)?;
    let m_tmsi = u32::from_be_bytes([
        mtmsi_bytes[0],
        mtmsi_bytes[1],
        mtmsi_bytes[2],
        mtmsi_bytes[3],
    ]);
    if has_ie_ext {
        skip_protocol_extension_container(r)?;
    }
    if ext {
        r.skip_extension_additions()?;
    }
    Ok(STmsi { mmec, m_tmsi })
}

// ============================================================================
// Strongly-Typed S1AP IE Structs & Enums
// ============================================================================

/// Wrapper for `NAS-PDU ::= OCTET STRING` (TS 36.413 §9.2.3.5).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NasPdu(#[serde(with = "bytes_serde")] pub Bytes);

impl NasPdu {
    pub fn new(data: impl Into<Bytes>) -> Self {
        Self(data.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Wrapper for `TransportLayerAddress ::= BIT STRING (SIZE(1..160, ...))` (TS 36.413 §9.2.2.1).
///
/// Stores the IPv4 (4 bytes / 32 bits), IPv6 (16 bytes / 128 bits), or IPv4+IPv6 (20 bytes / 160 bits)
/// transport address octets.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TransportLayerAddress(#[serde(with = "bytes_serde")] pub Bytes);

impl TransportLayerAddress {
    /// Creates a 32-bit IPv4 `TransportLayerAddress`.
    pub fn from_ipv4(ip: Ipv4Addr) -> Self {
        Self(Bytes::copy_from_slice(&ip.octets()))
    }

    /// Creates a 128-bit IPv6 `TransportLayerAddress`.
    pub fn from_ipv6(ip: Ipv6Addr) -> Self {
        Self(Bytes::copy_from_slice(&ip.octets()))
    }

    /// Extracts an `Ipv4Addr` if this address is 4 bytes long.
    pub fn as_ipv4(&self) -> Option<Ipv4Addr> {
        if self.0.len() == 4 {
            Some(Ipv4Addr::new(self.0[0], self.0[1], self.0[2], self.0[3]))
        } else {
            None
        }
    }

    /// Extracts an `Ipv6Addr` if this address is 16 bytes long.
    pub fn as_ipv6(&self) -> Option<Ipv6Addr> {
        if self.0.len() == 16 {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&self.0);
            Some(Ipv6Addr::from(arr))
        } else {
            None
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        let bit_len = self.0.len().saturating_mul(8);
        w.write_bit_string(&self.0, bit_len, Some(1), Some(160), true)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let (bytes, _bit_len) = r.read_bit_string(Some(1), Some(160), true)?;
        Ok(Self(Bytes::from(bytes)))
    }
}

/// Wrapper for `GTP-TEID ::= OCTET STRING (SIZE(4))` (TS 36.413 §9.2.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GtpTeid(pub u32);

impl GtpTeid {
    pub const fn value(self) -> u32 {
        self.0
    }

    pub(crate) fn encode(self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_octet_string(&self.0.to_be_bytes(), Some(4), Some(4), false)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let raw = r.read_octet_string(Some(4), Some(4), false)?;
        Ok(Self(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])))
    }
}

/// `ENB-ID` CHOICE (TS 36.413 §9.2.1.37).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EnbId {
    /// 20-bit Macro eNB ID (`0..=0xF_FFFF`).
    Macro(u32),
    /// 28-bit Home eNB ID (`0..=0x0FFF_FFFF`).
    Home(u32),
    /// 18-bit Short Macro eNB ID (`0..=0x3_FFFF`, extension index 0).
    ShortMacro(u32),
    /// 21-bit Long Macro eNB ID (`0..=0x1F_FFFF`, extension index 1).
    LongMacro(u32),
}

impl EnbId {
    fn encode_fixed_bits(
        w: &mut AperWriter,
        val: u32,
        bits: usize,
        ctx: &'static str,
    ) -> Result<(), S1apError> {
        let max = (1u64 << bits) - 1;
        if u64::from(val) > max {
            return Err(S1apError::ValueOutOfRange {
                context: ctx,
                value: u64::from(val),
                min: 0,
                max,
            });
        }
        let shifted = val << (32 - bits);
        let bytes = shifted.to_be_bytes();
        w.write_bit_string(&bytes, bits, Some(bits), Some(bits), false)
    }

    fn decode_fixed_bits(r: &mut AperReader<'_>, bits: usize) -> Result<u32, S1apError> {
        let (bytes, _) = r.read_bit_string(Some(bits), Some(bits), false)?;
        let mut padded = [0u8; 4];
        for (dst, &src) in padded.iter_mut().zip(bytes.iter()) {
            *dst = src;
        }
        Ok(u32::from_be_bytes(padded) >> (32 - bits))
    }

    pub(crate) fn encode(self, w: &mut AperWriter) -> Result<(), S1apError> {
        match self {
            Self::Macro(v) => {
                w.write_bit(false); // CHOICE ext=0
                w.write_constrained_int(0, 0, 1)?;
                Self::encode_fixed_bits(w, v, 20, "MacroENB-ID")
            }
            Self::Home(v) => {
                w.write_bit(false);
                w.write_constrained_int(1, 0, 1)?;
                Self::encode_fixed_bits(w, v, 28, "HomeENB-ID")
            }
            Self::ShortMacro(v) => {
                w.write_bit(true); // CHOICE ext=1
                w.write_normally_small_non_neg_int(0)?;
                w.write_open_type_with(|inner| {
                    Self::encode_fixed_bits(inner, v, 18, "ShortMacroENB-ID")
                })
            }
            Self::LongMacro(v) => {
                w.write_bit(true);
                w.write_normally_small_non_neg_int(1)?;
                w.write_open_type_with(|inner| {
                    Self::encode_fixed_bits(inner, v, 21, "LongMacroENB-ID")
                })
            }
        }
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let is_ext = r.read_bit()?;
        if !is_ext {
            match r.read_constrained_int(0, 1)? {
                0 => Ok(Self::Macro(Self::decode_fixed_bits(r, 20)?)),
                1 => Ok(Self::Home(Self::decode_fixed_bits(r, 28)?)),
                other => Err(S1apError::InvalidDiscriminant {
                    context: "ENB-ID CHOICE",
                    value: other,
                }),
            }
        } else {
            let ext_idx = r.read_normally_small_non_neg_int()?;
            let open = r.read_open_type()?;
            let mut inner = AperReader::new(&open);
            match ext_idx {
                0 => Ok(Self::ShortMacro(Self::decode_fixed_bits(&mut inner, 18)?)),
                1 => Ok(Self::LongMacro(Self::decode_fixed_bits(&mut inner, 21)?)),
                other => Err(S1apError::InvalidDiscriminant {
                    context: "ENB-ID CHOICE extension",
                    value: other,
                }),
            }
        }
    }
}

/// `Global-ENB-ID` IE (`id=59`, TS 36.413 §9.2.1.37).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GlobalEnbId {
    pub plmn: PlmnId,
    pub enb_id: EnbId,
}

impl GlobalEnbId {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(false); // opt iE-Extensions
        write_plmn(w, self.plmn)?;
        self.enb_id.encode(w)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let plmn = read_plmn(r)?;
        let enb_id = EnbId::decode(r)?;
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self { plmn, enb_id })
    }
}

/// `SupportedTAs-Item` inside `SupportedTAs` (`id=64`, TS 36.413 §9.1.8.4).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SupportedTaItem {
    pub tac: u16,
    pub broadcast_plmns: Vec<PlmnId>,
}

impl SupportedTaItem {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(false); // opt iE-Extensions
        write_tac(w, self.tac)?;
        w.write_constrained_int(self.broadcast_plmns.len() as u64, 1, 6)?;
        for &plmn in &self.broadcast_plmns {
            write_plmn(w, plmn)?;
        }
        Ok(())
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let tac = read_tac(r)?;
        let count = r.read_constrained_int(1, 6)? as usize;
        let mut broadcast_plmns = Vec::with_capacity(count);
        for _ in 0..count {
            broadcast_plmns.push(read_plmn(r)?);
        }
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            tac,
            broadcast_plmns,
        })
    }
}

/// `ServedGUMMEIsItem` inside `ServedGUMMEIs` (`id=105`, TS 36.413 §9.1.8.5).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServedGummeiItem {
    pub served_plmns: Vec<PlmnId>,
    pub served_group_ids: Vec<u16>,
    pub served_mmecs: Vec<u8>,
}

impl ServedGummeiItem {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(false); // opt iE-Extensions
        w.write_constrained_int(self.served_plmns.len() as u64, 1, 32)?;
        for &plmn in &self.served_plmns {
            write_plmn(w, plmn)?;
        }
        w.write_constrained_int(self.served_group_ids.len() as u64, 1, 65_535)?;
        for &gid in &self.served_group_ids {
            w.write_octet_string(&gid.to_be_bytes(), Some(2), Some(2), false)?;
        }
        w.write_constrained_int(self.served_mmecs.len() as u64, 1, 256)?;
        for &mmec in &self.served_mmecs {
            w.write_octet_string(&[mmec], Some(1), Some(1), false)?;
        }
        Ok(())
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;

        let plmn_cnt = r.read_constrained_int(1, 32)? as usize;
        let mut served_plmns = Vec::with_capacity(plmn_cnt);
        for _ in 0..plmn_cnt {
            served_plmns.push(read_plmn(r)?);
        }

        let grp_cnt = r.read_constrained_int(1, 65_535)? as usize;
        let mut served_group_ids = Vec::with_capacity(grp_cnt.min(64));
        for _ in 0..grp_cnt {
            let b = r.read_octet_string(Some(2), Some(2), false)?;
            served_group_ids.push(u16::from_be_bytes([b[0], b[1]]));
        }

        let mmec_cnt = r.read_constrained_int(1, 256)? as usize;
        let mut served_mmecs = Vec::with_capacity(mmec_cnt.min(64));
        for _ in 0..mmec_cnt {
            let b = r.read_octet_string(Some(1), Some(1), false)?;
            served_mmecs.push(b[0]);
        }

        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            served_plmns,
            served_group_ids,
            served_mmecs,
        })
    }
}

/// `GUMMEI` IE (`id=75`, TS 36.413 §9.2.3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Gummei {
    pub plmn: PlmnId,
    pub mme_group_id: u16,
    pub mme_code: u8,
}

impl Gummei {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false);
        w.write_bit(false);
        write_plmn(w, self.plmn)?;
        w.write_octet_string(&self.mme_group_id.to_be_bytes(), Some(2), Some(2), false)?;
        w.write_octet_string(&[self.mme_code], Some(1), Some(1), false)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let plmn = read_plmn(r)?;
        let g = r.read_octet_string(Some(2), Some(2), false)?;
        let c = r.read_octet_string(Some(1), Some(1), false)?;
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            plmn,
            mme_group_id: u16::from_be_bytes([g[0], g[1]]),
            mme_code: c[0],
        })
    }
}

/// `EUTRAN-CGI` IE (`id=100`, TS 36.413 §9.2.1.38).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EutranCgi {
    pub plmn: PlmnId,
    /// 28-bit E-UTRAN Cell Identity (`0..=0x0FFF_FFFF`).
    pub cell_id: u32,
}

impl From<mme_common::Ecgi> for EutranCgi {
    fn from(ecgi: mme_common::Ecgi) -> Self {
        Self {
            plmn: ecgi.plmn(),
            cell_id: ecgi.cell_id(),
        }
    }
}

impl TryFrom<EutranCgi> for mme_common::Ecgi {
    type Error = mme_common::CommonError;

    fn try_from(cgi: EutranCgi) -> Result<Self, Self::Error> {
        mme_common::Ecgi::new(cgi.plmn, cgi.cell_id)
    }
}

impl EutranCgi {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false);
        w.write_bit(false);
        write_plmn(w, self.plmn)?;
        EnbId::encode_fixed_bits(w, self.cell_id, 28, "CellIdentity")
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let plmn = read_plmn(r)?;
        let cell_id = EnbId::decode_fixed_bits(r, 28)?;
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self { plmn, cell_id })
    }
}

/// `CauseRadioNetwork` ENUMERATED (TS 36.413 §9.2.1.3, 36 roots + Rel-15/16 extensions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CauseRadioNetwork {
    Unspecified,
    Tx2RelocOverallExpiry,
    SuccessfulHandover,
    ReleaseDueToEutranGeneratedReason,
    HandoverCancelled,
    PartialHandover,
    HoFailureInTargetEpcEnbOrTargetSystem,
    HoTargetNotAllowed,
    TS1RelocOverallExpiry,
    TS1RelocPrepExpiry,
    CellNotAvailable,
    UnknownTargetId,
    NoRadioResourcesAvailableInTargetCell,
    UnknownMmeUeS1apId,
    UnknownEnbUeS1apId,
    UnknownPairUeS1apId,
    HandoverDesirableForRadioReason,
    TimeCriticalHandover,
    ResourceOptimisationHandover,
    ReduceLoadInServingCell,
    UserInactivity,
    RadioConnectionWithUeLost,
    LoadBalancingTauRequired,
    CsFallbackTriggered,
    UeNotAvailableForPsService,
    RadioResourcesNotAvailable,
    FailureInRadioInterfaceProcedure,
    InvalidQosCombination,
    InterratRedirection,
    InteractionWithOtherProcedure,
    UnknownERabId,
    MultipleERabIdInstances,
    EncryptionAndOrIntegrityProtectionAlgorithmsNotSupported,
    S1IntraSystemHandoverTriggered,
    S1InterSystemHandoverTriggered,
    X2HandoverTriggered,
    // Extensions (global index 36..=43)
    RedirectionTowards1xRtt,
    NotSupportedQciValue,
    InvalidCsgId,
    ReleaseDueToPreEmption,
    N26InterfaceNotAvailable,
    InsufficientUeCapabilities,
    MaximumBearerPreEmptionRateExceeded,
    UpIntegrityProtectionNotPossible,
    /// Future/unknown extension index.
    Unknown(u32),
}

impl CauseRadioNetwork {
    pub const ROOT_COUNT: u32 = 36;

    pub const fn to_index(self) -> u32 {
        match self {
            Self::Unspecified => 0,
            Self::Tx2RelocOverallExpiry => 1,
            Self::SuccessfulHandover => 2,
            Self::ReleaseDueToEutranGeneratedReason => 3,
            Self::HandoverCancelled => 4,
            Self::PartialHandover => 5,
            Self::HoFailureInTargetEpcEnbOrTargetSystem => 6,
            Self::HoTargetNotAllowed => 7,
            Self::TS1RelocOverallExpiry => 8,
            Self::TS1RelocPrepExpiry => 9,
            Self::CellNotAvailable => 10,
            Self::UnknownTargetId => 11,
            Self::NoRadioResourcesAvailableInTargetCell => 12,
            Self::UnknownMmeUeS1apId => 13,
            Self::UnknownEnbUeS1apId => 14,
            Self::UnknownPairUeS1apId => 15,
            Self::HandoverDesirableForRadioReason => 16,
            Self::TimeCriticalHandover => 17,
            Self::ResourceOptimisationHandover => 18,
            Self::ReduceLoadInServingCell => 19,
            Self::UserInactivity => 20,
            Self::RadioConnectionWithUeLost => 21,
            Self::LoadBalancingTauRequired => 22,
            Self::CsFallbackTriggered => 23,
            Self::UeNotAvailableForPsService => 24,
            Self::RadioResourcesNotAvailable => 25,
            Self::FailureInRadioInterfaceProcedure => 26,
            Self::InvalidQosCombination => 27,
            Self::InterratRedirection => 28,
            Self::InteractionWithOtherProcedure => 29,
            Self::UnknownERabId => 30,
            Self::MultipleERabIdInstances => 31,
            Self::EncryptionAndOrIntegrityProtectionAlgorithmsNotSupported => 32,
            Self::S1IntraSystemHandoverTriggered => 33,
            Self::S1InterSystemHandoverTriggered => 34,
            Self::X2HandoverTriggered => 35,
            Self::RedirectionTowards1xRtt => 36,
            Self::NotSupportedQciValue => 37,
            Self::InvalidCsgId => 38,
            Self::ReleaseDueToPreEmption => 39,
            Self::N26InterfaceNotAvailable => 40,
            Self::InsufficientUeCapabilities => 41,
            Self::MaximumBearerPreEmptionRateExceeded => 42,
            Self::UpIntegrityProtectionNotPossible => 43,
            Self::Unknown(v) => v,
        }
    }

    pub const fn from_index(idx: u32) -> Self {
        match idx {
            0 => Self::Unspecified,
            1 => Self::Tx2RelocOverallExpiry,
            2 => Self::SuccessfulHandover,
            3 => Self::ReleaseDueToEutranGeneratedReason,
            4 => Self::HandoverCancelled,
            5 => Self::PartialHandover,
            6 => Self::HoFailureInTargetEpcEnbOrTargetSystem,
            7 => Self::HoTargetNotAllowed,
            8 => Self::TS1RelocOverallExpiry,
            9 => Self::TS1RelocPrepExpiry,
            10 => Self::CellNotAvailable,
            11 => Self::UnknownTargetId,
            12 => Self::NoRadioResourcesAvailableInTargetCell,
            13 => Self::UnknownMmeUeS1apId,
            14 => Self::UnknownEnbUeS1apId,
            15 => Self::UnknownPairUeS1apId,
            16 => Self::HandoverDesirableForRadioReason,
            17 => Self::TimeCriticalHandover,
            18 => Self::ResourceOptimisationHandover,
            19 => Self::ReduceLoadInServingCell,
            20 => Self::UserInactivity,
            21 => Self::RadioConnectionWithUeLost,
            22 => Self::LoadBalancingTauRequired,
            23 => Self::CsFallbackTriggered,
            24 => Self::UeNotAvailableForPsService,
            25 => Self::RadioResourcesNotAvailable,
            26 => Self::FailureInRadioInterfaceProcedure,
            27 => Self::InvalidQosCombination,
            28 => Self::InterratRedirection,
            29 => Self::InteractionWithOtherProcedure,
            30 => Self::UnknownERabId,
            31 => Self::MultipleERabIdInstances,
            32 => Self::EncryptionAndOrIntegrityProtectionAlgorithmsNotSupported,
            33 => Self::S1IntraSystemHandoverTriggered,
            34 => Self::S1InterSystemHandoverTriggered,
            35 => Self::X2HandoverTriggered,
            36 => Self::RedirectionTowards1xRtt,
            37 => Self::NotSupportedQciValue,
            38 => Self::InvalidCsgId,
            39 => Self::ReleaseDueToPreEmption,
            40 => Self::N26InterfaceNotAvailable,
            41 => Self::InsufficientUeCapabilities,
            42 => Self::MaximumBearerPreEmptionRateExceeded,
            43 => Self::UpIntegrityProtectionNotPossible,
            other => Self::Unknown(other),
        }
    }
}

/// `CauseTransport` ENUMERATED (TS 36.413 §9.2.1.3, 2 roots).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CauseTransport {
    TransportResourceUnavailable,
    Unspecified,
    Unknown(u32),
}

impl CauseTransport {
    pub const ROOT_COUNT: u32 = 2;

    pub const fn to_index(self) -> u32 {
        match self {
            Self::TransportResourceUnavailable => 0,
            Self::Unspecified => 1,
            Self::Unknown(v) => v,
        }
    }

    pub const fn from_index(idx: u32) -> Self {
        match idx {
            0 => Self::TransportResourceUnavailable,
            1 => Self::Unspecified,
            other => Self::Unknown(other),
        }
    }
}

/// `CauseNas` ENUMERATED (TS 36.413 §9.2.1.3, 4 roots + 1 extension).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CauseNas {
    NormalRelease,
    AuthenticationFailure,
    Detach,
    Unspecified,
    CsgSubscriptionExpiry,
    Unknown(u32),
}

impl CauseNas {
    pub const ROOT_COUNT: u32 = 4;

    pub const fn to_index(self) -> u32 {
        match self {
            Self::NormalRelease => 0,
            Self::AuthenticationFailure => 1,
            Self::Detach => 2,
            Self::Unspecified => 3,
            Self::CsgSubscriptionExpiry => 4,
            Self::Unknown(v) => v,
        }
    }

    pub const fn from_index(idx: u32) -> Self {
        match idx {
            0 => Self::NormalRelease,
            1 => Self::AuthenticationFailure,
            2 => Self::Detach,
            3 => Self::Unspecified,
            4 => Self::CsgSubscriptionExpiry,
            other => Self::Unknown(other),
        }
    }
}

/// `CauseProtocol` ENUMERATED (TS 36.413 §9.2.1.3, 7 roots).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CauseProtocol {
    TransferSyntaxError,
    AbstractSyntaxErrorReject,
    AbstractSyntaxErrorIgnoreAndNotify,
    MessageNotCompatibleWithReceiverState,
    SemanticError,
    AbstractSyntaxErrorFalselyConstructedMessage,
    Unspecified,
    Unknown(u32),
}

impl CauseProtocol {
    pub const ROOT_COUNT: u32 = 7;

    pub const fn to_index(self) -> u32 {
        match self {
            Self::TransferSyntaxError => 0,
            Self::AbstractSyntaxErrorReject => 1,
            Self::AbstractSyntaxErrorIgnoreAndNotify => 2,
            Self::MessageNotCompatibleWithReceiverState => 3,
            Self::SemanticError => 4,
            Self::AbstractSyntaxErrorFalselyConstructedMessage => 5,
            Self::Unspecified => 6,
            Self::Unknown(v) => v,
        }
    }

    pub const fn from_index(idx: u32) -> Self {
        match idx {
            0 => Self::TransferSyntaxError,
            1 => Self::AbstractSyntaxErrorReject,
            2 => Self::AbstractSyntaxErrorIgnoreAndNotify,
            3 => Self::MessageNotCompatibleWithReceiverState,
            4 => Self::SemanticError,
            5 => Self::AbstractSyntaxErrorFalselyConstructedMessage,
            6 => Self::Unspecified,
            other => Self::Unknown(other),
        }
    }
}

/// `CauseMisc` ENUMERATED (TS 36.413 §9.2.1.3, 6 roots).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CauseMisc {
    ControlProcessingOverload,
    NotEnoughUserPlaneProcessingResources,
    HardwareFailure,
    OmIntervention,
    Unspecified,
    UnknownPlmn,
    Unknown(u32),
}

impl CauseMisc {
    pub const ROOT_COUNT: u32 = 6;

    pub const fn to_index(self) -> u32 {
        match self {
            Self::ControlProcessingOverload => 0,
            Self::NotEnoughUserPlaneProcessingResources => 1,
            Self::HardwareFailure => 2,
            Self::OmIntervention => 3,
            Self::Unspecified => 4,
            Self::UnknownPlmn => 5,
            Self::Unknown(v) => v,
        }
    }

    pub const fn from_index(idx: u32) -> Self {
        match idx {
            0 => Self::ControlProcessingOverload,
            1 => Self::NotEnoughUserPlaneProcessingResources,
            2 => Self::HardwareFailure,
            3 => Self::OmIntervention,
            4 => Self::Unspecified,
            5 => Self::UnknownPlmn,
            other => Self::Unknown(other),
        }
    }
}

/// `Cause` CHOICE IE (`id=2`, TS 36.413 §9.2.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Cause {
    RadioNetwork(CauseRadioNetwork),
    Transport(CauseTransport),
    Nas(CauseNas),
    Protocol(CauseProtocol),
    Misc(CauseMisc),
}

impl Cause {
    pub(crate) fn encode(self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // CHOICE ext=0
        match self {
            Self::RadioNetwork(c) => {
                w.write_constrained_int(0, 0, 4)?;
                w.write_enumerated(c.to_index(), CauseRadioNetwork::ROOT_COUNT, true)
            }
            Self::Transport(c) => {
                w.write_constrained_int(1, 0, 4)?;
                w.write_enumerated(c.to_index(), CauseTransport::ROOT_COUNT, true)
            }
            Self::Nas(c) => {
                w.write_constrained_int(2, 0, 4)?;
                w.write_enumerated(c.to_index(), CauseNas::ROOT_COUNT, true)
            }
            Self::Protocol(c) => {
                w.write_constrained_int(3, 0, 4)?;
                w.write_enumerated(c.to_index(), CauseProtocol::ROOT_COUNT, true)
            }
            Self::Misc(c) => {
                w.write_constrained_int(4, 0, 4)?;
                w.write_enumerated(c.to_index(), CauseMisc::ROOT_COUNT, true)
            }
        }
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let is_ext = r.read_bit()?;
        if is_ext {
            let ext_idx = r.read_normally_small_non_neg_int()?;
            return Err(S1apError::InvalidDiscriminant {
                context: "Cause CHOICE extension",
                value: ext_idx,
            });
        }
        match r.read_constrained_int(0, 4)? {
            0 => Ok(Self::RadioNetwork(CauseRadioNetwork::from_index(
                r.read_enumerated(CauseRadioNetwork::ROOT_COUNT, true)?,
            ))),
            1 => Ok(Self::Transport(CauseTransport::from_index(
                r.read_enumerated(CauseTransport::ROOT_COUNT, true)?,
            ))),
            2 => Ok(Self::Nas(CauseNas::from_index(
                r.read_enumerated(CauseNas::ROOT_COUNT, true)?,
            ))),
            3 => Ok(Self::Protocol(CauseProtocol::from_index(
                r.read_enumerated(CauseProtocol::ROOT_COUNT, true)?,
            ))),
            4 => Ok(Self::Misc(CauseMisc::from_index(
                r.read_enumerated(CauseMisc::ROOT_COUNT, true)?,
            ))),
            other => Err(S1apError::InvalidDiscriminant {
                context: "Cause CHOICE",
                value: other,
            }),
        }
    }
}

/// `RRC-Establishment-Cause` IE (`id=134`, TS 36.413 §9.2.1.3a, 5 roots + extensions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RrcEstablishmentCause {
    Emergency,
    HighPriorityAccess,
    MtAccess,
    MoSignalling,
    MoData,
    DelayTolerantAccess,
    MoVoiceCall,
    MoExceptionData,
    Unknown(u32),
}

impl RrcEstablishmentCause {
    pub const ROOT_COUNT: u32 = 5;

    pub const fn to_index(self) -> u32 {
        match self {
            Self::Emergency => 0,
            Self::HighPriorityAccess => 1,
            Self::MtAccess => 2,
            Self::MoSignalling => 3,
            Self::MoData => 4,
            Self::DelayTolerantAccess => 5,
            Self::MoVoiceCall => 6,
            Self::MoExceptionData => 7,
            Self::Unknown(v) => v,
        }
    }

    pub const fn from_index(idx: u32) -> Self {
        match idx {
            0 => Self::Emergency,
            1 => Self::HighPriorityAccess,
            2 => Self::MtAccess,
            3 => Self::MoSignalling,
            4 => Self::MoData,
            5 => Self::DelayTolerantAccess,
            6 => Self::MoVoiceCall,
            7 => Self::MoExceptionData,
            other => Self::Unknown(other),
        }
    }

    pub(crate) fn encode(self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_enumerated(self.to_index(), Self::ROOT_COUNT, true)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        Ok(Self::from_index(r.read_enumerated(Self::ROOT_COUNT, true)?))
    }
}

/// `PagingDRX` IE (`id=44` / `id=137`, TS 36.413 §9.2.1.16, 4 roots, extensible).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PagingDrx {
    V32,
    V64,
    V128,
    V256,
    Unknown(u32),
}

impl PagingDrx {
    pub const ROOT_COUNT: u32 = 4;

    pub const fn to_index(self) -> u32 {
        match self {
            Self::V32 => 0,
            Self::V64 => 1,
            Self::V128 => 2,
            Self::V256 => 3,
            Self::Unknown(v) => v,
        }
    }

    pub const fn from_index(idx: u32) -> Self {
        match idx {
            0 => Self::V32,
            1 => Self::V64,
            2 => Self::V128,
            3 => Self::V256,
            other => Self::Unknown(other),
        }
    }

    pub(crate) fn encode(self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_enumerated(self.to_index(), Self::ROOT_COUNT, true)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        Ok(Self::from_index(r.read_enumerated(Self::ROOT_COUNT, true)?))
    }
}

/// `TimeToWait` IE (`id=65`, TS 36.413 §9.2.1.60, 6 roots, extensible).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TimeToWait {
    V1s,
    V2s,
    V5s,
    V10s,
    V20s,
    V60s,
    Unknown(u32),
}

impl TimeToWait {
    pub const ROOT_COUNT: u32 = 6;

    pub const fn to_index(self) -> u32 {
        match self {
            Self::V1s => 0,
            Self::V2s => 1,
            Self::V5s => 2,
            Self::V10s => 3,
            Self::V20s => 4,
            Self::V60s => 5,
            Self::Unknown(v) => v,
        }
    }

    pub const fn from_index(idx: u32) -> Self {
        match idx {
            0 => Self::V1s,
            1 => Self::V2s,
            2 => Self::V5s,
            3 => Self::V10s,
            4 => Self::V20s,
            5 => Self::V60s,
            other => Self::Unknown(other),
        }
    }

    pub(crate) fn encode(self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_enumerated(self.to_index(), Self::ROOT_COUNT, true)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        Ok(Self::from_index(r.read_enumerated(Self::ROOT_COUNT, true)?))
    }
}

/// `CNDomain` IE (`id=109`, TS 36.413 §9.2.3.22, non-extensible: `ps(0), cs(1)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CnDomain {
    Ps = 0,
    Cs = 1,
}

impl CnDomain {
    pub(crate) fn encode(self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_enumerated(u32::from(self as u8), 2, false)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        match r.read_enumerated(2, false)? {
            0 => Ok(Self::Ps),
            1 => Ok(Self::Cs),
            other => Err(S1apError::InvalidDiscriminant {
                context: "CNDomain",
                value: u64::from(other),
            }),
        }
    }
}

/// `UEIdentityIndexValue` IE (`id=80`, `BIT STRING (SIZE(10))`, TS 36.413 §9.2.3.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UeIdentityIndexValue(pub u16);

impl UeIdentityIndexValue {
    /// Maximum 10-bit value (`1023`).
    pub const MAX: u16 = 0x03FF;

    /// Computes `IMSI mod 1024` per TS 36.304 §7.1.
    pub fn from_imsi_number(imsi_numeric: u64) -> Self {
        Self((imsi_numeric % 1024) as u16)
    }

    pub(crate) fn encode(self, w: &mut AperWriter) -> Result<(), S1apError> {
        if self.0 > Self::MAX {
            return Err(S1apError::ValueOutOfRange {
                context: "UEIdentityIndexValue",
                value: u64::from(self.0),
                min: 0,
                max: u64::from(Self::MAX),
            });
        }
        let shifted = self.0 << 6;
        let bytes = shifted.to_be_bytes();
        w.write_bit_string(&bytes, 10, Some(10), Some(10), false)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let (bytes, _) = r.read_bit_string(Some(10), Some(10), false)?;
        let raw = u16::from_be_bytes([bytes[0], bytes[1]]) >> 6;
        Ok(Self(raw))
    }
}

/// `UEPagingID` CHOICE IE (`id=43`, TS 36.413 §9.2.1.17).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UePagingId {
    STmsi(STmsi),
    /// TBCD-encoded IMSI (`OCTET STRING (SIZE(3..8))`).
    Imsi(#[serde(with = "bytes_serde")] Bytes),
}

impl UePagingId {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // CHOICE ext=0
        match self {
            Self::STmsi(stmsi) => {
                w.write_constrained_int(0, 0, 1)?;
                encode_s_tmsi(w, stmsi)
            }
            Self::Imsi(imsi_bytes) => {
                w.write_constrained_int(1, 0, 1)?;
                w.write_octet_string(imsi_bytes, Some(3), Some(8), false)
            }
        }
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let is_ext = r.read_bit()?;
        if is_ext {
            let ext_idx = r.read_normally_small_non_neg_int()?;
            return Err(S1apError::InvalidDiscriminant {
                context: "UEPagingID CHOICE extension",
                value: ext_idx,
            });
        }
        match r.read_constrained_int(0, 1)? {
            0 => Ok(Self::STmsi(decode_s_tmsi(r)?)),
            1 => {
                let bytes = r.read_octet_string(Some(3), Some(8), false)?;
                Ok(Self::Imsi(Bytes::from(bytes)))
            }
            other => Err(S1apError::InvalidDiscriminant {
                context: "UEPagingID CHOICE",
                value: other,
            }),
        }
    }
}

/// `UEAggregateMaximumBitrate` IE (`id=66`, TS 36.413 §9.2.1.20) with optional Rel-15 EN-DC
/// `ExtendedBitRate` extensions (`id=259`, `id=260`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UeAggregateMaximumBitrate {
    /// Downlink UE-AMBR in bps (`0..=10_000_000_000`).
    pub dl: u64,
    /// Uplink UE-AMBR in bps (`0..=10_000_000_000`).
    pub ul: u64,
    /// Optional Rel-15 EN-DC Extended UE-AMBR DL (`10_000_000_001..=4_000_000_000_000`, `id=259`).
    pub extended_dl: Option<u64>,
    /// Optional Rel-15 EN-DC Extended UE-AMBR UL (`10_000_000_001..=4_000_000_000_000`, `id=260`).
    pub extended_ul: Option<u64>,
}

impl UeAggregateMaximumBitrate {
    /// Creates a legacy LTE UE-AMBR without extended bitrates.
    pub const fn new(dl: u64, ul: u64) -> Self {
        Self {
            dl,
            ul,
            extended_dl: None,
            extended_ul: None,
        }
    }

    /// Creates a Rel-15/16 EN-DC UE-AMBR with optional extended bitrates (`> 10 Gbps`).
    pub const fn with_extended(
        dl: u64,
        ul: u64,
        extended_dl: Option<u64>,
        extended_ul: Option<u64>,
    ) -> Self {
        Self {
            dl,
            ul,
            extended_dl,
            extended_ul,
        }
    }

    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        let has_ext_ies = self.extended_dl.is_some() || self.extended_ul.is_some();
        w.write_bit(false); // ext
        w.write_bit(has_ext_ies); // opt iE-Extensions
        write_bit_rate(w, self.dl)?;
        write_bit_rate(w, self.ul)?;
        if has_ext_ies {
            let mut ext_entries = Vec::new();
            if let Some(ext_dl) = self.extended_dl {
                let mut ew = AperWriter::new();
                write_extended_bit_rate(&mut ew, ext_dl)?;
                ext_entries.push((
                    ProtocolIeId::ExtendedUeAggregateMaximumBitRateDl.as_u16(),
                    Criticality::Ignore,
                    ew.into_bytes(),
                ));
            }
            if let Some(ext_ul) = self.extended_ul {
                let mut ew = AperWriter::new();
                write_extended_bit_rate(&mut ew, ext_ul)?;
                ext_entries.push((
                    ProtocolIeId::ExtendedUeAggregateMaximumBitRateUl.as_u16(),
                    Criticality::Ignore,
                    ew.into_bytes(),
                ));
            }
            write_protocol_extension_container(w, &ext_entries)?;
        }
        Ok(())
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let dl = read_bit_rate(r)?;
        let ul = read_bit_rate(r)?;
        let mut extended_dl = None;
        let mut extended_ul = None;
        if has_ie_ext {
            for (id, _crit, val) in read_protocol_extension_container(r)? {
                if id == ProtocolIeId::ExtendedUeAggregateMaximumBitRateDl.as_u16() {
                    let mut er = AperReader::new(&val);
                    extended_dl = Some(read_extended_bit_rate(&mut er)?);
                } else if id == ProtocolIeId::ExtendedUeAggregateMaximumBitRateUl.as_u16() {
                    let mut er = AperReader::new(&val);
                    extended_ul = Some(read_extended_bit_rate(&mut er)?);
                }
            }
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            dl,
            ul,
            extended_dl,
            extended_ul,
        })
    }
}

/// `UESecurityCapabilities` IE (`id=107`, TS 36.413 §9.2.1.40).
///
/// Both `encryptionAlgorithms` and `integrityProtectionAlgorithms` are `BIT STRING (SIZE(16, ...))`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UeSecurityCapabilities {
    pub encryption_algorithms: u16,
    pub integrity_algorithms: u16,
}

impl UeSecurityCapabilities {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(false); // opt iE-Extensions
        w.write_bit_string(
            &self.encryption_algorithms.to_be_bytes(),
            16,
            Some(16),
            Some(16),
            true,
        )?;
        w.write_bit_string(
            &self.integrity_algorithms.to_be_bytes(),
            16,
            Some(16),
            Some(16),
            true,
        )
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let (enc_bytes, _) = r.read_bit_string(Some(16), Some(16), true)?;
        let (int_bytes, _) = r.read_bit_string(Some(16), Some(16), true)?;
        if enc_bytes.len() < 2 || int_bytes.len() < 2 {
            return Err(S1apError::LengthOutOfRange {
                context: "UESecurityCapabilities algorithms",
                length: enc_bytes.len().min(int_bytes.len()),
                min: 2,
                max: 2,
            });
        }
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            encryption_algorithms: u16::from_be_bytes([enc_bytes[0], enc_bytes[1]]),
            integrity_algorithms: u16::from_be_bytes([int_bytes[0], int_bytes[1]]),
        })
    }
}

/// `NRUESecurityCapabilities` IE (`id=269`, Rel-15 EN-DC, TS 36.413 §9.2.1.125).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NrUeSecurityCapabilities {
    pub nr_encryption_algorithms: u16,
    pub nr_integrity_algorithms: u16,
}

impl NrUeSecurityCapabilities {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(false); // opt iE-Extensions
        w.write_bit_string(
            &self.nr_encryption_algorithms.to_be_bytes(),
            16,
            Some(16),
            Some(16),
            true,
        )?;
        w.write_bit_string(
            &self.nr_integrity_algorithms.to_be_bytes(),
            16,
            Some(16),
            Some(16),
            true,
        )
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let (enc_bytes, _) = r.read_bit_string(Some(16), Some(16), true)?;
        let (int_bytes, _) = r.read_bit_string(Some(16), Some(16), true)?;
        if enc_bytes.len() < 2 || int_bytes.len() < 2 {
            return Err(S1apError::LengthOutOfRange {
                context: "NRUESecurityCapabilities algorithms",
                length: enc_bytes.len().min(int_bytes.len()),
                min: 2,
                max: 2,
            });
        }
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            nr_encryption_algorithms: u16::from_be_bytes([enc_bytes[0], enc_bytes[1]]),
            nr_integrity_algorithms: u16::from_be_bytes([int_bytes[0], int_bytes[1]]),
        })
    }
}

/// `SecurityKey` IE (`id=73`, `BIT STRING (SIZE(256))`, TS 36.413 §9.2.1.41).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecurityKey(pub [u8; 32]);

impl SecurityKey {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit_string(&self.0, 256, Some(256), Some(256), false)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let (bytes, _) = r.read_bit_string(Some(256), Some(256), false)?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes[..32]);
        Ok(Self(key))
    }
}

/// `SecurityContext` IE (`id=40`, TS 36.413 §9.2.1.26, used in `PathSwitchRequestAcknowledge`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecurityContext {
    /// `NextHopChainingCount` (`0..=7`).
    pub next_hop_chaining_count: u8,
    /// 256-bit `NextHopParameter` (NH).
    pub next_hop_parameter: [u8; 32],
}

impl SecurityContext {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(false); // opt iE-Extensions
        w.write_constrained_int(u64::from(self.next_hop_chaining_count), 0, 7)?;
        w.write_bit_string(&self.next_hop_parameter, 256, Some(256), Some(256), false)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let ncc = r.read_constrained_int(0, 7)? as u8;
        let (bytes, _) = r.read_bit_string(Some(256), Some(256), false)?;
        let mut nh = [0u8; 32];
        nh.copy_from_slice(&bytes[..32]);
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            next_hop_chaining_count: ncc,
            next_hop_parameter: nh,
        })
    }
}

/// `GBR-QosInformation` inside `E-RABLevelQoSParameters` (TS 36.413 §9.2.1.18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GbrQosInfo {
    pub max_bitrate_dl: u64,
    pub max_bitrate_ul: u64,
    pub guaranteed_bitrate_dl: u64,
    pub guaranteed_bitrate_ul: u64,
}

impl GbrQosInfo {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(false); // opt iE-Extensions
        write_bit_rate(w, self.max_bitrate_dl)?;
        write_bit_rate(w, self.max_bitrate_ul)?;
        write_bit_rate(w, self.guaranteed_bitrate_dl)?;
        write_bit_rate(w, self.guaranteed_bitrate_ul)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let max_bitrate_dl = read_bit_rate(r)?;
        let max_bitrate_ul = read_bit_rate(r)?;
        let guaranteed_bitrate_dl = read_bit_rate(r)?;
        let guaranteed_bitrate_ul = read_bit_rate(r)?;
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            max_bitrate_dl,
            max_bitrate_ul,
            guaranteed_bitrate_dl,
            guaranteed_bitrate_ul,
        })
    }
}

/// `E-RABLevelQoSParameters` (TS 36.413 §9.2.1.15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ERabLevelQosParameters {
    pub qci: u8,
    /// `PriorityLevel` (`0..=15`; `1` highest, `14` lowest, `15` no priority).
    pub arp_priority: u8,
    /// `false` = `shall-not-trigger-pre-emption(0)`, `true` = `may-trigger-pre-emption(1)`.
    pub pre_emption_capability: bool,
    /// `false` = `not-pre-emptable(0)`, `true` = `pre-emptable(1)`.
    pub pre_emption_vulnerability: bool,
    pub gbr_qos: Option<GbrQosInfo>,
}

/// Alias matching ASN.1 hyphenated spelling for convenience.
#[allow(non_camel_case_types)]
pub type E_RabLevelQosParameters = ERabLevelQosParameters;

impl ERabLevelQosParameters {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(self.gbr_qos.is_some()); // opt gbrQosInformation
        w.write_bit(false); // opt iE-Extensions

        // QCI ::= INTEGER (0..255)
        w.write_constrained_int(u64::from(self.qci), 0, 255)?;

        // AllocationAndRetentionPriority
        w.write_bit(false); // ext
        w.write_bit(false); // opt iE-Extensions
        w.write_constrained_int(u64::from(self.arp_priority), 0, 15)?;
        w.write_enumerated(u32::from(self.pre_emption_capability), 2, false)?;
        w.write_enumerated(u32::from(self.pre_emption_vulnerability), 2, false)?;

        if let Some(gbr) = &self.gbr_qos {
            gbr.encode(w)?;
        }
        Ok(())
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_gbr = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;

        let qci = r.read_constrained_int(0, 255)? as u8;

        // AllocationAndRetentionPriority
        let arp_ext = r.read_bit()?;
        let arp_has_ie_ext = r.read_bit()?;
        let arp_priority = r.read_constrained_int(0, 15)? as u8;
        let pre_emption_capability = r.read_enumerated(2, false)? != 0;
        let pre_emption_vulnerability = r.read_enumerated(2, false)? != 0;
        if arp_has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if arp_ext {
            r.skip_extension_additions()?;
        }

        let gbr_qos = if has_gbr {
            Some(GbrQosInfo::decode(r)?)
        } else {
            None
        };

        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            qci,
            arp_priority,
            pre_emption_capability,
            pre_emption_vulnerability,
            gbr_qos,
        })
    }
}

/// `E-RABToBeSetupItemCtxtSUReq` (`id=52` inside `id=24`, TS 36.413 §9.1.4.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ERabToBeSetupItemCtxtSuReq {
    pub e_rab_id: u8,
    pub qos: ERabLevelQosParameters,
    pub transport_layer_address: TransportLayerAddress,
    pub gtp_teid: GtpTeid,
    #[serde(with = "opt_bytes_serde")]
    pub nas_pdu: Option<Bytes>,
}

impl ERabToBeSetupItemCtxtSuReq {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(self.nas_pdu.is_some()); // opt nAS-PDU
        w.write_bit(false); // opt iE-Extensions
        write_e_rab_id(w, self.e_rab_id)?;
        self.qos.encode(w)?;
        self.transport_layer_address.encode(w)?;
        self.gtp_teid.encode(w)?;
        if let Some(nas) = &self.nas_pdu {
            w.write_octet_string(nas, None, None, false)?;
        }
        Ok(())
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_nas = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let e_rab_id = read_e_rab_id(r)?;
        let qos = ERabLevelQosParameters::decode(r)?;
        let transport_layer_address = TransportLayerAddress::decode(r)?;
        let gtp_teid = GtpTeid::decode(r)?;
        let nas_pdu = if has_nas {
            Some(Bytes::from(r.read_octet_string(None, None, false)?))
        } else {
            None
        };
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            e_rab_id,
            qos,
            transport_layer_address,
            gtp_teid,
            nas_pdu,
        })
    }
}

/// `E-RABSetupItemCtxtSURes` (`id=50` inside `id=51`, TS 36.413 §9.1.4.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ERabSetupItemCtxtSuRes {
    pub e_rab_id: u8,
    pub transport_layer_address: TransportLayerAddress,
    pub gtp_teid: GtpTeid,
}

impl ERabSetupItemCtxtSuRes {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(false); // opt iE-Extensions
        write_e_rab_id(w, self.e_rab_id)?;
        self.transport_layer_address.encode(w)?;
        self.gtp_teid.encode(w)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let e_rab_id = read_e_rab_id(r)?;
        let transport_layer_address = TransportLayerAddress::decode(r)?;
        let gtp_teid = GtpTeid::decode(r)?;
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            e_rab_id,
            transport_layer_address,
            gtp_teid,
        })
    }
}

/// `E-RABToBeSwitchedDLItem` (`id=23` inside `id=22`, TS 36.413 §9.1.5.8).
pub type ERabToBeSwitchedDlItem = ERabSetupItemCtxtSuRes;

/// `E-RABToBeSwitchedULItem` (`id=94` inside `id=95`, TS 36.413 §9.1.5.9).
pub type ERabToBeSwitchedUlItem = ERabSetupItemCtxtSuRes;

/// `E-RABToBeModifiedItemBearerModInd` (`id=200` inside `id=199`, EN-DC Option 3x, TS 36.413 §9.1.3.8).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ERabToBeModifiedItemBearerModInd {
    pub e_rab_id: u8,
    pub transport_layer_address: TransportLayerAddress,
    pub dl_gtp_teid: GtpTeid,
}

impl ERabToBeModifiedItemBearerModInd {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(false); // opt iE-Extensions
        write_e_rab_id(w, self.e_rab_id)?;
        self.transport_layer_address.encode(w)?;
        self.dl_gtp_teid.encode(w)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let e_rab_id = read_e_rab_id(r)?;
        let transport_layer_address = TransportLayerAddress::decode(r)?;
        let dl_gtp_teid = GtpTeid::decode(r)?;
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            e_rab_id,
            transport_layer_address,
            dl_gtp_teid,
        })
    }
}

/// `E-RABModifyItemBearerModConf` (`id=204` inside `id=203`, EN-DC Option 3x, TS 36.413 §9.1.3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ERabModifyItemBearerModConf {
    pub e_rab_id: u8,
}

impl ERabModifyItemBearerModConf {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(false); // opt iE-Extensions
        write_e_rab_id(w, self.e_rab_id)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let e_rab_id = read_e_rab_id(r)?;
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self { e_rab_id })
    }
}

/// `E-RABItem` (`id=35`, used in `E-RABList` containers such as FailedToSetup/Released lists).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ERabItem {
    pub e_rab_id: u8,
    pub cause: Cause,
}

impl ERabItem {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false);
        w.write_bit(false);
        write_e_rab_id(w, self.e_rab_id)?;
        self.cause.encode(w)
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let e_rab_id = read_e_rab_id(r)?;
        let cause = Cause::decode(r)?;
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self { e_rab_id, cause })
    }
}

/// `UE-associatedLogicalS1-ConnectionItem` (`id=91`, TS 36.413 §9.2.3.19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UeAssociatedLogicalS1ConnectionItem {
    pub mme_ue_s1ap_id: Option<u32>,
    pub enb_ue_s1ap_id: Option<u32>,
}

impl UeAssociatedLogicalS1ConnectionItem {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(self.mme_ue_s1ap_id.is_some());
        w.write_bit(self.enb_ue_s1ap_id.is_some());
        w.write_bit(false); // opt iE-Extensions
        if let Some(mme_id) = self.mme_ue_s1ap_id {
            write_mme_ue_s1ap_id(w, mme_id)?;
        }
        if let Some(enb_id) = self.enb_ue_s1ap_id {
            write_enb_ue_s1ap_id(w, enb_id)?;
        }
        Ok(())
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_mme = r.read_bit()?;
        let has_enb = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;
        let mme_ue_s1ap_id = if has_mme {
            Some(read_mme_ue_s1ap_id(r)?)
        } else {
            None
        };
        let enb_ue_s1ap_id = if has_enb {
            Some(read_enb_ue_s1ap_id(r)?)
        } else {
            None
        };
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            mme_ue_s1ap_id,
            enb_ue_s1ap_id,
        })
    }
}

/// `ResetType` CHOICE IE (`id=92`, TS 36.413 §9.2.1.38).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResetType {
    /// `s1-Interface (reset-all)`.
    S1Interface,
    /// `partOfS1-Interface` with 1..=256 UE-associated logical S1 connections.
    PartOfS1Interface(Vec<UeAssociatedLogicalS1ConnectionItem>),
}

impl ResetType {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // CHOICE ext=0
        match self {
            Self::S1Interface => {
                w.write_constrained_int(0, 0, 1)?;
                // ResetAll ::= ENUMERATED { reset-all(0), ... }
                w.write_enumerated(0, 1, true)
            }
            Self::PartOfS1Interface(items) => {
                w.write_constrained_int(1, 0, 1)?;
                w.write_constrained_int(items.len() as u64, 1, 256)?;
                for item in items {
                    write_single_container(
                        w,
                        ProtocolIeId::UeAssociatedLogicalS1ConnectionItem.as_u16(),
                        Criticality::Reject,
                        |iw| item.encode(iw),
                    )?;
                }
                Ok(())
            }
        }
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let is_ext = r.read_bit()?;
        if is_ext {
            let ext_idx = r.read_normally_small_non_neg_int()?;
            return Err(S1apError::InvalidDiscriminant {
                context: "ResetType CHOICE extension",
                value: ext_idx,
            });
        }
        match r.read_constrained_int(0, 1)? {
            0 => {
                let _reset_all = r.read_enumerated(1, true)?;
                Ok(Self::S1Interface)
            }
            1 => {
                let count = r.read_constrained_int(1, 256)? as usize;
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(read_single_container(
                        r,
                        ProtocolIeId::UeAssociatedLogicalS1ConnectionItem.as_u16(),
                        UeAssociatedLogicalS1ConnectionItem::decode,
                    )?);
                }
                Ok(Self::PartOfS1Interface(items))
            }
            other => Err(S1apError::InvalidDiscriminant {
                context: "ResetType CHOICE",
                value: other,
            }),
        }
    }
}

/// `UE-S1AP-ID-pair` inside `UE-S1AP-IDs` (TS 36.413 §9.2.3.18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UeS1apIdPair {
    pub mme_ue_s1ap_id: u32,
    pub enb_ue_s1ap_id: u32,
}

/// `UE-S1AP-IDs` CHOICE IE (`id=99`, TS 36.413 §9.2.3.18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UeS1apIds {
    UeS1apIdPair(UeS1apIdPair),
    MmeUeS1apId(u32),
}

impl UeS1apIds {
    pub(crate) fn encode(self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // CHOICE ext=0
        match self {
            Self::UeS1apIdPair(pair) => {
                w.write_constrained_int(0, 0, 1)?;
                w.write_bit(false); // seq ext
                w.write_bit(false); // opt iE-Extensions
                write_mme_ue_s1ap_id(w, pair.mme_ue_s1ap_id)?;
                write_enb_ue_s1ap_id(w, pair.enb_ue_s1ap_id)
            }
            Self::MmeUeS1apId(mme_id) => {
                w.write_constrained_int(1, 0, 1)?;
                write_mme_ue_s1ap_id(w, mme_id)
            }
        }
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let is_ext = r.read_bit()?;
        if is_ext {
            let ext_idx = r.read_normally_small_non_neg_int()?;
            return Err(S1apError::InvalidDiscriminant {
                context: "UE-S1AP-IDs CHOICE extension",
                value: ext_idx,
            });
        }
        match r.read_constrained_int(0, 1)? {
            0 => {
                let ext = r.read_bit()?;
                let has_ie_ext = r.read_bit()?;
                let mme_ue_s1ap_id = read_mme_ue_s1ap_id(r)?;
                let enb_ue_s1ap_id = read_enb_ue_s1ap_id(r)?;
                if has_ie_ext {
                    skip_protocol_extension_container(r)?;
                }
                if ext {
                    r.skip_extension_additions()?;
                }
                Ok(Self::UeS1apIdPair(UeS1apIdPair {
                    mme_ue_s1ap_id,
                    enb_ue_s1ap_id,
                }))
            }
            1 => Ok(Self::MmeUeS1apId(read_mme_ue_s1ap_id(r)?)),
            other => Err(S1apError::InvalidDiscriminant {
                context: "UE-S1AP-IDs CHOICE",
                value: other,
            }),
        }
    }
}

/// `ForbiddenTAs-Item` inside `HandoverRestrictionList` (TS 36.413 §9.2.1.22).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ForbiddenTaItem {
    pub plmn: PlmnId,
    pub forbidden_tacs: Vec<u16>,
}

/// `ForbiddenLAs-Item` inside `HandoverRestrictionList` (TS 36.413 §9.2.1.22).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ForbiddenLaItem {
    pub plmn: PlmnId,
    pub forbidden_lacs: Vec<u16>,
}

/// `ForbiddenInterRATs` ENUMERATED inside `HandoverRestrictionList` (TS 36.413 §9.2.1.22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ForbiddenInterRats {
    All,
    Geran,
    Utran,
    Cdma2000,
    GeranAndUtran,
    Cdma2000AndUtran,
    Unknown(u32),
}

impl ForbiddenInterRats {
    pub const ROOT_COUNT: u32 = 4;

    pub const fn to_index(self) -> u32 {
        match self {
            Self::All => 0,
            Self::Geran => 1,
            Self::Utran => 2,
            Self::Cdma2000 => 3,
            Self::GeranAndUtran => 4,
            Self::Cdma2000AndUtran => 5,
            Self::Unknown(v) => v,
        }
    }

    pub const fn from_index(idx: u32) -> Self {
        match idx {
            0 => Self::All,
            1 => Self::Geran,
            2 => Self::Utran,
            3 => Self::Cdma2000,
            4 => Self::GeranAndUtran,
            5 => Self::Cdma2000AndUtran,
            other => Self::Unknown(other),
        }
    }
}

/// `HandoverRestrictionList` IE (`id=41`, TS 36.413 §9.2.1.22) with Rel-15 EN-DC
/// `NRrestrictioninEPSasSecondaryRAT` (`id=261`) extension support.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HandoverRestrictionList {
    pub serving_plmn: PlmnId,
    pub equivalent_plmns: Option<Vec<PlmnId>>,
    pub forbidden_tas: Option<Vec<ForbiddenTaItem>>,
    pub forbidden_las: Option<Vec<ForbiddenLaItem>>,
    pub forbidden_inter_rats: Option<ForbiddenInterRats>,
    /// Rel-15 EN-DC extension `id-NRrestrictioninEPSasSecondaryRAT` (id=261).
    pub nr_restriction_in_eps_as_secondary_rat: bool,
}

impl HandoverRestrictionList {
    /// Creates a minimal `HandoverRestrictionList` with only `serving_plmn`.
    pub fn new(serving_plmn: PlmnId) -> Self {
        Self {
            serving_plmn,
            equivalent_plmns: None,
            forbidden_tas: None,
            forbidden_las: None,
            forbidden_inter_rats: None,
            nr_restriction_in_eps_as_secondary_rat: false,
        }
    }

    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(self.equivalent_plmns.is_some());
        w.write_bit(self.forbidden_tas.is_some());
        w.write_bit(self.forbidden_las.is_some());
        w.write_bit(self.forbidden_inter_rats.is_some());
        w.write_bit(self.nr_restriction_in_eps_as_secondary_rat); // opt iE-Extensions

        write_plmn(w, self.serving_plmn)?;

        if let Some(eplmns) = &self.equivalent_plmns {
            w.write_constrained_int(eplmns.len() as u64, 1, 15)?;
            for &plmn in eplmns {
                write_plmn(w, plmn)?;
            }
        }
        if let Some(ftas) = &self.forbidden_tas {
            w.write_constrained_int(ftas.len() as u64, 1, 16)?;
            for item in ftas {
                w.write_bit(false); // ext
                w.write_bit(false); // opt iE-Extensions
                write_plmn(w, item.plmn)?;
                w.write_constrained_int(item.forbidden_tacs.len() as u64, 1, 4096)?;
                for &tac in &item.forbidden_tacs {
                    write_tac(w, tac)?;
                }
            }
        }
        if let Some(flas) = &self.forbidden_las {
            w.write_constrained_int(flas.len() as u64, 1, 16)?;
            for item in flas {
                w.write_bit(false); // ext
                w.write_bit(false); // opt iE-Extensions
                write_plmn(w, item.plmn)?;
                w.write_constrained_int(item.forbidden_lacs.len() as u64, 1, 4096)?;
                for &lac in &item.forbidden_lacs {
                    write_tac(w, lac)?;
                }
            }
        }
        if let Some(rats) = self.forbidden_inter_rats {
            w.write_enumerated(rats.to_index(), ForbiddenInterRats::ROOT_COUNT, true)?;
        }
        if self.nr_restriction_in_eps_as_secondary_rat {
            let mut ew = AperWriter::new();
            // NRrestrictioninEPSasSecondaryRAT ::= ENUMERATED { nRrestrictedinEPSasSecondaryRAT(0), ... }
            ew.write_enumerated(0, 1, true)?;
            write_protocol_extension_container(
                w,
                &[(
                    ProtocolIeId::NrRestrictionInEpsAsSecondaryRat.as_u16(),
                    Criticality::Ignore,
                    ew.into_bytes(),
                )],
            )?;
        }
        Ok(())
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_eplmns = r.read_bit()?;
        let has_ftas = r.read_bit()?;
        let has_flas = r.read_bit()?;
        let has_rats = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;

        let serving_plmn = read_plmn(r)?;

        let equivalent_plmns = if has_eplmns {
            let cnt = r.read_constrained_int(1, 15)? as usize;
            let mut v = Vec::with_capacity(cnt);
            for _ in 0..cnt {
                v.push(read_plmn(r)?);
            }
            Some(v)
        } else {
            None
        };

        let forbidden_tas = if has_ftas {
            let cnt = r.read_constrained_int(1, 16)? as usize;
            let mut v = Vec::with_capacity(cnt);
            for _ in 0..cnt {
                let iext = r.read_bit()?;
                let ihas_ie = r.read_bit()?;
                let plmn = read_plmn(r)?;
                let tcnt = r.read_constrained_int(1, 4096)? as usize;
                let mut forbidden_tacs = Vec::with_capacity(tcnt.min(64));
                for _ in 0..tcnt {
                    forbidden_tacs.push(read_tac(r)?);
                }
                if ihas_ie {
                    skip_protocol_extension_container(r)?;
                }
                if iext {
                    r.skip_extension_additions()?;
                }
                v.push(ForbiddenTaItem {
                    plmn,
                    forbidden_tacs,
                });
            }
            Some(v)
        } else {
            None
        };

        let forbidden_las = if has_flas {
            let cnt = r.read_constrained_int(1, 16)? as usize;
            let mut v = Vec::with_capacity(cnt);
            for _ in 0..cnt {
                let iext = r.read_bit()?;
                let ihas_ie = r.read_bit()?;
                let plmn = read_plmn(r)?;
                let lcnt = r.read_constrained_int(1, 4096)? as usize;
                let mut forbidden_lacs = Vec::with_capacity(lcnt.min(64));
                for _ in 0..lcnt {
                    forbidden_lacs.push(read_tac(r)?);
                }
                if ihas_ie {
                    skip_protocol_extension_container(r)?;
                }
                if iext {
                    r.skip_extension_additions()?;
                }
                v.push(ForbiddenLaItem {
                    plmn,
                    forbidden_lacs,
                });
            }
            Some(v)
        } else {
            None
        };

        let forbidden_inter_rats = if has_rats {
            Some(ForbiddenInterRats::from_index(
                r.read_enumerated(ForbiddenInterRats::ROOT_COUNT, true)?,
            ))
        } else {
            None
        };

        let mut nr_restriction = false;
        if has_ie_ext {
            for (id, _crit, val) in read_protocol_extension_container(r)? {
                if id == ProtocolIeId::NrRestrictionInEpsAsSecondaryRat.as_u16() {
                    let mut er = AperReader::new(&val);
                    let _ = er.read_enumerated(1, true)?;
                    nr_restriction = true;
                }
            }
        }
        if ext {
            r.skip_extension_additions()?;
        }

        Ok(Self {
            serving_plmn,
            equivalent_plmns,
            forbidden_tas,
            forbidden_las,
            forbidden_inter_rats,
            nr_restriction_in_eps_as_secondary_rat: nr_restriction,
        })
    }
}

/// `TriggeringMessage` ENUMERATED inside `CriticalityDiagnostics` (TS 36.413 §9.2.1.21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TriggeringMessage {
    InitiatingMessage = 0,
    SuccessfulOutcome = 1,
    UnsuccessfulOutcome = 2,
}

impl TriggeringMessage {
    pub fn from_u8(v: u8) -> Result<Self, S1apError> {
        match v {
            0 => Ok(Self::InitiatingMessage),
            1 => Ok(Self::SuccessfulOutcome),
            2 => Ok(Self::UnsuccessfulOutcome),
            other => Err(S1apError::InvalidDiscriminant {
                context: "TriggeringMessage",
                value: u64::from(other),
            }),
        }
    }
}

/// `TypeOfError` ENUMERATED inside `CriticalityDiagnostics-IE-Item` (TS 36.413 §9.2.1.21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TypeOfError {
    NotUnderstood,
    Missing,
    Unknown(u32),
}

impl TypeOfError {
    pub const ROOT_COUNT: u32 = 2;

    pub const fn to_index(self) -> u32 {
        match self {
            Self::NotUnderstood => 0,
            Self::Missing => 1,
            Self::Unknown(v) => v,
        }
    }

    pub const fn from_index(idx: u32) -> Self {
        match idx {
            0 => Self::NotUnderstood,
            1 => Self::Missing,
            other => Self::Unknown(other),
        }
    }
}

/// `CriticalityDiagnostics-IE-Item` (TS 36.413 §9.2.1.21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CriticalityDiagnosticsIeItem {
    pub ie_criticality: Criticality,
    pub ie_id: u16,
    pub type_of_error: TypeOfError,
}

/// `CriticalityDiagnostics` IE (`id=58`, TS 36.413 §9.2.1.21).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CriticalityDiagnostics {
    pub procedure_code: Option<u8>,
    pub triggering_message: Option<TriggeringMessage>,
    pub procedure_criticality: Option<Criticality>,
    pub ies_criticality_diagnostics: Option<Vec<CriticalityDiagnosticsIeItem>>,
}

impl CriticalityDiagnostics {
    pub(crate) fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_bit(false); // ext
        w.write_bit(self.procedure_code.is_some());
        w.write_bit(self.triggering_message.is_some());
        w.write_bit(self.procedure_criticality.is_some());
        w.write_bit(self.ies_criticality_diagnostics.is_some());
        w.write_bit(false); // opt iE-Extensions

        if let Some(pc) = self.procedure_code {
            w.write_constrained_int(u64::from(pc), 0, 255)?;
        }
        if let Some(tm) = self.triggering_message {
            w.write_enumerated(u32::from(tm as u8), 3, false)?;
        }
        if let Some(crit) = self.procedure_criticality {
            write_criticality(w, crit)?;
        }
        if let Some(items) = &self.ies_criticality_diagnostics {
            w.write_constrained_int(items.len() as u64, 1, 256)?;
            for item in items {
                w.write_bit(false); // ext
                w.write_bit(false); // opt iE-Extensions
                write_criticality(w, item.ie_criticality)?;
                w.write_constrained_int(u64::from(item.ie_id), 0, 65_535)?;
                w.write_enumerated(item.type_of_error.to_index(), TypeOfError::ROOT_COUNT, true)?;
            }
        }
        Ok(())
    }

    pub(crate) fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let ext = r.read_bit()?;
        let has_pc = r.read_bit()?;
        let has_tm = r.read_bit()?;
        let has_crit = r.read_bit()?;
        let has_ies = r.read_bit()?;
        let has_ie_ext = r.read_bit()?;

        let procedure_code = if has_pc {
            Some(r.read_constrained_int(0, 255)? as u8)
        } else {
            None
        };
        let triggering_message = if has_tm {
            Some(TriggeringMessage::from_u8(r.read_enumerated(3, false)? as u8)?)
        } else {
            None
        };
        let procedure_criticality = if has_crit {
            Some(read_criticality(r)?)
        } else {
            None
        };
        let ies_criticality_diagnostics = if has_ies {
            let cnt = r.read_constrained_int(1, 256)? as usize;
            let mut items = Vec::with_capacity(cnt);
            for _ in 0..cnt {
                let iext = r.read_bit()?;
                let ihas_ie = r.read_bit()?;
                let ie_criticality = read_criticality(r)?;
                let ie_id = r.read_constrained_int(0, 65_535)? as u16;
                let type_of_error =
                    TypeOfError::from_index(r.read_enumerated(TypeOfError::ROOT_COUNT, true)?);
                if ihas_ie {
                    skip_protocol_extension_container(r)?;
                }
                if iext {
                    r.skip_extension_additions()?;
                }
                items.push(CriticalityDiagnosticsIeItem {
                    ie_criticality,
                    ie_id,
                    type_of_error,
                });
            }
            Some(items)
        } else {
            None
        };
        if has_ie_ext {
            skip_protocol_extension_container(r)?;
        }
        if ext {
            r.skip_extension_additions()?;
        }
        Ok(Self {
            procedure_code,
            triggering_message,
            procedure_criticality,
            ies_criticality_diagnostics,
        })
    }
}

// ============================================================================
// Unified `S1apIe`, `IeValue` (Typed + Raw), and `ProtocolIeField`
// ============================================================================

/// Strongly-typed S1AP Information Element value union.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum S1apIe {
    MmeUeS1apId(u32),
    EnbUeS1apId(u32),
    Cause(Cause),
    GlobalEnbId(GlobalEnbId),
    EnbName(String),
    MmeName(String),
    SupportedTas(Vec<SupportedTaItem>),
    ServedGummeis(Vec<ServedGummeiItem>),
    RelativeMmeCapacity(u8),
    PagingDrx(PagingDrx),
    TimeToWait(TimeToWait),
    NasPdu(NasPdu),
    Tai(Tai),
    TaiList(Vec<Tai>),
    EutranCgi(EutranCgi),
    STmsi(STmsi),
    Gummei(Gummei),
    RrcEstablishmentCause(RrcEstablishmentCause),
    UeIdentityIndexValue(UeIdentityIndexValue),
    UePagingId(UePagingId),
    CnDomain(CnDomain),
    UeAggregateMaximumBitrate(UeAggregateMaximumBitrate),
    UeSecurityCapabilities(UeSecurityCapabilities),
    NrUeSecurityCapabilities(NrUeSecurityCapabilities),
    SecurityKey(SecurityKey),
    SecurityContext(SecurityContext),
    ERabToBeSetupListCtxtSuReq(Vec<ERabToBeSetupItemCtxtSuReq>),
    ERabSetupListCtxtSuRes(Vec<ERabSetupItemCtxtSuRes>),
    ERabToBeSwitchedDlList(Vec<ERabToBeSwitchedDlItem>),
    ERabToBeSwitchedUlList(Vec<ERabToBeSwitchedUlItem>),
    ERabToBeModifiedListBearerModInd(Vec<ERabToBeModifiedItemBearerModInd>),
    ERabNotToBeModifiedListBearerModInd(Vec<ERabToBeModifiedItemBearerModInd>),
    ERabModifyListBearerModConf(Vec<ERabModifyItemBearerModConf>),
    ERabList(Vec<ERabItem>),
    ResetType(ResetType),
    UeAssociatedLogicalS1ConnectionListResAck(Vec<UeAssociatedLogicalS1ConnectionItem>),
    UeS1apIds(UeS1apIds),
    HandoverRestrictionList(HandoverRestrictionList),
    UeRadioCapability(#[serde(with = "bytes_serde")] Bytes),
    CriticalityDiagnostics(CriticalityDiagnostics),
    ExtendedBitRate(u64),
    SubscriberProfileIdForRfp(u16),
}

impl S1apIe {
    /// Encodes this IE value into its standalone APER Open Type payload bytes.
    pub fn encode(&self) -> Result<Bytes, S1apError> {
        let mut w = AperWriter::new();
        self.encode_into(&mut w)?;
        Ok(w.into_bytes())
    }

    /// Encodes this IE value into an existing `AperWriter`.
    pub fn encode_into(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        match self {
            Self::MmeUeS1apId(v) => write_mme_ue_s1ap_id(w, *v),
            Self::EnbUeS1apId(v) => write_enb_ue_s1ap_id(w, *v),
            Self::Cause(c) => c.encode(w),
            Self::GlobalEnbId(g) => g.encode(w),
            Self::EnbName(s) | Self::MmeName(s) => w.write_printable_string(s, 1, 150, true),
            Self::SupportedTas(items) => {
                w.write_constrained_int(items.len() as u64, 1, 256)?;
                for item in items {
                    item.encode(w)?;
                }
                Ok(())
            }
            Self::ServedGummeis(items) => {
                w.write_constrained_int(items.len() as u64, 1, 8)?;
                for item in items {
                    item.encode(w)?;
                }
                Ok(())
            }
            Self::RelativeMmeCapacity(cap) => w.write_constrained_int(u64::from(*cap), 0, 255),
            Self::PagingDrx(drx) => drx.encode(w),
            Self::TimeToWait(ttw) => ttw.encode(w),
            Self::NasPdu(nas) => w.write_octet_string(&nas.0, None, None, false),
            Self::Tai(tai) => encode_tai(w, tai),
            Self::TaiList(tais) => {
                w.write_constrained_int(tais.len() as u64, 1, 256)?;
                for tai in tais {
                    write_single_container(
                        w,
                        ProtocolIeId::TaiItem.as_u16(),
                        Criticality::Ignore,
                        |iw| {
                            iw.write_bit(false); // TAIItem ext
                            iw.write_bit(false); // TAIItem opt iE-Extensions
                            encode_tai(iw, tai)
                        },
                    )?;
                }
                Ok(())
            }
            Self::EutranCgi(cgi) => cgi.encode(w),
            Self::STmsi(stmsi) => encode_s_tmsi(w, stmsi),
            Self::Gummei(g) => g.encode(w),
            Self::RrcEstablishmentCause(c) => c.encode(w),
            Self::UeIdentityIndexValue(v) => v.encode(w),
            Self::UePagingId(id) => id.encode(w),
            Self::CnDomain(d) => d.encode(w),
            Self::UeAggregateMaximumBitrate(ambr) => ambr.encode(w),
            Self::UeSecurityCapabilities(cap) => cap.encode(w),
            Self::NrUeSecurityCapabilities(cap) => cap.encode(w),
            Self::SecurityKey(key) => key.encode(w),
            Self::SecurityContext(ctx) => ctx.encode(w),
            Self::ERabToBeSetupListCtxtSuReq(items) => {
                w.write_constrained_int(items.len() as u64, 1, 256)?;
                for item in items {
                    write_single_container(
                        w,
                        ProtocolIeId::ERabToBeSetupItemCtxtSuReq.as_u16(),
                        Criticality::Reject,
                        |iw| item.encode(iw),
                    )?;
                }
                Ok(())
            }
            Self::ERabSetupListCtxtSuRes(items) => {
                w.write_constrained_int(items.len() as u64, 1, 256)?;
                for item in items {
                    write_single_container(
                        w,
                        ProtocolIeId::ERabSetupItemCtxtSuRes.as_u16(),
                        Criticality::Ignore,
                        |iw| item.encode(iw),
                    )?;
                }
                Ok(())
            }
            Self::ERabToBeSwitchedDlList(items) => {
                w.write_constrained_int(items.len() as u64, 1, 256)?;
                for item in items {
                    write_single_container(
                        w,
                        ProtocolIeId::ERabToBeSwitchedDlItem.as_u16(),
                        Criticality::Reject,
                        |iw| item.encode(iw),
                    )?;
                }
                Ok(())
            }
            Self::ERabToBeSwitchedUlList(items) => {
                w.write_constrained_int(items.len() as u64, 1, 256)?;
                for item in items {
                    write_single_container(
                        w,
                        ProtocolIeId::ERabToBeSwitchedUlItem.as_u16(),
                        Criticality::Ignore,
                        |iw| item.encode(iw),
                    )?;
                }
                Ok(())
            }
            Self::ERabToBeModifiedListBearerModInd(items) => {
                w.write_constrained_int(items.len() as u64, 1, 256)?;
                for item in items {
                    write_single_container(
                        w,
                        ProtocolIeId::ERabToBeModifiedItemBearerModInd.as_u16(),
                        Criticality::Reject,
                        |iw| item.encode(iw),
                    )?;
                }
                Ok(())
            }
            Self::ERabNotToBeModifiedListBearerModInd(items) => {
                w.write_constrained_int(items.len() as u64, 1, 256)?;
                for item in items {
                    write_single_container(
                        w,
                        ProtocolIeId::ERabNotToBeModifiedItemBearerModInd.as_u16(),
                        Criticality::Reject,
                        |iw| item.encode(iw),
                    )?;
                }
                Ok(())
            }
            Self::ERabModifyListBearerModConf(items) => {
                w.write_constrained_int(items.len() as u64, 1, 256)?;
                for item in items {
                    write_single_container(
                        w,
                        ProtocolIeId::ERabModifyItemBearerModConf.as_u16(),
                        Criticality::Ignore,
                        |iw| item.encode(iw),
                    )?;
                }
                Ok(())
            }
            Self::ERabList(items) => {
                w.write_constrained_int(items.len() as u64, 1, 256)?;
                for item in items {
                    write_single_container(
                        w,
                        ProtocolIeId::ERabItem.as_u16(),
                        Criticality::Ignore,
                        |iw| item.encode(iw),
                    )?;
                }
                Ok(())
            }
            Self::ResetType(rt) => rt.encode(w),
            Self::UeAssociatedLogicalS1ConnectionListResAck(items) => {
                w.write_constrained_int(items.len() as u64, 1, 256)?;
                for item in items {
                    write_single_container(
                        w,
                        ProtocolIeId::UeAssociatedLogicalS1ConnectionItem.as_u16(),
                        Criticality::Ignore,
                        |iw| item.encode(iw),
                    )?;
                }
                Ok(())
            }
            Self::UeS1apIds(ids) => ids.encode(w),
            Self::HandoverRestrictionList(hrl) => hrl.encode(w),
            Self::UeRadioCapability(raw) => w.write_octet_string(raw, None, None, false),
            Self::CriticalityDiagnostics(cd) => cd.encode(w),
            Self::ExtendedBitRate(br) => write_extended_bit_rate(w, *br),
            Self::SubscriberProfileIdForRfp(spid) => {
                w.write_constrained_int(u64::from(*spid), 1, 256)
            }
        }
    }

    /// Decodes an IE's Open Type payload bytes based on its `ProtocolIE-ID`.
    ///
    /// Returns `Ok(Some(ie))` for supported IE IDs, `Ok(None)` for unknown/unmodelled IE IDs
    /// (allowing the caller to preserve them as [`IeValue::Raw`]), or `Err` if a known IE's payload
    /// is malformed or truncated.
    pub fn decode_by_id(id: u16, bytes: &[u8]) -> Result<Option<Self>, S1apError> {
        let Some(ie_id) = ProtocolIeId::from_u16(id) else {
            return Ok(None);
        };
        let mut r = AperReader::new(bytes);
        let decoded = match ie_id {
            ProtocolIeId::MmeUeS1apId => Self::MmeUeS1apId(read_mme_ue_s1ap_id(&mut r)?),
            ProtocolIeId::EnbUeS1apId => Self::EnbUeS1apId(read_enb_ue_s1ap_id(&mut r)?),
            ProtocolIeId::Cause => Self::Cause(Cause::decode(&mut r)?),
            ProtocolIeId::GlobalEnbId => Self::GlobalEnbId(GlobalEnbId::decode(&mut r)?),
            ProtocolIeId::EnbName => Self::EnbName(r.read_printable_string(1, 150, true)?),
            ProtocolIeId::MmeName => Self::MmeName(r.read_printable_string(1, 150, true)?),
            ProtocolIeId::SupportedTas => {
                let cnt = r.read_constrained_int(1, 256)? as usize;
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    items.push(SupportedTaItem::decode(&mut r)?);
                }
                Self::SupportedTas(items)
            }
            ProtocolIeId::ServedGummeis => {
                let cnt = r.read_constrained_int(1, 8)? as usize;
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    items.push(ServedGummeiItem::decode(&mut r)?);
                }
                Self::ServedGummeis(items)
            }
            ProtocolIeId::RelativeMmeCapacity => {
                Self::RelativeMmeCapacity(r.read_constrained_int(0, 255)? as u8)
            }
            ProtocolIeId::PagingDrx | ProtocolIeId::DefaultPagingDrx => {
                Self::PagingDrx(PagingDrx::decode(&mut r)?)
            }
            ProtocolIeId::TimeToWait => Self::TimeToWait(TimeToWait::decode(&mut r)?),
            ProtocolIeId::NasPdu => {
                Self::NasPdu(NasPdu(Bytes::from(r.read_octet_string(None, None, false)?)))
            }
            ProtocolIeId::Tai => Self::Tai(decode_tai(&mut r)?),
            ProtocolIeId::TaiList => {
                let cnt = r.read_constrained_int(1, 256)? as usize;
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    items.push(read_single_container(
                        &mut r,
                        ProtocolIeId::TaiItem.as_u16(),
                        |ir| {
                            let ext = ir.read_bit()?;
                            let has_ie_ext = ir.read_bit()?;
                            let tai = decode_tai(ir)?;
                            if has_ie_ext {
                                skip_protocol_extension_container(ir)?;
                            }
                            if ext {
                                ir.skip_extension_additions()?;
                            }
                            Ok(tai)
                        },
                    )?);
                }
                Self::TaiList(items)
            }
            ProtocolIeId::EutranCgi => Self::EutranCgi(EutranCgi::decode(&mut r)?),
            ProtocolIeId::STmsi => Self::STmsi(decode_s_tmsi(&mut r)?),
            ProtocolIeId::GummeiId => Self::Gummei(Gummei::decode(&mut r)?),
            ProtocolIeId::RrcEstablishmentCause => {
                Self::RrcEstablishmentCause(RrcEstablishmentCause::decode(&mut r)?)
            }
            ProtocolIeId::UeIdentityIndexValue => {
                Self::UeIdentityIndexValue(UeIdentityIndexValue::decode(&mut r)?)
            }
            ProtocolIeId::UePagingId => Self::UePagingId(UePagingId::decode(&mut r)?),
            ProtocolIeId::CnDomain => Self::CnDomain(CnDomain::decode(&mut r)?),
            ProtocolIeId::UeAggregateMaximumBitrate => {
                Self::UeAggregateMaximumBitrate(UeAggregateMaximumBitrate::decode(&mut r)?)
            }
            ProtocolIeId::UeSecurityCapabilities => {
                Self::UeSecurityCapabilities(UeSecurityCapabilities::decode(&mut r)?)
            }
            ProtocolIeId::NrUeSecurityCapabilities => {
                Self::NrUeSecurityCapabilities(NrUeSecurityCapabilities::decode(&mut r)?)
            }
            ProtocolIeId::SecurityKey => Self::SecurityKey(SecurityKey::decode(&mut r)?),
            ProtocolIeId::SecurityContext => {
                Self::SecurityContext(SecurityContext::decode(&mut r)?)
            }
            ProtocolIeId::ERabToBeSetupListCtxtSuReq => {
                let cnt = r.read_constrained_int(1, 256)? as usize;
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    items.push(read_single_container(
                        &mut r,
                        ProtocolIeId::ERabToBeSetupItemCtxtSuReq.as_u16(),
                        ERabToBeSetupItemCtxtSuReq::decode,
                    )?);
                }
                Self::ERabToBeSetupListCtxtSuReq(items)
            }
            ProtocolIeId::ERabSetupListCtxtSuRes => {
                let cnt = r.read_constrained_int(1, 256)? as usize;
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    items.push(read_single_container(
                        &mut r,
                        ProtocolIeId::ERabSetupItemCtxtSuRes.as_u16(),
                        ERabSetupItemCtxtSuRes::decode,
                    )?);
                }
                Self::ERabSetupListCtxtSuRes(items)
            }
            ProtocolIeId::ERabToBeSwitchedDlList => {
                let cnt = r.read_constrained_int(1, 256)? as usize;
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    items.push(read_single_container(
                        &mut r,
                        ProtocolIeId::ERabToBeSwitchedDlItem.as_u16(),
                        ERabToBeSwitchedDlItem::decode,
                    )?);
                }
                Self::ERabToBeSwitchedDlList(items)
            }
            ProtocolIeId::ERabToBeSwitchedUlList => {
                let cnt = r.read_constrained_int(1, 256)? as usize;
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    items.push(read_single_container(
                        &mut r,
                        ProtocolIeId::ERabToBeSwitchedUlItem.as_u16(),
                        ERabToBeSwitchedUlItem::decode,
                    )?);
                }
                Self::ERabToBeSwitchedUlList(items)
            }
            ProtocolIeId::ERabToBeModifiedListBearerModInd => {
                let cnt = r.read_constrained_int(1, 256)? as usize;
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    items.push(read_single_container(
                        &mut r,
                        ProtocolIeId::ERabToBeModifiedItemBearerModInd.as_u16(),
                        ERabToBeModifiedItemBearerModInd::decode,
                    )?);
                }
                Self::ERabToBeModifiedListBearerModInd(items)
            }
            ProtocolIeId::ERabNotToBeModifiedListBearerModInd => {
                let cnt = r.read_constrained_int(1, 256)? as usize;
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    items.push(read_single_container(
                        &mut r,
                        ProtocolIeId::ERabNotToBeModifiedItemBearerModInd.as_u16(),
                        ERabToBeModifiedItemBearerModInd::decode,
                    )?);
                }
                Self::ERabNotToBeModifiedListBearerModInd(items)
            }
            ProtocolIeId::ERabModifyListBearerModConf => {
                let cnt = r.read_constrained_int(1, 256)? as usize;
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    items.push(read_single_container(
                        &mut r,
                        ProtocolIeId::ERabModifyItemBearerModConf.as_u16(),
                        ERabModifyItemBearerModConf::decode,
                    )?);
                }
                Self::ERabModifyListBearerModConf(items)
            }
            ProtocolIeId::ERabFailedToSetupListCtxtSuRes
            | ProtocolIeId::ERabFailedToSetupListBearerSuRes
            | ProtocolIeId::ERabFailedToModifyList
            | ProtocolIeId::ERabToBeReleasedList
            | ProtocolIeId::ERabFailedToReleaseList
            | ProtocolIeId::ERabReleasedList
            | ProtocolIeId::ERabFailedToModifyListBearerModConf
            | ProtocolIeId::ERabToBeReleasedListBearerModConf
            | ProtocolIeId::ERabtoReleaseListHoCmd => {
                let cnt = r.read_constrained_int(1, 256)? as usize;
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    items.push(read_single_container(
                        &mut r,
                        ProtocolIeId::ERabItem.as_u16(),
                        ERabItem::decode,
                    )?);
                }
                Self::ERabList(items)
            }
            ProtocolIeId::ResetType => Self::ResetType(ResetType::decode(&mut r)?),
            ProtocolIeId::UeAssociatedLogicalS1ConnectionListResAck => {
                let cnt = r.read_constrained_int(1, 256)? as usize;
                let mut items = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    items.push(read_single_container(
                        &mut r,
                        ProtocolIeId::UeAssociatedLogicalS1ConnectionItem.as_u16(),
                        UeAssociatedLogicalS1ConnectionItem::decode,
                    )?);
                }
                Self::UeAssociatedLogicalS1ConnectionListResAck(items)
            }
            ProtocolIeId::UeS1apIds => Self::UeS1apIds(UeS1apIds::decode(&mut r)?),
            ProtocolIeId::HandoverRestrictionList => {
                Self::HandoverRestrictionList(HandoverRestrictionList::decode(&mut r)?)
            }
            ProtocolIeId::UeRadioCapability => {
                Self::UeRadioCapability(Bytes::from(r.read_octet_string(None, None, false)?))
            }
            ProtocolIeId::CriticalityDiagnostics => {
                Self::CriticalityDiagnostics(CriticalityDiagnostics::decode(&mut r)?)
            }
            ProtocolIeId::ExtendedUeAggregateMaximumBitRateDl
            | ProtocolIeId::ExtendedUeAggregateMaximumBitRateUl => {
                Self::ExtendedBitRate(read_extended_bit_rate(&mut r)?)
            }
            ProtocolIeId::SubscriberProfileIdForRfp => {
                Self::SubscriberProfileIdForRfp(r.read_constrained_int(1, 256)? as u16)
            }
            _ => return Ok(None),
        };
        Ok(Some(decoded))
    }
}

/// Dual-layer IE payload container supporting both strongly-typed S1AP IEs and raw Open Type bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IeValue {
    /// Normal typed path with compile-time field guarantees.
    Typed(S1apIe),
    /// Raw APER Open Type payload bytes for unknown vendor IEs or `mme-fault` IE tampering/injection.
    Raw(#[serde(with = "bytes_serde")] Bytes),
}

impl IeValue {
    /// Encodes the IE value into its APER Open Type payload bytes.
    pub fn encode(&self) -> Result<Bytes, S1apError> {
        match self {
            Self::Typed(ie) => ie.encode(),
            Self::Raw(bytes) => Ok(bytes.clone()),
        }
    }

    /// Returns a reference to the typed `S1apIe` if this is `IeValue::Typed`.
    pub fn as_typed(&self) -> Option<&S1apIe> {
        match self {
            Self::Typed(ie) => Some(ie),
            Self::Raw(_) => None,
        }
    }

    /// Returns a mutable reference to the typed `S1apIe` if this is `IeValue::Typed`.
    pub fn as_typed_mut(&mut self) -> Option<&mut S1apIe> {
        match self {
            Self::Typed(ie) => Some(ie),
            Self::Raw(_) => None,
        }
    }

    /// Returns the raw payload bytes if this is `IeValue::Raw`.
    pub fn as_raw(&self) -> Option<&Bytes> {
        match self {
            Self::Raw(b) => Some(b),
            Self::Typed(_) => None,
        }
    }
}

/// A single `ProtocolIE-Field` inside an S1AP message's `protocolIEs` container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolIeField {
    pub id: u16,
    pub criticality: Criticality,
    pub value: IeValue,
}

impl ProtocolIeField {
    /// Constructs a typed `ProtocolIeField` using a known `ProtocolIeId`.
    pub fn new(id: ProtocolIeId, criticality: Criticality, ie: S1apIe) -> Self {
        Self {
            id: id.as_u16(),
            criticality,
            value: IeValue::Typed(ie),
        }
    }

    /// Constructs a raw `ProtocolIeField` (e.g., for fault injection or unknown vendor IEs).
    pub fn raw(id: u16, criticality: Criticality, raw_bytes: impl Into<Bytes>) -> Self {
        Self {
            id,
            criticality,
            value: IeValue::Raw(raw_bytes.into()),
        }
    }

    /// Encodes this `ProtocolIE-Field` into an `AperWriter`.
    pub fn encode(&self, w: &mut AperWriter) -> Result<(), S1apError> {
        w.write_constrained_int(u64::from(self.id), 0, 65_535)?;
        write_criticality(w, self.criticality)?;
        let open_bytes = self.value.encode()?;
        w.write_open_type(&open_bytes)
    }

    /// Decodes a `ProtocolIE-Field` from an `AperReader`.
    ///
    /// Unknown IE IDs are preserved losslessly as `IeValue::Raw(Bytes)`.
    pub fn decode(r: &mut AperReader<'_>) -> Result<Self, S1apError> {
        let id = r.read_constrained_int(0, 65_535)? as u16;
        let criticality = read_criticality(r)?;
        let open_bytes = r.read_open_type()?;
        let value = match S1apIe::decode_by_id(id, &open_bytes)? {
            Some(typed) => IeValue::Typed(typed),
            None => IeValue::Raw(open_bytes),
        };
        Ok(Self {
            id,
            criticality,
            value,
        })
    }
}
