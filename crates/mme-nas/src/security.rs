//! 3GPP TS 24.301 §4.4 / §9.2 NAS Security Protection Envelope and `NasSecurityState`.
//!
//! Implements Encrypt-then-MAC (`SecHdr = 2 / 4`), Integrity-only (`SecHdr = 1 / 3`),
//! 32-bit NAS COUNT tracking with 8-bit SN wraparound, and `Service Request` (`SecHdr = 12`)
//! 5-bit Short SN + 16-bit Short MAC verification backed by `mme-crypto`.

use bytes::{BufMut, Bytes, BytesMut};
use mme_common::{CipheringAlgorithm, IntegrityAlgorithm};
use mme_crypto::{nas_cipher, nas_integrity_mac, nas_short_mac, NasDirection};
use serde::{Deserialize, Serialize};

use crate::emm::EmmMessage;
use crate::error::NasError;
use crate::esm::EsmMessage;
use crate::ies::{ProtocolDiscriminator, SecurityHeaderType};
use crate::reader::NasReader;

/// Plain (unprotected or already decrypted) EMM or ESM NAS message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlainNasMessage {
    Emm(EmmMessage),
    Esm(EsmMessage),
}

impl PlainNasMessage {
    /// Encodes this plain EMM or ESM message into wire bytes.
    pub fn encode(&self) -> Result<Bytes, NasError> {
        match self {
            Self::Emm(m) => m.encode(),
            Self::Esm(m) => m.encode(),
        }
    }

    /// Decodes a plain EMM (`PD = 0x7, SecHdr = 0`) or ESM (`PD = 0x2`) message.
    pub fn decode(wire: &[u8]) -> Result<Self, NasError> {
        let Some(&b0) = wire.first() else {
            return Err(NasError::Truncated {
                expected: 1,
                actual: 0,
                context: "Plain NAS header octet 1",
            });
        };
        match ProtocolDiscriminator::from_u8(b0 & 0x0F)? {
            ProtocolDiscriminator::Esm => Ok(Self::Esm(EsmMessage::decode(wire)?)),
            ProtocolDiscriminator::Emm => Ok(Self::Emm(EmmMessage::decode(wire)?)),
        }
    }
}

/// Standard security-protected NAS envelope (`SecHdr = 1..=4`, TS 24.301 §9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedNasEnvelope {
    /// Outer security header type (`1`, `2`, `3`, or `4`).
    pub security_header: SecurityHeaderType,
    /// 32-bit Message Authentication Code (`MAC-I`).
    pub mac: [u8; 4],
    /// 8-bit NAS Sequence Number (low 8 bits of 32-bit NAS COUNT).
    pub seq_num: u8,
    /// Inner NAS payload (plaintext for `SecHdr = 1/3`; ciphered for `SecHdr = 2/4`).
    pub payload: Vec<u8>,
}

impl ProtectedNasEnvelope {
    /// Encodes this protected envelope into wire bytes (`6 + payload.len()` octets).
    pub fn encode(&self) -> Result<Bytes, NasError> {
        if !self.security_header.is_protected_envelope() {
            return Err(NasError::SecurityContextMismatch {
                reason: format!(
                    "ProtectedNasEnvelope requires SecHdr 1..=4, got {:?}",
                    self.security_header
                ),
            });
        }
        let mut buf = BytesMut::with_capacity(6 + self.payload.len());
        buf.put_u8((self.security_header.as_u8() << 4) | ProtocolDiscriminator::Emm.as_u8());
        buf.put_slice(&self.mac);
        buf.put_u8(self.seq_num);
        buf.put_slice(&self.payload);
        Ok(buf.freeze())
    }

    /// Decodes a security-protected NAS envelope (`SecHdr = 1..=4`) without cryptographic verification.
    pub fn decode(wire: &[u8]) -> Result<Self, NasError> {
        let mut r = NasReader::new(wire);
        let b0 = r.read_u8("Protected NAS header octet 1")?;
        let pd = ProtocolDiscriminator::from_u8(b0 & 0x0F)?;
        if pd != ProtocolDiscriminator::Emm {
            return Err(NasError::InvalidProtocolDiscriminator(b0 & 0x0F));
        }
        let security_header = SecurityHeaderType::from_u8((b0 >> 4) & 0x0F)?;
        if !security_header.is_protected_envelope() {
            return Err(NasError::SecurityContextMismatch {
                reason: format!("expected SecHdr 1..=4, got {security_header:?}"),
            });
        }
        let mac = r.read_array::<4>("Protected NAS MAC-I")?;
        let seq_num = r.read_u8("Protected NAS SN")?;
        let payload = r.remaining_slice().to_vec();
        Ok(Self {
            security_header,
            mac,
            seq_num,
            payload,
        })
    }

    /// Decodes the inner payload as a [`PlainNasMessage`] when this envelope is integrity-only
    /// (`SecHdr = 1` or `3`, e.g., `Security Mode Command`).
    pub fn decode_plain_inner(&self) -> Result<PlainNasMessage, NasError> {
        if self.security_header.is_ciphered() {
            return Err(NasError::SecurityContextMismatch {
                reason: format!(
                    "cannot decode ciphered payload ({:?}) without decryption",
                    self.security_header
                ),
            });
        }
        PlainNasMessage::decode(&self.payload)
    }

    /// Returns the integrity-input byte buffer `NAS_SN || payload` (TS 24.301 §4.4.4.3).
    pub fn mac_input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.payload.len());
        out.push(self.seq_num);
        out.extend_from_slice(&self.payload);
        out
    }
}

/// Short-header NAS `Service Request` message (`SecHdr = 0xc`, 4 octets total, TS 24.301 §8.2.25).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServiceRequestMessage {
    /// 3-bit Key Set Identifier (`0..=7`).
    pub ksi: u8,
    /// 5-bit Short Sequence Number (`0..=31`).
    pub seq_num_short: u8,
    /// 16-bit Short MAC (2 LSB octets of 32-bit MAC-I over octets 1..2).
    pub short_mac: [u8; 2],
}

impl ServiceRequestMessage {
    /// Encodes the 4-octet Service Request wire representation.
    pub fn encode(&self) -> Result<Bytes, NasError> {
        if self.ksi > 0x07 {
            return Err(NasError::InvalidIeValue {
                ie: "ServiceRequest KSI",
                reason: format!("KSI {} exceeds 3-bit range 0..=7", self.ksi),
            });
        }
        if self.seq_num_short > 0x1F {
            return Err(NasError::InvalidIeValue {
                ie: "ServiceRequest Short SN",
                reason: format!(
                    "seq_num_short {} exceeds 5-bit range 0..=31",
                    self.seq_num_short
                ),
            });
        }
        let header = self.mac_input_octets();
        Ok(Bytes::copy_from_slice(&[
            header[0],
            header[1],
            self.short_mac[0],
            self.short_mac[1],
        ]))
    }

    /// Decodes a 4-octet `Service Request` (`0xc7 ...`).
    pub fn decode(wire: &[u8]) -> Result<Self, NasError> {
        let mut r = NasReader::new(wire);
        let b0 = r.read_u8("Service Request octet 1")?;
        let pd = ProtocolDiscriminator::from_u8(b0 & 0x0F)?;
        if pd != ProtocolDiscriminator::Emm {
            return Err(NasError::InvalidProtocolDiscriminator(b0 & 0x0F));
        }
        let sec_hdr = SecurityHeaderType::from_u8((b0 >> 4) & 0x0F)?;
        if sec_hdr != SecurityHeaderType::ServiceRequest {
            return Err(NasError::SecurityContextMismatch {
                reason: format!("expected SecHdr ServiceRequest (12), got {sec_hdr:?}"),
            });
        }
        let b1 = r.read_u8("Service Request KSI and Short SN")?;
        let short_mac = r.read_array::<2>("Service Request Short MAC")?;
        Ok(Self {
            ksi: (b1 >> 5) & 0x07,
            seq_num_short: b1 & 0x1F,
            short_mac,
        })
    }

    /// Returns the first 2 octets (`[0xc7, (ksi << 5) | seq_num_short]`) hashed for Short MAC.
    pub const fn mac_input_octets(&self) -> [u8; 2] {
        let b0 =
            (SecurityHeaderType::ServiceRequest.as_u8() << 4) | ProtocolDiscriminator::Emm.as_u8();
        let b1 = ((self.ksi & 0x07) << 5) | (self.seq_num_short & 0x1F);
        [b0, b1]
    }
}

impl From<ServiceRequestMessage> for EmmMessage {
    fn from(sr: ServiceRequestMessage) -> Self {
        Self::ServiceRequest {
            ksi: sr.ksi,
            seq_num_short: sr.seq_num_short,
            short_mac: sr.short_mac,
        }
    }
}

/// Top-level decoded NAS PDU (TS 24.301 §9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum NasPdu {
    /// Unprotected plain EMM (`0x07 ...`) or ESM (`0x_2 ...`) message.
    Plain(PlainNasMessage),
    /// Standard security-protected envelope (`SecHdr = 1..=4`).
    Protected(ProtectedNasEnvelope),
    /// Special short-header `Service Request` (`SecHdr = 0xc`, 4 bytes).
    ServiceRequest(ServiceRequestMessage),
}

impl NasPdu {
    /// Encodes this top-level NAS PDU to wire bytes.
    pub fn encode(&self) -> Result<Bytes, NasError> {
        match self {
            Self::Plain(m) => m.encode(),
            Self::Protected(env) => env.encode(),
            Self::ServiceRequest(sr) => sr.encode(),
        }
    }

    /// Decodes any top-level NAS PDU (plain EMM/ESM, protected envelope, or Service Request).
    pub fn decode(wire: &[u8]) -> Result<Self, NasError> {
        let Some(&b0) = wire.first() else {
            return Err(NasError::Truncated {
                expected: 1,
                actual: 0,
                context: "NAS PDU octet 1",
            });
        };
        let pd = ProtocolDiscriminator::from_u8(b0 & 0x0F)?;
        // Per TS 24.301 §9.2, ESM messages carry the 4-bit EBI (not a Security Header Type)
        // in the high nibble of octet 1.
        if pd == ProtocolDiscriminator::Esm {
            return Ok(Self::Plain(PlainNasMessage::Esm(EsmMessage::decode(wire)?)));
        }

        let sec_hdr = SecurityHeaderType::from_u8((b0 >> 4) & 0x0F)?;
        match sec_hdr {
            SecurityHeaderType::Plain => {
                Ok(Self::Plain(PlainNasMessage::Emm(EmmMessage::decode(wire)?)))
            }
            SecurityHeaderType::ServiceRequest => {
                Ok(Self::ServiceRequest(ServiceRequestMessage::decode(wire)?))
            }
            SecurityHeaderType::IntegrityProtected
            | SecurityHeaderType::IntegrityProtectedAndCiphered
            | SecurityHeaderType::IntegrityProtectedNewSecCtx
            | SecurityHeaderType::IntegrityProtectedAndCipheredNewSecCtx => {
                Ok(Self::Protected(ProtectedNasEnvelope::decode(wire)?))
            }
        }
    }
}

/// Result of unprotecting an incoming NAS PDU via [`NasSecurityState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnprotectedNas {
    /// Outer security header type received on the wire.
    pub security_header: SecurityHeaderType,
    /// Full 32-bit NAS COUNT used to verify and decrypt this message.
    pub count: u32,
    /// `true` if a MAC-I or Short MAC was present and verified cleanly; `false` for plain NAS.
    pub mac_verified: bool,
    /// Decoded inner (or plain) NAS message.
    pub pdu: PlainNasMessage,
}

/// Active EPS NAS security context tracking keys, algorithms, and 32-bit UL/DL NAS COUNTs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NasSecurityState {
    pub knas_enc: [u8; 16],
    pub knas_int: [u8; 16],
    pub ciphering: CipheringAlgorithm,
    pub integrity: IntegrityAlgorithm,
    /// Next expected 32-bit Uplink NAS COUNT (`NAS_OVERFLOW || NAS_SN`).
    pub ul_count: u32,
    /// Next 32-bit Downlink NAS COUNT to assign on transmission (`NAS_OVERFLOW || NAS_SN`).
    pub dl_count: u32,
    /// EPS Key Set Identifier (`0..=6` for an active native context).
    pub ksi: u8,
}

impl NasSecurityState {
    /// Creates a fresh NAS security context with `ul_count = 0` and `dl_count = 0`.
    pub const fn new(
        knas_enc: [u8; 16],
        knas_int: [u8; 16],
        ciphering: CipheringAlgorithm,
        integrity: IntegrityAlgorithm,
        ksi: u8,
    ) -> Self {
        Self {
            knas_enc,
            knas_int,
            ciphering,
            integrity,
            ul_count: 0,
            dl_count: 0,
            ksi,
        }
    }

    /// Protects a Downlink (MME -> UE) plain NAS message with integrity (`SecHdr = 1/3`)
    /// or Encrypt-then-MAC (`SecHdr = 2/4`), incrementing `self.dl_count` on success.
    pub fn protect_dl(
        &mut self,
        sec_hdr: SecurityHeaderType,
        plain_nas: &[u8],
    ) -> Result<Bytes, NasError> {
        let out = self.protect_direction(sec_hdr, plain_nas, self.dl_count, NasDirection::Downlink)?;
        self.dl_count = self.dl_count.wrapping_add(1);
        Ok(out)
    }

    /// Protects an Uplink (UE -> MME) plain NAS message (useful for UE simulators & testing),
    /// incrementing `self.ul_count` on success.
    pub fn protect_ul(
        &mut self,
        sec_hdr: SecurityHeaderType,
        plain_nas: &[u8],
    ) -> Result<Bytes, NasError> {
        let out = self.protect_direction(sec_hdr, plain_nas, self.ul_count, NasDirection::Uplink)?;
        self.ul_count = self.ul_count.wrapping_add(1);
        Ok(out)
    }

    /// Builds a cryptographically signed Uplink `Service Request` (`SecHdr = 12`) using
    /// the current `self.ul_count` and `self.ksi`, incrementing `self.ul_count`.
    pub fn build_service_request(&mut self) -> Result<ServiceRequestMessage, NasError> {
        if self.ksi > 0x07 {
            return Err(NasError::InvalidIeValue {
                ie: "ServiceRequest KSI",
                reason: format!("KSI {} exceeds 3-bit range 0..=7", self.ksi),
            });
        }
        let count = self.ul_count;
        let seq_num_short = (count & 0x1F) as u8;
        let mut msg = ServiceRequestMessage {
            ksi: self.ksi & 0x07,
            seq_num_short,
            short_mac: [0, 0],
        };
        let header = msg.mac_input_octets();
        msg.short_mac = nas_short_mac(self.integrity, &self.knas_int, count, &header);
        self.ul_count = self.ul_count.wrapping_add(1);
        Ok(msg)
    }

    /// Unprotects an Uplink (UE -> MME) NAS PDU:
    /// - Estimates 32-bit `ul_count` from the 8-bit SN (or 5-bit Short SN for `ServiceRequest`)
    ///   handling wraparound (`254 -> 255 -> 0 -> 1`).
    /// - Verifies MAC-I (or Short MAC) **before** decrypting (`SecHdr = 2/4`, Encrypt-then-MAC).
    /// - Updates `self.ul_count` to `estimated_count + 1` only after MAC verification succeeds.
    pub fn unprotect_ul(&mut self, wire: &[u8]) -> Result<UnprotectedNas, NasError> {
        let pdu = NasPdu::decode(wire)?;
        match pdu {
            NasPdu::Plain(plain) => Ok(UnprotectedNas {
                security_header: SecurityHeaderType::Plain,
                count: self.ul_count,
                mac_verified: false,
                pdu: plain,
            }),
            NasPdu::ServiceRequest(sr) => {
                let estimated_count = estimate_count_5bit(self.ul_count, sr.seq_num_short);
                let header = sr.mac_input_octets();
                let expected = nas_short_mac(self.integrity, &self.knas_int, estimated_count, &header);
                if !ct_eq(&expected, &sr.short_mac) {
                    return Err(NasError::ShortMacVerificationFailed {
                        expected,
                        actual: sr.short_mac,
                    });
                }
                self.ul_count = estimated_count.wrapping_add(1);
                Ok(UnprotectedNas {
                    security_header: SecurityHeaderType::ServiceRequest,
                    count: estimated_count,
                    mac_verified: true,
                    pdu: PlainNasMessage::Emm(sr.into()),
                })
            }
            NasPdu::Protected(env) => {
                let estimated_count = estimate_count_8bit(self.ul_count, env.seq_num);
                let inner_bytes = self.verify_and_decrypt_envelope(
                    &env,
                    estimated_count,
                    NasDirection::Uplink,
                )?;
                self.ul_count = estimated_count.wrapping_add(1);
                let decoded = PlainNasMessage::decode(&inner_bytes)?;
                Ok(UnprotectedNas {
                    security_header: env.security_header,
                    count: estimated_count,
                    mac_verified: true,
                    pdu: decoded,
                })
            }
        }
    }

    /// Unprotects a Downlink (MME -> UE) NAS PDU (useful for UE simulators & testing),
    /// verifying MAC-I before decrypting and advancing `self.dl_count`.
    pub fn unprotect_dl(&mut self, wire: &[u8]) -> Result<UnprotectedNas, NasError> {
        let pdu = NasPdu::decode(wire)?;
        match pdu {
            NasPdu::Plain(plain) => Ok(UnprotectedNas {
                security_header: SecurityHeaderType::Plain,
                count: self.dl_count,
                mac_verified: false,
                pdu: plain,
            }),
            NasPdu::ServiceRequest(_) => Err(NasError::SecurityContextMismatch {
                reason: "ServiceRequest is uplink-only and invalid on downlink".to_string(),
            }),
            NasPdu::Protected(env) => {
                let estimated_count = estimate_count_8bit(self.dl_count, env.seq_num);
                let inner_bytes = self.verify_and_decrypt_envelope(
                    &env,
                    estimated_count,
                    NasDirection::Downlink,
                )?;
                self.dl_count = estimated_count.wrapping_add(1);
                let decoded = PlainNasMessage::decode(&inner_bytes)?;
                Ok(UnprotectedNas {
                    security_header: env.security_header,
                    count: estimated_count,
                    mac_verified: true,
                    pdu: decoded,
                })
            }
        }
    }

    fn protect_direction(
        &self,
        sec_hdr: SecurityHeaderType,
        plain_nas: &[u8],
        count: u32,
        direction: NasDirection,
    ) -> Result<Bytes, NasError> {
        if !sec_hdr.is_protected_envelope() {
            return Err(NasError::SecurityContextMismatch {
                reason: format!("protect requires SecHdr 1..=4, got {sec_hdr:?}"),
            });
        }
        let sn = (count & 0xFF) as u8;
        let payload = if sec_hdr.is_ciphered() {
            nas_cipher(
                self.ciphering,
                &self.knas_enc,
                count,
                0,
                direction.as_u8(),
                plain_nas,
            )
        } else {
            plain_nas.to_vec()
        };

        let mut mac_input = Vec::with_capacity(1 + payload.len());
        mac_input.push(sn);
        mac_input.extend_from_slice(&payload);
        let mac = nas_integrity_mac(
            self.integrity,
            &self.knas_int,
            count,
            0,
            direction.as_u8(),
            &mac_input,
        );

        let env = ProtectedNasEnvelope {
            security_header: sec_hdr,
            mac,
            seq_num: sn,
            payload,
        };
        env.encode()
    }

    fn verify_and_decrypt_envelope(
        &self,
        env: &ProtectedNasEnvelope,
        count: u32,
        direction: NasDirection,
    ) -> Result<Vec<u8>, NasError> {
        let mac_input = env.mac_input();
        let expected = nas_integrity_mac(
            self.integrity,
            &self.knas_int,
            count,
            0,
            direction.as_u8(),
            &mac_input,
        );
        if !ct_eq(&expected, &env.mac) {
            return Err(NasError::MacVerificationFailed {
                expected,
                actual: env.mac,
            });
        }

        if env.security_header.is_ciphered() {
            Ok(nas_cipher(
                self.ciphering,
                &self.knas_enc,
                count,
                0,
                direction.as_u8(),
                &env.payload,
            ))
        } else {
            Ok(env.payload.clone())
        }
    }
}

/// Estimates the 32-bit NAS COUNT from an 8-bit received SN given the next expected count.
#[inline]
pub fn estimate_count_8bit(expected_next: u32, rx_sn: u8) -> u32 {
    let expected_sn = (expected_next & 0xFF) as u8;
    let base = expected_next & !0xFF;
    if rx_sn >= expected_sn {
        base | u32::from(rx_sn)
    } else {
        base.wrapping_add(256) | u32::from(rx_sn)
    }
}

/// Estimates the 32-bit NAS COUNT from a 5-bit `Service Request` Short SN.
#[inline]
pub fn estimate_count_5bit(expected_next: u32, rx_short_sn: u8) -> u32 {
    let rx_sn = rx_short_sn & 0x1F;
    let expected_sn = (expected_next & 0x1F) as u8;
    let base = expected_next & !0x1F;
    if rx_sn >= expected_sn {
        base | u32::from(rx_sn)
    } else {
        base.wrapping_add(32) | u32::from(rx_sn)
    }
}

#[inline]
fn ct_eq<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut diff = 0u8;
    for i in 0..N {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
