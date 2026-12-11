//! 3GPP TS 33.401 Annex A Key Derivation Function (KDF) using HMAC-SHA-256.
//!
//! All EPS keys are derived via:
//! `DerivedKey = HMAC-SHA256(Key, S)`
//! where `S = FC (1 byte) || P0 || L0 (2 bytes BE) || P1 || L1 (2 bytes BE) || ...`.

use hmac::{Hmac, Mac};
use mme_common::{CipheringAlgorithm, IntegrityAlgorithm};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// FC for `K_ASME` derivation (TS 33.401 Annex A.2).
pub const FC_KASME: u8 = 0x10;
/// FC for `K_eNB` initial derivation (TS 33.401 Annex A.3).
pub const FC_KENB: u8 = 0x11;
/// FC for `NH` (Next Hop) derivation (TS 33.401 Annex A.4).
pub const FC_NH: u8 = 0x12;
/// FC for `K_eNB*` handover derivation (TS 33.401 Annex A.5).
pub const FC_KENB_STAR: u8 = 0x13;
/// FC for algorithm key derivation (`K_NASenc`, `K_NASint`, `K_RRCenc`, `K_RRCint`, `K_UPenc`)
/// (TS 33.401 Annex A.7).
pub const FC_ALGORITHM_KEY: u8 = 0x15;

/// Algorithm type distinguisher for `N-NAS-enc-alg` (TS 33.401 Annex A.7 Table A.7-1).
pub const ALG_TYPE_NAS_ENC: u8 = 0x01;
/// Algorithm type distinguisher for `N-NAS-int-alg` (TS 33.401 Annex A.7 Table A.7-1).
pub const ALG_TYPE_NAS_INT: u8 = 0x02;

/// Generic 3GPP TS 33.220 / TS 33.401 Annex A HMAC-SHA-256 KDF.
///
/// Computes `HMAC-SHA256(key, S)` where:
/// `S = fc || params[0] || (params[0].len() as u16 BE) || params[1] || ...`
///
/// Panic-free for all key lengths and parameter lists.
pub fn kdf(key: &[u8], fc: u8, params: &[&[u8]]) -> [u8; 32] {
    if let Ok(mut mac) = HmacSha256::new_from_slice(key) {
        mac.update(&[fc]);
        for p in params {
            mac.update(p);
            let len_be = (p.len() as u16).to_be_bytes();
            mac.update(&len_be);
        }
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    } else {
        // RFC 2104 fallback (HmacSha256::new_from_slice accepts arbitrary lengths, so this
        // branch is unreachable in practice and guarantees zero panics).
        hmac_sha256_fallback(key, fc, params)
    }
}

fn hmac_sha256_fallback(key: &[u8], fc: u8, params: &[&[u8]]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update([fc]);
    for p in params {
        inner.update(p);
        inner.update((p.len() as u16).to_be_bytes());
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

/// Derives 256-bit `K_ASME` per 3GPP TS 33.401 Annex A.2.
///
/// - Key: `CK || IK` (32 bytes)
/// - FC: `0x10`
/// - P0: `sn_id` (3-byte PLMN TBCD)
/// - P1: `sqn_xor_ak` (6 bytes)
pub fn derive_kasme(
    ck: &[u8; 16],
    ik: &[u8; 16],
    sn_id: &[u8; 3],
    sqn_xor_ak: &[u8; 6],
) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(ck);
    key[16..].copy_from_slice(ik);
    kdf(&key, FC_KASME, &[sn_id, sqn_xor_ak])
}

/// Derives 128-bit `K_NASenc` (lowest 128 bits of 256-bit KDF output) per TS 33.401 Annex A.7.
///
/// - Key: `K_ASME` (32 bytes)
/// - FC: `0x15`
/// - P0: `0x01` (`N-NAS-enc-alg`)
/// - P1: `algo.as_u8()`
pub fn derive_knas_enc(kasme: &[u8; 32], algo: CipheringAlgorithm) -> [u8; 16] {
    let full = kdf(kasme, FC_ALGORITHM_KEY, &[&[ALG_TYPE_NAS_ENC], &[algo.as_u8()]]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[16..32]);
    out
}

/// Derives 128-bit `K_NASint` (lowest 128 bits of 256-bit KDF output) per TS 33.401 Annex A.7.
///
/// - Key: `K_ASME` (32 bytes)
/// - FC: `0x15`
/// - P0: `0x02` (`N-NAS-int-alg`)
/// - P1: `algo.as_u8()`
pub fn derive_knas_int(kasme: &[u8; 32], algo: IntegrityAlgorithm) -> [u8; 16] {
    let full = kdf(kasme, FC_ALGORITHM_KEY, &[&[ALG_TYPE_NAS_INT], &[algo.as_u8()]]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[16..32]);
    out
}

/// Derives initial 256-bit `K_eNB` per TS 33.401 Annex A.3.
///
/// - Key: `K_ASME` (32 bytes)
/// - FC: `0x11`
/// - P0: `ul_nas_count` (4 bytes big-endian)
pub fn derive_kenb(kasme: &[u8; 32], ul_nas_count: u32) -> [u8; 32] {
    let count_be = ul_nas_count.to_be_bytes();
    kdf(kasme, FC_KENB, &[&count_be])
}

/// Derives 256-bit Next Hop (`NH`) parameter per TS 33.401 Annex A.4.
///
/// - Key: `K_ASME` (32 bytes)
/// - FC: `0x12`
/// - P0: `sync_input` (`K_eNB` for NCC=1, previous `NH` for NCC>1)
pub fn derive_nh(kasme: &[u8; 32], sync_input: &[u8; 32]) -> [u8; 32] {
    kdf(kasme, FC_NH, &[sync_input])
}

/// Derives 256-bit `K_eNB*` for horizontal/vertical handover per TS 33.401 Annex A.5.
///
/// - Key: current `K_eNB` (horizontal) or `NH` (vertical)
/// - FC: `0x13`
/// - P0: target `pci` (2 bytes big-endian)
/// - P1: target `earfcn_dl` (2 bytes big-endian)
pub fn derive_kenb_star(key: &[u8; 32], pci: u16, earfcn_dl: u16) -> [u8; 32] {
    let pci_be = pci.to_be_bytes();
    let earfcn_be = earfcn_dl.to_be_bytes();
    kdf(key, FC_KENB_STAR, &[&pci_be, &earfcn_be])
}
