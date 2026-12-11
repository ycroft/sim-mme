//! `mme-crypto` — Pure-Rust, panic-free 3GPP EPS security algorithms and key derivation.
//!
//! Covers:
//! - **EPS AKA** ([`milenage`]): Standard Milenage (3GPP TS 35.205–35.208), Test USIM XOR
//!   (TS 34.108 §8.1.2), and constant-time SQN resynchronization (`AUTS` verification).
//! - **KDF** ([`kdf`]): TS 33.401 Annex A HMAC-SHA-256 (`K_ASME`, `K_NASenc`, `K_NASint`,
//!   `K_eNB`, `NH`, `K_eNB*`).
//! - **Confidentiality & Integrity** ([`aes_algo`], [`snow3g`], [`zuc`]):
//!   - `EEA0` / `EIA0` (Null)
//!   - `128-EEA1` / `128-EIA1` (Pure-Rust SNOW 3G, TS 35.215/35.216)
//!   - `128-EEA2` / `128-EIA2` (AES-128-CTR / AES-128-CMAC, TS 33.401 Annex B)
//!   - `128-EEA3` / `128-EIA3` (Pure-Rust ZUC-128, TS 35.221/35.222)

pub mod aes_algo;
pub mod error;
pub mod kdf;
pub mod milenage;
pub mod snow3g;
pub mod zuc;

use mme_common::{CipheringAlgorithm, IntegrityAlgorithm};
use serde::{Deserialize, Serialize};

pub use aes_algo::{eea2_cipher, eea2_iv, eia2_mac};
pub use error::CryptoError;
pub use kdf::{
    derive_kasme, derive_kenb, derive_kenb_star, derive_knas_enc, derive_knas_int, derive_nh, kdf,
};
pub use milenage::{
    compute_opc, generate_eps_auth_vector, milenage_f1_f5, milenage_f1_star, milenage_f5_star,
    milenage_resync, random_rand, sqn_from_bytes, sqn_to_bytes, xor_auth, xor_resync, AuthVector,
    MilenageOutput, XorAuthOutput, MAX_SQN,
};
pub use snow3g::{eea1_cipher, eia1_mac, uia2_mac_with_fresh, Snow3g};
pub use zuc::{eea3_cipher, eea3_iv, eia3_iv, eia3_mac, zuc_keystream, Zuc128};

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// NAS/AS transmission direction bit per 3GPP TS 33.401 Annex B.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum NasDirection {
    /// Uplink (UE -> Network, direction bit = `0`).
    Uplink = 0,
    /// Downlink (Network -> UE, direction bit = `1`).
    Downlink = 1,
}

impl NasDirection {
    /// Returns the 1-bit direction value (`0` for uplink, `1` for downlink).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// High-level NAS / AS ciphering dispatcher supporting `EEA0`, `128-EEA1` (SNOW 3G),
/// `128-EEA2` (AES-128-CTR), and `128-EEA3` (ZUC-128).
///
/// Encryption and decryption are symmetric stream-cipher XOR operations.
/// For `CipheringAlgorithm::Eea0`, returns an unchanged copy of `data`.
pub fn nas_cipher(
    algo: CipheringAlgorithm,
    key: &[u8; 16],
    count: u32,
    bearer: u8,
    direction: u8,
    data: &[u8],
) -> Vec<u8> {
    match algo {
        CipheringAlgorithm::Eea0 => data.to_vec(),
        CipheringAlgorithm::Eea1 => eea1_cipher(key, count, bearer, direction, None, data),
        CipheringAlgorithm::Eea2 => eea2_cipher(key, count, bearer, direction, data),
        CipheringAlgorithm::Eea3 => eea3_cipher(key, count, bearer, direction, None, data),
    }
}

/// High-level NAS / AS 32-bit integrity MAC-I dispatcher supporting `EIA0`, `128-EIA1` (SNOW 3G),
/// `128-EIA2` (AES-128-CMAC), and `128-EIA3` (ZUC-128).
///
/// For `IntegrityAlgorithm::Eia0`, returns `[0, 0, 0, 0]` per TS 33.401 Annex B.2.1.
pub fn nas_integrity_mac(
    algo: IntegrityAlgorithm,
    key: &[u8; 16],
    count: u32,
    bearer: u8,
    direction: u8,
    message: &[u8],
) -> [u8; 4] {
    match algo {
        IntegrityAlgorithm::Eia0 => [0u8; 4],
        IntegrityAlgorithm::Eia1 => eia1_mac(key, count, bearer, direction, None, message),
        IntegrityAlgorithm::Eia2 => eia2_mac(key, count, bearer, direction, message),
        IntegrityAlgorithm::Eia3 => eia3_mac(key, count, bearer, direction, None, message),
    }
}

/// Computes the 16-bit Service Request **Short MAC** per 3GPP TS 24.301 §9.9.3.28 & TS 33.401 §6.4.1.
///
/// Evaluates the selected NAS integrity algorithm over `message_first_2_bytes` with `bearer = 0`
/// and `direction = Uplink (0)`, and returns the **2 least significant octets** (`mac[2..4]`)
/// of the resulting 32-bit `MAC-I`.
pub fn nas_short_mac(
    algo: IntegrityAlgorithm,
    key: &[u8; 16],
    count: u32,
    message_first_2_bytes: &[u8; 2],
) -> [u8; 2] {
    let full_mac = nas_integrity_mac(
        algo,
        key,
        count,
        0,
        NasDirection::Uplink.as_u8(),
        message_first_2_bytes,
    );
    [full_mac[2], full_mac[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_algorithms_and_direction_constants() {
        assert_eq!(NasDirection::Uplink as u8, 0);
        assert_eq!(NasDirection::Downlink as u8, 1);

        let key = [0xAA; 16];
        let payload = b"hello 3GPP NAS";
        assert_eq!(
            nas_cipher(CipheringAlgorithm::Eea0, &key, 42, 0, 0, payload),
            payload.to_vec()
        );
        assert_eq!(
            nas_integrity_mac(IntegrityAlgorithm::Eia0, &key, 42, 0, 0, payload),
            [0u8; 4]
        );
        assert_eq!(
            nas_short_mac(IntegrityAlgorithm::Eia0, &key, 42, &[0xC7, 0x05]),
            [0u8; 2]
        );
    }
}
