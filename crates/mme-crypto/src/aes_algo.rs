//! 3GPP TS 33.401 Annex B.1.3 (**128-EEA2** AES-128-CTR) and Annex B.2.3 (**128-EIA2** AES-128-CMAC).

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use cmac::{Cmac, Mac};

type Aes128Cmac = Cmac<Aes128>;

/// Builds the 128-bit initial counter block `T1` for 128-EEA2 per TS 33.401 Annex B.1.3:
/// `COUNT (32b) || BEARER (5b) || DIRECTION (1b) || 0^26 || 0^64`.
#[inline]
pub fn eea2_iv(count: u32, bearer: u8, direction: u8) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[0..4].copy_from_slice(&count.to_be_bytes());
    iv[4] = ((bearer & 0x1F) << 3) | ((direction & 0x01) << 2);
    iv
}

/// 128-EEA2 confidentiality algorithm (AES-128-CTR) per 3GPP TS 33.401 Annex B.1.3.
///
/// Encryption and decryption are identical (XOR with CTR keystream).
pub fn eea2_cipher(
    key: &[u8; 16],
    count: u32,
    bearer: u8,
    direction: u8,
    data: &[u8],
) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }

    let cipher = Aes128::new(key.into());
    let iv = eea2_iv(count, bearer, direction);
    let iv_u128 = u128::from_be_bytes(iv);

    let mut out = Vec::with_capacity(data.len());
    for (block_idx, chunk) in data.chunks(16).enumerate() {
        let counter_bytes = iv_u128.wrapping_add(block_idx as u128).to_be_bytes();
        let mut block = counter_bytes.into();
        cipher.encrypt_block(&mut block);
        let ks: [u8; 16] = block.into();
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

/// 128-EIA2 integrity algorithm (AES-128-CMAC, RFC 4493) per 3GPP TS 33.401 Annex B.2.3.
///
/// Constructs `M = COUNT (32b) || BEARER (5b) || DIRECTION (1b) || 0^26 || MESSAGE`,
/// computes `CMAC-AES-128(key, M)`, and returns the most significant 32 bits (`MAC-I`).
pub fn eia2_mac(
    key: &[u8; 16],
    count: u32,
    bearer: u8,
    direction: u8,
    message: &[u8],
) -> [u8; 4] {
    let mut header = [0u8; 8];
    header[0..4].copy_from_slice(&count.to_be_bytes());
    header[4] = ((bearer & 0x1F) << 3) | ((direction & 0x01) << 2);

    let mut mac = <Aes128Cmac as Mac>::new(key.into());
    mac.update(&header);
    mac.update(message);
    let tag = mac.finalize().into_bytes();

    [tag[0], tag[1], tag[2], tag[3]]
}
