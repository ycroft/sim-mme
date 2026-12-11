//! Pure-Rust **SNOW 3G** stream cipher (3GPP TS 35.216) and **128-EEA1 (f8/UEA2)** /
//! **128-EIA1 (f9/UIA2)** confidentiality and integrity algorithms (3GPP TS 35.215).

/// GF(2^8) multiplication modulo `x^8 + poly` (where `poly` is the low 8 bits of the irreducible polynomial).
const fn gf256_mul(mut a: u8, mut b: u8, poly: u8) -> u8 {
    let mut res = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= poly;
        }
        b >>= 1;
        i += 1;
    }
    res
}

const fn gf256_pow(mut base: u8, mut exp: u16, poly: u8) -> u8 {
    if base == 0 {
        return 0;
    }
    let mut res = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf256_mul(res, base, poly);
        }
        base = gf256_mul(base, base, poly);
        exp >>= 1;
    }
    res
}

/// Builds the 256-byte Rijndael S-box `S_R` (TS 35.216 §3.2.1) at compile time.
const fn build_sr_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let inv = gf256_pow(i as u8, 254, 0x1B);
        let y = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
        table[i] = y;
        i += 1;
    }
    table
}

/// Builds the 256-byte Dickson polynomial S-box `S_Q` (TS 35.216 §3.2.2) at compile time.
///
/// Over GF(2^8) defined by `x^8 + x^6 + x^5 + x^3 + 1` (`0x169`):
/// `g_49(x) = x ^ x^9 ^ x^13 ^ x^15 ^ x^33 ^ x^41 ^ x^45 ^ x^47 ^ x^49`
/// `S_Q(x) = g_49(x) ^ 0x25`
const fn build_sq_table() -> [u8; 256] {
    const POLY_Q: u8 = 0x69;
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let x = i as u8;
        let x2 = gf256_mul(x, x, POLY_Q);
        let x4 = gf256_mul(x2, x2, POLY_Q);
        let x8 = gf256_mul(x4, x4, POLY_Q);
        let x9 = gf256_mul(x8, x, POLY_Q);
        let x13 = gf256_mul(x9, x4, POLY_Q);
        let x15 = gf256_mul(x13, x2, POLY_Q);
        let x16 = gf256_mul(x8, x8, POLY_Q);
        let x32 = gf256_mul(x16, x16, POLY_Q);
        let x33 = gf256_mul(x32, x, POLY_Q);
        let x41 = gf256_mul(x33, x8, POLY_Q);
        let x45 = gf256_mul(x41, x4, POLY_Q);
        let x47 = gf256_mul(x45, x2, POLY_Q);
        let x49 = gf256_mul(x47, x2, POLY_Q);
        let g49 = x ^ x9 ^ x13 ^ x15 ^ x33 ^ x41 ^ x45 ^ x47 ^ x49;
        table[i] = g49 ^ 0x25;
        i += 1;
    }
    table
}

const fn mulx_u8(v: u8, c: u8) -> u8 {
    if (v & 0x80) != 0 {
        (v << 1) ^ c
    } else {
        v << 1
    }
}

const fn mulx_pow_u8(mut v: u8, mut i: u8, c: u8) -> u8 {
    while i > 0 {
        v = mulx_u8(v, c);
        i -= 1;
    }
    v
}

/// Precomputed `MULalpha(c)` table for LFSR feedback (TS 35.216 §3.3, poly `0x1A9`).
const fn build_mulalpha_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let c = i as u8;
        let b0 = mulx_pow_u8(c, 23, 0xA9);
        let b1 = mulx_pow_u8(c, 245, 0xA9);
        let b2 = mulx_pow_u8(c, 48, 0xA9);
        let b3 = mulx_pow_u8(c, 239, 0xA9);
        table[i] = u32::from_be_bytes([b0, b1, b2, b3]);
        i += 1;
    }
    table
}

/// Precomputed `DIValpha(c)` table for LFSR feedback (TS 35.216 §3.3, poly `0x1A9`).
const fn build_divalpha_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let c = i as u8;
        let b0 = mulx_pow_u8(c, 16, 0xA9);
        let b1 = mulx_pow_u8(c, 39, 0xA9);
        let b2 = mulx_pow_u8(c, 6, 0xA9);
        let b3 = mulx_pow_u8(c, 64, 0xA9);
        table[i] = u32::from_be_bytes([b0, b1, b2, b3]);
        i += 1;
    }
    table
}

const S_R: [u8; 256] = build_sr_table();
const S_Q: [u8; 256] = build_sq_table();
const MULALPHA: [u32; 256] = build_mulalpha_table();
const DIVALPHA: [u32; 256] = build_divalpha_table();

#[inline]
fn s1(w: u32) -> u32 {
    let sr0 = S_R[((w >> 24) & 0xFF) as usize];
    let sr1 = S_R[((w >> 16) & 0xFF) as usize];
    let sr2 = S_R[((w >> 8) & 0xFF) as usize];
    let sr3 = S_R[(w & 0xFF) as usize];

    let r0 = mulx_u8(sr0, 0x1B) ^ sr1 ^ sr2 ^ mulx_u8(sr3, 0x1B) ^ sr3;
    let r1 = mulx_u8(sr0, 0x1B) ^ sr0 ^ mulx_u8(sr1, 0x1B) ^ sr2 ^ sr3;
    let r2 = sr0 ^ mulx_u8(sr1, 0x1B) ^ sr1 ^ mulx_u8(sr2, 0x1B) ^ sr3;
    let r3 = sr0 ^ sr1 ^ mulx_u8(sr2, 0x1B) ^ sr2 ^ mulx_u8(sr3, 0x1B);

    u32::from_be_bytes([r0, r1, r2, r3])
}

#[inline]
fn s2(w: u32) -> u32 {
    let sq0 = S_Q[((w >> 24) & 0xFF) as usize];
    let sq1 = S_Q[((w >> 16) & 0xFF) as usize];
    let sq2 = S_Q[((w >> 8) & 0xFF) as usize];
    let sq3 = S_Q[(w & 0xFF) as usize];

    let r0 = mulx_u8(sq0, 0x69) ^ sq1 ^ sq2 ^ mulx_u8(sq3, 0x69) ^ sq3;
    let r1 = mulx_u8(sq0, 0x69) ^ sq0 ^ mulx_u8(sq1, 0x69) ^ sq2 ^ sq3;
    let r2 = sq0 ^ mulx_u8(sq1, 0x69) ^ sq1 ^ mulx_u8(sq2, 0x69) ^ sq3;
    let r3 = sq0 ^ sq1 ^ mulx_u8(sq2, 0x69) ^ sq2 ^ mulx_u8(sq3, 0x69);

    u32::from_be_bytes([r0, r1, r2, r3])
}

/// SNOW 3G internal LFSR + FSM state machine (TS 35.216).
#[derive(Debug, Clone)]
pub struct Snow3g {
    s: [u32; 16],
    r1: u32,
    r2: u32,
    r3: u32,
}

impl Snow3g {
    /// Initializes SNOW 3G with a 128-bit key and 128-bit IV `(iv3, iv2, iv1, iv0)`
    /// per TS 35.216 §4.1–§4.2, including the 32 initialization rounds and 1 discarded clock.
    pub fn new(key: &[u8; 16], iv3: u32, iv2: u32, iv1: u32, iv0: u32) -> Self {
        let k3 = u32::from_be_bytes([key[0], key[1], key[2], key[3]]);
        let k2 = u32::from_be_bytes([key[4], key[5], key[6], key[7]]);
        let k1 = u32::from_be_bytes([key[8], key[9], key[10], key[11]]);
        let k0 = u32::from_be_bytes([key[12], key[13], key[14], key[15]]);

        let mut state = Self {
            s: [
                k0 ^ 0xFFFF_FFFF,
                k1 ^ 0xFFFF_FFFF,
                k2 ^ 0xFFFF_FFFF,
                k3 ^ 0xFFFF_FFFF,
                k0,
                k1,
                k2,
                k3,
                k0 ^ 0xFFFF_FFFF,
                k1 ^ 0xFFFF_FFFF ^ iv3,
                k2 ^ 0xFFFF_FFFF ^ iv2,
                k3 ^ 0xFFFF_FFFF,
                k0 ^ iv1,
                k1,
                k2,
                k3 ^ iv0,
            ],
            r1: 0,
            r2: 0,
            r3: 0,
        };

        for _ in 0..32 {
            let f = state.clock_fsm();
            state.clock_lfsr_init(f);
        }

        // First clock after initialization is discarded (TS 35.216 §4.2)
        let _ = state.clock_fsm();
        state.clock_lfsr_keystream();

        state
    }

    #[inline]
    fn clock_fsm(&mut self) -> u32 {
        let f = self.s[15].wrapping_add(self.r1) ^ self.r2;
        let r = self.r2.wrapping_add(self.r3 ^ self.s[5]);
        self.r3 = s2(self.r2);
        self.r2 = s1(self.r1);
        self.r1 = r;
        f
    }

    #[inline]
    fn clock_lfsr_init(&mut self, f: u32) {
        let v = ((self.s[0] << 8) & 0xFFFF_FF00)
            ^ MULALPHA[(self.s[0] >> 24) as usize]
            ^ self.s[2]
            ^ ((self.s[11] >> 8) & 0x00FF_FFFF)
            ^ DIVALPHA[(self.s[11] & 0xFF) as usize]
            ^ f;

        self.s.copy_within(1..16, 0);
        self.s[15] = v;
    }

    #[inline]
    fn clock_lfsr_keystream(&mut self) {
        let v = ((self.s[0] << 8) & 0xFFFF_FF00)
            ^ MULALPHA[(self.s[0] >> 24) as usize]
            ^ self.s[2]
            ^ ((self.s[11] >> 8) & 0x00FF_FFFF)
            ^ DIVALPHA[(self.s[11] & 0xFF) as usize];

        self.s.copy_within(1..16, 0);
        self.s[15] = v;
    }

    /// Generates the next 32-bit keystream word `z_t`.
    #[inline]
    pub fn next_word(&mut self) -> u32 {
        let f = self.clock_fsm();
        let z = f ^ self.s[0];
        self.clock_lfsr_keystream();
        z
    }

    /// Generates `words` 32-bit keystream words.
    pub fn keystream(&mut self, words: usize) -> Vec<u32> {
        let mut out = Vec::with_capacity(words);
        for _ in 0..words {
            out.push(self.next_word());
        }
        out
    }
}

/// 128-EEA1 / UEA2 confidentiality algorithm (SNOW 3G f8) per 3GPP TS 35.215 §3.
///
/// When `bit_len` is `Some(bits)` and not a multiple of 8, trailing unused low bits of the
/// final output byte are zeroed per TS 35.215. When `bit_len` is `None`, all `data.len() * 8`
/// bits are processed.
pub fn eea1_cipher(
    key: &[u8; 16],
    count: u32,
    bearer: u8,
    direction: u8,
    bit_len: Option<usize>,
    data: &[u8],
) -> Vec<u8> {
    let max_bits = data.len().saturating_mul(8);
    let total_bits = bit_len.unwrap_or(max_bits).min(max_bits);
    let total_bytes = total_bits.div_ceil(8);
    if total_bytes == 0 {
        return Vec::new();
    }

    let iv3 = count;
    let iv2 = ((u32::from(bearer & 0x1F)) << 27) | ((u32::from(direction & 0x01)) << 26);
    let iv1 = count;
    let iv0 = iv2;

    let mut cipher = Snow3g::new(key, iv3, iv2, iv1, iv0);
    let mut out = Vec::with_capacity(total_bytes);

    let mut idx = 0usize;
    while idx < total_bytes {
        let ks = cipher.next_word().to_be_bytes();
        for &kb in &ks {
            if idx >= total_bytes {
                break;
            }
            out.push(data[idx] ^ kb);
            idx += 1;
        }
    }

    let rem_bits = total_bits % 8;
    if rem_bits != 0 {
        if let Some(last) = out.last_mut() {
            let mask = 0xFFu8 << (8 - rem_bits);
            *last &= mask;
        }
    }

    out
}

/// GF(2^64) multiplication by `x` modulo `x^64 + c` (for UIA2 / EIA1 `c = 0x1B`).
#[inline]
fn mul64x(v: u64, c: u64) -> u64 {
    if (v & 0x8000_0000_0000_0000) != 0 {
        (v << 1) ^ c
    } else {
        v << 1
    }
}

/// GF(2^64) multiplication `V * P mod (x^64 + c)` per TS 35.215 §4.2.
#[inline]
fn mul64(v: u64, p: u64, c: u64) -> u64 {
    let mut result = 0u64;
    let mut cur = v;
    for i in 0..64u32 {
        if ((p >> i) & 1) != 0 {
            result ^= cur;
        }
        cur = mul64x(cur, c);
    }
    result
}

/// UIA2 / 128-EIA1 integrity MAC with explicit 32-bit `fresh` parameter (TS 35.215 §4).
///
/// For LTE 128-EIA1, `fresh = (bearer as u32 & 0x1F) << 27` (see [`eia1_mac`]).
pub fn uia2_mac_with_fresh(
    key: &[u8; 16],
    count: u32,
    fresh: u32,
    direction: u8,
    bit_len: Option<usize>,
    message: &[u8],
) -> [u8; 4] {
    const GF64_POLY: u64 = 0x0000_0000_0000_001B;

    let length = bit_len.unwrap_or(message.len().saturating_mul(8));

    let iv3 = count;
    let iv2 = fresh;
    let iv1 = count ^ ((u32::from(direction & 0x01)) << 31);
    let iv0 = fresh ^ ((u32::from(direction & 0x01)) << 15);

    let mut cipher = Snow3g::new(key, iv3, iv2, iv1, iv0);
    let z0 = cipher.next_word();
    let z1 = cipher.next_word();
    let z2 = cipher.next_word();
    let z3 = cipher.next_word();
    let z4 = cipher.next_word();

    let p = (u64::from(z0) << 32) | u64::from(z1);
    let q = (u64::from(z2) << 32) | u64::from(z3);

    let mut eval = 0u64;
    let num_blocks = length.div_ceil(64);
    let valid_bytes = length.div_ceil(8).min(message.len());
    let rem_bits = length % 8;

    for blk in 0..num_blocks {
        let mut block_bytes = [0u8; 8];
        let base = blk * 8;
        for (j, slot) in block_bytes.iter_mut().enumerate() {
            let pos = base + j;
            if pos < valid_bytes {
                let mut b = message[pos];
                if rem_bits != 0 && pos + 1 == valid_bytes && length <= valid_bytes * 8 {
                    let mask = 0xFFu8 << (8 - rem_bits);
                    b &= mask;
                }
                *slot = b;
            }
        }
        let m_i = u64::from_be_bytes(block_bytes);
        eval = mul64(eval ^ m_i, p, GF64_POLY);
    }

    eval ^= length as u64;
    eval = mul64(eval, q, GF64_POLY);
    let mac = ((eval >> 32) as u32) ^ z4;
    mac.to_be_bytes()
}

/// 128-EIA1 integrity algorithm (SNOW 3G f9) per 3GPP TS 33.401 Annex B.2.2 / TS 35.215 §4.
///
/// Sets `FRESH = (bearer & 0x1F) << 27` and delegates to [`uia2_mac_with_fresh`].
pub fn eia1_mac(
    key: &[u8; 16],
    count: u32,
    bearer: u8,
    direction: u8,
    bit_len: Option<usize>,
    message: &[u8],
) -> [u8; 4] {
    let fresh = u32::from(bearer & 0x1F) << 27;
    uia2_mac_with_fresh(key, count, fresh, direction, bit_len, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sboxes_sr_and_sq_are_bijections() {
        let mut seen_r = [false; 256];
        let mut seen_q = [false; 256];
        for i in 0..256 {
            seen_r[S_R[i] as usize] = true;
            seen_q[S_Q[i] as usize] = true;
        }
        assert!(seen_r.iter().all(|&b| b));
        assert!(seen_q.iter().all(|&b| b));
        assert_eq!(S_R[0], 0x63);
        assert_eq!(S_Q[0], 0x25);
        assert_eq!(S_Q[1], 0x24);
    }
}
