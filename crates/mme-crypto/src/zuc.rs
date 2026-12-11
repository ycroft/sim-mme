//! Pure-Rust **ZUC-128** stream cipher (3GPP TS 35.222) and **128-EEA3 / 128-EIA3**
//! confidentiality and integrity algorithms (3GPP TS 35.221).

/// 15-bit initialization constants `D[0..16]` per 3GPP TS 35.222 §3.5.
const D: [u16; 16] = [
    0x44D7, 0x26BC, 0x626B, 0x135E, 0x5789, 0x35E2, 0x7135, 0x09AF, 0x4D78, 0x2F13, 0x6BC4,
    0x1AF1, 0x5E26, 0x3C4D, 0x789A, 0x47AC,
];

/// Packed 8-byte rows of ZUC S-box `S0` (3GPP TS 35.222 §3.4).
const S0_PACKED: [u64; 32] = [
    0x3e72_5b47_cae0_0033,
    0x04d1_5498_09b9_6dcb,
    0x7b1b_f932_af9d_6aa5,
    0xb82d_fc1d_0853_0390,
    0x4d4e_8499_e4ce_d991,
    0xddb6_8548_8b29_6eac,
    0xcdc1_f81e_7343_69c6,
    0xb5bd_fd39_6320_d438,
    0x767d_b2a7_cfed_57c5,
    0xf32c_bb14_2106_559b,
    0xe3ef_5e31_4f7f_5aa4,
    0x0d82_5149_5fba_581c,
    0x4a16_d517_a892_241f,
    0x8cff_d8ae_2e01_d3ad,
    0x3b4b_da46_ebc9_de9a,
    0x8f87_d73a_806f_2fc8,
    0xb1b4_37f7_0a22_1328,
    0x7ccc_3c89_c7c3_9656,
    0x07bf_7ef0_0b2b_9752,
    0x3541_7961_a64c_10fe,
    0xbc26_9588_8ab0_a3fb,
    0xc018_94f2_e1e5_e95d,
    0xd0dc_1166_645c_ec59,
    0x4275_12f5_749c_aa23,
    0x0e86_abbe_2a02_e767,
    0xe644_a26c_c293_9ff1,
    0xf6fa_36d2_5068_9e62,
    0x7115_3dd6_40c4_e20f,
    0x8e83_776b_2505_3f0c,
    0x30ea_70b7_a1e8_a965,
    0x8d27_1adb_81b3_a0f4,
    0x457a_19df_ee78_3460,
];

/// Unpacks `S0_PACKED` into a flat 256-byte lookup table at compile time.
const fn build_s0_table() -> [u8; 256] {
    let mut out = [0u8; 256];
    let mut i = 0usize;
    while i < 32 {
        let bytes = S0_PACKED[i].to_be_bytes();
        let mut j = 0usize;
        while j < 8 {
            out[i * 8 + j] = bytes[j];
            j += 1;
        }
        i += 1;
    }
    out
}

/// GF(2^8) multiplication modulo `x^8 + x^7 + x^3 + x + 1` (`0x18B`, low byte `0x8B`).
const fn gf256_mul_zuc(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x8B;
        }
        b >>= 1;
        i += 1;
    }
    res
}

const fn gf256_inv_zuc(x: u8) -> u8 {
    if x == 0 {
        return 0;
    }
    let mut base = x;
    let mut exp = 254u16;
    let mut res = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf256_mul_zuc(res, base);
        }
        base = gf256_mul_zuc(base, base);
        exp >>= 1;
    }
    res
}

/// Builds ZUC S-box `S1` (TS 35.222 §3.4) algebraically at compile time via
/// `GF(2^8)` inversion modulo `x^8 + x^7 + x^3 + x + 1` followed by affine transform `A * x^-1 ^ 0x55`.
const fn build_s1_table() -> [u8; 256] {
    // Rows of the 8x8 binary affine matrix A (row 0 = MSB bit 7 .. row 7 = LSB bit 0)
    const A_ROWS: [u8; 8] = [
        0b0111_1001,
        0b1011_1100,
        0b1101_0110,
        0b1110_0011,
        0b0111_1110,
        0b1011_0111,
        0b1101_1011,
        0b1110_1101,
    ];

    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let inv = gf256_inv_zuc(i as u8);
        let mut y = 0u8;
        let mut r = 0usize;
        while r < 8 {
            let bit = (A_ROWS[r] & inv).count_ones() as u8 & 1;
            y |= bit << (7 - r);
            r += 1;
        }
        table[i] = y ^ 0x55;
        i += 1;
    }
    table
}

const S0: [u8; 256] = build_s0_table();
const S1: [u8; 256] = build_s1_table();

#[inline]
fn add_m(a: u32, b: u32) -> u32 {
    let c = a.wrapping_add(b);
    (c & 0x7FFF_FFFF).wrapping_add(c >> 31)
}

#[inline]
fn mul_by_pow2(x: u32, k: u32) -> u32 {
    ((x << k) | (x >> (31 - k))) & 0x7FFF_FFFF
}

#[inline]
fn l1(x: u32) -> u32 {
    x ^ x.rotate_left(2) ^ x.rotate_left(10) ^ x.rotate_left(18) ^ x.rotate_left(24)
}

#[inline]
fn l2(x: u32) -> u32 {
    x ^ x.rotate_left(8) ^ x.rotate_left(14) ^ x.rotate_left(22) ^ x.rotate_left(30)
}

#[inline]
fn apply_sbox(w: u32) -> u32 {
    let b0 = S0[((w >> 24) & 0xFF) as usize];
    let b1 = S1[((w >> 16) & 0xFF) as usize];
    let b2 = S0[((w >> 8) & 0xFF) as usize];
    let b3 = S1[(w & 0xFF) as usize];
    u32::from_be_bytes([b0, b1, b2, b3])
}

/// ZUC-128 internal LFSR + nonlinear FSM state machine (TS 35.222).
#[derive(Debug, Clone)]
pub struct Zuc128 {
    lfsr: [u32; 16],
    r1: u32,
    r2: u32,
}

impl Zuc128 {
    /// Initializes ZUC-128 with a 128-bit `key` and 128-bit `iv` per 3GPP TS 35.222 §4,
    /// including 32 initialization clocks and 1 discarded working clock.
    pub fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        let mut lfsr = [0u32; 16];
        for i in 0..16 {
            lfsr[i] = (u32::from(key[i]) << 23) | (u32::from(D[i]) << 8) | u32::from(iv[i]);
        }

        let mut state = Self {
            lfsr,
            r1: 0,
            r2: 0,
        };

        for _ in 0..32 {
            let (x0, x1, x2, _x3) = state.bit_reorganization();
            let w = state.nonlinear_f(x0, x1, x2);
            state.lfsr_init_mode(w >> 1);
        }

        // Discard first working-mode output (TS 35.222 §4.2)
        let (x0, x1, x2, _x3) = state.bit_reorganization();
        let _ = state.nonlinear_f(x0, x1, x2);
        state.lfsr_work_mode();

        state
    }

    #[inline]
    fn bit_reorganization(&self) -> (u32, u32, u32, u32) {
        let x0 = ((self.lfsr[15] & 0x7FFF_8000) << 1) | (self.lfsr[14] & 0xFFFF);
        let x1 = ((self.lfsr[11] & 0xFFFF) << 16) | (self.lfsr[9] >> 15);
        let x2 = ((self.lfsr[7] & 0xFFFF) << 16) | (self.lfsr[5] >> 15);
        let x3 = ((self.lfsr[2] & 0xFFFF) << 16) | (self.lfsr[0] >> 15);
        (x0, x1, x2, x3)
    }

    #[inline]
    fn nonlinear_f(&mut self, x0: u32, x1: u32, x2: u32) -> u32 {
        let w = (x0 ^ self.r1).wrapping_add(self.r2);
        let w1 = self.r1.wrapping_add(x1);
        let w2 = self.r2 ^ x2;
        let u = l1((w1 << 16) | (w2 >> 16));
        let v = l2((w2 << 16) | (w1 >> 16));
        self.r1 = apply_sbox(u);
        self.r2 = apply_sbox(v);
        w
    }

    #[inline]
    fn lfsr_feedback(&self) -> u32 {
        let mut v = add_m(
            mul_by_pow2(self.lfsr[15], 15),
            mul_by_pow2(self.lfsr[13], 17),
        );
        v = add_m(v, mul_by_pow2(self.lfsr[10], 21));
        v = add_m(v, mul_by_pow2(self.lfsr[4], 20));
        v = add_m(v, mul_by_pow2(self.lfsr[0], 8));
        add_m(v, self.lfsr[0])
    }

    #[inline]
    fn lfsr_init_mode(&mut self, u: u32) {
        let mut v = add_m(self.lfsr_feedback(), u);
        if v == 0 {
            v = 0x7FFF_FFFF;
        }
        self.lfsr.copy_within(1..16, 0);
        self.lfsr[15] = v;
    }

    #[inline]
    fn lfsr_work_mode(&mut self) {
        let mut v = self.lfsr_feedback();
        if v == 0 {
            v = 0x7FFF_FFFF;
        }
        self.lfsr.copy_within(1..16, 0);
        self.lfsr[15] = v;
    }

    /// Generates the next 32-bit keystream word `z_t`.
    #[inline]
    pub fn next_word(&mut self) -> u32 {
        let (x0, x1, x2, x3) = self.bit_reorganization();
        let z = self.nonlinear_f(x0, x1, x2) ^ x3;
        self.lfsr_work_mode();
        z
    }
}

/// Generates `words` 32-bit ZUC-128 keystream words for `(key, iv)` per 3GPP TS 35.222.
pub fn zuc_keystream(key: &[u8; 16], iv: &[u8; 16], words: usize) -> Vec<u32> {
    let mut zuc = Zuc128::new(key, iv);
    let mut out = Vec::with_capacity(words);
    for _ in 0..words {
        out.push(zuc.next_word());
    }
    out
}

/// Builds the 16-byte IV for 128-EEA3 per 3GPP TS 35.221 §3.2.
#[inline]
pub fn eea3_iv(count: u32, bearer: u8, direction: u8) -> [u8; 16] {
    let mut iv = [0u8; 16];
    let c = count.to_be_bytes();
    let b4 = ((bearer & 0x1F) << 3) | ((direction & 0x01) << 2);
    iv[0..4].copy_from_slice(&c);
    iv[4] = b4;
    iv[8..12].copy_from_slice(&c);
    iv[12] = b4;
    iv
}

/// Builds the 16-byte IV for 128-EIA3 per 3GPP TS 35.221 §4.2.
#[inline]
pub fn eia3_iv(count: u32, bearer: u8, direction: u8) -> [u8; 16] {
    let mut iv = [0u8; 16];
    let c = count.to_be_bytes();
    let b4 = (bearer & 0x1F) << 3;
    iv[0..4].copy_from_slice(&c);
    iv[4] = b4;
    iv[8..12].copy_from_slice(&c);
    iv[12] = b4;
    if (direction & 0x01) != 0 {
        iv[8] ^= 0x80;
        iv[14] ^= 0x80;
    }
    iv
}

/// 128-EEA3 confidentiality algorithm (ZUC-128) per 3GPP TS 35.221 §3.
///
/// When `bit_len` is `Some(bits)` and not a multiple of 8, trailing unused low bits of the
/// final output byte are zeroed. When `bit_len` is `None`, all `data.len() * 8` bits are processed.
pub fn eea3_cipher(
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

    let iv = eea3_iv(count, bearer, direction);
    let mut zuc = Zuc128::new(key, &iv);
    let mut out = Vec::with_capacity(total_bytes);

    let mut idx = 0usize;
    while idx < total_bytes {
        let ks = zuc.next_word().to_be_bytes();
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

#[inline]
fn get_word(z: &[u32], bit_idx: usize) -> u32 {
    let word_idx = bit_idx / 32;
    let bit_off = bit_idx % 32;
    let w0 = z.get(word_idx).copied().unwrap_or(0);
    if bit_off == 0 {
        w0
    } else {
        let w1 = z.get(word_idx + 1).copied().unwrap_or(0);
        (w0 << bit_off) | (w1 >> (32 - bit_off))
    }
}

/// 128-EIA3 integrity algorithm (ZUC-128) per 3GPP TS 35.221 §4.
pub fn eia3_mac(
    key: &[u8; 16],
    count: u32,
    bearer: u8,
    direction: u8,
    bit_len: Option<usize>,
    message: &[u8],
) -> [u8; 4] {
    let length = bit_len.unwrap_or(message.len().saturating_mul(8));
    let n = length.saturating_add(64);
    let l = n.div_ceil(32);

    let iv = eia3_iv(count, bearer, direction);
    let z = zuc_keystream(key, &iv, l);

    let mut t = 0u32;
    let msg_bits = length.min(message.len().saturating_mul(8));
    for i in 0..msg_bits {
        let byte = message[i / 8];
        let bit = (byte >> (7 - (i % 8))) & 1;
        if bit != 0 {
            t ^= get_word(&z, i);
        }
    }

    // Trailing 1-bit at index `length`
    t ^= get_word(&z, length);
    let last_z = z.last().copied().unwrap_or(0);
    (t ^ last_z).to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sboxes_s0_and_s1_are_bijections() {
        let mut seen0 = [false; 256];
        let mut seen1 = [false; 256];
        for i in 0..256 {
            seen0[S0[i] as usize] = true;
            seen1[S1[i] as usize] = true;
        }
        assert!(seen0.iter().all(|&b| b));
        assert!(seen1.iter().all(|&b| b));
        assert_eq!(S0[0], 0x3E);
        assert_eq!(S1[0], 0x55);
        assert_eq!(S1[1], 0xC2);
    }
}
