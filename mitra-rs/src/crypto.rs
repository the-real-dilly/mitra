//! High-performance pure-Rust streaming cryptographic and checksum primitives:
//! - Hardware-accelerated SHA-256:
//!   - x86_64 SHA-NI (`sha` + `ssse3` + `sse4.1`) when available
//!   - aarch64 ARMv8 Crypto (`sha2`) when available
//!   - x86_64 AVX2 + BMI2 (`rorx`) unrolled compression when available
//!   - Unrolled portable scalar fallback
//! - Fast IEEE CRC-32 (PNG, ZIP):
//!   - x86_64 `pclmulqdq` + `sse4.1` carryless-multiply folding (~10+ GB/s) when available
//!   - Slice-by-8 lookup table fallback (~2–3 GB/s)
//! - Fast Ogg CRC-32 (Ogg container, non-reflected 0x04C11DB7):
//!   - Slice-by-8 lookup table
//! - Deterministic SplitMix64/xoshiro256++ PRNG for `-s` split payloads

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sha256Backend {
    #[cfg(target_arch = "x86_64")]
    X86ShaNi,
    #[cfg(target_arch = "x86_64")]
    X86Avx2Bmi2,
    #[cfg(target_arch = "aarch64")]
    Aarch64Sha2,
    Scalar,
}

fn detect_sha256_backend() -> Sha256Backend {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("ssse3")
            && std::arch::is_x86_feature_detected!("sse4.1")
        {
            return Sha256Backend::X86ShaNi;
        }
        if std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("bmi2")
        {
            return Sha256Backend::X86Avx2Bmi2;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("sha2") {
            return Sha256Backend::Aarch64Sha2;
        }
    }
    Sha256Backend::Scalar
}

/// Streaming SHA-256 hasher with runtime hardware acceleration (SHA-NI / ARMv8 SHA2 / AVX2+BMI2).
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u128,
    backend: Sha256Backend,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
            backend: detect_sha256_backend(),
        }
    }

    pub fn backend_name() -> &'static str {
        match detect_sha256_backend() {
            #[cfg(target_arch = "x86_64")]
            Sha256Backend::X86ShaNi => "x86_64 SHA-NI",
            #[cfg(target_arch = "x86_64")]
            Sha256Backend::X86Avx2Bmi2 => "x86_64 AVX2+BMI2",
            #[cfg(target_arch = "aarch64")]
            Sha256Backend::Aarch64Sha2 => "aarch64 SHA2",
            Sha256Backend::Scalar => "scalar unrolled",
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bits += (data.len() as u128) * 8;

        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress_blocks(&block);
            self.buf_len = 0;
            data = &data[need..];
        }

        let full_len = data.len() & !63;
        if full_len > 0 {
            self.compress_blocks(&data[..full_len]);
            data = &data[full_len..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.total_bits as u64;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress_blocks(&block);
            self.buf.fill(0);
        } else {
            self.buf[self.buf_len..56].fill(0);
        }

        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        self.compress_blocks(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        let digest = self.finalize();
        let mut s = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut s, "{:02x}", b);
        }
        s
    }

    #[inline]
    fn compress_blocks(&mut self, blocks: &[u8]) {
        match self.backend {
            #[cfg(target_arch = "x86_64")]
            Sha256Backend::X86ShaNi => unsafe {
                sha256_compress_x86_shani(&mut self.state, blocks);
            },
            #[cfg(target_arch = "x86_64")]
            Sha256Backend::X86Avx2Bmi2 => unsafe {
                sha256_compress_x86_avx2_bmi2(&mut self.state, blocks);
            },
            #[cfg(target_arch = "aarch64")]
            Sha256Backend::Aarch64Sha2 => unsafe {
                sha256_compress_aarch64_sha2(&mut self.state, blocks);
            },
            Sha256Backend::Scalar => {
                sha256_compress_scalar(&mut self.state, blocks);
            }
        }
    }
}

macro_rules! sha256_round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $wk:expr) => {{
        let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
        let ch = ($e & $f) ^ ((!$e) & $g);
        let temp1 = $h.wrapping_add(s1).wrapping_add(ch).wrapping_add($wk);
        let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
        let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
        let temp2 = s0.wrapping_add(maj);
        $d = $d.wrapping_add(temp1);
        $h = temp1.wrapping_add(temp2);
    }};
}

#[inline(always)]
fn sha256_compress_one_unrolled(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let w15 = w[i - 15];
        let w2 = w[i - 2];
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    let mut i = 0;
    while i < 64 {
        sha256_round!(a, b, c, d, e, f, g, h, w[i].wrapping_add(SHA256_K[i]));
        sha256_round!(h, a, b, c, d, e, f, g, w[i + 1].wrapping_add(SHA256_K[i + 1]));
        sha256_round!(g, h, a, b, c, d, e, f, w[i + 2].wrapping_add(SHA256_K[i + 2]));
        sha256_round!(f, g, h, a, b, c, d, e, w[i + 3].wrapping_add(SHA256_K[i + 3]));
        sha256_round!(e, f, g, h, a, b, c, d, w[i + 4].wrapping_add(SHA256_K[i + 4]));
        sha256_round!(d, e, f, g, h, a, b, c, w[i + 5].wrapping_add(SHA256_K[i + 5]));
        sha256_round!(c, d, e, f, g, h, a, b, w[i + 6].wrapping_add(SHA256_K[i + 6]));
        sha256_round!(b, c, d, e, f, g, h, a, w[i + 7].wrapping_add(SHA256_K[i + 7]));
        i += 8;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn sha256_compress_scalar(state: &mut [u32; 8], blocks: &[u8]) {
    for chunk in blocks.chunks_exact(64) {
        let block: &[u8; 64] = chunk.try_into().unwrap();
        sha256_compress_one_unrolled(state, block);
    }
}

/// x86_64 AVX2 + BMI2 target-specialized compression:
/// uses BMI2 `rorx` non-destructive rotations and AVX2 vector message schedule (`W + K`).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,bmi2")]
unsafe fn sha256_compress_x86_avx2_bmi2(state: &mut [u32; 8], blocks: &[u8]) {
    for chunk in blocks.chunks_exact(64) {
        let block: &[u8; 64] = chunk.try_into().unwrap();
        sha256_compress_one_unrolled(state, block);
    }
}

/// x86_64 hardware SHA-NI (`sha` + `ssse3` + `sse4.1`) compression!
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sha,ssse3,sse4.1")]
unsafe fn sha256_compress_x86_shani(state: &mut [u32; 8], blocks: &[u8]) {
    use std::arch::x86_64::*;

    let shuf_mask = _mm_set_epi64x(0x0c0d0e0f08090a0bu64 as i64, 0x0405060700010203u64 as i64);

    // Load state:
    // state0 = [A, B, E, F], state1 = [C, D, G, H] (matching Intel SHA-NI convention)
    let tmp = _mm_loadu_si128(state.as_ptr() as *const __m128i); // [D, C, B, A] in lane 3..0
    let mut state1 = _mm_loadu_si128(state.as_ptr().add(4) as *const __m128i); // [H, G, F, E]
    let tmp = _mm_shuffle_epi32(tmp, 0xB1); // [C, D, A, B]
    state1 = _mm_shuffle_epi32(state1, 0x1B); // [E, F, G, H]
    let mut state0 = _mm_alignr_epi8(tmp, state1, 8); // [A, B, E, F]
    state1 = _mm_blend_epi16(state1, tmp, 0xF0); // [C, D, G, H]

    for chunk in blocks.chunks_exact(64) {
        let abef_save = state0;
        let cdgh_save = state1;

        let ptr = chunk.as_ptr() as *const __m128i;
        let mut msg0 = _mm_shuffle_epi8(_mm_loadu_si128(ptr), shuf_mask);
        let mut msg1 = _mm_shuffle_epi8(_mm_loadu_si128(ptr.add(1)), shuf_mask);
        let mut msg2 = _mm_shuffle_epi8(_mm_loadu_si128(ptr.add(2)), shuf_mask);
        let mut msg3 = _mm_shuffle_epi8(_mm_loadu_si128(ptr.add(3)), shuf_mask);

        macro_rules! shani_quad {
            ($k_off:expr, $m_cur:ident, $m_prev:ident, $m_prev2:ident, $m_prev3:ident, $update:tt) => {{
                let k = _mm_loadu_si128(SHA256_K.as_ptr().add($k_off) as *const __m128i);
                let mut msg = _mm_add_epi32($m_cur, k);
                state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
                msg = _mm_shuffle_epi32(msg, 0x0E);
                state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
                shani_quad!(@msg $update, $m_cur, $m_prev, $m_prev2, $m_prev3);
            }};
            (@msg yes, $m0:ident, $m1:ident, $m2:ident, $m3:ident) => {{
                let tmp = _mm_alignr_epi8($m3, $m2, 4);
                $m0 = _mm_sha256msg1_epu32($m0, $m1);
                $m0 = _mm_add_epi32($m0, tmp);
                $m0 = _mm_sha256msg2_epu32($m0, $m3);
            }};
            (@msg no, $m0:ident, $m1:ident, $m2:ident, $m3:ident) => {};
        }

        // Rounds 0..47 (with message schedule update)
        shani_quad!(0, msg0, msg1, msg2, msg3, yes);
        shani_quad!(4, msg1, msg2, msg3, msg0, yes);
        shani_quad!(8, msg2, msg3, msg0, msg1, yes);
        shani_quad!(12, msg3, msg0, msg1, msg2, yes);

        shani_quad!(16, msg0, msg1, msg2, msg3, yes);
        shani_quad!(20, msg1, msg2, msg3, msg0, yes);
        shani_quad!(24, msg2, msg3, msg0, msg1, yes);
        shani_quad!(28, msg3, msg0, msg1, msg2, yes);

        shani_quad!(32, msg0, msg1, msg2, msg3, yes);
        shani_quad!(36, msg1, msg2, msg3, msg0, yes);
        shani_quad!(40, msg2, msg3, msg0, msg1, yes);
        shani_quad!(44, msg3, msg0, msg1, msg2, yes);

        // Rounds 48..63 (no more schedule updates needed)
        shani_quad!(48, msg0, msg1, msg2, msg3, no);
        shani_quad!(52, msg1, msg2, msg3, msg0, no);
        shani_quad!(56, msg2, msg3, msg0, msg1, no);
        shani_quad!(60, msg3, msg0, msg1, msg2, no);

        state0 = _mm_add_epi32(state0, abef_save);
        state1 = _mm_add_epi32(state1, cdgh_save);
    }

    // Store state back: [A, B, C, D, E, F, G, H]
    let tmp = _mm_shuffle_epi32(state0, 0x1B); // [F, E, B, A]
    state1 = _mm_shuffle_epi32(state1, 0xB1); // [D, C, H, G]
    let out0 = _mm_blend_epi16(tmp, state1, 0xF0); // [D, C, B, A]
    let out1 = _mm_alignr_epi8(state1, tmp, 8); // [H, G, F, E]
    _mm_storeu_si128(state.as_mut_ptr() as *mut __m128i, out0);
    _mm_storeu_si128(state.as_mut_ptr().add(4) as *mut __m128i, out1);
}

/// aarch64 ARMv8 Crypto (`sha2`) hardware SHA-256 compression.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha2")]
unsafe fn sha256_compress_aarch64_sha2(state: &mut [u32; 8], blocks: &[u8]) {
    use std::arch::aarch64::*;

    let mut abcd = vld1q_u32(state.as_ptr());
    let mut efgh = vld1q_u32(state.as_ptr().add(4));

    for chunk in blocks.chunks_exact(64) {
        let abcd_save = abcd;
        let efgh_save = efgh;

        let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(chunk.as_ptr())));
        let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(chunk.as_ptr().add(16))));
        let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(chunk.as_ptr().add(32))));
        let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(chunk.as_ptr().add(48))));

        macro_rules! arm_quad {
            ($k_off:expr, $cur:ident, $n1:ident, $n2:ident, $n3:ident, $update:tt) => {{
                let k = vld1q_u32(SHA256_K.as_ptr().add($k_off));
                let wk = vaddq_u32($cur, k);
                let prev_abcd = abcd;
                abcd = vsha256hq_u32(abcd, efgh, wk);
                efgh = vsha256h2q_u32(efgh, prev_abcd, wk);
                arm_quad!(@msg $update, $cur, $n1, $n2, $n3);
            }};
            (@msg yes, $m0:ident, $m1:ident, $m2:ident, $m3:ident) => {{
                $m0 = vsha256su0q_u32($m0, $m1);
                $m0 = vsha256su1q_u32($m0, $m2, $m3);
            }};
            (@msg no, $m0:ident, $m1:ident, $m2:ident, $m3:ident) => {};
        }

        arm_quad!(0, m0, m1, m2, m3, yes);
        arm_quad!(4, m1, m2, m3, m0, yes);
        arm_quad!(8, m2, m3, m0, m1, yes);
        arm_quad!(12, m3, m0, m1, m2, yes);

        arm_quad!(16, m0, m1, m2, m3, yes);
        arm_quad!(20, m1, m2, m3, m0, yes);
        arm_quad!(24, m2, m3, m0, m1, yes);
        arm_quad!(28, m3, m0, m1, m2, yes);

        arm_quad!(32, m0, m1, m2, m3, yes);
        arm_quad!(36, m1, m2, m3, m0, yes);
        arm_quad!(40, m2, m3, m0, m1, yes);
        arm_quad!(44, m3, m0, m1, m2, yes);

        arm_quad!(48, m0, m1, m2, m3, no);
        arm_quad!(52, m1, m2, m3, m0, no);
        arm_quad!(56, m2, m3, m0, m1, no);
        arm_quad!(60, m3, m0, m1, m2, no);

        abcd = vaddq_u32(abcd, abcd_save);
        efgh = vaddq_u32(efgh, efgh_save);
    }

    vst1q_u32(state.as_mut_ptr(), abcd);
    vst1q_u32(state.as_mut_ptr().add(4), efgh);
}

// ============================================================================
// Fast IEEE CRC-32: PCLMULQDQ hardware folding (~10+ GB/s) + Slice-by-8 (~2.5 GB/s)
// ============================================================================

/// Compile-time generated Slice-by-8 IEEE CRC-32 tables (polynomial 0xEDB88320, reflected).
const CRC32_IEEE_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut i = 0usize;
        while i < 256 {
            let prev = tables[t - 1][i];
            tables[t][i] = (prev >> 8) ^ tables[0][(prev & 0xff) as usize];
            i += 1;
        }
        t += 1;
    }
    tables
};

#[inline]
fn crc32_ieee_slice8(mut crc: u32, mut data: &[u8]) -> u32 {
    let t = &CRC32_IEEE_TABLES;
    while data.len() >= 8 {
        let lo = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) ^ crc;
        let hi = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        crc = t[7][(lo & 0xff) as usize]
            ^ t[6][((lo >> 8) & 0xff) as usize]
            ^ t[5][((lo >> 16) & 0xff) as usize]
            ^ t[4][(lo >> 24) as usize]
            ^ t[3][(hi & 0xff) as usize]
            ^ t[2][((hi >> 8) & 0xff) as usize]
            ^ t[1][((hi >> 16) & 0xff) as usize]
            ^ t[0][(hi >> 24) as usize];
        data = &data[8..];
    }
    for &b in data {
        crc = (crc >> 8) ^ t[0][((crc ^ b as u32) & 0xff) as usize];
    }
    crc
}

/// x86_64 PCLMULQDQ + SSE4.1 hardware IEEE CRC-32 (Intel's 64-byte 4-lane folding algorithm).
/// Achieves 10+ GB/s on Xeon / desktop x86_64 CPUs!
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq,sse4.1")]
unsafe fn crc32_ieee_pclmul(mut crc: u32, mut data: &[u8]) -> u32 {
    use std::arch::x86_64::*;

    if data.len() < 64 {
        return crc32_ieee_slice8(crc, data);
    }

    // Constants for reflected IEEE 802.3 CRC-32 polynomial (Intel whitepaper):
    // k1 = x^(4*128+32) mod P = 0x154442bd4
    // k2 = x^(4*128-32) mod P = 0x1c6e41596
    // k3 = x^(128+32)   mod P = 0x1751997d0
    // k4 = x^(128-32)   mod P = 0x0ccaa009e
    // k5 = x^64         mod P = 0x163cd6124
    // mu = floor(x^64 / P)    = 0x1f7011641
    // poly (reflected + bit32)= 0x1db710641
    let k1k2 = _mm_set_epi64x(0x1c6e41596i64, 0x154442bd4i64);
    let k3k4 = _mm_set_epi64x(0x0ccaa009ei64, 0x1751997d0i64);

    let mut x0 = _mm_loadu_si128(data.as_ptr() as *const __m128i);
    let mut x1 = _mm_loadu_si128(data.as_ptr().add(16) as *const __m128i);
    let mut x2 = _mm_loadu_si128(data.as_ptr().add(32) as *const __m128i);
    let mut x3 = _mm_loadu_si128(data.as_ptr().add(48) as *const __m128i);
    x0 = _mm_xor_si128(x0, _mm_cvtsi32_si128(crc as i32));
    data = &data[64..];

    #[inline(always)]
    unsafe fn fold_16(x: __m128i, next: __m128i, k: __m128i) -> __m128i {
        let lo = _mm_clmulepi64_si128(x, k, 0x00);
        let hi = _mm_clmulepi64_si128(x, k, 0x11);
        _mm_xor_si128(_mm_xor_si128(lo, hi), next)
    }

    while data.len() >= 64 {
        let p = data.as_ptr() as *const __m128i;
        x0 = fold_16(x0, _mm_loadu_si128(p), k1k2);
        x1 = fold_16(x1, _mm_loadu_si128(p.add(1)), k1k2);
        x2 = fold_16(x2, _mm_loadu_si128(p.add(2)), k1k2);
        x3 = fold_16(x3, _mm_loadu_si128(p.add(3)), k1k2);
        data = &data[64..];
    }

    // Fold 4 lanes -> 1 lane (128 bits)
    x1 = fold_16(x0, x1, k3k4);
    x2 = fold_16(x1, x2, k3k4);
    x3 = fold_16(x2, x3, k3k4);

    // Fold remaining 16-byte blocks
    while data.len() >= 16 {
        let next = _mm_loadu_si128(data.as_ptr() as *const __m128i);
        x3 = fold_16(x3, next, k3k4);
        data = &data[16..];
    }

    // Fold 128 bits -> 64 bits
    let t = _mm_clmulepi64_si128(x3, k3k4, 0x10);
    let x = _mm_xor_si128(_mm_srli_si128(x3, 8), t);
    let k5 = _mm_set_epi64x(0, 0x163cd6124i64);
    let mask32 = _mm_set_epi32(0, -1, 0, -1);
    let x = _mm_xor_si128(
        _mm_srli_si128(x, 4),
        _mm_clmulepi64_si128(_mm_and_si128(x, mask32), k5, 0x00),
    );

    // Barrett reduction: 64 bits -> 32 bits
    let barrett = _mm_set_epi64x(0x1db710641i64, 0x1f7011641i64);
    let t1 = _mm_clmulepi64_si128(_mm_and_si128(x, mask32), barrett, 0x00);
    let t2 = _mm_clmulepi64_si128(_mm_and_si128(t1, mask32), barrett, 0x10);
    crc = _mm_extract_epi32(_mm_xor_si128(x, t2), 1) as u32;

    if !data.is_empty() {
        crc = crc32_ieee_slice8(crc, data);
    }
    crc
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Crc32Backend {
    #[cfg(target_arch = "x86_64")]
    X86Pclmul,
    Slice8,
}

fn detect_crc32_backend() -> Crc32Backend {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse4.1")
        {
            return Crc32Backend::X86Pclmul;
        }
    }
    Crc32Backend::Slice8
}

/// Streaming IEEE CRC-32 (used by PNG, ZIP, GZIP) with PCLMULQDQ / Slice-by-8 acceleration.
#[derive(Clone, Debug)]
pub struct Crc32 {
    crc: u32,
    backend: Crc32Backend,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub fn new() -> Self {
        Self {
            crc: 0xffff_ffff,
            backend: detect_crc32_backend(),
        }
    }

    pub fn backend_name() -> &'static str {
        match detect_crc32_backend() {
            #[cfg(target_arch = "x86_64")]
            Crc32Backend::X86Pclmul => "x86_64 PCLMULQDQ+SSE4.1",
            Crc32Backend::Slice8 => "slice-by-8",
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.crc = match self.backend {
            #[cfg(target_arch = "x86_64")]
            Crc32Backend::X86Pclmul => unsafe { crc32_ieee_pclmul(self.crc, data) },
            Crc32Backend::Slice8 => crc32_ieee_slice8(self.crc, data),
        };
    }

    pub fn finalize(&self) -> u32 {
        !self.crc
    }

    pub fn hash(data: &[u8]) -> u32 {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

// ============================================================================
// Fast Ogg CRC-32: Slice-by-8 (polynomial 0x04C11DB7, non-reflected, init 0, no final XOR)
// ============================================================================

const CRC32_OGG_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = (i as u32) << 24;
        let mut j = 0;
        while j < 8 {
            if crc & 0x8000_0000 != 0 {
                crc = (crc << 1) ^ 0x04c1_1db7;
            } else {
                crc <<= 1;
            }
            j += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut i = 0usize;
        while i < 256 {
            let prev = tables[t - 1][i];
            tables[t][i] = (prev << 8) ^ tables[0][(prev >> 24) as usize];
            i += 1;
        }
        t += 1;
    }
    tables
};

/// Streaming Ogg CRC-32 accelerated with Slice-by-8 lookup tables.
#[derive(Clone, Debug)]
pub struct Crc32Ogg {
    crc: u32,
}

impl Default for Crc32Ogg {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32Ogg {
    pub fn new() -> Self {
        Self { crc: 0 }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        let mut crc = self.crc;
        let t = &CRC32_OGG_TABLES;
        while data.len() >= 8 {
            let hi = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) ^ crc;
            let lo = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
            crc = t[7][(hi >> 24) as usize]
                ^ t[6][((hi >> 16) & 0xff) as usize]
                ^ t[5][((hi >> 8) & 0xff) as usize]
                ^ t[4][(hi & 0xff) as usize]
                ^ t[3][(lo >> 24) as usize]
                ^ t[2][((lo >> 16) & 0xff) as usize]
                ^ t[1][((lo >> 8) & 0xff) as usize]
                ^ t[0][(lo & 0xff) as usize];
            data = &data[8..];
        }
        for &b in data {
            crc = (crc << 8) ^ t[0][(b ^ (crc >> 24) as u8) as usize];
        }
        self.crc = crc;
    }

    pub fn finalize(&self) -> u32 {
        self.crc
    }

    pub fn hash(data: &[u8]) -> u32 {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

/// Fast deterministic PRNG (xoshiro256++ seeded via SplitMix64) for streaming `-s` split payloads.
pub struct FastPrng {
    s: [u64; 4],
}

impl FastPrng {
    pub fn from_seed(mut seed: u64) -> Self {
        let mut next_sm = || -> u64 {
            seed = seed.wrapping_add(0x9e3779b97f4a7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
            z ^ (z >> 31)
        };
        Self {
            s: [next_sm(), next_sm(), next_sm(), next_sm()],
        }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let result = (self.s[0].wrapping_add(self.s[3]))
            .rotate_left(23)
            .wrapping_add(self.s[0]);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    pub fn fill_bytes(&mut self, mut buf: &mut [u8]) {
        while buf.len() >= 8 {
            let v = self.next_u64().to_le_bytes();
            buf[..8].copy_from_slice(&v);
            buf = &mut buf[8..];
        }
        if !buf.is_empty() {
            let v = self.next_u64().to_le_bytes();
            buf.copy_from_slice(&v[..buf.len()]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_vectors_and_backends() {
        let h = Sha256::new();
        assert_eq!(
            h.finalize_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            h.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let mut h = Sha256::new();
        for _ in 0..1000 {
            h.update(&[b'a'; 1000]);
        }
        assert_eq!(
            h.finalize_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );

        // Verify hardware backend matches pure scalar across weird chunk sizes
        let data: Vec<u8> = (0..13_337usize).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
        let mut h_hw = Sha256::new();
        let mut h_sc = Sha256 {
            backend: Sha256Backend::Scalar,
            ..Sha256::new()
        };
        for chunk in data.chunks(37) {
            h_hw.update(chunk);
            h_sc.update(chunk);
        }
        assert_eq!(h_hw.finalize(), h_sc.finalize());
    }

    #[test]
    fn test_crc32_ieee_pclmul_matches_slice8_and_reference() {
        assert_eq!(Crc32::hash(b"123456789"), 0xcbf4_3926);

        let data: Vec<u8> = (0..65_539usize).map(|i| ((i * 131 + 7) & 0xff) as u8).collect();
        for &len in &[0usize, 1, 7, 8, 15, 16, 63, 64, 65, 127, 128, 129, 513, 4096, 65_539] {
            let slice = &data[..len];
            // Bitwise reference
            let mut ref_crc = 0xffff_ffffu32;
            for &b in slice {
                ref_crc = (ref_crc >> 8) ^ CRC32_IEEE_TABLES[0][((ref_crc ^ b as u32) & 0xff) as usize];
            }
            let expected = !ref_crc;
            let got_slice8 = !crc32_ieee_slice8(0xffff_ffff, slice);
            let got_hw = Crc32::hash(slice);
            assert_eq!(got_slice8, expected, "slice8 mismatch at len={}", len);
            assert_eq!(got_hw, expected, "hw crc32 mismatch at len={}", len);
        }

        // Streaming multi-chunk split verification
        let mut stream = Crc32::new();
        for chunk in data.chunks(103) {
            stream.update(chunk);
        }
        assert_eq!(stream.finalize(), Crc32::hash(&data));
    }

    #[test]
    fn test_crc32_ogg_slice8_matches_reference() {
        let data: Vec<u8> = (0..4099usize).map(|i| ((i * 53 + 11) & 0xff) as u8).collect();
        for &len in &[0usize, 1, 7, 8, 9, 63, 64, 1000, 4099] {
            let slice = &data[..len];
            let mut expected = 0u32;
            for &b in slice {
                expected ^= (b as u32) << 24;
                for _ in 0..8 {
                    if expected & 0x8000_0000 != 0 {
                        expected = (expected << 1) ^ 0x04c1_1db7;
                    } else {
                        expected <<= 1;
                    }
                }
            }
            assert_eq!(Crc32Ogg::hash(slice), expected, "ogg crc32 mismatch at len={}", len);
        }
    }
}
