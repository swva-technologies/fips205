//! SHA-256 compression with the x86 SHA extensions.
//!
//! `sha256_update` compresses one block with `SHA256RNDS2`, `SHA256MSG1` and `SHA256MSG2`. The
//! state is kept as Intel's two registers: `ABEF` (lanes 3 to 0 hold the words a, b, e, f) and
//! `CDGH`. Four schedule words are kept per register, the oldest in lane 0. Each pass of the loop
//! runs four rounds and computes the next four schedule words; the last four passes compute words
//! that are not used.
//!
//! `available` says whether the processor has the instructions; `hacl::sha256_update` calls this
//! module only when it does.

use core::arch::x86_64::{
    __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_extract_epi32, _mm_set_epi32,
    _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi32,
};
use libcrux_secrets::Zeroize;

/// Whether the processor has the SHA extensions, SSSE3 and SSE4.1, read once with `CPUID` and
/// cached.
pub(crate) fn available() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    // 0: not read yet; 1: absent; 2: present.
    static STATE: AtomicU8 = AtomicU8::new(0);
    match STATE.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            let present = detect();
            STATE.store(if present { 2 } else { 1 }, Ordering::Relaxed);
            present
        }
    }
}

/// Reads the feature bits: SSSE3 (leaf 1, ECX bit 9), SSE4.1 (leaf 1, ECX bit 19) and SHA
/// (leaf 7, subleaf 0, EBX bit 29).
#[allow(unused_unsafe)]
fn detect() -> bool {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    // SAFETY: every x86_64 processor has `CPUID`, and leaf 0 says which leaves exist.
    let max = unsafe { __cpuid(0) }.eax;
    if max < 7 {
        return false;
    }
    let ecx = unsafe { __cpuid(1) }.ecx;
    let ebx = unsafe { __cpuid_count(7, 0) }.ebx;
    (ecx >> 9) & 1 == 1 && (ecx >> 19) & 1 == 1 && (ebx >> 29) & 1 == 1
}

/// Four words as a register, `w0` in lane 0.
#[inline]
#[target_feature(enable = "sse2")]
fn words(w3: u32, w2: u32, w1: u32, w0: u32) -> __m128i {
    _mm_set_epi32(w3 as i32, w2 as i32, w1 as i32, w0 as i32)
}

/// The 64 rounds of one block on the eight hash words, given the 16 words of the block.
#[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
fn compress(ws: &[u32; 16], hash: &mut [u32]) {
    let mut abef = words(hash[0], hash[1], hash[4], hash[5]);
    let mut cdgh = words(hash[2], hash[3], hash[6], hash[7]);
    let mut m0 = words(ws[3], ws[2], ws[1], ws[0]);
    let mut m1 = words(ws[7], ws[6], ws[5], ws[4]);
    let mut m2 = words(ws[11], ws[10], ws[9], ws[8]);
    let mut m3 = words(ws[15], ws[14], ws[13], ws[12]);
    for j in 0usize..16usize {
        let k = &crate::hacl::k224_256;
        let wk = _mm_add_epi32(m0, words(k[4 * j + 3], k[4 * j + 2], k[4 * j + 1], k[4 * j]));
        cdgh = _mm_sha256rnds2_epu32(cdgh, abef, wk);
        abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32::<0x0E>(wk));
        let next = _mm_sha256msg2_epu32(
            _mm_add_epi32(_mm_sha256msg1_epu32(m0, m1), _mm_alignr_epi8::<4>(m3, m2)),
            m3,
        );
        m0 = m1;
        m1 = m2;
        m2 = m3;
        m3 = next;
    }
    hash[0] = hash[0].wrapping_add(_mm_extract_epi32::<3>(abef) as u32);
    hash[1] = hash[1].wrapping_add(_mm_extract_epi32::<2>(abef) as u32);
    hash[2] = hash[2].wrapping_add(_mm_extract_epi32::<3>(cdgh) as u32);
    hash[3] = hash[3].wrapping_add(_mm_extract_epi32::<2>(cdgh) as u32);
    hash[4] = hash[4].wrapping_add(_mm_extract_epi32::<1>(abef) as u32);
    hash[5] = hash[5].wrapping_add(_mm_extract_epi32::<0>(abef) as u32);
    hash[6] = hash[6].wrapping_add(_mm_extract_epi32::<1>(cdgh) as u32);
    hash[7] = hash[7].wrapping_add(_mm_extract_epi32::<0>(cdgh) as u32);
}

/// Compresses the block `b[0..64]` into `hash`. Only called when `available()` holds.
pub(crate) fn sha256_update(b: &[u8], hash: &mut [u32]) {
    let mut ws: [u32; 16] = [0u32; 16usize];
    for i in 0usize..16usize {
        ws[i] = libcrux_hacl_rs::lowstar::endianness::load32_be(&b[4 * i..]);
    }
    // SAFETY: the caller has checked with `available` that the processor has the features.
    unsafe { compress(&ws, hash) };
    ws.zeroize();
}

#[cfg(test)]
mod tests {
    /// The two compressions agree on pseudorandom blocks and states.
    #[test]
    fn agrees_with_portable() {
        if !super::available() {
            return;
        }
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..10_000 {
            let mut block = [0u8; 64];
            block.iter_mut().for_each(|b| *b = next() as u8);
            let mut a = [0u32; 8];
            a.iter_mut().for_each(|w| *w = next() as u32);
            let mut b = a;
            super::sha256_update(&block, &mut a);
            crate::hacl::sha256_update_portable(&block, &mut b);
            assert_eq!(a, b);
        }
    }
}
