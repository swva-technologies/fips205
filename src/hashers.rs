use crate::types::Adrs;
use zeroize::Zeroize;


/// Overwrites the stack area that a hash call just used. The libcrux hash states zeroize themselves
/// when dropped, but the compiler may leave copies of them, and of the permutation's temporaries,
/// in the callee frames, which can still hold secret-derived bytes (FIPS 205 §3.1). It is called
/// from the same frame as the hash call, so this frame overlays the hash's.
#[inline(never)]
pub(crate) fn scrub_hash_stack() {
    // 2 KiB, wiped a word at a time, as in `fips203` and `fips204`
    let mut area = [0u64; 256];
    area.zeroize();
    let _ = core::hint::black_box(&area);
}


// The hash functions of a parameter set (FIPS 205 §11); implemented by each wrapper in lib.rs
pub(crate) trait Hashers<const K: usize, const LEN: usize, const M: usize, const N: usize> {
    fn h_msg(&self, r: &[u8], pk_seed: &[u8], pk_root: &[u8], m: &[&[u8]]) -> [u8; M];
    fn prf(&self, pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> [u8; N];
    fn prf_msg(&self, sk_prf: &[u8], opt_rand: &[u8], m: &[&[u8]]) -> [u8; N];
    fn f(&self, pk_seed: &[u8], adrs: &Adrs, m1: &[u8]) -> [u8; N];
    fn h(&self, pk_seed: &[u8], adrs: &Adrs, m1: &[u8], m2: &[u8]) -> [u8; N];
    fn t_l(&self, pk_seed: &[u8], adrs: &Adrs, ml: &[[u8; N]; LEN]) -> [u8; N];
    fn t_len(&self, pk_seed: &[u8], adrs: &Adrs, ml: &[[u8; N]; K]) -> [u8; N];
}


#[cfg(any(
    feature = "slh-dsa-shake-128f",
    feature = "slh-dsa-shake-128s",
    feature = "slh-dsa-shake-192f",
    feature = "slh-dsa-shake-192s",
    feature = "slh-dsa-shake-256f",
    feature = "slh-dsa-shake-256s"
))]
pub(crate) mod shake {
    use crate::types::Adrs;
    use libcrux_sha3::portable::incremental::{Shake256Xof, Xof};


    // SHAKE256 of the concatenation of all parts of `head`, then all parts of `tail`
    fn shake256<T: AsRef<[u8]>>(head: &[&[u8]], tail: &[T], out: &mut [u8]) {
        let mut hasher = Shake256Xof::new();
        absorb(&mut hasher, head);
        absorb(&mut hasher, tail);
        hasher.absorb_final(&[]);
        hasher.squeeze(out);
    }


    // Absorbs the parts in order (recursively: the translator cannot loop over borrowed slices)
    fn absorb<T: AsRef<[u8]>>(hasher: &mut Shake256Xof, parts: &[T]) {
        if let Some((first, rest)) = parts.split_first() {
            hasher.absorb(first.as_ref());
            absorb(hasher, rest);
        }
    }


    pub(crate) fn h_msg<const M: usize>(
        r: &[u8], pk_seed: &[u8], pk_root: &[u8], m: &[&[u8]],
    ) -> [u8; M] {
        let mut digest = [0u8; M];
        shake256(&[r, pk_seed, pk_root], m, &mut digest);
        digest
    }


    #[allow(clippy::similar_names)] // pk_seed and sk_seed
    pub(crate) fn prf<const N: usize>(pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> [u8; N] {
        let mut digest = [0u8; N];
        shake256(&[pk_seed, &adrs.to_32_bytes()], &[sk_seed], &mut digest); // Spec swaps order of last two params 557/997/1005
        digest
    }


    pub(crate) fn prf_msg<const N: usize>(sk_prf: &[u8], opt_rand: &[u8], m: &[&[u8]]) -> [u8; N] {
        let mut digest = [0u8; N];
        shake256(&[sk_prf, opt_rand], m, &mut digest);
        digest
    }


    pub(crate) fn f<const N: usize>(pk_seed: &[u8], adrs: &Adrs, m1: &[u8]) -> [u8; N] {
        let mut digest = [0u8; N];
        shake256(&[pk_seed, &adrs.to_32_bytes()], &[m1], &mut digest);
        digest
    }


    pub(crate) fn h<const N: usize>(pk_seed: &[u8], adrs: &Adrs, m1: &[u8], m2: &[u8]) -> [u8; N] {
        let mut digest = [0u8; N];
        shake256(&[pk_seed, &adrs.to_32_bytes()], &[m1, m2], &mut digest);
        digest
    }


    pub(crate) fn t_l<const X: usize, const Y: usize>(
        pk_seed: &[u8], adrs: &Adrs, ml: &[[u8; Y]; X],
    ) -> [u8; Y] {
        let mut digest = [0u8; Y];
        shake256(&[pk_seed, &adrs.to_32_bytes()], ml, &mut digest);
        digest
    }
}


#[cfg(any(feature = "slh-dsa-sha2-128f", feature = "slh-dsa-sha2-128s"))]
pub(crate) mod sha2_cat_1 {
    use crate::types::Adrs;
    use core::cmp::min;
    use libcrux_sha2::{Digest, Sha256};
    use zeroize::Zeroize;


    // The longest input that one libcrux update takes
    const MAX_UPDATE: usize = u32::MAX as usize;


    // SHA-256 of the concatenation of all parts of `head`, then all parts of `tail`, truncated to
    // the length of `out`
    fn sha2_256<T: AsRef<[u8]>>(head: &[&[u8]], tail: &[T], out: &mut [u8]) {
        let mut hasher = Sha256::new();
        update_parts_256(&mut hasher, head);
        update_parts_256(&mut hasher, tail);
        let mut result = [0u8; 32];
        hasher.finish(&mut result);
        out.copy_from_slice(&result[0..out.len()]);
        result.zeroize();
    }


    // Feeds the parts to `hasher` in order (recursively: the translator cannot loop over borrowed
    // slices)
    fn update_parts_256<T: AsRef<[u8]>>(hasher: &mut Sha256, parts: &[T]) {
        if let Some((first, rest)) = parts.split_first() {
            update_256(hasher, first.as_ref());
            update_parts_256(hasher, rest);
        }
    }


    // Feeds `data` to `hasher` in parts of at most `u32::MAX` bytes, the most one update takes
    fn update_256(hasher: &mut Sha256, data: &[u8]) {
        let mut rest = data;
        while rest.len() > MAX_UPDATE {
            let (part, tail) = rest.split_at(MAX_UPDATE);
            hasher.update(part);
            rest = tail;
        }
        hasher.update(rest);
    }


    // Block `counter` of MGF1 on the seed `r || pk_seed || digest`
    fn mgf1_block(r: &[u8], pk_seed: &[u8], digest: &[u8; 32], counter: u32) -> [u8; 32] {
        let mut block = [0u8; 32];
        sha2_256(&[r, pk_seed, digest], &[counter.to_be_bytes()], &mut block);
        block
    }


    // The first M bytes of MGF1 on the seed `r || pk_seed || digest`
    fn mgf1<const M: usize>(r: &[u8], pk_seed: &[u8], digest: &[u8; 32]) -> [u8; M] {
        let mut result = [0u8; M];
        let mut start = 0;
        let mut counter = 0u32;
        while start < M {
            let tmp = mgf1_block(r, pk_seed, digest, counter);
            let len = min(M - start, 32);
            result[start..start + len].copy_from_slice(&tmp[0..len]);
            start += 32;
            counter += 1;
        }
        result
    }


    pub(crate) fn h_msg<const M: usize>(
        r: &[u8], pk_seed: &[u8], pk_root: &[u8], m: &[&[u8]],
    ) -> [u8; M] {
        let mut digest1 = [0u8; 32];
        sha2_256(&[r, pk_seed, pk_root], m, &mut digest1);
        mgf1(r, pk_seed, &digest1)
    }


    #[allow(clippy::similar_names)] // pk_seed and sk_seed
    pub(crate) fn prf<const N: usize>(pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> [u8; N] {
        let mut digest = [0u8; N];
        let zeros = [0u8; 48];
        sha2_256(&[pk_seed, &zeros[0..(64 - N)], &adrs.to_22_bytes()], &[sk_seed], &mut digest); // Spec swaps order of last two params 557/997/1005
        digest
    }


    // The key, padded with zeros to a block and XORed with `c` (key.len() <= 64)
    #[allow(clippy::needless_range_loop)] // an index loop, which Aeneas translates
    fn hmac_pad(key: &[u8], c: u8) -> [u8; 64] {
        let mut padding = [c; 64];
        for i in 0..key.len() {
            padding[i] ^= key[i];
        }
        padding
    }


    fn hmac_sha_256(key: &[u8], a0: &[u8], m: &[&[u8]]) -> [u8; 32] {
        let mut padding = hmac_pad(key, 0x36);
        let mut inner = [0u8; 32];
        sha2_256(&[&padding, a0], m, &mut inner);
        padding = hmac_pad(key, 0x5c);
        let mut digest = [0u8; 32];
        sha2_256(&[&padding], &[inner], &mut digest);
        padding.zeroize(); // it holds SK.prf XOR opad (FIPS 205 §3.1)
        digest
    }


    pub(crate) fn prf_msg<const N: usize>(sk_prf: &[u8], opt_rand: &[u8], m: &[&[u8]]) -> [u8; N] {
        let mut digest = [0u8; N];
        let full_digest = hmac_sha_256(sk_prf, opt_rand, m);
        digest.copy_from_slice(&full_digest[0..N]);
        digest
    }


    pub(crate) fn f<const N: usize>(pk_seed: &[u8], adrs: &Adrs, m1: &[u8]) -> [u8; N] {
        let mut digest = [0u8; N];
        let zeros = [0u8; 48];
        sha2_256(&[pk_seed, &zeros[0..(64 - N)], &adrs.to_22_bytes()], &[m1], &mut digest);
        digest
    }


    pub(crate) fn h<const N: usize>(pk_seed: &[u8], adrs: &Adrs, m1: &[u8], m2: &[u8]) -> [u8; N] {
        let mut digest = [0u8; N];
        let zeros = [0u8; 48];
        sha2_256(&[pk_seed, &zeros[0..(64 - N)], &adrs.to_22_bytes()], &[m1, m2], &mut digest);
        digest
    }


    pub(crate) fn t_l<const LEN: usize, const N: usize>(
        pk_seed: &[u8], adrs: &Adrs, ml: &[[u8; N]; LEN],
    ) -> [u8; N] {
        let mut digest = [0u8; N];
        let zeros = [0u8; 48];
        sha2_256(&[pk_seed, &zeros[0..(64 - N)], &adrs.to_22_bytes()], ml, &mut digest);
        digest
    }
}


#[cfg(any(
    feature = "slh-dsa-sha2-192f",
    feature = "slh-dsa-sha2-192s",
    feature = "slh-dsa-sha2-256f",
    feature = "slh-dsa-sha2-256s"
))]
pub(crate) mod sha2_cat_3_5 {
    use crate::types::Adrs;
    use core::cmp::min;
    use libcrux_sha2::{Digest, Sha256, Sha512};
    use zeroize::Zeroize;


    // The longest input that one libcrux update takes
    const MAX_UPDATE: usize = u32::MAX as usize;


    // SHA-256 of the concatenation of all parts of `head`, then all parts of `tail`, truncated to
    // the length of `out`
    fn sha2_256<T: AsRef<[u8]>>(head: &[&[u8]], tail: &[T], out: &mut [u8]) {
        let mut hasher = Sha256::new();
        update_parts_256(&mut hasher, head);
        update_parts_256(&mut hasher, tail);
        let mut result = [0u8; 32];
        hasher.finish(&mut result);
        out.copy_from_slice(&result[0..out.len()]);
        result.zeroize();
    }


    // Feeds the parts to `hasher` in order (recursively: the translator cannot loop over borrowed
    // slices)
    fn update_parts_256<T: AsRef<[u8]>>(hasher: &mut Sha256, parts: &[T]) {
        if let Some((first, rest)) = parts.split_first() {
            update_256(hasher, first.as_ref());
            update_parts_256(hasher, rest);
        }
    }


    // Feeds `data` to `hasher` in parts of at most `u32::MAX` bytes, the most one update takes
    fn update_256(hasher: &mut Sha256, data: &[u8]) {
        let mut rest = data;
        while rest.len() > MAX_UPDATE {
            let (part, tail) = rest.split_at(MAX_UPDATE);
            hasher.update(part);
            rest = tail;
        }
        hasher.update(rest);
    }


    // SHA-512 of the concatenation of all parts of `head`, then all parts of `tail`, truncated to
    // the length of `out`
    fn sha2_512<T: AsRef<[u8]>>(head: &[&[u8]], tail: &[T], out: &mut [u8]) {
        let mut hasher = Sha512::new();
        update_parts_512(&mut hasher, head);
        update_parts_512(&mut hasher, tail);
        let mut result = [0u8; 64];
        hasher.finish(&mut result);
        out.copy_from_slice(&result[0..out.len()]);
        result.zeroize();
    }


    // Feeds the parts to `hasher` in order (recursively: the translator cannot loop over borrowed
    // slices)
    fn update_parts_512<T: AsRef<[u8]>>(hasher: &mut Sha512, parts: &[T]) {
        if let Some((first, rest)) = parts.split_first() {
            update_512(hasher, first.as_ref());
            update_parts_512(hasher, rest);
        }
    }


    // Feeds `data` to `hasher` in parts of at most `u32::MAX` bytes, the most one update takes
    fn update_512(hasher: &mut Sha512, data: &[u8]) {
        let mut rest = data;
        while rest.len() > MAX_UPDATE {
            let (part, tail) = rest.split_at(MAX_UPDATE);
            hasher.update(part);
            rest = tail;
        }
        hasher.update(rest);
    }


    // Block `counter` of MGF1 on the seed `r || pk_seed || digest`
    fn mgf1_block(r: &[u8], pk_seed: &[u8], digest: &[u8; 64], counter: u32) -> [u8; 64] {
        let mut block = [0u8; 64];
        sha2_512(&[r, pk_seed, digest], &[counter.to_be_bytes()], &mut block);
        block
    }


    // The first M bytes of MGF1 on the seed `r || pk_seed || digest`
    fn mgf1<const M: usize>(r: &[u8], pk_seed: &[u8], digest: &[u8; 64]) -> [u8; M] {
        let mut result = [0u8; M];
        let mut start = 0;
        let mut counter = 0u32;
        while start < M {
            let tmp = mgf1_block(r, pk_seed, digest, counter);
            let len = min(M - start, 64);
            result[start..start + len].copy_from_slice(&tmp[0..len]);
            start += 64;
            counter += 1;
        }
        result
    }


    pub(crate) fn h_msg<const M: usize>(
        r: &[u8], pk_seed: &[u8], pk_root: &[u8], m: &[&[u8]],
    ) -> [u8; M] {
        let mut digest1 = [0u8; 64];
        sha2_512(&[r, pk_seed, pk_root], m, &mut digest1);
        mgf1(r, pk_seed, &digest1)
    }


    #[allow(clippy::similar_names)] // pk_seed and sk_seed
    pub(crate) fn prf<const N: usize>(pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> [u8; N] {
        let mut digest = [0u8; N];
        let zeros = [0u8; 40];
        sha2_256(&[pk_seed, &zeros[0..(64 - N)], &adrs.to_22_bytes()], &[sk_seed], &mut digest); // Spec swaps order of last two params 557/997/1005
        digest
    }


    // The key, padded with zeros to a block and XORed with `c` (key.len() <= 128)
    #[allow(clippy::needless_range_loop)] // an index loop, which Aeneas translates
    fn hmac_pad(key: &[u8], c: u8) -> [u8; 128] {
        let mut padding = [c; 128];
        for i in 0..key.len() {
            padding[i] ^= key[i];
        }
        padding
    }


    fn hmac_sha_512(key: &[u8], a0: &[u8], m: &[&[u8]]) -> [u8; 64] {
        let mut padding = hmac_pad(key, 0x36);
        let mut inner = [0u8; 64];
        sha2_512(&[&padding, a0], m, &mut inner);
        padding = hmac_pad(key, 0x5c);
        let mut digest = [0u8; 64];
        sha2_512(&[&padding], &[inner], &mut digest);
        padding.zeroize(); // it holds SK.prf XOR opad (FIPS 205 §3.1)
        digest
    }


    pub(crate) fn prf_msg<const N: usize>(sk_prf: &[u8], opt_rand: &[u8], m: &[&[u8]]) -> [u8; N] {
        let mut digest = [0u8; N];
        let full_digest = hmac_sha_512(sk_prf, opt_rand, m);
        digest.copy_from_slice(&full_digest[0..N]);
        digest
    }


    pub(crate) fn f<const N: usize>(pk_seed: &[u8], adrs: &Adrs, m1: &[u8]) -> [u8; N] {
        let mut digest = [0u8; N];
        let zeros = [0u8; 40];
        sha2_256(&[pk_seed, &zeros[0..(64 - N)], &adrs.to_22_bytes()], &[m1], &mut digest);
        digest
    }


    pub(crate) fn h<const N: usize>(pk_seed: &[u8], adrs: &Adrs, m1: &[u8], m2: &[u8]) -> [u8; N] {
        let mut digest = [0u8; N];
        let zeros = [0u8; 104];
        sha2_512(&[pk_seed, &zeros[0..(128 - N)], &adrs.to_22_bytes()], &[m1, m2], &mut digest);
        digest
    }


    pub(crate) fn t_l<const LEN: usize, const N: usize>(
        pk_seed: &[u8], adrs: &Adrs, ml: &[[u8; N]; LEN],
    ) -> [u8; N] {
        let mut digest = [0u8; N];
        let zeros = [0u8; 104];
        sha2_512(&[pk_seed, &zeros[0..(128 - N)], &adrs.to_22_bytes()], ml, &mut digest);
        digest
    }
}
