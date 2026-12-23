# Vendored code

The two hash crates are copied here, each with a patch, because the Assay bridge translates the
patched source to Lean and proves that it computes the hashes of the Lean model: the proof covers
the compiled code only if the compiled code is this exact source. The bridge applies the same
patches (`translation/libcrux-sha2/source.patch` and `translation/libcrux-sha3/source.patch`
there). Each patch's header says what it changes and why the statements run stay the same.

To check a copy: download the crate archive, check its hash, unpack it, apply the patch with
`patch -p1`, and compare with `diff -r`; the differences are only `LICENSE` and the archive's
`Cargo.lock`, which is not kept.

## libcrux-sha2

`libcrux-sha2/` is the crate [libcrux-sha2](https://crates.io/crates/libcrux-sha2) **0.0.11**
(Apache-2.0, by CE Labs), unpacked from crates.io, with one patch applied:
[`libcrux-sha2.patch`](libcrux-sha2.patch).

- Archive SHA-256: `4e64b97997dc1ce9a094ae81abbfa6c32372a34c3c0cc55528100a618bd801fa`
- Upstream commit: `764247886d3fdd0868e9f3af5fc8120c2debfd94` of
  <https://github.com/celabshq/libcrux>, directory `crates/algorithms/sha2`
- Licence: [`libcrux-sha2/LICENSE`](libcrux-sha2/LICENSE), libcrux's Apache-2.0 licence, added
  because the published archive carries none. Its code is generated from HACL\*.

The patch changes `src/hacl.rs` and `src/lib.rs` and adds `src/shani.rs`. It writes HACL\*'s
unrolled loops as loops, makes the inner loops of the two compression functions functions of their
own, renames a local variable and drops the import of the unrolling macros. On x86_64 it adds
SHA-256 compression with the SHA extensions (`src/shani.rs`): `sha256_update` uses it when `CPUID`
reports SHA, SSSE3 and SSE4.1, and otherwise the portable compression, now
`sha256_update_portable`. The bridge proves both branches; its model of each instruction follows
Intel's pseudocode and is tested against the processor. Every other file, including `Cargo.toml`,
is as published.

## libcrux-sha3

`libcrux-sha3/` is the crate [libcrux-sha3](https://crates.io/crates/libcrux-sha3) **0.0.13**
(Apache-2.0, by CE Labs), unpacked from crates.io, with one patch applied:
[`libcrux-sha3.patch`](libcrux-sha3.patch).

- Archive SHA-256: `820f37a6e9c7ced5eeb3e8b48217ec0a23a950ca0ffadecfa0e55c837af36734`
- Upstream commit: `764247886d3fdd0868e9f3af5fc8120c2debfd94` of
  <https://github.com/celabshq/libcrux>, directory `crates/algorithms/sha3`
- Licence: [`libcrux-sha3/LICENSE`](libcrux-sha3/LICENSE), as for libcrux-sha2.

The patch changes `src/generic_keccak.rs` and `src/generic_keccak/xof.rs`. It removes three
debug assertions that hold trivially for one lane, writes a fourth without a case that it does not
need, and writes the incremental absorbing of `KeccakXofState` for the one lane it is ever used
with: each loop over the lanes becomes its single iteration, and two blocks become functions of
their own. A release build compiles none of the assertions.
