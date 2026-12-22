# Vendored code

## libcrux-sha2

`libcrux-sha2/` is the crate [libcrux-sha2](https://crates.io/crates/libcrux-sha2) **0.0.11**
(Apache-2.0, by CE Labs), unpacked from crates.io, with one patch applied:
[`libcrux-sha2.patch`](libcrux-sha2.patch).

- Archive SHA-256: `4e64b97997dc1ce9a094ae81abbfa6c32372a34c3c0cc55528100a618bd801fa`
- Upstream commit: `764247886d3fdd0868e9f3af5fc8120c2debfd94` of
  <https://github.com/celabshq/libcrux>, directory `crates/algorithms/sha2`
- Licence: [`libcrux-sha2/LICENSE`](libcrux-sha2/LICENSE), libcrux's Apache-2.0 licence, added
  because the published archive carries none. Its code is generated from HACL\*.

The patch changes only `src/hacl.rs`. It writes HACL\*'s unrolled loops as loops, makes the inner
loops of the two compression functions functions of their own, renames a local variable and drops
the import of the unrolling macros. The statements run are the same, in the same order; the patch's
header says why each change is needed. Every other file, including `Cargo.toml`, is as published.

The reason for the copy: the Assay bridge translates this patched source to Lean and proves that
SHA-256 and SHA-512 compute the hashes of the Lean model, and the proof covers the code that is
compiled only if the compiled code is this exact source. The bridge applies the same patch
(`translation/libcrux-sha2/source.patch` there).

To check the copy: download the crate archive, check its hash, unpack it, apply the patch with
`patch -p1`, and compare with `diff -r`; the differences are only `LICENSE` and the archive's
`Cargo.lock`, which is not kept.
