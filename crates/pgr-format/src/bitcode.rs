//! LLVM bitcode file magic (the M5 row's pass-through carrier face).
//!
//! The plan's scope line names the surface: "bitcode/LTO object lowering
//! (pass-through only)" (TDD §49) — the lowering stays out, the bytes
//! ride. Two container shapes ride the seam, the same two the M6
//! detection named:
//!
//! * raw bitcode — the `BC\xC0\xDE` magic every LLVM bitstream carries,
//! * the wrapper — `0x0B17C0DE` (little-endian bytes `DE C0 17 0B`),
//!   the archive-like container clang's LTO `.o` files ride (the magic
//!   followed by an `!<arch>` member list whose payload is the bitcode).
//!
//! The predicate is a magic prefix check, not a validator: the pass-through
//! contract carries the bytes verbatim, so the shapes a *consumer* of the
//! carried bytes can read stay the consumer's business (the verifier's
//! `Lto` family gates the emitted carrier section read-side with the same
//! prefix contract).

/// The raw LLVM bitcode magic: `BC\xC0\xDE`.
pub const BITCODE_MAGIC: [u8; 4] = *b"BC\xC0\xDE";

/// The LLVM bitcode wrapper magic: `0x0B17C0DE`, little-endian
/// `DE C0 17 0B` (the container clang emits for LTO object files).
pub const BITCODE_WRAPPER_MAGIC: [u8; 4] = [0xDE, 0xC0, 0x17, 0x0B];

/// True when the bytes carry a LLVM bitcode container's magic (raw or
/// wrapper). A prefix check — the same two magics the M6 detection
/// named; the pass-through admits both and rides the bytes verbatim.
#[must_use]
pub fn is_llvm_bitcode(bytes: &[u8]) -> bool {
    bytes.starts_with(&BITCODE_MAGIC) || bytes.starts_with(&BITCODE_WRAPPER_MAGIC)
}

#[cfg(test)]
mod tests {
    use super::{BITCODE_MAGIC, BITCODE_WRAPPER_MAGIC, is_llvm_bitcode};

    #[test]
    fn both_magics_are_detected() {
        let raw = {
            let mut v = Vec::new();
            v.extend_from_slice(&BITCODE_MAGIC);
            v.extend_from_slice(&[0x35, 0x14, 0x00, 0x00]);
            v
        };
        assert!(is_llvm_bitcode(&raw), "the raw bitstream magic detects");
        assert!(
            is_llvm_bitcode(&BITCODE_WRAPPER_MAGIC),
            "the wrapper magic detects"
        );
        assert!(
            !is_llvm_bitcode(&[0x42, 0x43, 0xC0, 0xDD]),
            "a one-byte-off magic is not bitcode"
        );
        assert!(!is_llvm_bitcode(&[]), "empty bytes are not bitcode");
        assert!(
            !is_llvm_bitcode(&[0xDE, 0xC0, 0x17]),
            "a truncated magic is not bitcode"
        );
    }
}
