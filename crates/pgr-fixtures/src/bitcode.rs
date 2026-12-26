//! Real LLVM bitcode fixtures (M5 row — the LTO object pass-through
//! noun's carrier bytes). Both files are `rustc --emit=llvm-bc` output
//! over a trivial `#[no_mangle] extern "C"` shim, committed so the
//! pass-through gates ride *real* bitcode — the raw `BC\xC0\xDE` magic
//! the driver's detection named since M6 — not planted magic-plus-zeros.
//! The linker never reads these bytes (the lowering is the non-goal);
//! they ride verbatim, so their content is opaque by contract.

/// A real raw bitcode file: `pgr_fixture_hello` over the LLVM bitstream
/// (`42 43 c0 de` magic).
#[must_use]
pub fn hello_bc() -> &'static [u8] {
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/hello.bc"))
}

/// A second, distinct raw bitcode file: `pgr_fixture_greet` (the
/// two-carrier input-order gate rides two different blobs).
#[must_use]
pub fn greet_bc() -> &'static [u8] {
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/greet.bc"))
}

/// `BC\xC0\xDE`, kept beside the fixtures so a test's expectations name
/// the same constant the detector does.
pub const BITCODE_MAGIC_RAW: &[u8; 4] = b"BC\xC0\xDE";

#[cfg(test)]
mod tests {
    use super::BITCODE_MAGIC_RAW;

    /// The raw bitcode magic (`BC\xC0\xDE`) — the leading bytes the
    /// detector and the verifier's `Lto` family gate on.
    #[test]
    fn fixtures_carry_the_raw_bitcode_magic() {
        assert_eq!(&super::hello_bc()[..4], BITCODE_MAGIC_RAW);
        assert_eq!(&super::greet_bc()[..4], BITCODE_MAGIC_RAW);
        // Distinct blobs (the two-carrier gate rides two inputs).
        assert_ne!(super::hello_bc(), super::greet_bc());
    }
}
