//! M5 row — the verifier's `lto` gate: the `__LLVM,__bitcode` section the
//! pass-through carrier rides (TDD §12's M5 row, the "LTO object
//! pass-through" noun; the scope line "bitcode/LTO object lowering
//! (pass-through only)") must carry a LLVM bitcode container's magic —
//! the prefix the carried bytes' consumers (`llvm-dis`, the LTO backend,
//! the bitcode bundle reader) key on. The producer's carrier builder
//! (`pgr_core`'s parse-slot carrier) admits bitcode-magic inputs only, so
//! a peregrine-produced image carries real bitcode; the family is the
//! read-side backstop regardless of how the section was produced (the
//! M115/M118/M119 read-side-backstop shape — a malformed carrier the
//! producer never wrote still reports).
//!
//! The prefix is the whole honest gate: the carrier is a byte window by
//! contract — the bytes' content beyond the magic is the consumer's own
//! business (validating the bitstream would be the lowering the plan
//! scopes out).
//!
//! Gate matrix:
//! * the honest shape (a carrier carrying real fixture bitcode, the
//!   `rustc --emit=llvm-bc` bytes under `pgr-fixtures/assets/`) verifies
//!   strict;
//! * the absence (no `__LLVM` segment) is the default, never a finding;
//! * the geometry — a carrier whose payload does not carry the magic, a
//!   truncated carrier (the section too small to carry the magic);
//! * the family joins the `--checks` registry (`Check::ALL` in canonical
//!   order, appended after the M132 `mod_term` family — the selection
//!   gates the broken shape alone) and the code rides the report-JSON
//!   interchange.

use pgr_fixtures::{ImageBuilder, SectionSpec, SegmentSpec, bitcode, filler};
use pgr_verify::{Check, CheckSet, Code, Options, Severity, verify, verify_with_checks};

fn opts() -> Options {
    Options {
        strict_warnings: true,
        skip_hash_recompute: false,
    }
}

/// Builds an executable whose `__text` carries filler code, plus the
/// named LTO pass-through carrier: `__LLVM,__bitcode` with `payload`.
fn exec_builder(carrier: Option<Vec<u8>>) -> ImageBuilder {
    let mut b = ImageBuilder::executable("m5carrier");
    b.add_segment(SegmentSpec {
        name: "__TEXT".into(),
        maxprot: pgr_format::consts::VM_PROT_READ | pgr_format::consts::VM_PROT_EXECUTE,
        initprot: pgr_format::consts::VM_PROT_READ | pgr_format::consts::VM_PROT_EXECUTE,
        sections: vec![SectionSpec {
            name: "__text".into(),
            align_log2: 2,
            flags: pgr_format::consts::S_REGULAR | pgr_format::consts::S_ATTR_PURE_INSTRUCTIONS,
            data: filler(0x9401, 64),
            relocs: Vec::new(),
        }],
    });
    if let Some(payload) = carrier {
        b.add_segment(SegmentSpec {
            name: "__LLVM".into(),
            maxprot: pgr_format::consts::VM_PROT_READ,
            initprot: pgr_format::consts::VM_PROT_READ,
            sections: vec![SectionSpec {
                name: "__bitcode".into(),
                align_log2: 2,
                flags: pgr_format::consts::S_REGULAR,
                data: payload,
                relocs: Vec::new(),
            }],
        });
    }
    b.set_build_version(pgr_format::consts::PLATFORM_MACOS, 12 << 16, 14 << 16);
    b.set_entry(0);
    b
}

fn verify_of(b: &ImageBuilder) -> pgr_verify::Report {
    let img = b.build().expect("the fixture builds");
    verify(&img.bytes, &opts())
}

fn issues_with_code<'a>(report: &'a pgr_verify::Report, code: &Code) -> Vec<&'a pgr_verify::Issue> {
    report.issues.iter().filter(|i| i.code == *code).collect()
}

// --------------------------------------------------------------- honest

/// The honest shape: a real carrier (the fixture bitcode's bytes, the
/// raw `BC\xC0\xDE` magic leading) verifies strict — the family reads
/// nothing beyond the magic.
#[test]
fn the_honest_carrier_verifies_strict() {
    let report = verify_of(&exec_builder(Some(bitcode::hello_bc().to_vec())));
    assert!(
        report.issues.is_empty(),
        "the honest carrier stays clean: {:?}",
        report.issues
    );
    assert!(report.is_ok(&opts()));
}

/// The absence: a corpus without bitcode inputs plans no `__LLVM`
/// segment — the default face, never a finding (every pre-noun image
/// byte-identical).
#[test]
fn the_absence_stays_clean() {
    let report = verify_of(&exec_builder(None));
    assert!(
        report.issues.is_empty(),
        "a no-carrier image is the default: {:?}",
        report.issues
    );
}

// ------------------------------------------------------------- geometry

/// A carrier whose payload does not carry a bitcode container's magic
/// reports — the malformed shape the producer never writes still
/// reports (the read-side-backstop premise).
#[test]
fn a_carrier_without_the_bitcode_magic_refuses() {
    let report = verify_of(&exec_builder(Some(vec![0x00; 32])));
    let hits = issues_with_code(&report, &Code::LtoBitcode);
    assert_eq!(hits.len(), 1, "one magic finding: {:?}", report.issues);
    assert_eq!(hits[0].severity, Severity::Error);
    assert!(
        hits[0].message.contains("__LLVM,__bitcode"),
        "the finding names the carrier section: {}",
        hits[0].message
    );
    assert!(hits[0].message.contains("magic"));
}

/// The wrapper form is the honest shape too: the `0x0B17C0DE` container
/// magic leads the payload (the container rides whole — the carrier is a
/// byte window).
#[test]
fn the_wrapper_magic_is_the_honest_shape() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&[0xDE, 0xC0, 0x17, 0x0B]);
    payload.extend_from_slice(b"!<arch>\n");
    payload.extend_from_slice(bitcode::hello_bc());
    let report = verify_of(&exec_builder(Some(payload)));
    assert!(
        report.issues.is_empty(),
        "the wrapper container rides clean: {:?}",
        report.issues
    );
}

/// A truncated carrier — the section too small to carry the magic —
/// reports the same family (the consumer cannot even read the prefix).
#[test]
fn a_truncated_carrier_refuses() {
    let report = verify_of(&exec_builder(Some(vec![0x42, 0x43])));
    let hits = issues_with_code(&report, &Code::LtoBitcode);
    assert_eq!(hits.len(), 1, "one truncated finding: {:?}", report.issues);
}

// ------------------------------------------------------------- registry

/// The family joins the `--checks` registry: the selection gates the
/// broken shape alone, and `Check::ALL` carries the family in canonical
/// order (appended after the M132 `mod_term` family).
#[test]
fn the_family_selections_gate_the_broken_shape_alone() {
    let broken = exec_builder(Some(vec![0x00; 32]))
        .build()
        .expect("the fixture builds");
    let honest = exec_builder(Some(bitcode::hello_bc().to_vec()))
        .build()
        .expect("the fixture builds");

    let lto_only = CheckSet::parse("lto").expect("the token parses");
    let report = verify_with_checks(&broken.bytes, &opts(), &lto_only);
    assert_eq!(
        issues_with_code(&report, &Code::LtoBitcode).len(),
        1,
        "the selected family gates the broken shape: {:?}",
        report.issues
    );
    let report = verify_with_checks(&honest.bytes, &opts(), &lto_only);
    assert!(
        report.issues.is_empty(),
        "the selected family reads the honest shape clean: {:?}",
        report.issues
    );

    // The registry order: Lto rides after ModTerm (the canonical verify
    // order the `--list-checks` face enumerates).
    let names: Vec<&str> = Check::ALL.iter().map(|c| c.as_str()).collect();
    let lto_at = names.iter().position(|n| *n == "lto").expect("lto rides");
    let mod_term_at = names
        .iter()
        .position(|n| *n == "mod_term")
        .expect("mod_term rides");
    assert!(
        lto_at == mod_term_at + 1,
        "lto lands right after mod_term: {names:?}"
    );
}

/// The code rides the report-JSON interchange (the canonical name the
/// reader matches against `Code::ALL`).
#[test]
fn the_code_rides_the_json_interchange() {
    let report = verify_of(&exec_builder(Some(vec![0x00; 32])));
    let json = pgr_verify::report_json::to_json(&report);
    assert!(json.contains("\"lto_bitcode\""), "the canonical name rides");
}
