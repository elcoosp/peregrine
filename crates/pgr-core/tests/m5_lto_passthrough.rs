//! M5 row — the LTO object pass-through noun (TDD §12's M5 row: "LTO
//! object pass-through"; the perf roadmap §10.4 M6 row repeats it; the
//! non-goal line scopes the surface: "bitcode/LTO object lowering
//! (pass-through only)" — the lowering stays out, the bytes ride).
//!
//! An LLVM bitcode input is not a Mach-O object — the parse has nothing
//! to read, the resolve nothing to bind. ld64's pass-through face carries
//! the bytes through to the output untouched (the bitcode-build-flow
//! embedding, `ld(1)`'s "__LLVM,__bundle section" wording; the
//! `-r`-object carrier shape). Here: a bitcode input rides the reloc
//! link as a whole-file carrier section `__LLVM,__bitcode` — verbatim
//! bytes, no symbols, no atoms of its own to decide about — while the
//! link's other inputs run the pipeline exactly as before. The lowering
//! boundary stays where the plan put it: final outputs still refuse
//! bitcode (the driver face; the execution seam is still roadmap), the
//! carrier only rides where the output is itself a carrier (`-r`).
//!
//! Read-side backstop: `pgr_verify`'s `Lto` family gates the emitted
//! shape (a `__LLVM,__bitcode` section that does not carry bitcode magic
//! reports, the M115 read-side-backstop pattern).

use pgr_core::{LinkConfig, LinkInput, OutputType, Parallelism, link_reloc};
use pgr_emit::build_object_image;
use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol};
use pgr_verify::{Options as VerifyOptions, verify};

/// The real bitcode fixtures (rustc `--emit=llvm-bc` output, committed
/// under `pgr-fixtures/assets/` — the raw `BC\xC0\xDE` magic the parser
/// families gate on).
fn hello_bitcode() -> &'static [u8] {
    pgr_fixtures::bitcode::hello_bc()
}

fn greet_bitcode() -> &'static [u8] {
    pgr_fixtures::bitcode::greet_bc()
}

/// The plain-object side of the corpus: `_main` plus a cstring, the
/// hello-main shape the M10 reloc gates ride.
fn hello_main() -> (String, Vec<u8>) {
    let mut b = ObjectBuilder::new("hello_main.o");
    let text = b.add_section(ObjectSection::text(
        "__text",
        vec![
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ],
        vec![],
    ));
    b.add_section(ObjectSection::cstring("hello, peregrine\n"));
    b.add_symbol(ObjectSymbol::Defined {
        name: "_main".into(),
        section_index: text,
        value: 0,
        weak: false,
    });
    (String::from("hello_main.o"), b.build().unwrap())
}

fn reloc_cfg() -> LinkConfig {
    LinkConfig {
        filetype: OutputType::Relocatable,
        ..LinkConfig::default()
    }
}

/// The `__LLVM,__bitcode` sections of an `MH_OBJECT` image:
/// `(offset, size)` of every section naming the carrier pair.
fn bitcode_sections(bytes: &[u8]) -> Vec<(u64, u64)> {
    let header =
        pgr_format::MachHeader64::parse(bytes).expect("the output parses as a Mach-O header");
    let mut out = Vec::new();
    let mut cmds = pgr_format::LoadCommandIter::new(
        bytes,
        pgr_format::MachHeader64::SIZE,
        header.ncmds,
        header.sizeofcmds,
    )
    .expect("the load commands walk");
    while let Ok(Some(cmd)) = cmds.next_command() {
        if cmd.kind != pgr_format::LoadCommandKind::Segment64 {
            continue;
        }
        let Ok(seg) = pgr_format::SegmentCommand64::parse(cmd.bytes, 0) else {
            continue;
        };
        let Ok(sects) = seg.sections(bytes, cmd.offset + pgr_format::SegmentCommand64::SIZE) else {
            continue;
        };
        for s in sects {
            if cstr(&s.segname) == "__LLVM" && cstr(&s.sectname) == "__bitcode" {
                out.push((u64::from(s.offset), s.size));
            }
        }
    }
    out
}

fn cstr(field: &[u8; 16]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// The whole-file window of a named section inside the output image.
fn section_bytes(image: &[u8], offset: u64, size: u64) -> &[u8] {
    let start = usize::try_from(offset).expect("offset fits usize");
    let end = start + usize::try_from(size).expect("size fits usize");
    &image[start..end]
}

fn strict(image: &[u8]) {
    let opts = VerifyOptions::default();
    let report = verify(image, &opts);
    let errors: Vec<String> = report
        .issues
        .iter()
        .filter(|i| i.severity == pgr_verify::Severity::Error)
        .map(|i| format!("{}: {}", i.code.as_str(), i.message))
        .collect();
    assert!(report.is_ok(&opts), "the image strict-verifies: {errors:?}");
}

/// The row's acceptance: a bitcode input rides `-r` as `__LLVM,__bitcode`
/// with its bytes verbatim, the plain-object corpus unchanged, the image
/// strict-verifies.
#[test]
fn m5_lto_bitcode_input_passes_through_to_the_output() {
    let (name, object) = hello_main();
    let inputs = vec![
        LinkInput {
            name,
            bytes: object,
        },
        LinkInput {
            name: String::from("hello.bc"),
            bytes: hello_bitcode().to_vec(),
        },
    ];
    let linked = link_reloc(&inputs, &[], &reloc_cfg(), Parallelism::Auto).unwrap();
    let image = build_object_image(&linked, &reloc_cfg()).unwrap();

    let mut sections = bitcode_sections(&image);
    assert_eq!(sections.len(), 1, "one carrier section rides: {sections:?}");
    let (offset, size) = sections.remove(0);
    assert_eq!(
        section_bytes(&image, offset, size),
        hello_bitcode(),
        "the carrier's bytes ride verbatim"
    );
    strict(&image);
}

/// The carrier is not a parsed object: it contributes no symbols, so the
/// output symtab is the plain corpus's own.
#[test]
fn m5_lto_bitcode_contributes_no_symbols() {
    let (name, object) = hello_main();
    let inputs = vec![
        LinkInput {
            name,
            bytes: object,
        },
        LinkInput {
            name: String::from("hello.bc"),
            bytes: hello_bitcode().to_vec(),
        },
    ];
    let linked = link_reloc(&inputs, &[], &reloc_cfg(), Parallelism::Auto).unwrap();
    let interner = &linked.interner;
    assert!(
        interner.lookup(b"pgr_fixture_hello").is_none(),
        "the carrier's fixture name never interns"
    );
    assert!(
        interner.lookup(b"_main").is_some(),
        "the plain corpus's symbols intern"
    );
}

/// The output is itself a link input: relinking the pass-through object
/// keeps the carrier (the section rides the merge the way it rode the
/// file), and the double link is byte-identical — the determinism gate
/// every milestone pins.
#[test]
fn m5_lto_bitcode_rides_the_two_step_self_consumption() {
    let (name, object) = hello_main();
    let first = vec![
        LinkInput {
            name,
            bytes: object,
        },
        LinkInput {
            name: String::from("hello.bc"),
            bytes: hello_bitcode().to_vec(),
        },
    ];
    let one = build_object_image(
        &link_reloc(&first, &[], &reloc_cfg(), Parallelism::Auto).unwrap(),
        &reloc_cfg(),
    )
    .unwrap();
    let second = vec![LinkInput {
        name: String::from("out.o"),
        bytes: one.clone(),
    }];
    let two = build_object_image(
        &link_reloc(&second, &[], &reloc_cfg(), Parallelism::Auto).unwrap(),
        &reloc_cfg(),
    )
    .unwrap();
    assert_eq!(
        one, two,
        "the double link is byte-identical (the carrier rides both steps)"
    );
    let mut sections = bitcode_sections(&two);
    assert_eq!(sections.len(), 1, "the carrier still rides: {sections:?}");
    let (offset, size) = sections.remove(0);
    assert_eq!(
        section_bytes(&two, offset, size),
        hello_bitcode(),
        "the carried bytes never move"
    );
}

/// Two carriers ride one merged section in input order, each blob
/// verbatim at its own contribution.
#[test]
fn m5_two_carriers_ride_in_input_order() {
    let (name, object) = hello_main();
    let hello = hello_bitcode();
    let greet = greet_bitcode();
    let inputs = vec![
        LinkInput {
            name: name.clone(),
            bytes: object,
        },
        LinkInput {
            name: String::from("hello.bc"),
            bytes: hello.to_vec(),
        },
        LinkInput {
            name: String::from("greet.bc"),
            bytes: greet.to_vec(),
        },
    ];
    let image = build_object_image(
        &link_reloc(&inputs, &[], &reloc_cfg(), Parallelism::Auto).unwrap(),
        &reloc_cfg(),
    )
    .unwrap();
    let mut sections = bitcode_sections(&image);
    assert_eq!(sections.len(), 1, "one merged carrier section");
    let (offset, size) = sections.remove(0);
    let blob = section_bytes(&image, offset, size);
    let hello_at = blob
        .windows(hello.len())
        .position(|w| w == hello)
        .expect("hello.bc rides verbatim");
    let greet_at = blob
        .windows(greet.len())
        .position(|w| w == greet)
        .expect("greet.bc rides verbatim");
    assert!(
        hello_at < greet_at,
        "input order: hello.bc ({hello_at}) before greet.bc ({greet_at})"
    );
}

/// The wrapper form (the `0x0B17C0DE` container clang's LTO objects ride)
/// rides whole too — the pass-through is a byte window, not a reader:
/// unwrapping the container is the LTO backend's job (the lowering
/// boundary), so what rode in rides out, container included. The magic
/// the detection named since M6 is what the verifier's `Lto` family
/// gates on.
#[test]
fn m5_wrapper_form_carrier_rides_verbatim() {
    // The LLVM wrapper container: the 4-byte magic, then an ar archive
    // whose first member is the raw bitcode (the documented wrapper
    // shape; the member bytes here are the real fixture bitcode).
    let raw = hello_bitcode();
    let mut wrapped = Vec::new();
    wrapped.extend_from_slice(&[0xDE, 0xC0, 0x17, 0x0B]);
    wrapped.extend_from_slice(b"!<arch>\n");
    let member_name = b"hello.bc/       ";
    // One 60-byte ar member header (name, mtime, uid, gid, mode, size,
    // terminator) plus the payload.
    wrapped.extend_from_slice(member_name);
    wrapped.extend_from_slice(b"0           ");
    wrapped.extend_from_slice(b"0           ");
    wrapped.extend_from_slice(b"0           ");
    wrapped.extend_from_slice(b"644         ");
    let size_field = format!("{:<10}", raw.len());
    wrapped.extend_from_slice(size_field.as_bytes());
    wrapped.extend_from_slice(b"\x60\n");
    wrapped.extend_from_slice(raw);
    if raw.len() % 2 == 1 {
        wrapped.push(b'\n');
    }

    let (name, object) = hello_main();
    let inputs = vec![
        LinkInput {
            name,
            bytes: object,
        },
        LinkInput {
            name: String::from("wrapped.o"),
            bytes: wrapped.clone(),
        },
    ];
    let image = build_object_image(
        &link_reloc(&inputs, &[], &reloc_cfg(), Parallelism::Auto).unwrap(),
        &reloc_cfg(),
    )
    .unwrap();
    let mut sections = bitcode_sections(&image);
    assert_eq!(
        sections.len(),
        1,
        "the wrapper form rides one carrier section: {sections:?}"
    );
    let (offset, size) = sections.remove(0);
    assert_eq!(
        section_bytes(&image, offset, size),
        wrapped,
        "the wrapper container rides whole (the carrier is a byte window)"
    );
}

/// The default face: a corpus without bitcode inputs plans no `__LLVM`
/// segment — every pre-noun link byte-identical (the corpus below is the
/// M10 reloc shape, no carrier).
#[test]
fn m5_bitcode_free_corpus_keeps_no_llvm_section() {
    let (name, object) = hello_main();
    let inputs = vec![LinkInput {
        name,
        bytes: object,
    }];
    let image = build_object_image(
        &link_reloc(&inputs, &[], &reloc_cfg(), Parallelism::Auto).unwrap(),
        &reloc_cfg(),
    )
    .unwrap();
    assert!(
        bitcode_sections(&image).is_empty(),
        "no carrier section without a bitcode input"
    );
}

/// The carrier never meets the input family gate: a bitcode file carries
/// no Mach-O header, so `MachHeader64::parse` on its bytes is exactly the
/// refusal the pre-M5 shape produced (`not a valid Mach-O image: bad
/// magic 0xdec04342` — this file's red state) — the family pre-pass
/// skips the carrier and the arm64-planned link rides it unchanged
/// (ld64's pass-through shape: the arch is decided when the bitcode is
/// lowered, not when the bytes ride).
#[test]
fn m5_carrier_skips_the_input_family_gate() {
    // The gate's own refusal shape, on the same bytes: the bitcode file
    // is not a Mach-O image (the parse the gate runs).
    assert!(pgr_format::MachHeader64::parse(hello_bitcode()).is_err());
    let (name, object) = hello_main();
    let cfg = LinkConfig {
        filetype: OutputType::Relocatable,
        ..LinkConfig::default()
    };
    let inputs = vec![
        LinkInput {
            name,
            bytes: object,
        },
        LinkInput {
            name: String::from("hello.bc"),
            bytes: hello_bitcode().to_vec(),
        },
    ];
    let linked = link_reloc(&inputs, &[], &cfg, Parallelism::Auto)
        .expect("the arm64-planned link admits the family-less carrier");
    let image = build_object_image(&linked, &cfg).unwrap();
    let mut sections = bitcode_sections(&image);
    assert_eq!(
        sections.len(),
        1,
        "the carrier rides the arm64-planned link: {sections:?}"
    );
    let (offset, size) = sections.remove(0);
    assert_eq!(section_bytes(&image, offset, size), hello_bitcode());
}

/// The carrier is an identity obligation: under `-dead_strip` the
/// strip's fixpoint has no edge into the carrier (nothing references its
/// bytes), and the bytes still ride — the section roots itself the way
/// `__objc_protolist` does (kept whole by name).
#[test]
fn m5_lto_carrier_survives_dead_strip() {
    let (name, object) = hello_main();
    let inputs = vec![
        LinkInput {
            name,
            bytes: object,
        },
        LinkInput {
            name: String::from("hello.bc"),
            bytes: hello_bitcode().to_vec(),
        },
    ];
    let cfg = LinkConfig {
        filetype: OutputType::Relocatable,
        dead_strip: true,
        ..LinkConfig::default()
    };
    let image = build_object_image(
        &link_reloc(&inputs, &[], &cfg, Parallelism::Auto).unwrap(),
        &cfg,
    )
    .unwrap();
    let mut sections = bitcode_sections(&image);
    assert_eq!(
        sections.len(),
        1,
        "the carrier survives the strip: {sections:?}"
    );
    let (offset, size) = sections.remove(0);
    assert_eq!(
        section_bytes(&image, offset, size),
        hello_bitcode(),
        "the strip never trims the carrier"
    );
}
