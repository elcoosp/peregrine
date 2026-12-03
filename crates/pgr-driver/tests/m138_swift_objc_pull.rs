//! M138 — the `-ObjC` pull's Swift half, driver surface: the CLI link
//! pulls the Swift static-library member ld64's rdar 34686622 names
//! ("the `-ObjC` option should cause all swift code in static libraries
//! to be loaded"), the image verifies strict, the default keeps the
//! reference-driven pull, and two runs plan identical bytes.
//!
//! Gate matrix:
//! * the e2e pull — under `-ObjC` the reflection-section member's
//!   symbols land in the image and the image passes the strict
//!   verifier; under the default they stay out;
//! * the record — the load report names the Swift admission (the
//!   library face through the driver's own corpus);
//! * determinism — two `-ObjC` runs are byte-identical;
//! * the relocatable path — `-r -ObjC` carries the member verbatim.

use pgr_fixtures::{ArchiveBuilder, ObjectBuilder, ObjectSection, ObjectSymbol};
use pgr_format::{LoadCommandIter, LoadCommandKind, MachHeader64, SymtabCommand};
use pgr_verify::{Options as VerifyOptions, verify};
use std::path::PathBuf;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pgr_m138_swift_{}_{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch dir builds");
    dir
}

/// main.o: `_main` over two RET functions — no reference into the
/// archive at all.
fn caller_object() -> Vec<u8> {
    let mut b = ObjectBuilder::new("main.o");
    let text = b.add_section(ObjectSection::text(
        "__text",
        [0xC0u8, 0x03, 0x5F, 0xD6].repeat(2),
        vec![],
    ));
    b.add_symbol(ObjectSymbol::Defined {
        name: "_main".into(),
        section_index: text,
        value: 0,
        weak: false,
    });
    b.build().expect("the fixture object builds")
}

/// The Swift static-library member: one `__text` function and a
/// non-empty `__TEXT,__swift5_types` reflection section — no metadata
/// symbol, no reference to its code.
fn swift_member(name: &str) -> Vec<u8> {
    let mut b = ObjectBuilder::new(name);
    let text = b.add_section(ObjectSection::text(
        "__text",
        [0xC0u8, 0x03, 0x5F, 0xD6].to_vec(),
        vec![],
    ));
    b.add_symbol(ObjectSymbol::Defined {
        name: "_swift_body".into(),
        section_index: text,
        value: 0,
        weak: false,
    });
    let _ = b.add_section(ObjectSection {
        name: "__swift5_types".into(),
        segment: "__TEXT".into(),
        align_log2: 3,
        flags: pgr_format::consts::S_REGULAR,
        data: vec![0xA5u8; 16],
        relocs: vec![],
    });
    b.build().expect("the fixture object builds")
}

/// The plain control member and the metadata member (the M43 lane).
fn member(name: &str, symbols: &[&str]) -> Vec<u8> {
    let mut b = ObjectBuilder::new(name);
    let text = b.add_section(ObjectSection::text(
        "__text",
        [0xC0u8, 0x03, 0x5F, 0xD6].repeat(symbols.len().max(1)),
        vec![],
    ));
    for (i, sym) in symbols.iter().enumerate() {
        b.add_symbol(ObjectSymbol::Defined {
            name: (*sym).into(),
            section_index: text,
            value: (i as u64) * 8,
            weak: false,
        });
    }
    b.build().expect("the fixture object builds")
}

/// `libswift.a`: the Swift member, the plain member and the metadata
/// member — none referenced by the caller.
fn archive(dir: &std::path::Path, tag: &str) -> PathBuf {
    let mut builder = ArchiveBuilder::new("libswift.a");
    builder.add_member("swift.o", swift_member("swift.o"));
    builder.add_member("plain.o", member("plain.o", &["_plain_fn"]));
    builder.add_member("cat.o", member("cat.o", &["_OBJC_CLASS_$_Cat"]));
    let path = dir.join(format!("{tag}_libswift.a"));
    std::fs::write(&path, builder.build()).expect("the archive writes");
    path
}

/// Writes the corpus (the caller and the archive); returns the paths.
fn corpus(dir: &std::path::Path, tag: &str) -> Vec<PathBuf> {
    let obj = dir.join(format!("{tag}_main.o"));
    std::fs::write(&obj, caller_object()).unwrap();
    let arch = archive(dir, tag);
    vec![obj, arch]
}

/// Links `inputs` under `extra` argv; returns the image bytes.
fn link(dir: &std::path::Path, out: &str, inputs: &[PathBuf], extra: &[&str]) -> Vec<u8> {
    let out_path = dir.join(out);
    let mut argv: Vec<String> = vec!["-o".into(), out_path.display().to_string()];
    argv.extend(inputs.iter().map(|p| p.display().to_string()));
    argv.extend(extra.iter().map(std::string::ToString::to_string));
    let argv: Vec<std::ffi::OsString> = argv.iter().map(std::ffi::OsString::from).collect();
    let o = pgr_driver::opts::parse(&argv).expect("the argv parses");
    pgr_driver::run(&o).expect("the link runs");
    std::fs::read(&out_path).expect("the image reads")
}

fn strict() -> VerifyOptions {
    VerifyOptions {
        strict_warnings: true,
        skip_hash_recompute: false,
    }
}

/// True when the image's symtab defines `name` externally.
fn defines(image: &[u8], name: &[u8]) -> bool {
    let header = MachHeader64::parse(image).expect("the header parses");
    let mut it = LoadCommandIter::new(image, MachHeader64::SIZE, header.ncmds, header.sizeofcmds)
        .expect("the load commands parse");
    let mut st = None;
    while let Some(cmd) = it.next_command().expect("the next command parses") {
        if let LoadCommandKind::Symtab = cmd.kind {
            st = Some(SymtabCommand::parse(image, cmd.offset).expect("the symtab parses"));
        }
    }
    let st = st.expect("the symtab command rides the header");
    for i in 0..st.nsyms {
        let off = st.symoff as usize + i as usize * 16;
        let sym: pgr_format::Nlist64 =
            pgr_format::cursor::pod_read_unaligned_at(image, off).expect("the row parses");
        let at = st.stroff as usize + sym.n_strx as usize;
        let end = image[at..].iter().position(|&b| b == 0).expect("NUL") + at;
        if &image[at..end] == name {
            return sym.n_type & pgr_format::consts::N_TYPE != pgr_format::consts::N_UNDF;
        }
    }
    false
}

#[test]
fn the_swift_member_rides_and_verifies_strict() {
    let dir = scratch("e2e");
    let inputs = corpus(&dir, "e2e");
    let image = link(&dir, "app_objc", &inputs, &["-ObjC"]);
    assert!(
        defines(&image, b"_swift_body"),
        "the swift member rides the pull (rdar 34686622)"
    );
    assert!(
        defines(&image, b"_OBJC_CLASS_$_Cat"),
        "the metadata lane pulls beside the probe"
    );
    assert!(
        !defines(&image, b"_plain_fn"),
        "the plain member stays on the reference-driven rule"
    );
    let report = verify(&image, &strict());
    assert!(
        report.issues.is_empty(),
        "the pulled member's image verifies strict: {:?}",
        report.issues
    );

    let default = link(&dir, "app_default", &inputs, &[]);
    assert!(
        !defines(&default, b"_swift_body"),
        "the default keeps every pre-M138 pull reference-driven"
    );
    assert!(
        !defines(&default, b"_OBJC_CLASS_$_Cat"),
        "the default keeps the metadata member out too"
    );
}

#[test]
fn the_load_report_names_the_decision() {
    // The library face over the driver's own corpus: the record the
    // `-why_load` print renders names the Swift admission.
    let dir = scratch("record");
    let arch = archive(&dir, "record");
    let bytes = std::fs::read(&arch).expect("the archive reads");
    let parsed = pgr_format::parse_archive(&bytes).expect("the archive parses");
    let link_arch = pgr_core::link::LinkArchive {
        name: arch.display().to_string(),
        index: parsed
            .index
            .iter()
            .map(|e| (e.name.clone().into_bytes(), e.member))
            .collect(),
        members: parsed
            .members
            .iter()
            .map(|m| pgr_core::link::LinkArchiveMember {
                name: m.name.clone(),
                offset: m.offset,
                size: m.size,
            })
            .collect(),
        bytes,
        all_load: false,
    };
    let mut b = ObjectBuilder::new("main.o");
    let text = b.add_section(ObjectSection::text(
        "__text",
        [0xC0u8, 0x03, 0x5F, 0xD6].repeat(2),
        vec![],
    ));
    b.add_symbol(ObjectSymbol::Defined {
        name: "_main".into(),
        section_index: text,
        value: 0,
        weak: false,
    });
    let inputs = vec![pgr_core::link::LinkInput {
        name: "main.o".into(),
        bytes: b.build().expect("the fixture object builds"),
    }];
    let cfg = pgr_core::layout::LinkConfig {
        filetype: pgr_core::layout::OutputType::Execute,
        ident: "m138-record".into(),
        objc: true,
        ..pgr_core::layout::LinkConfig::default()
    };
    let result = pgr_core::link::link(&inputs, &[link_arch], &cfg).expect("the corpus links");
    let row = result
        .loads
        .members
        .iter()
        .find(|m| m.member == "swift.o")
        .expect("the swift member rides the report");
    assert!(
        matches!(
            row.decision,
            pgr_core::provenance::LoadDecision::SwiftSections
        ),
        "the record names the swift admission"
    );
    assert!(
        result.loads.render().contains("swift sections"),
        "the printed face names the decision"
    );
}

#[test]
fn the_objc_run_is_deterministic() {
    let dir = scratch("det");
    let inputs = corpus(&dir, "det");
    let a = link(&dir, "app_a", &inputs, &["-ObjC"]);
    let b = link(&dir, "app_b", &inputs, &["-ObjC"]);
    assert_eq!(
        a, b,
        "two runs of the probed pull plan identical bytes (TDD §4.3)"
    );
}

#[test]
fn the_relocatable_path_rides_the_same_pull() {
    let dir = scratch("reloc");
    let inputs = corpus(&dir, "reloc");
    let obj = link(&dir, "swift_object.o", &inputs, &["-r", "-ObjC"]);
    // The object output carries the pulled member: its swift section
    // rides verbatim (the `-r` contract — sections preserved).
    let header = MachHeader64::parse(&obj).expect("the object parses");
    let mut it = LoadCommandIter::new(&obj, MachHeader64::SIZE, header.ncmds, header.sizeofcmds)
        .expect("the load commands parse");
    let mut found = false;
    while let Some(cmd) = it.next_command().expect("the next command parses") {
        if let LoadCommandKind::Segment64 = cmd.kind {
            let seg =
                pgr_format::SegmentCommand64::parse(cmd.bytes, 0).expect("the segment parses");
            for sect in seg
                .sections(cmd.bytes, pgr_format::SegmentCommand64::SIZE)
                .expect("the section table parses")
            {
                if sect.name().expect("the name parses") == "__swift5_types" {
                    found = true;
                }
            }
        }
    }
    assert!(
        found,
        "the relocatable output carries the pulled swift member's section"
    );
}
