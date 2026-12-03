//! The Swift-pull consumer example (M138): a caller that references no
//! archive symbol at all, linked against a static library whose Swift
//! member carries `__swift5_*` reflection sections — under the default
//! the member stays unparsed (the reference-driven S7 pull: no symbol
//! in the ranlib index names it), under `-ObjC` it rides (ld64's
//! rdar 34686622 rule: the Swift runtime registers the reflection
//! metadata by section address exactly like the `ObjC` classes, so no
//! static reference could ever pull it), and both images run through
//! the strict verifier — the knob a build system names when its link
//! line carries a static Swift library whose code the runtime reaches
//! only through its reflection sections.
//!
//! Run: `cargo run -p pgr-driver --example swift_objc_pull_link`
//! (`PGR_TRACING=1` installs a subscriber for the pipeline spans —
//! the `objc_pull` span names the probe's admissions per archive).

use pgr_driver::opts;
use pgr_fixtures::{ArchiveBuilder, ObjectBuilder, ObjectSection, ObjectSymbol};
use pgr_format::{LoadCommandIter, LoadCommandKind, MachHeader64, SymtabCommand};
use pgr_verify::{Options as VerifyOptions, verify};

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
/// non-empty `__TEXT,__swift5_types` reflection section — the shape
/// the probe reads (no metadata symbol, nothing references it).
fn swift_member() -> Vec<u8> {
    let mut b = ObjectBuilder::new("swift.o");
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

/// The plain control member (no reflection sections, no metadata).
fn plain_member() -> Vec<u8> {
    let mut b = ObjectBuilder::new("plain.o");
    let text = b.add_section(ObjectSection::text(
        "__text",
        [0xC0u8, 0x03, 0x5F, 0xD6].repeat(2),
        vec![],
    ));
    b.add_symbol(ObjectSymbol::Defined {
        name: "_plain_fn".into(),
        section_index: text,
        value: 0,
        weak: false,
    });
    b.build().expect("the fixture object builds")
}

/// `libswift.a`: the Swift member beside the plain control.
fn archive_bytes() -> Vec<u8> {
    let mut builder = ArchiveBuilder::new("libswift.a");
    builder.add_member("swift.o", swift_member());
    builder.add_member("plain.o", plain_member());
    builder.build()
}

/// True when the image's symtab defines `name` externally.
fn defines(image: &[u8], name: &[u8]) -> bool {
    let header = MachHeader64::parse(image).expect("the image parses");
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

fn link(dir: &std::path::Path, out: &str, extra: &[&str]) -> Vec<u8> {
    let out_path = dir.join(out);
    let mut argv: Vec<std::ffi::OsString> = vec![
        std::ffi::OsString::from("-o"),
        out_path.as_os_str().to_os_string(),
    ];
    let obj = dir.join("main.o");
    std::fs::write(&obj, caller_object()).unwrap();
    argv.push(obj.as_os_str().to_os_string());
    let arch = dir.join("libswift.a");
    std::fs::write(&arch, archive_bytes()).unwrap();
    argv.push(arch.as_os_str().to_os_string());
    argv.extend(extra.iter().map(std::ffi::OsString::from));
    let o = opts::parse(&argv).expect("the argv parses");
    pgr_driver::run(&o).expect("the link runs");
    std::fs::read(&out_path).expect("the image reads")
}

fn main() {
    if std::env::var_os("PGR_TRACING").is_some() {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_max_level(tracing::Level::DEBUG)
            .init();
    }
    let dir = std::env::temp_dir().join(format!("pgr_swift_objc_pull_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch dir builds");

    let opts_strict = VerifyOptions {
        strict_warnings: true,
        skip_hash_recompute: false,
    };

    // 1. The default: the reference-driven pull — the Swift member
    //    nothing references stays unparsed (its reflection section
    //    names no symbol the ranlib index could rank).
    let reference_driven = link(&dir, "app_default", &[]);
    assert!(
        !defines(&reference_driven, b"_swift_body"),
        "the default keeps the swift member out"
    );
    let report = verify(&reference_driven, &opts_strict);
    assert!(
        report.is_ok(&opts_strict),
        "the default image verifies strict: {:?}",
        report.issues
    );

    // 2. The pull: the same corpus under `-ObjC` — the Swift member
    //    rides (the reflection section admits it), the plain member
    //    still stays out (the rule is swift-or-metadata, not
    //    -all_load), and the image verifies strict.
    let objc = link(&dir, "app_objc", &["-ObjC"]);
    assert!(
        defines(&objc, b"_swift_body"),
        "the swift member rides the pull (rdar 34686622)"
    );
    assert!(
        !defines(&objc, b"_plain_fn"),
        "the plain member stays out — the knob is not -all_load"
    );
    let report = verify(&objc, &opts_strict);
    assert!(
        report.is_ok(&opts_strict),
        "the pulled image verifies strict: {:?}",
        report.issues
    );

    println!(
        "default: the swift member stays unparsed ({} bytes) — the reference-driven pull",
        reference_driven.len()
    );
    println!(
        "objc:    the swift member rides ({} bytes) — the __swift5_types reflection \
         section admits it; the plain member stays out",
        objc.len()
    );
}
