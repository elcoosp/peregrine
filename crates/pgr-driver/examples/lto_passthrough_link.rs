//! The LTO pass-through consumer example (M5 row): a corpus mixing a
//! plain object with a real LLVM bitcode input (the `rustc
//! --emit=llvm-bc` fixture bytes) linked two ways — on a final output the
//! link refuses (the M6 detection's clear diagnostic, now with the `-r`
//! fix named: the lowering is the plan's non-goal, so an executable has
//! no honest face for the bytes), on `-r` the bytes ride as the
//! whole-file `__LLVM,__bitcode` carrier (the output is itself a link
//! input; the carrier's bytes are an identity obligation the strip never
//! trims) — both faces strict-verified, the two-step self-consumption
//! byte-identical.
//!
//! Run: `cargo run -p pgr-driver --example lto_passthrough_link`
//! (`PGR_TRACING=1` installs a subscriber for the pipeline spans — the
//! `link_reloc` span names the carrier inputs).

use pgr_driver::opts;
use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol, bitcode};
use pgr_verify::{Options as VerifyOptions, verify};

/// main.o: `_main` over a `ret` — the plain side of the corpus.
fn caller_object() -> Vec<u8> {
    let mut b = ObjectBuilder::new("main.o");
    let text = b.add_section(ObjectSection::text(
        "__text",
        vec![0xC0u8, 0x03, 0x5F, 0xD6], // ret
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

/// True when the image carries a `__LLVM,__bitcode` section whose
/// payload equals `bytes`.
fn carries(image: &[u8], bytes: &[u8]) -> bool {
    let header = pgr_format::MachHeader64::parse(image).expect("the image parses");
    let mut it = pgr_format::LoadCommandIter::new(
        image,
        pgr_format::MachHeader64::SIZE,
        header.ncmds,
        header.sizeofcmds,
    )
    .expect("the load commands parse");
    while let Some(cmd) = it.next_command().expect("the next command parses") {
        if cmd.kind != pgr_format::LoadCommandKind::Segment64 {
            continue;
        }
        let Ok(seg) = pgr_format::SegmentCommand64::parse(cmd.bytes, 0) else {
            continue;
        };
        let Ok(sects) = seg.sections(image, cmd.offset + pgr_format::SegmentCommand64::SIZE) else {
            continue;
        };
        for s in sects {
            let seg_ok = s.segname.starts_with(b"__LLVM\0");
            let sect_ok = s.sectname.starts_with(b"__bitcode\0");
            if !(seg_ok && sect_ok) {
                continue;
            }
            let start = s.offset as usize;
            let end = start + s.size as usize;
            if start <= image.len() && end <= image.len() && &image[start..end] == bytes {
                return true;
            }
        }
    }
    false
}

fn link(dir: &std::path::Path, out: &str, inputs: &[(&str, Vec<u8>)], extra: &[&str]) -> Vec<u8> {
    let out_path = dir.join(out);
    let mut argv: Vec<std::ffi::OsString> = vec![
        std::ffi::OsString::from("-o"),
        out_path.as_os_str().to_os_string(),
    ];
    for (name, bytes) in inputs {
        let p = dir.join(name);
        std::fs::write(&p, bytes).expect("the input writes");
        argv.push(p.as_os_str().to_os_string());
    }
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
    let dir = std::env::temp_dir().join(format!("pgr_lto_passthrough_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch dir builds");

    let opts_strict = VerifyOptions {
        strict_warnings: true,
        skip_hash_recompute: false,
    };
    let corpus: Vec<(&str, Vec<u8>)> = vec![
        ("main.o", caller_object()),
        ("hello.bc", bitcode::hello_bc().to_vec()),
    ];
    let raw = bitcode::hello_bc();

    // 1. The refusal face: the same corpus on a final output — the
    //    executable kind has no honest face for bitcode it cannot lower
    //    (the execution seam is still roadmap); the refusal names the
    //    `-r` carrier beside the `-fno-lto` fix.
    let out_path = dir.join("app");
    let mut argv: Vec<std::ffi::OsString> = vec![
        std::ffi::OsString::from("-o"),
        out_path.as_os_str().to_os_string(),
    ];
    for (name, bytes) in &corpus {
        let p = dir.join(name);
        std::fs::write(&p, bytes).expect("the input writes");
        argv.push(p.as_os_str().to_os_string());
    }
    let o = opts::parse(&argv).expect("the argv parses");
    let err = pgr_driver::run(&o).expect_err("the final output refuses bitcode");
    let text = err.to_string();
    assert!(
        text.contains("LLVM bitcode") && text.contains("-r"),
        "the refusal names the carrier face: {text}"
    );

    // 2. The pass-through face: the same corpus on `-r` — the bytes ride
    //    verbatim (the output is itself a link input), the image
    //    strict-verifies (the verifier's `lto` family reads the
    //    producer's own carrier clean).
    let reloc = link(&dir, "reloc.o", &corpus, &["-r"]);
    assert!(
        carries(&reloc, raw),
        "the carrier rides the relocatable output verbatim"
    );
    let report = verify(&reloc, &opts_strict);
    assert!(
        report.is_ok(&opts_strict),
        "the pass-through image verifies strict: {:?}",
        report.issues
    );

    // 3. The two-step self-consumption: the pass-through object links
    //    again (the carrier rides the merge the way it rode the file)
    //    byte-identically — the determinism gate every milestone pins.
    let second = link(&dir, "twice.o", &[("first.o", reloc.clone())], &["-r"]);
    assert_eq!(reloc, second, "the double link is byte-identical");

    let _ = std::fs::remove_dir_all(&dir);
    println!(
        "lto_passthrough_link: the refusal names -r, the carrier rides \
         {len} bytes verbatim, the double link is byte-identical",
        len = raw.len(),
    );
}
