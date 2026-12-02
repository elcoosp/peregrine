//! The ObjC-stubs consumer example (M130 design record): the
//! `_objc_msgSend$<sel>` callsite shape, walked through its **pass-through
//! face** — `-undefined dynamic_lookup` defers the selector pseudo-symbol
//! to dyld, and the M2 `__stubs`/`__got` machinery emits the bind. The
//! M130 synthesis lane itself is shipped (the `m130_objc_stubs` gate
//! matrix owns it: the `__objc_stubs`/`__objc_methname` sections, the
//! selector-classifying resolve arm, the stub synthesis pass, the M132
//! `Code::ObjcStubs` read-side backstop, the `objc_stubs` bench); this
//! example stays as the design record's walkthrough of the face the
//! synthesis superseded — the shape a `-dynamic_lookup` link still
//! produces. Run:
//! `cargo run -p pgr-driver --example objc_stubs_link`

use pgr_driver::opts;
use pgr_fixtures::{ObjectBuilder, ObjectReloc, ObjectSection, ObjectSymbol};
use pgr_verify::{Options as VerifyOptions, verify};

/// msg.o: `_main` over a small `__text` whose second instruction is a
/// `bl _objc_msgSend$foo` — the M130 input shape (a callsite to the
/// selector pseudo-symbol). The `BL` at offset 4 carries a `BRANCH26`
/// reloc targeting the undefined `_objc_msgSend$foo` symbol (nlist index
/// 1, the second symbol after `_main`).
fn msgsend_object() -> Vec<u8> {
    let mut b = ObjectBuilder::new("msg.o").set_subsections_via_symbols(true);
    let _text = b.add_section(ObjectSection::text(
        "__text",
        // `ret` (offset 0) then `bl #0` (offset 4) — the BL immediate is
        // patched at link time against the target symbol; the dead code
        // after the ret keeps the callsite shape without a real branch
        // target inside the object.
        vec![0xC0u8, 0x03, 0x5F, 0xD6, 0x00, 0x00, 0x00, 0x94],
        vec![ObjectReloc::branch26(1).at(4)],
    ));
    b.add_symbol(ObjectSymbol::Defined {
        name: "_main".into(),
        section_index: 0,
        value: 0,
        weak: false,
    });
    b.add_symbol(ObjectSymbol::Undefined {
        name: "_objc_msgSend$foo".into(),
        weak_ref: false,
    });
    b.build().expect("the fixture object builds")
}

fn main() {
    let dir = std::env::temp_dir().join("pgr_example_objc_stubs_link");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch dir builds");

    let obj = dir.join("msg.o");
    std::fs::write(&obj, msgsend_object()).expect("the object writes");
    let out_path = dir.join("msg");
    // `-undefined dynamic_lookup` defers the selector pseudo-symbol to
    // dyld — the pass-through face the example walks (the shipped M130
    // synthesis lane answers the same callsite without the flag).
    let argv: Vec<std::ffi::OsString> = vec![
        std::ffi::OsString::from("-o"),
        out_path.as_os_str().to_os_string(),
        obj.as_os_str().to_os_string(),
        std::ffi::OsString::from("-undefined"),
        std::ffi::OsString::from("dynamic_lookup"),
    ];
    let o = opts::parse(&argv).expect("the argv parses");
    pgr_driver::run(&o).expect("the link runs");
    let image = std::fs::read(&out_path).expect("the image reads");

    // The image verifies strict — the callsite binds via the dyld GOT
    // path (no __objc_stubs synthesized under the flag: the pass-through
    // face this example walks).
    let opts = VerifyOptions {
        strict_warnings: true,
        skip_hash_recompute: false,
    };
    let report = verify(&image, &opts);
    assert!(
        report.is_ok(&opts),
        "the callsite-bearing image verifies strict: {:#?}",
        report.issues
    );
    println!(
        "the _objc_msgSend$foo callsite bound via the dyld GOT path (dynamic_lookup — \
         the pass-through face; the shipped M130 synthesis answers it without the flag)"
    );
    println!(
        "the M130 __objc_stubs synthesis resolves the callsite to a selector-loading stub \
         (the ld64 contract the roadmap's M6 row and TDD R3 name)"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
