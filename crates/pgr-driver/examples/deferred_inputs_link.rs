//! The D6 consumer example (perf doc §3 D6): the deferred input-mapping
//! seam — *"Keep Pass 0 serial only for argv and archive/dylib search.
//! Move `open`/`mmap` into the Pass 1 per-file task."*
//!
//! The walk, over one corpus written to a scratch dir:
//!
//! 1. the **mapped face** — every object's bytes in a
//!    [`pgr_core::LinkInput`], the Pass-0 eager read, `pgr_core::link`
//!    plans the image;
//! 2. the **deferred face** — the same corpus as
//!    [`pgr_core::DeferredInput`] windows (path + byte range + stat
//!    size) in a [`pgr_core::LinkSlot`] list, `pgr_core::link_slots`
//!    plans the same image while the per-file tasks perform the
//!    open+read in parallel with the parse;
//! 3. the byte-identity lock — the two emits are compared byte for byte
//!    (who reads never moves what the link plans), the deferred image
//!    verifies strict, and the LPT sizes ride the recorded stat sizes —
//!    taken without reading.
//!
//! The library faces here are the ones the driver's cold lane runs: the
//! CLI maps its argv objects into windows at Pass 0 (the resident lane
//! keeps the eager transport — its wire request carries bytes).
//!
//! Run: `cargo run -p pgr-driver --example deferred_inputs_link`

use pgr_core::layout::{LinkConfig, OutputType};
use pgr_core::link::Parallelism;
use pgr_core::link::{DeferredInput, LinkInput, LinkSlot, link, link_slots};
use pgr_emit::build_image;
use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol};
use pgr_verify::{Options as VerifyOptions, verify};

/// The corpus: three objects (16 KiB `__text` each), `_main` on the
/// first — big enough that the reads the deferral moves are visible in
/// the Pass-1 shape.
const OBJECTS: [&str; 3] = ["a.o", "b.o", "c.o"];

fn corpus_object(name: &str, entry: &str) -> Vec<u8> {
    let mut text: Vec<u8> = Vec::with_capacity(16 * 1024);
    for w in 0..4096u32 {
        text.extend_from_slice(&(0xD503_201Fu32 ^ w.wrapping_mul(0x9E37_79B9)).to_le_bytes());
    }
    let mut b = ObjectBuilder::new(name);
    let sect = b.add_section(ObjectSection::text("__text", text, vec![]));
    b.add_symbol(ObjectSymbol::Defined {
        name: entry.into(),
        section_index: sect,
        value: 0,
        weak: false,
    });
    b.build().expect("the fixture object builds")
}

fn cfg() -> LinkConfig {
    LinkConfig {
        filetype: OutputType::Execute,
        ident: "d6-example".into(),
        ..LinkConfig::default()
    }
}

fn main() {
    let dir = std::env::temp_dir().join("pgr_example_deferred_inputs_link");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch dir builds");

    // The corpus on disk — the stat view Pass 0 records (path, window,
    // size), the bytes it leaves to the per-file tasks.
    let mut windows = Vec::new();
    let mut mapped = Vec::new();
    for (i, name) in OBJECTS.iter().enumerate() {
        let entry = ["_main", "_helper_a", "_entry_c"][i];
        let bytes = corpus_object(name, entry);
        let path = dir.join(name);
        std::fs::write(&path, &bytes).expect("the corpus file writes");
        let size = std::fs::metadata(&path).expect("the corpus stats").len();
        println!(
            "pass 0: {} stat {} bytes (window 0..{size}) — the read is the task's",
            path.display(),
            bytes.len()
        );
        windows.push(DeferredInput {
            name: (*name).to_string(),
            path: path.clone(),
            offset: 0,
            size,
        });
        mapped.push(LinkInput {
            name: (*name).to_string(),
            bytes,
        });
    }

    // The mapped face: the eager read Pass 0 paid before Pass 1 ran.
    let mapped_result = link(&mapped, &[], &cfg()).expect("the mapped face links");
    let mapped_image = build_image(&mapped_result.layout, &mapped_result.objects)
        .expect("the mapped image assembles");

    // The deferred face: the slots carry the command-line order, the
    // tasks read their windows in parallel with the parse.
    let slots: Vec<LinkSlot<'_>> = windows.iter().map(LinkSlot::Deferred).collect();
    let deferred_result =
        link_slots(&slots, &[], &cfg(), Parallelism::Auto).expect("the deferred face links");
    let deferred_image = build_image(&deferred_result.layout, &deferred_result.objects)
        .expect("the deferred image assembles");

    // The lock: who reads never moves what the link plans.
    assert_eq!(
        mapped_image, deferred_image,
        "the deferred face must plan the mapped face's image"
    );

    // The deferred image is a real image: the strict verifier passes it.
    let strict = VerifyOptions {
        strict_warnings: true,
        skip_hash_recompute: false,
    };
    let report = verify(&deferred_image, &strict);
    assert!(
        report.is_ok(&strict),
        "the deferred image verifies strict: {:?}",
        report.issues
    );

    println!(
        "deferred_inputs_link: ok — {} bytes, the reads rode the pool, the image is the \
         mapped face's (byte-identical, verified strict)",
        deferred_image.len()
    );
}
