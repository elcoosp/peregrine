//! The D11 consumer example (perf doc §3 D11): the free-at-exit run
//! tail — *"After the writers join, `_exit` without teardown."* The
//! walk: link a corpus through the library (the arenas fill), write the
//! image and the faces (every product durable), print the summary line
//! — then end the process through [`pgr_driver::exit_fast::finish`],
//! the binary tail's own call: stdio flushed, the exit code carried,
//! the arenas never dropped (the mold §5.5 trick; the two-process fork
//! of TDD §2.1.1 stays the fallback nothing needs).
//!
//! The example process IS the demonstration: its last statement is the
//! seam, so the runner observes the fast exit directly (exit code 0,
//! the summary on stdout, no teardown after).
//!
//! Run: `cargo run -p pgr-driver --example exit_fast_link`

use pgr_core::layout::{LinkConfig, OutputType};
use pgr_core::link::{LinkInput, link};
use pgr_emit::build_image;
use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol};
use pgr_verify::{Options as VerifyOptions, verify};
use std::path::Path;

/// The corpus: three objects (16 KiB `__text` each), `_main` on the
/// first — the arena weight the teardown would walk.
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

fn main() {
    let dir = std::env::temp_dir().join("pgr_example_exit_fast_link");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch dir builds");

    let inputs: Vec<LinkInput> = OBJECTS
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let entry = ["_main", "_helper_a", "_entry_c"][i];
            LinkInput {
                name: (*name).to_string(),
                bytes: corpus_object(name, entry),
            }
        })
        .collect();

    // The link: the arenas fill (Passes 1–3 + the fused emit).
    let result = link(&inputs, &[], &cfg()).expect("the corpus links");
    let image = build_image(&result.layout, &result.objects).expect("the image assembles");

    // Every product durable: the image written beside the corpus (the
    // binary tail writes through the atomic-rename path), the strict
    // gate walked.
    let out = dir.join("app");
    std::fs::write(Path::new(&out), &image).expect("the image writes");
    let strict = VerifyOptions {
        strict_warnings: true,
        skip_hash_recompute: false,
    };
    let report = verify(&image, &strict);
    assert!(report.is_ok(&strict), "the image verifies strict");

    // The summary line — the run's last word.
    println!(
        "exit_fast_link: wrote {} ({} bytes, verified strict)",
        out.display(),
        image.len()
    );

    // The D11 tail: flush and end — the arenas never drop.
    pgr_driver::exit_fast::finish(0)
}

fn cfg() -> LinkConfig {
    LinkConfig {
        filetype: OutputType::Execute,
        ident: "d11-example".into(),
        ..LinkConfig::default()
    }
}
