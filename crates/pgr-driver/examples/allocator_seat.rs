//! The §10.4 allocator-seat consumer example: the shipped linker runs on
//! mimalloc — the M4 scope row's allocator edge, landing as the drift
//! repair (the row shipped without the edge; the only mimalloc mention in
//! the tree's history was the design record). The walkthrough links the
//! same corpus twice in-process — both links run on the seat (the driver
//! library carries it, so every in-process consumer, tests and benches
//! included, rides it) — and the byte-identity law the whole tree rides
//! (§4.3, §5 rule 8) holds: a global allocator names where bytes live,
//! never what they are.
//!
//! The seat's decisions are the plan's: `mimalloc` (TDD §10.4), secure
//! mode off, the v2 line, the linker binaries only — `pgr` through the
//! driver library, `pgrd` through the resident binary's own module tree;
//! no library crate below them carries it, so a consumer embedding
//! `pgr-core`/`pgr-verify` keeps their own allocator. The read-side
//! `pgr-verify` CLI stays on the system allocator (it is the verifier,
//! not the linker the plan's allocator row names).
//!
//! Run: `cargo run -p pgr-driver --example allocator_seat`
//! (`PGR_TRACING=1` installs a subscriber for the pipeline spans — the
//! same inert-until-subscriber convention the binaries use). To watch the
//! seat's own exit-stats face, spawn the binary with the stats option:
//! `MIMALLOC_SHOW_STATS=1 cargo run -p pgr-driver --bin pgr -- --version`.

use pgr_driver::alloc::SEAT_NAME;
use pgr_driver::opts;
use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol};
use std::ffi::OsString;
use std::path::Path;

/// One fixture object: `_main` over a `ret`-padded text section, the
/// m125 corpus shape.
fn fixture_object() -> Vec<u8> {
    let mut b = ObjectBuilder::new("main.o").set_subsections_via_symbols(true);
    let text = b.add_section(ObjectSection::text(
        "__text",
        [0xC0u8, 0x03, 0x5F, 0xD6].repeat(3),
        vec![],
    ));
    for (i, sym) in ["_main", "_helper"].iter().enumerate() {
        b.add_symbol(ObjectSymbol::Defined {
            name: (*sym).into(),
            section_index: text,
            value: (i * 4) as u64,
            weak: false,
        });
    }
    b.build().expect("the fixture object builds")
}

/// Links the corpus to `out` under the seat; returns the image bytes.
fn link(dir: &Path, out: &str) -> Vec<u8> {
    let obj = dir.join("main.o");
    let mut argv: Vec<String> = vec!["-o".into(), dir.join(out).display().to_string()];
    argv.push(obj.display().to_string());
    let argv: Vec<OsString> = argv.iter().map(OsString::from).collect();
    let o = opts::parse(&argv).expect("the argv parses");
    pgr_driver::run(&o).expect("the link ships");
    std::fs::read(dir.join(out)).expect("the image reads")
}

fn main() {
    if std::env::var_os("PGR_TRACING").is_some() {
        tracing_subscriber::fmt().init();
    }
    let dir = std::env::temp_dir().join(format!("pgr_allocator_seat_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("main.o"), fixture_object()).unwrap();

    // Two links, one seat: separate parses, separate arenas, one
    // allocator — the double link plans byte-identical images.
    let first = link(&dir, "app_one");
    let second = link(&dir, "app_two");
    assert_eq!(
        first, second,
        "the double link is byte-identical under the seat"
    );

    println!(
        "\nseat: {SEAT_NAME} (TDD §10.4 — the shipped binaries run on it; \
         secure mode off, the v2 line, the linker binaries only)"
    );
    println!("images: {} (byte-identical double link)", dir.display());
    println!(
        "stats face: MIMALLOC_SHOW_STATS=1 pgr --version renders the \
         seat's own exit-stats block"
    );
    println!("allocator_seat: ok");
}
