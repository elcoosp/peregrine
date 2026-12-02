//! M4 — the §10.4 allocator seat, the scope line's late landing: the
//! shipped binaries run on mimalloc, and the seat never moves a byte.
//!
//! Plan fidelity: docs/TDD.md §12's M4 scope row ("Hash-bin interner wired
//! end-to-end; two-level prefix-scan layout; disjoint-range emit + writer
//! pool; **mimalloc**; `--time` instrumentation; benchmark harness") and
//! §10.4 ("`mimalloc` as the global allocator (`mimalloc` crate, secure
//! mode off)"), restated by the performance architecture doc §8 ("Allocator:
//! `mimalloc` (TDD §10.4). Re-measure on macOS in Year 1; the paper's
//! numbers are for Linux") and §6.5's output-buffer shape ("mimalloc-backed;
//! §10"). The M4 row shipped without the allocator edge — the only
//! mimalloc mention in the tree's history was the design record — so the
//! seat lands as the drift repair, the M130 pattern: the gates ride the
//! milestone the plan named.
//!
//! The seat is a binary-surface decision (the driver and the resident
//! linker carry it; library consumers keep their own allocator — the house
//! never hijacks an embedder's process). The gates below pin the seat's
//! three contracts: the seat names the plan's allocator, the spawned
//! binary runs on it (the mimalloc stats face is the observable — the
//! seat's own exit hook), and — the byte-identity law the whole tree rides
//! (§4.3, §5 rule 8) — every link under the seat plans the same bytes the
//! pre-seat links planned: the double link, the cached-vs-uncached pair
//! and the strict verifier all hold.

use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol};
use pgr_verify::{Options as VerifyOptions, verify};
use std::path::{Path, PathBuf};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pgr_m4_allocator_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch dir builds");
    dir
}

/// A single-object corpus (`_main`) written to `dir` — the m125 corpus
/// shape, one `ret`-padded text section and two defined symbols.
fn corpus(dir: &Path) -> Vec<PathBuf> {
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
    let path = dir.join("main.o");
    std::fs::write(&path, b.build().expect("the fixture object builds")).unwrap();
    vec![path]
}

/// Links the corpus (in-process — the seat is the lib's own allocator);
/// returns the image bytes.
fn link(dir: &Path, out: &str, extra: &[&str]) -> Vec<u8> {
    let objs = corpus(dir);
    let out_path = dir.join(out);
    let mut argv: Vec<String> = vec!["-o".into(), out_path.display().to_string()];
    for obj in &objs {
        argv.push(obj.display().to_string());
    }
    argv.extend(extra.iter().map(std::string::ToString::to_string));
    let argv: Vec<std::ffi::OsString> = argv.iter().map(std::ffi::OsString::from).collect();
    let o = pgr_driver::opts::parse(&argv).expect("the argv parses");
    pgr_driver::run(&o).expect("the link runs");
    std::fs::read(&out_path).unwrap()
}

fn strict() -> VerifyOptions {
    VerifyOptions {
        strict_warnings: true,
        skip_hash_recompute: false,
    }
}

// ---- the seat's surface ------------------------------------------------------

/// The seat names the plan's allocator: TDD §10.4's "`mimalloc` as the
/// global allocator (`mimalloc` crate, secure mode off)" is the seam the
/// binaries carry, and the seat's own name is the compile-surface the
/// gates read.
#[test]
fn seat_names_the_plan_allocator() {
    assert_eq!(pgr_driver::alloc::SEAT_NAME, "mimalloc");
}

/// The spawned binary runs on the seat: mimalloc's own exit hook renders
/// the process's heap stats when `MIMALLOC_SHOW_STATS=1` rides the
/// environment — the `heap stats:` face is the seat's observable (the
/// pre-seat binary prints nothing: the system allocator has no such
/// exit hook, the env var is not its option name).
#[test]
fn spawned_binary_prints_the_seat_stats() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_pgr"))
        .arg("--version")
        .env("MIMALLOC_SHOW_STATS", "1")
        .output()
        .expect("the spawned binary runs");
    assert!(
        out.status.success(),
        "the version face exits 0: {:?}",
        out.status
    );
    let mut face = String::from_utf8_lossy(&out.stdout).into_owned();
    face.push_str(&String::from_utf8_lossy(&out.stderr));
    assert!(
        face.starts_with("pgr (Peregrine)"),
        "the version face renders before the stats block: {face}"
    );
    assert!(
        face.contains("heap stats:"),
        "the seat's exit-stats face renders; got: {face}"
    );
}

// ---- the byte-identity law under the seat ------------------------------------

/// §4.3's determinism contract holds under the seat: two in-process links
/// of the same corpus — separate parses, separate arenas, one allocator —
/// plan byte-identical images, and the image verifies strict.
#[test]
fn double_link_is_byte_identical_under_the_seat() {
    let dir = scratch("double");
    let first = link(&dir, "one", &[]);
    let second = link(&dir, "two", &[]);
    assert_eq!(first, second, "the double link is byte-identical");
    let report = verify(&first, &strict());
    assert!(
        report.is_ok(&strict()),
        "the strict verifier passes the image: {:?}",
        report.issues
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The §7.1 cache contract holds under the seat: the cached link and the
/// uncached link plan byte-identical images (the allocator rides Pass 1's
/// cache-hit path too — the POI decode's allocations come from the seat).
#[test]
fn cached_and_uncached_are_byte_identical_under_the_seat() {
    let dir = scratch("cache");
    let cache = dir.join(".pgr-cache");
    let cache_str = cache.display().to_string();
    let plain = link(&dir, "plain", &[]);
    let cached = link(&dir, "cached", &["-cache", &cache_str, "-cache_max", "10"]);
    let warm = link(&dir, "warm", &["-cache", &cache_str, "-cache_max", "10"]);
    assert_eq!(plain, cached, "the cold cached link is byte-identical");
    assert_eq!(cached, warm, "the warm link is byte-identical");
    let _ = std::fs::remove_dir_all(&dir);
}
