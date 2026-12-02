//! D11 — the free-at-exit run tail (perf doc §3 D11): *"After the
//! writers join, `_exit` without teardown."* The binary's success tail
//! ends through [`pgr_driver::exit_fast::finish`] — every product
//! durable before it, stdio flushed, the arenas never dropped. The
//! gates here pin the contract the seam must not disturb:
//!
//! * the success tail: exit 0, the summary line on stdout (the flush is
//!   the seam's own contract), the image on disk and strict-verified;
//! * the failure lanes keep the normal return — exit 1 with the
//!   diagnostic, exit 2 with the miette-rendered option refusal (the
//!   diagnostics are the whole point; the arenas there are small);
//! * the library tail returns normally — [`pgr_driver::run`] hands the
//!   outcome back and the caller owns the process (the seam is the
//!   binary's, never the library's).
//!
//! The spawn gates run the real binary.

use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

/// `main.o`: `_main` in a `__text` body — the entry symbol.
fn main_object(name: &str) -> Vec<u8> {
    let mut b = ObjectBuilder::new(name);
    let text = b.add_section(ObjectSection::text(
        "__text",
        [0xC0u8, 0x03, 0x5F, 0xD6].repeat(4),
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

fn scratch(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join("pgr_d11_exit").join(format!(
        "{tag}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch dir builds");
    dir
}

/// Runs the real `pgr` binary: `(exit code, stdout, stderr)`.
fn spawn_pgr(argv: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pgr"))
        .args(argv)
        .output()
        .expect("the pgr binary spawns");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The success tail: exit 0 with the summary flushed, the image durable
/// and strict-verified — the fast exit's contract.
#[test]
fn the_success_tail_exits_clean_with_every_word_printed() {
    let dir = scratch("success");
    let obj = dir.join("a.o");
    std::fs::write(&obj, main_object("a.o")).expect("the corpus writes");
    let out = dir.join("app");
    let argv = [
        "-o",
        out.to_str().expect("utf-8"),
        obj.to_str().expect("utf-8"),
        "-platform_version",
        "macos",
        "12.0",
        "14.0",
    ];
    let (code, stdout, stderr) = spawn_pgr(&argv);
    assert_eq!(code, Some(0), "the success tail exits 0: {stderr}");
    assert!(
        stdout.contains("wrote") && stdout.contains("bytes"),
        "the summary line is on stdout (the seam's flush): {stdout}"
    );
    assert!(out.is_file(), "the image is durable before the exit");
    let mut bytes = Vec::new();
    std::fs::File::open(&out)
        .expect("the image opens")
        .read_to_end(&mut bytes)
        .expect("the image reads");
    let strict = pgr_verify::Options {
        strict_warnings: true,
        skip_hash_recompute: false,
    };
    let report = pgr_verify::verify(&bytes, &strict);
    assert!(
        report.is_ok(&strict),
        "the image verifies strict: {:?}",
        report.issues
    );
}

/// The failure lanes keep the normal return: exit 1 with the
/// diagnostic, exit 2 with the option refusal — no fast exit, the
/// diagnostics are the whole point.
#[test]
fn the_failure_lanes_keep_the_normal_tail() {
    let dir = scratch("fail");
    let out = dir.join("app");
    let argv = ["-o", out.to_str().expect("utf-8"), "missing.o"];
    let (code, _stdout, stderr) = spawn_pgr(&argv);
    assert_eq!(code, Some(1), "the link failure exits 1");
    assert!(
        stderr.contains("reading missing.o"),
        "the diagnostic rendered: {stderr}"
    );
    assert!(!out.exists(), "a refused link writes no image");

    let (code, _stdout, stderr) = spawn_pgr(&["-definitely-not-a-flag"]);
    assert_eq!(code, Some(2), "the option refusal exits 2");
    assert!(stderr.contains("error:"), "the refusal rendered: {stderr}");
}

/// The library tail returns normally: `run` hands the outcome back and
/// the caller (this test process) owns the process — the seam is the
/// binary's, never the library's.
#[test]
fn the_library_tail_returns_normally() {
    let dir = scratch("library");
    let obj = dir.join("a.o");
    std::fs::write(&obj, main_object("a.o")).expect("the corpus writes");
    let mut opts = pgr_driver::opts::Options::default();
    opts.inputs.push(obj.display().to_string());
    opts.output = dir.join("app").display().to_string();
    opts.config.ident = "d11-library".into();

    let outcome = pgr_driver::run(&opts).expect("the library tail returns");
    assert!(outcome.file_size > 0, "the link ran to its outcome");
    assert!(Path::new(&opts.output).is_file(), "the image is durable");
    // The test process still exists — the library never exits it.
}
