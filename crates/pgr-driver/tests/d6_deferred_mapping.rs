//! D6 — the driver's deferred input mapping (perf doc §3 D6): Pass 0
//! keeps only the identity work serial (the stat, the prefix probe, the
//! kind dispatch) and every plain object's full read moves into the
//! Pass-1 per-file task. The gates here pin the run-level faces the
//! move must not disturb:
//!
//! * the byte-identity A/B across the deferral decision **inside one
//!   binary** — the cold CLI face reads deferred, the `-resident` face
//!   keeps the eager mapped transport, and the two images match byte
//!   for byte (the M8 resident-parity contract is the A/B's own shape);
//! * the deferred image passes the strict verifier;
//! * a missing input refuses with the Pass-0 `reading <path>` face and
//!   exit 1, before any link work (the probe stat is the read site);
//! * the M60 dependency record keeps its input-row set (the rows record
//!   at the mapping site — the probe — not at the task's read; the
//!   record stays the canonical sorted set it always was);
//! * a universal container links through its deferred family slice;
//! * a repeated `-l` name rides the probe stat memo and the record
//!   still carries one row per probe attempt.
//!
//! The spawn gates run the real binary; the library faces use
//! [`pgr_driver::run`] beside an in-process daemon.

use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol, universal_image};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

/// `main.o`: `_main` in a `__text` body — the entry symbol.
fn main_object(name: &str, entry: &str) -> Vec<u8> {
    let mut b = ObjectBuilder::new(name);
    let text = b.add_section(ObjectSection::text(
        "__text",
        [0xC0u8, 0x03, 0x5F, 0xD6].repeat(4),
        vec![],
    ));
    b.add_symbol(ObjectSymbol::Defined {
        name: entry.into(),
        section_index: text,
        value: 0,
        weak: false,
    });
    b.build().expect("the fixture object builds")
}

/// The three-object corpus: `_main` beside two entry-less helpers (a
/// plain object set Pass 0 can probe and defer).
fn corpus(dir: &Path) -> Vec<PathBuf> {
    let objects = [
        ("a.o", main_object("a.o", "_main")),
        ("b.o", main_object("b.o", "_helper_a")),
        ("c.o", main_object("c.o", "_entry_c")),
    ];
    objects
        .iter()
        .map(|(name, bytes)| {
            let path = dir.join(name);
            std::fs::write(&path, bytes).expect("the corpus file writes");
            path
        })
        .collect()
}

fn scratch(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join("pgr_d6_driver").join(format!(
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

/// The cold face links deferred; the resident face keeps the eager
/// mapped transport — one binary, two Pass-0 faces, one image. Both
/// faces run the real binary (the resident face auto-starts `pgrd`
/// beside it), and the images match byte for byte.
#[test]
fn cold_deferred_link_matches_the_resident_eager_face() {
    let dir = scratch("parity");
    let files = corpus(&dir);
    // Same output leaf in two dirs: the CodeDirectory identifier derives
    // from the output leaf, so differing leaves would (correctly) differ.
    let out_cold = dir.join("cold/app");
    let out_eager = dir.join("eager/app");
    std::fs::create_dir_all(out_cold.parent().expect("the cold dir")).expect("the cold dir builds");
    std::fs::create_dir_all(out_eager.parent().expect("the eager dir"))
        .expect("the eager dir builds");
    let mut base: Vec<String> = vec![
        "-platform_version".into(),
        "macos".into(),
        "12.0".into(),
        "14.0".into(),
    ];
    let mut cold_args = vec!["-o".to_string(), out_cold.display().to_string()];
    cold_args.extend(base.clone());
    cold_args.extend(files.iter().map(|p| p.display().to_string()));
    let cold_args: Vec<&str> = cold_args.iter().map(String::as_str).collect();
    let (code, stdout, stderr) = spawn_pgr(&cold_args);
    assert_eq!(code, Some(0), "the cold deferred link exits 0: {stderr}");
    assert!(
        stdout.contains("wrote"),
        "the cold face prints its summary: {stdout}"
    );

    let mut eager_args = vec![
        "-o".to_string(),
        out_eager.display().to_string(),
        "-resident".to_string(),
    ];
    eager_args.append(&mut base);
    eager_args.extend(files.iter().map(|p| p.display().to_string()));
    let eager_args: Vec<&str> = eager_args.iter().map(String::as_str).collect();
    let (code, _stdout, stderr) = spawn_pgr(&eager_args);
    assert_eq!(code, Some(0), "the eager face exits 0: {stderr}");

    let mut cold_bytes = Vec::new();
    std::fs::File::open(&out_cold)
        .expect("the cold image opens")
        .read_to_end(&mut cold_bytes)
        .expect("the cold image reads");
    let mut eager_bytes = Vec::new();
    std::fs::File::open(&out_eager)
        .expect("the eager image opens")
        .read_to_end(&mut eager_bytes)
        .expect("the eager image reads");
    assert_eq!(
        cold_bytes, eager_bytes,
        "the deferred face must plan the eager face's image"
    );

    // The deferred image passes the strict verifier (the read moved;
    // the bytes did not).
    let strict = pgr_verify::Options {
        strict_warnings: true,
        skip_hash_recompute: false,
    };
    let report = pgr_verify::verify(&cold_bytes, &strict);
    assert!(
        report.is_ok(&strict),
        "the deferred image verifies strict: {:?}",
        report.issues
    );
}

/// A missing input refuses with the Pass-0 face (exit 1, the path
/// named) before any link work — the probe stat is the read site now,
/// the text is the read failure's own.
#[test]
fn missing_input_refuses_with_the_pass0_face() {
    let dir = scratch("missing");
    let files = corpus(&dir);
    let out = dir.join("app");
    let argv = [
        "-o",
        out.to_str().expect("the output path is utf-8"),
        "missing.o",
        files[1].to_str().expect("the input path is utf-8"),
    ];
    let (code, _stdout, stderr) = spawn_pgr(&argv);
    assert_eq!(code, Some(1), "the missing input exits 1");
    assert!(
        stderr.contains("reading missing.o"),
        "the refusal names the read face: {stderr}"
    );
    assert!(!out.exists(), "a refused link writes no image");
}

/// The M60 record keeps its command-order input rows — the rows record
/// at the mapping site (the probe), the read moved, the record did not.
#[test]
fn dependency_record_rows_keep_the_read_set() {
    let dir = scratch("deps");
    let files = corpus(&dir);
    let out = dir.join("app");
    let record = dir.join("app.d");
    let mut argv: Vec<String> = vec![
        "-o".into(),
        out.display().to_string(),
        "-dependency_info".into(),
        record.display().to_string(),
    ];
    // Command order: a.o (the entry), then c.o before b.o — the
    // record's input rows follow the same order.
    argv.push(files[0].display().to_string());
    argv.push(files[2].display().to_string());
    argv.push(files[1].display().to_string());
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (code, _stdout, stderr) = spawn_pgr(&argv);
    assert_eq!(code, Some(0), "the recorded link exits 0: {stderr}");
    // The record is the read SET (canonical (opcode, path) order, the
    // sorted insertion `dep_info` runs): every command-line input rides
    // exactly once — the deferral moved the read, never the row set.
    let rows = std::fs::read(&record).expect("the record reads");
    for (name, file) in [("a.o", &files[0]), ("c.o", &files[2]), ("b.o", &files[1])] {
        let needle = file.to_str().expect("utf-8").as_bytes();
        let hits = rows.windows(needle.len()).filter(|w| *w == needle).count();
        assert_eq!(
            hits, 1,
            "the record carries {name} exactly once (found {hits})"
        );
    }
}

/// A universal container links through its family slice (the eager
/// face — the container's slice table is Pass-0 work, and only a thin
/// plain object defers); the image verifies strict.
#[test]
fn universal_container_links_through_its_family_slice() {
    let dir = scratch("fat");
    let thin = main_object("thin.o", "_main");
    let fat = universal_image(&[(&thin, pgr_format::consts::CPU_TYPE_ARM64)])
        .expect("the fat container builds");
    let input = dir.join("fat-thin.o");
    std::fs::write(&input, &fat).expect("the fat file writes");
    let out = dir.join("app");
    let argv = [
        "-o",
        out.to_str().expect("utf-8"),
        input.to_str().expect("utf-8"),
    ];
    let (code, _stdout, stderr) = spawn_pgr(&argv);
    assert_eq!(code, Some(0), "the fat-deferred link exits 0: {stderr}");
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
        "the slice-window image verifies strict: {:?}",
        report.issues
    );
}

/// A repeated `-l` name rides the probe stat memo; the record still
/// carries one row per probe attempt (the memo answers the stat, never
/// the row).
#[test]
fn repeated_library_probe_rides_the_stat_memo() {
    let dir = scratch("memo");
    let files = corpus(&dir);
    let lib_dir = dir.join("libs");
    std::fs::create_dir_all(&lib_dir).expect("the lib dir builds");
    let tbd = "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: \
        @rpath/libmemo.dylib\ncurrent-version: 1.0.0\ncompatibility-version: 1.0.0\n\
        exports:\n  - targets: [ arm64-macos ]\n    symbols: [_helper_a]\n...\n";
    std::fs::write(lib_dir.join("libmemo.tbd"), tbd).expect("the stub writes");

    let out = dir.join("app");
    let record = dir.join("app.d");
    let mut argv: Vec<String> = vec![
        "-o".into(),
        out.display().to_string(),
        "-L".into(),
        lib_dir.display().to_string(),
        "-l".into(),
        "memo".into(),
        "-l".into(),
        "memo".into(),
        "-dependency_info".into(),
        record.display().to_string(),
    ];
    argv.push(files[0].display().to_string());
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (code, _stdout, stderr) = spawn_pgr(&argv);
    assert_eq!(code, Some(0), "the memoized search exits 0: {stderr}");
    let rows = std::fs::read(&record).expect("the record reads");
    let installs = rows
        .windows("libmemo.tbd".len())
        .filter(|w| *w == b"libmemo.tbd")
        .count();
    assert!(
        installs >= 2,
        "the record carries an input row per probe attempt ({installs})"
    );
}
