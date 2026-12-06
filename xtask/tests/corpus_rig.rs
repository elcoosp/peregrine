//! The corpus rig's integration gates — the Linux-provable half of the
//! plan's **A1 corpus gate**:
//!
//! > **A1 — Corpus Rig (`xtask corpus`):** `xtask corpus record` clones
//! > `apple/sample-food-truck` `@3954a769e99f`, runs `xcodebuild`
//! > (`iphonesimulator` `arm64` `Debug`) with an `LD=` / `-fuse-ld=` shim
//! > that snapshots every linker invocation (`argv`, `cwd`, `env`, plus
//! > copies of transient `@response` / `-filelist` inputs) to
//! > `tests/corpus/foodtruck/link-*.json`. `xtask corpus replay
//! > --linker pgr|ld` replays them. **Gate:** replay with `ld` reproduces
//! > a `codesign --verify --deep --strict` clean binary.
//!
//! What this file pins on any host: the shim's snapshot contract (every
//! invocation lands as a numbered `link-*.json` carrying the argv, the
//! cwd, the env and the copied transient inputs, and the real linker
//! still runs so the build never breaks), the replay's argv
//! reconstruction (the copies materialize, the `-o` path rewrites), the
//! record host-gate refusal, and the schema's hostile-string round trip.
//! The macOS-only halves — the `xcodebuild` record itself, the `ld`
//! replay and the `codesign` gate — ride the rig on the Apple hardware
//! runner and are the A1 gate's not-run items on a Linux host.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use xtask::corpus::{
    LinkSnapshot, capture_invocation, list_snapshots, prerequisite_problem, replay_argv,
    shim_script,
};

/// One unique scratch directory per call — the tests never share state
/// (the corpus dirs are cleaned by the OS, never committed).
fn tempdir(label: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("pgr-corpus-rig-{}-{label}-{n}", std::process::id()));
    fs::create_dir_all(&dir).expect("the scratch directory creates");
    dir
}

/// Marks a script executable (the shim and the stub linkers are shell
/// scripts the harness spawns directly).
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = fs::metadata(path).expect("the script exists").permissions();
    perm.set_mode(0o755);
    fs::set_permissions(path, perm).expect("the script turns executable");
}

/// A stub "real linker": the script every shim invocation ends at — it
/// dumps its argv to a marker file (proving the build proceeded through
/// the shim) and materializes its `-o` output (the replay's post-link
/// size check reads it).
fn write_stub_linker(dir: &Path, marker: &Path) -> PathBuf {
    let stub = dir.join("stub-ld.sh");
    let marker = marker.display();
    fs::write(
        &stub,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{marker}'\nout=''\nwhile [ $# -gt 0 ]; do\n  \
             if [ \"$1\" = -o ] && [ $# -ge 2 ]; then out=\"$2\"; shift 2; else shift; fi\ndone\n\
             if [ -n \"$out\" ]; then printf stub > \"$out\"; fi\nexit 0\n"
        ),
    )
    .expect("the stub linker writes");
    make_executable(&stub);
    stub
}

/// A stub "replay linker": dumps argv, cwd and the env probe into a
/// dump file so the test reads back exactly what the replayed link saw.
fn write_dump_linker(dir: &Path, dump: &Path) -> PathBuf {
    let stub = dir.join("dump-ld.sh");
    let dump = dump.display();
    fs::write(
        &stub,
        format!(
            "#!/bin/sh\n{{ printf '%s\\n' \"$@\"; printf 'cwd=%s\\n' \"$(pwd)\"; printf \
             'probe=%s\\n' \"${{PGR_CORPUS_PROBE-}}\"; }} > '{dump}'\nout=''\nwhile [ $# -gt 0 \
             ]; do\n  if [ \"$1\" = -o ] && [ $# -ge 2 ]; then out=\"$2\"; shift 2; else shift; \
             fi\ndone\nif [ -n \"$out\" ]; then printf stub > \"$out\"; fi\nexit 0\n"
        ),
    )
    .expect("the dump linker writes");
    make_executable(&stub);
    stub
}

/// The A1 acceptance half the shim owns: **every** linker invocation
/// snapshots (argv, cwd, env, the copied transient inputs) as a numbered
/// `link-*.json`, and the real linker still runs — the build never
/// breaks under the rig.
#[test]
fn the_shim_snapshots_every_invocation_and_the_links_still_run() {
    let root = tempdir("shim");
    let snap = root.join("snap");
    fs::create_dir_all(&snap).expect("the snapshot dir creates");

    // The transient inputs a real Food Truck link carries: a response
    // file (clang's `@file` shorthand) and a `-filelist` object list.
    let resp = root.join("resp.args");
    fs::write(&resp, "-lz\n-framework FoodTruck\n").expect("the response file writes");
    let list = root.join("fl.lst");
    fs::write(&list, "/abs/obj1.o\n/abs/obj2.o\n").expect("the filelist writes");

    let marker = root.join("marker.txt");
    let stub = write_stub_linker(&root, &marker);

    let xtask_exe = PathBuf::from(env!("CARGO_BIN_EXE_xtask"));
    let shim = root.join("shim");
    fs::write(&shim, shim_script(&xtask_exe, &stub, &snap)).expect("the shim script writes");
    make_executable(&shim);

    let status = Command::new(&shim)
        .args([
            "-arch",
            "arm64",
            "-o",
            "/tmp/app",
            &format!("@{}", resp.display()),
            "-filelist",
            &list.display().to_string(),
        ])
        .env("PGR_CORPUS_PROBE", "on")
        .status()
        .expect("the shim runs");
    assert!(
        status.success(),
        "the shim exits with the real linker's status"
    );

    let snapshots = list_snapshots(&snap).expect("the snapshot list reads");
    assert_eq!(
        snapshots.len(),
        1,
        "every linker invocation snapshots as a numbered link-*.json (A1)"
    );
    let doc = fs::read_to_string(&snapshots[0]).expect("the snapshot reads");
    let shot = LinkSnapshot::from_json(&doc).expect("the snapshot parses");
    assert_eq!(shot.index, 0, "the first invocation is link-0000");
    assert!(
        shot.argv.contains(&"-arch".to_string()) && shot.argv.contains(&"/tmp/app".to_string()),
        "the argv snapshots verbatim: {:?}",
        shot.argv
    );
    assert_eq!(
        shot.cwd,
        std::env::current_dir().expect("the cwd reads"),
        "the cwd snapshots"
    );
    assert!(
        shot.env
            .iter()
            .any(|(k, v)| k == "PGR_CORPUS_PROBE" && v == "on"),
        "the env snapshots"
    );
    assert_eq!(
        shot.response_files[0].reference,
        format!("@{}", resp.display()),
        "the response file's reference token rides"
    );
    assert_eq!(
        fs::read(snap.join(&shot.response_files[0].copy)).expect("the copy reads"),
        b"-lz\n-framework FoodTruck\n",
        "the response file's bytes copy"
    );
    assert_eq!(
        shot.filelists[0].reference,
        list.display().to_string(),
        "the filelist's reference token rides"
    );
    assert_eq!(
        fs::read(snap.join(&shot.filelists[0].copy)).expect("the copy reads"),
        b"/abs/obj1.o\n/abs/obj2.o\n",
        "the filelist's bytes copy"
    );
    // The build proceeded: the stub real linker saw the same argv.
    let seen = fs::read_to_string(&marker).expect("the marker reads");
    assert!(seen.contains("-arch"), "the real linker ran: {seen}");
}

/// A second invocation never clobbers the first — the corpus is the
/// numbered series the replay walks in order.
#[test]
fn every_invocation_gets_its_own_slot() {
    let root = tempdir("slots");
    let snap = root.join("snap");
    fs::create_dir_all(&snap).expect("the snapshot dir creates");
    for i in 0..3 {
        capture_invocation(
            &snap,
            &[format!("-o{i}")],
            &root,
            &[("PROBE".to_string(), i.to_string())],
        )
        .expect("the invocation captures");
    }
    let snapshots = list_snapshots(&snap).expect("the snapshot list reads");
    assert_eq!(snapshots.len(), 3, "each invocation claims one slot");
    let indexes: Vec<u32> = snapshots
        .iter()
        .map(|p| {
            LinkSnapshot::from_json(&fs::read_to_string(p).expect("the snapshot reads"))
                .expect("the snapshot parses")
                .index
        })
        .collect();
    assert_eq!(indexes, vec![0, 1, 2], "the slots number in capture order");
}

/// The replay half: the recorded copies materialize, the `-o` path
/// rewrites onto the replay output, and the linker sees the recorded
/// cwd and env — `xtask corpus replay --linker pgr|ld` replays them.
#[test]
fn the_replay_materializes_the_inputs_and_rebuilds_the_argv() {
    let root = tempdir("replay");
    let snap = root.join("snap");
    let workdir = root.join("derived/build");
    fs::create_dir_all(&workdir).expect("the recorded cwd creates");
    let resp = root.join("resp.args");
    fs::write(&resp, "-lz\n").expect("the response file writes");
    let list = root.join("fl.lst");
    fs::write(&list, "/abs/obj1.o\n").expect("the filelist writes");
    let argv = vec![
        "-arch".to_string(),
        "arm64".to_string(),
        "-o".to_string(),
        "/built/app".to_string(),
        format!("@{}", resp.display()),
        "-filelist".to_string(),
        format!("{},", list.display()), // the filelist's `,dir` suffix form
    ];
    let recorded = capture_invocation(
        &snap,
        &argv,
        &workdir,
        &[
            ("PGR_CORPUS_PROBE".to_string(), "on".to_string()),
            ("PWD".to_string(), "/stale".to_string()),
            ("_".to_string(), "/the/shim".to_string()),
        ],
    )
    .expect("the invocation captures");
    let shot = LinkSnapshot::from_json(&fs::read_to_string(&recorded).expect("the snapshot reads"))
        .expect("the snapshot parses");

    // The dump linker prints back what a replayed link actually saw.
    let dump = root.join("dump.txt");
    let stub = write_dump_linker(&root, &dump);
    let out_dir = root.join("replay-out");
    fs::create_dir_all(&out_dir).expect("the replay out dir creates");
    let output = out_dir.join("link-0000");
    let materialized =
        xtask::corpus::materialize_inputs(&shot, &snap, &out_dir.join("inputs").join("link-0000"))
            .expect("the inputs materialize");
    let rebuilt = replay_argv(&shot, &stub, &output, &materialized);

    let status = Command::new(&rebuilt[0])
        .args(&rebuilt[1..])
        .current_dir(&workdir)
        .env_clear()
        .envs(xtask::corpus::replay_env(&shot.env))
        .status()
        .expect("the replayed link runs");
    assert!(status.success(), "the replayed link exits clean");

    let seen = fs::read_to_string(&dump).expect("the dump reads");
    // The response token rides the materialized copy, not the original.
    let mat_resp = &materialized
        .iter()
        .find(|(token, _)| token == &format!("@{}", resp.display()))
        .expect("the response materializes")
        .1;
    assert!(
        seen.contains(&format!("@{}", mat_resp.display())),
        "the response token points at the materialized copy: {seen}"
    );
    assert!(
        !seen.contains(&format!("@{}", resp.display())),
        "the original (transient) response path never rides"
    );
    // The filelist rides the materialized copy and keeps its suffix.
    let mat_list = &materialized
        .iter()
        .find(|(token, _)| token.starts_with(&list.display().to_string()))
        .expect("the filelist materializes")
        .1;
    assert!(
        seen.contains(&format!("{},", mat_list.display())),
        "the filelist token points at the materialized copy with its suffix: {seen}"
    );
    // The `-o` path rewrites onto the replay output.
    assert!(
        seen.contains(&output.display().to_string()),
        "the -o path rewrites onto the replay output: {seen}"
    );
    // The recorded cwd and env ride; the shim's own `_` does not.
    assert!(
        seen.contains("cwd=/") && seen.contains("probe=on"),
        "the cwd and env ride: {seen}"
    );
    assert!(
        !fs::read(&output)
            .expect("the replayed output reads")
            .is_empty(),
        "the replayed link produced its output"
    );
}

/// The record command's host gate: without the Apple toolchain the
/// record refuses with the fix named — the corpus records on the macOS
/// rig, and the refusal says so.
#[test]
fn record_refuses_without_the_apple_toolchain_and_names_the_fix() {
    use xtask::corpus::ToolPresence;
    let err = prerequisite_problem(ToolPresence::default()).expect("the missing tools refuse");
    assert!(
        err.contains("xcodebuild") || err.contains("git"),
        "the refusal names the missing tool: {err}"
    );
    let err = prerequisite_problem(ToolPresence {
        git: true,
        xcodebuild: false,
    })
    .expect("the missing xcodebuild refuses");
    assert!(
        err.contains("xcodebuild"),
        "the refusal names the tool: {err}"
    );
    assert!(
        prerequisite_problem(ToolPresence {
            git: true,
            xcodebuild: true,
        })
        .is_none(),
        "a macOS rig with xcodebuild records"
    );
}

/// The snapshot schema round-trips hostile strings — env values carry
/// quotes, backslashes, newlines, control bytes and non-ASCII, and the
/// document stays valid JSON either way.
#[test]
fn snapshot_json_survives_hostile_strings() {
    // The env rides sorted by name (the schema's normalization — the
    // reader re-sorts whatever a foreign writer sent).
    let env = vec![
        ("CONTROL".to_string(), "\u{1}\u{1f}".to_string()),
        ("NEWLINES".to_string(), "a\nb\tc".to_string()),
        ("QUOTES".to_string(), "he said \"hi\" \\ ok".to_string()),
        ("UNICODE".to_string(), "fé嗅🚀".to_string()),
    ];
    let shot = LinkSnapshot {
        index: 7,
        argv: vec![
            "-o".to_string(),
            "/tmp/we ird\"path".to_string(),
            "@resp\"quote\".args".to_string(),
        ],
        cwd: "/cwd/quote\"path".into(),
        env: env.clone(),
        response_files: vec![xtask::corpus::CapturedInput {
            reference: "@resp\"quote\".args".to_string(),
            original_path: "/orig/resp\"quote\".args".into(),
            suffix: None,
            copy: "inputs/link-0007-response-0-resp\"quote\".args".into(),
            bytes: 12,
            read_error: None,
        }],
        filelists: Vec::new(),
    };
    let doc = shot.to_json();
    let back = LinkSnapshot::from_json(&doc).expect("the hostile document round-trips");
    assert_eq!(back, shot, "the round trip preserves every byte");
}

/// The record command parses its surface and refuses unknown flags with
/// the vocabulary (the defaults ride the pinned plan values: the Food
/// Truck repo, the `@3954a769e99f` ref, the `tests/corpus/foodtruck`
/// out dir).
#[test]
fn record_args_carry_the_pinned_plan_defaults() {
    let parsed = xtask::corpus::parse_record_args(&[]).expect("the defaults parse");
    assert_eq!(parsed.repo, xtask::corpus::FOOD_TRUCK_REPO);
    assert_eq!(parsed.git_ref, xtask::corpus::FOOD_TRUCK_REF);
    assert_eq!(
        parsed.out,
        PathBuf::from(xtask::corpus::DEFAULT_CORPUS_DIR),
        "the snapshots land at tests/corpus/foodtruck (A1)"
    );
    assert_eq!(parsed.config, "Debug");
    assert_eq!(parsed.sdk, "iphonesimulator");
    assert_eq!(parsed.arch, "arm64");
    let err = xtask::corpus::parse_record_args(&["--bogus".to_string(), "1".to_string()])
        .expect_err("the unknown flag refuses");
    assert!(err.contains("--bogus"), "the refusal names the flag: {err}");
    let err = xtask::corpus::parse_record_args(&["--ref".to_string(), "main".to_string()])
        .expect_err("a non-commit ref refuses");
    assert!(err.contains("commit"), "the refusal names the shape: {err}");
}

/// The replay command parses its surface: the `--linker pgr|ld` choice
/// is the A1 vocabulary, an unknown linker refuses with it.
#[test]
fn replay_args_parse_the_linker_choice() {
    let parsed = xtask::corpus::parse_replay_args(&[
        "--dir".to_string(),
        "tests/corpus/foodtruck".to_string(),
        "--linker".to_string(),
        "pgr".to_string(),
    ])
    .expect("the surface parses");
    assert!(matches!(parsed.linker, xtask::corpus::LinkerChoice::Pgr));
    let parsed = xtask::corpus::parse_replay_args(&[
        "--dir".to_string(),
        "tests/corpus/foodtruck".to_string(),
        "--linker".to_string(),
        "ld".to_string(),
    ])
    .expect("the surface parses");
    assert!(matches!(parsed.linker, xtask::corpus::LinkerChoice::Ld));
    let err = xtask::corpus::parse_replay_args(&[
        "--dir".to_string(),
        "x".to_string(),
        "--linker".to_string(),
        "mold".to_string(),
    ])
    .expect_err("the unknown linker refuses");
    assert!(
        err.contains("pgr") && err.contains("ld"),
        "the refusal names the lanes: {err}"
    );
    let err = xtask::corpus::parse_replay_args(&["--dir".to_string(), "x".to_string()])
        .expect_err("the missing linker refuses");
    assert!(
        err.contains("--linker"),
        "the refusal names the flag: {err}"
    );
}
