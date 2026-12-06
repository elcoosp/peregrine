//! The corpus rig's walk-through example — the A1 machinery end to end
//! on any host, no Apple toolchain needed: build a synthetic two-link
//! corpus exactly the way the shim records a real one (each invocation
//! claiming its own `link-NNNN.json` slot, the transient `@response`
//! and `-filelist` bytes copied beside it), then replay it the way
//! `xtask corpus replay` reads it back (the copies materialized, the
//! argv rebuilt, the `-o` path rewritten, the recorded env restored
//! minus the three stale names).
//!
//! The record's Apple-rig half — `xcodebuild` driving a real build
//! through the shim, the `codesign --verify --deep --strict` gate — is
//! the part this example stands in for; run the real thing on the rig:
//!
//! ```sh
//! cargo run -p xtask -- corpus record            # on macOS, with Xcode
//! cargo run -p xtask -- corpus replay --linker ld
//! ```
//!
//! ```sh
//! cargo run -p xtask --example corpus_rig_walk
//! ```

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use xtask::corpus::{
    LinkSnapshot, capture_invocation, list_snapshots, materialize_inputs, replay_argv, replay_env,
};

fn main() {
    let root = std::env::temp_dir().join(format!("pgr-corpus-walk-{}", std::process::id()));
    let snap = root.join("tests/corpus/foodtruck");
    let build = root.join("DerivedData/build");
    fs::create_dir_all(&build).expect("the recorded cwd creates");
    println!("== corpus rig walk: {} ==", snap.display());

    // The two transient input shapes a real link carries: a response
    // file (clang's `@file` shorthand) and a `-filelist` object list
    // with the `,dir` base-dir suffix ld64's grammar allows.
    let response = root.join("FoodTruck.LinkResponse.args");
    fs::write(&response, "-framework SwiftUI\n-framework UIKit\n")
        .expect("the response file writes");
    let list = root.join("FoodTruck.LinkFileList");
    fs::write(&list, "obj/main.o\nobj/app.swift.o\n").expect("the filelist writes");

    // The build's linker argv — recorded verbatim, transient paths and
    // all; the build system deletes these files after the link, which
    // is exactly why the corpus copies their bytes.
    let argv = vec![
        "-arch".to_string(),
        "arm64".to_string(),
        "-platform_version".to_string(),
        "ios".to_string(),
        "14.0".to_string(),
        "18.0".to_string(),
        "-o".to_string(),
        "/Products/Debug-iphonesimulator/FoodTruck.app/FoodTruck".to_string(),
        format!("@{}", response.display()),
        "-filelist".to_string(),
        format!("{},", list.display()),
    ];
    let env = vec![
        ("PGR_CORPUS_WALK".to_string(), "on".to_string()),
        ("SDKROOT".to_string(), "/iPhoneSimulator.sdk".to_string()),
        ("_".to_string(), "/the/shim".to_string()),
    ];

    // Record: two invocations, two slots — the numbered corpus.
    for index in 0..2u32 {
        let argv = {
            let mut argv = argv.clone();
            let o = argv.iter().position(|t| t == "-o").unwrap_or_default() + 1;
            argv[o] = format!("/Products/link-{index}");
            argv
        };
        let path = capture_invocation(&snap, &argv, &build, &env).expect("the capture writes");
        println!("recorded {}", path.display());
    }

    // Replay: walk the corpus the way `xtask corpus replay` does —
    // snapshots in order, inputs materialized, argv rebuilt.
    let out = root.join("replay");
    fs::create_dir_all(&out).expect("the replay out dir creates");
    let stub = write_dump_linker(&root, &out.join("replayed-argv.txt"));
    for path in list_snapshots(&snap).expect("the corpus lists") {
        let text = fs::read_to_string(&path).expect("the snapshot reads");
        let shot = LinkSnapshot::from_json(&text).expect("the snapshot parses");
        let inputs = out.join(format!("inputs/link-{:04}", shot.index));
        let materialized =
            materialize_inputs(&shot, &snap, &inputs).expect("the inputs materialize");
        let rebuilt = replay_argv(
            &shot,
            &stub,
            &out.join(format!("link-{:04}", shot.index)),
            &materialized,
        );
        let status = Command::new(&rebuilt[0])
            .args(&rebuilt[1..])
            .current_dir(&shot.cwd)
            .env_clear()
            .envs(replay_env(&shot.env))
            .status()
            .expect("the replayed link runs");
        println!(
            "replayed link-{:04} ({}) — exit {}",
            shot.index,
            rebuilt[0],
            status.code().unwrap_or(-1)
        );
    }
    let dump = fs::read_to_string(out.join("replayed-argv.txt")).expect("the dump reads");
    println!("== the replayed link saw ==\n{dump}");
    println!("== on the Apple rig this walk ends in the codesign gate ==");
    println!("   codesign --verify --deep --strict <replayed output>   (the A1 verdict)");
}

/// A stub linker that dumps what it saw — the replayed invocation's
/// argv, the proof the materialized copies ride instead of the
/// (deleted) originals.
fn write_dump_linker(dir: &Path, dump: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let stub = dir.join("stub-ld.sh");
    let dump = dump.display();
    fs::write(
        &stub,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{dump}'\nout=''\nwhile [ $# -gt 0 ]; do\n  \
             if [ \"$1\" = -o ] && [ $# -ge 2 ]; then out=\"$2\"; shift 2; else shift; fi\ndone\n\
             if [ -n \"$out\" ]; then printf stub > \"$out\"; fi\nexit 0\n"
        ),
    )
    .expect("the stub linker writes");
    let mut perm = fs::metadata(&stub).expect("the stub exists").permissions();
    perm.set_mode(0o755);
    fs::set_permissions(&stub, perm).expect("the stub turns executable");
    stub
}
