//! The corpus rig's bench — the A1 machinery's own price, the two pure
//! seams the replay walks and a record spends: the snapshot document's
//! write/read round trip (the JSON the shim writes per invocation and
//! every replay parses) and the replay argv reconstruction (the token
//! splicing and the `-o` rewrite per snapshot). Neither is hot in the
//! linker's sense — the rig prices in milliseconds against a
//! multi-second link — but the numbers pin the rig's cost honestly
//! beside the ledgered lanes (the BENCHMARKS convention: every surface
//! carries its bench).
//!
//! The shape is a realistic Food Truck-sized invocation: a 40-token ld
//! argv with two `-filelist` pairs and an `@response` file, and the
//! 120-variable SDK environment a simulator build passes its linker.

use std::hint::black_box;
use std::path::Path;
use std::time::Duration;

use criterion::{Criterion, Throughput};

use xtask::corpus::{CapturedInput, LinkSnapshot, replay_argv};

/// Builds one realistic snapshot: the ld argv clang passes a simulator
/// link (platform, arch, dylibs, filelists, the response file), the SDK
/// environment, and the two captured input classes.
fn food_truck_snapshot(index: u32) -> LinkSnapshot {
    let argv: Vec<String> = [
        "-demangle",
        "-dynamic",
        "-arch",
        "arm64",
        "-platform_version",
        "ios",
        "14.0",
        "18.0",
        "-syslibroot",
        "/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator.sdk",
        "-o",
        "/build/DerivedData/FoodTruck/Build/Products/Debug-iphonesimulator/FoodTruck.app/FoodTruck",
        "-L",
        "/build/DerivedData/FoodTruck/Build/Products/Debug-iphonesimulator",
        "-filelist",
        "/build/DerivedData/FoodTruck/Objects-normal/arm64/FoodTruck.LinkFileList,",
        "-filelist",
        "/build/DerivedData/FoodTruck/Objects-normal/arm64/Swift.LinkFileList,",
        "@FoodTruck.LinkResponse.args",
        "-framework",
        "SwiftUI",
        "-framework",
        "UIKit",
        "-lSystem",
    ]
    .iter()
    .map(|t| (*t).to_string())
    .collect();
    let env: Vec<(String, String)> = (0..120)
        .map(|i| {
            (
                format!("SDK_VAR_{i:03}"),
                format!("/simulator/sdk/path/component/{i}"),
            )
        })
        .chain(std::iter::once((
            "SDKROOT".to_string(),
            "/simulator/sdk".to_string(),
        )))
        .collect();
    let capture = |reference: &str, bytes: usize| CapturedInput {
        reference: reference.to_string(),
        original_path: format!("/build/DerivedData/{reference}").into(),
        suffix: None,
        copy: format!("inputs/link-{index:04}-response-0-{reference}").into(),
        bytes,
        read_error: None,
    };
    LinkSnapshot {
        index,
        argv,
        cwd: "/build/DerivedData/FoodTruck/Build/Intermediates/FoodTruck.build".into(),
        env,
        response_files: vec![capture("FoodTruck.LinkResponse.args", 4096)],
        filelists: vec![
            capture("FoodTruck.LinkFileList", 128 * 1024),
            capture("Swift.LinkFileList", 64 * 1024),
        ],
    }
}

/// Prices the snapshot document's write/read round trip — the JSON the
/// shim writes once per invocation and every replay parses (the
/// throughput denominator is the document's own size, so the rate
/// reads as snapshot bytes per second).
fn bench_snapshot_round_trip(c: &mut Criterion) {
    let snapshot = food_truck_snapshot(0);
    let document = snapshot.to_json();
    let bytes = document.len();
    let mut group = c.benchmark_group("xtask-corpus/snapshot");
    group.throughput(Throughput::Bytes(bytes as u64));
    group.bench_function("write_read_round_trip", |b| {
        b.iter(|| {
            black_box(black_box(&snapshot).to_json());
            let back = LinkSnapshot::from_json(black_box(&document)).expect("the document parses");
            black_box(back.index);
        });
    });
    group.finish();
}

/// Prices the replay argv reconstruction — the token splicing, the
/// materialized-copy rewrites and the `-o` rewrite every snapshot's
/// replay runs (one function call per recorded link).
fn bench_replay_argv(c: &mut Criterion) {
    let snapshot = food_truck_snapshot(0);
    let materialized = vec![
        (
            "@FoodTruck.LinkResponse.args".to_string(),
            std::path::PathBuf::from("/replay/inputs/FoodTruck.LinkResponse.args"),
        ),
        (
            "/build/DerivedData/FoodTruck/Objects-normal/arm64/FoodTruck.LinkFileList,".to_string(),
            std::path::PathBuf::from("/replay/inputs/FoodTruck.LinkFileList"),
        ),
        (
            "/build/DerivedData/FoodTruck/Objects-normal/arm64/Swift.LinkFileList,".to_string(),
            std::path::PathBuf::from("/replay/inputs/Swift.LinkFileList"),
        ),
    ];
    let mut group = c.benchmark_group("xtask-corpus/replay");
    group.throughput(Throughput::Elements(snapshot.argv.len() as u64));
    group.bench_function("argv_reconstruction", |b| {
        b.iter(|| {
            let argv = replay_argv(
                black_box(&snapshot),
                Path::new("/usr/bin/ld"),
                Path::new("/replay/link-0000"),
                black_box(&materialized),
            );
            black_box(argv.len());
        });
    });
    // The flag surface's parse price beside it (the CLI's own walk,
    // one per command) — the surface refuses are the cold path, the
    // parse is what every invocation rides.
    let flags: Vec<String> = [
        "--dir",
        "tests/corpus/foodtruck",
        "--linker",
        "pgr",
        "--out",
        "/tmp/replay",
        "--pgr",
        "target/release/pgr",
        "--cwd",
        "/replay/cwd",
    ]
    .iter()
    .map(|t| (*t).to_string())
    .collect();
    group.bench_function("args_parse", |b| {
        b.iter(|| {
            let parsed =
                xtask::corpus::parse_replay_args(black_box(&flags)).expect("the surface parses");
            black_box(parsed.linker);
        });
    });
    group.finish();
}

/// Bench entry point (macro-free so the workspace `missing_docs` lint
/// holds).
fn main() {
    let mut criterion = Criterion::default()
        .configure_from_args()
        .warm_up_time(Duration::from_secs(1));
    bench_snapshot_round_trip(&mut criterion);
    bench_replay_argv(&mut criterion);
    criterion.final_summary();
}
