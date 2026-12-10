//! The corpus rig — the A1 corpus gate's machinery: the record that
//! turns a real `xcodebuild` build of the pinned Food Truck sample into
//! a replayable corpus of linker invocations, and the replay that walks
//! that corpus through a chosen linker.
//!
//! The plan's gate (the milestone this module serves):
//!
//! > **A1 — Corpus Rig (`xtask corpus`):** `xtask corpus record` clones
//! > `apple/sample-food-truck` `@3954a769e99f`, runs `xcodebuild`
//! > (`iphonesimulator` `arm64` `Debug`) with an `LD=` / `-fuse-ld=`
//! > shim that snapshots every linker invocation (`argv`, `cwd`, `env`,
//! > plus copies of transient `@response` / `-filelist` inputs) to
//! > `tests/corpus/foodtruck/link-*.json`. `xtask corpus replay
//! > --linker pgr|ld` replays them. **Gate:** replay with `ld`
//! > reproduces a `codesign --verify --deep --strict` clean binary.
//!
//! The pieces, in the order a corpus flows through them:
//!
//! | Piece | Role |
//! |---|---|
//! | [`crate::corpus::snapshot`] | the schema (`link-*.json`: argv, cwd, env, the copied transient inputs), the capture, the materialization the replay reads through |
//! | [`crate::corpus::shim`] | the `LD=` / `-fuse-ld=` interception script and its xtask-side recorder |
//! | [`crate::corpus::record`] | the Apple-rig command: clone the pinned sample, build through the shim |
//! | [`crate::corpus::replay`] | the walk: every snapshot rebuilt and run through `pgr` or `ld`, the codesign gate on the rig |
//! | [`crate::corpus::json`] | the schema's minimal strict JSON — no dependencies, the writer deterministic |
//!
//! What the rig deliberately is not: a build system, a CI gate on this
//! repo's own tests, or a pgr-flag shim. It records what the Apple
//! toolchain actually passes its linker — the corpus the compatibility
//! work is proven against — and replays it verbatim.

pub mod json;
pub mod record;
pub mod replay;
pub mod shim;
pub mod snapshot;

pub use record::{RecordArgs, ToolPresence, parse_record_args, prerequisite_problem, run_record};
pub use replay::{
    LinkerChoice, ReplayArgs, codesign_skip_reason, parse_replay_args, resolve_linker_binary,
    run_replay,
};
pub use shim::{SHIM_COMMAND, run_shim, shim_script};
pub use snapshot::{
    CapturedInput, DEFAULT_CORPUS_DIR, FOOD_TRUCK_REF, FOOD_TRUCK_REPO, LinkSnapshot,
    SNAPSHOT_SCHEMA, SnapshotError, capture_invocation, list_snapshots, materialize_inputs,
    replay_argv, replay_env, split_filelist_token,
};
