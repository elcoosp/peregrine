//! The `xtask corpus replay` command — the corpus gate's replaying
//! half: walk the recorded snapshots in order, rebuild every linker
//! invocation from its snapshot (the copies materialized, the `-o`
//! path rewritten), and run it through the chosen linker.
//!
//! The gate shape rides the plan: `--linker ld` reproduces the build's
//! links, and on the Apple rig every reproduced binary rides
//! `codesign --verify --deep --strict` — the A1 gate's clean-binary
//! verdict. `--linker pgr` runs the same invocations through
//! Peregrine's own driver (the A2 app-state gate's input; its verdict —
//! `pgr-verify --strict`, the simulator boot, the double-link
//! byte-identity — rides the next gate, not this command).
//!
//! The codesign stage is a macOS gate (the tool ships with the OS); on
//! any other host the stage is skipped with a named marker line — the
//! honest not-run — and `--no-codesign` skips it explicitly.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::corpus::snapshot::{
    DEFAULT_CORPUS_DIR, LinkSnapshot, list_snapshots, materialize_inputs, replay_argv, replay_env,
};

/// The linker the replay runs each recorded invocation through — the
/// plan's two lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkerChoice {
    /// Peregrine's own driver (the A2 gate's input).
    Pgr,
    /// The Apple linker the build originally ran (the A1 gate's lane).
    Ld,
}

impl LinkerChoice {
    /// The lane's name (the flag value and the summary's label).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            LinkerChoice::Pgr => "pgr",
            LinkerChoice::Ld => "ld",
        }
    }
}

/// The replay command's parsed arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayArgs {
    /// The snapshot directory (the default is the plan's
    /// `tests/corpus/foodtruck`).
    pub dir: PathBuf,
    /// The linker lane.
    pub linker: LinkerChoice,
    /// The replay's output directory (the default is
    /// `<dir>/replay/<linker>`).
    pub out: Option<PathBuf>,
    /// The `pgr` binary to replay with (the default finds
    /// `target/release/pgr` or `target/debug/pgr` from the working
    /// directory).
    pub pgr: Option<PathBuf>,
    /// The Apple linker to replay with (the default resolves
    /// `xcrun -f ld` on the rig).
    pub ld: Option<PathBuf>,
    /// The working directory the replayed links run in (the default is
    /// each snapshot's recorded cwd — a snapshot whose cwd no longer
    /// exists refuses with this flag as the fix).
    pub cwd: Option<PathBuf>,
    /// Skip the `codesign --verify --deep --strict` gate explicitly
    /// (the default runs it on the Apple rig and skips it with a
    /// marker elsewhere).
    pub no_codesign: bool,
}

/// The codesign gate's staging: `None` when the gate runs (the Apple
/// rig, the flag not set), `Some` carrying the honest skip reason
/// otherwise. The pure seam the tests pin — the host gate is never
/// exercised by spawning `codesign` in a test.
#[must_use]
pub fn codesign_skip_reason(host_is_macos: bool, no_codesign: bool) -> Option<String> {
    if no_codesign {
        Some("--no-codesign skipped the gate".to_string())
    } else if host_is_macos {
        None
    } else {
        Some(
            "the gate is macOS-only and this host is not macOS — the A1 verdict runs on the \
             Apple rig"
                .to_string(),
        )
    }
}

/// Resolves the linker binary the replay runs with — the flag's path,
/// else the lane's default, refusing with the fix named when neither
/// exists. The pure seam the tests pin (the probe list rides the
/// parameters, not the filesystem).
///
/// # Errors
/// A descriptive message naming the flag that fixes the refusal.
pub fn resolve_linker_binary(
    linker: LinkerChoice,
    pgr: Option<&Path>,
    ld: Option<&Path>,
    host_is_macos: bool,
    xcrun_available: bool,
) -> Result<PathBuf, String> {
    match linker {
        LinkerChoice::Pgr => {
            if let Some(path) = pgr {
                return Ok(path.to_path_buf());
            }
            for candidate in ["target/release/pgr", "target/debug/pgr"] {
                if Path::new(candidate).is_file() {
                    return Ok(PathBuf::from(candidate));
                }
            }
            Err(
                "`--pgr <path>` names the pgr binary to replay with (build it first: `cargo \
                 build --release --locked`)"
                    .to_string(),
            )
        }
        LinkerChoice::Ld => {
            if let Some(path) = ld {
                return Ok(path.to_path_buf());
            }
            if host_is_macos && xcrun_available {
                return Ok(PathBuf::from("ld")); // xcrun's shim resolves it
            }
            Err(
                "`--ld <path>` names the Apple linker to replay with — it lives on the macOS \
                 rig (the replay of the recorded corpus runs there)"
                    .to_string(),
            )
        }
    }
}

/// Parses the replay command's flags.
///
/// # Errors
/// A descriptive message for an unknown flag, a flag missing its value,
/// a missing or unknown `--linker`.
pub fn parse_replay_args(args: &[String]) -> Result<ReplayArgs, String> {
    let mut parsed = ReplayArgs {
        dir: PathBuf::from(DEFAULT_CORPUS_DIR),
        linker: LinkerChoice::Ld,
        out: None,
        pgr: None,
        ld: None,
        cwd: None,
        no_codesign: false,
    };
    let mut linker_seen = false;
    let mut i = 0;
    while i < args.len() {
        let token = args[i].clone();
        match token.as_str() {
            "--no-codesign" => {
                parsed.no_codesign = true;
                i += 1;
            }
            "--dir" => {
                i += 1;
                parsed.dir = PathBuf::from(
                    args.get(i)
                        .ok_or("--dir needs a value (the flags are two-token)")?
                        .clone(),
                );
                i += 1;
            }
            "--linker" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or("--linker needs a value (the flags are two-token)")?
                    .clone();
                parsed.linker = match value.as_str() {
                    "pgr" => LinkerChoice::Pgr,
                    "ld" => LinkerChoice::Ld,
                    other => {
                        return Err(format!(
                            "--linker {other:?} is not a lane (the lanes are `pgr` and `ld`)"
                        ));
                    }
                };
                linker_seen = true;
                i += 1;
            }
            "--out" => {
                i += 1;
                parsed.out = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("--out needs a value (the flags are two-token)")?
                        .clone(),
                ));
                i += 1;
            }
            "--pgr" => {
                i += 1;
                parsed.pgr = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("--pgr needs a value (the flags are two-token)")?
                        .clone(),
                ));
                i += 1;
            }
            "--ld" => {
                i += 1;
                parsed.ld = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("--ld needs a value (the flags are two-token)")?
                        .clone(),
                ));
                i += 1;
            }
            "--cwd" => {
                i += 1;
                parsed.cwd = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("--cwd needs a value (the flags are two-token)")?
                        .clone(),
                ));
                i += 1;
            }
            other => {
                return Err(format!(
                    "--{other} is not a replay flag (the flags are --dir --linker --out --pgr \
                     --ld --cwd --no-codesign)"
                ));
            }
        }
    }
    if !linker_seen {
        return Err(
            "--linker <pgr|ld> names the lane the replay runs — there is no default (the \
             A1 gate replays with `ld`, the A2 gate with `pgr`)"
                .to_string(),
        );
    }
    Ok(parsed)
}

/// Runs the replay: every snapshot in order, materialized inputs,
/// rebuilt argv, the linker's own exit status, then the codesign gate
/// over the reproduced outputs. Failures collect — the summary names
/// every refusal — and the command exits nonzero when any link or gate
/// verdict failed.
///
/// # Errors
/// The snapshot read's refusal, the materialization's, the cwd's, or
/// the summary's (any failed link or gate verdict).
/// Makes a path absolute against THIS process's cwd. The replayed link runs
/// in the RECORDED cwd, so any relative path handed to the child (materialized
/// inputs, the -o output, a slashed linker binary) would resolve against that
/// cwd and miss — the -filelist ENOENT bug.
///
/// # Errors
/// If the current directory cannot be read.
fn child_path(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .map_err(|e| format!("reading the cwd: {e}"))?
            .join(path))
    }
}

/// Runs the replay command.
///
/// # Errors
/// If replay fails.
pub fn run_replay(args: &ReplayArgs) -> Result<(), String> {
    let snapshots = list_snapshots(&args.dir).map_err(|e| e.to_string())?;
    if snapshots.is_empty() {
        return Err(format!(
            "{} carries no link-*.json snapshots — record the corpus first: `cargo run -p \
             xtask -- corpus record` (on the macOS rig)",
            args.dir.display()
        ));
    }
    let host_is_macos = cfg!(target_os = "macos");
    let linker_bin = resolve_linker_binary(
        args.linker,
        args.pgr.as_deref(),
        args.ld.as_deref(),
        host_is_macos,
        crate::corpus::record::find_on_path("xcrun"),
    )?;

    let out = args
        .out
        .clone()
        .unwrap_or_else(|| args.dir.join("replay").join(args.linker.name()));
    let out = child_path(&out)?;
    let linker_bin = if linker_bin.is_relative() && linker_bin.components().count() > 1 {
        child_path(&linker_bin)?
    } else {
        linker_bin
    };
    let original_cwd = std::env::current_dir().map_err(|e| format!("reading the cwd: {e}"))?;

    let mut linked = 0usize;
    let mut failed = 0usize;
    let mut outputs: Vec<PathBuf> = Vec::new();
    for snap_path in &snapshots {
        let text = std::fs::read_to_string(snap_path)
            .map_err(|e| format!("reading {}: {e}", snap_path.display()))?;
        let snapshot = LinkSnapshot::from_json(&text).map_err(|e| e.to_string())?;
        let inputs_dir = out
            .join("inputs")
            .join(format!("link-{:04}", snapshot.index));
        let materialized =
            materialize_inputs(&snapshot, &args.dir, &inputs_dir).map_err(|e| e.to_string())?;
        let output_path = out.join(format!("link-{:04}", snapshot.index));
        let rebuilt = replay_argv(&snapshot, &linker_bin, &output_path, &materialized);

        let cwd = args.cwd.clone().unwrap_or_else(|| snapshot.cwd.clone());
        if !cwd.is_dir() {
            return Err(format!(
                "the recorded cwd {} does not exist on this host — replay it where it does \
                 (the rig), or point --cwd at a stand-in directory",
                cwd.display()
            ));
        }
        let mut command = Command::new(&rebuilt[0]);
        command
            .args(&rebuilt[1..])
            .current_dir(&cwd)
            .env_clear()
            .envs(replay_env(&snapshot.env))
            // Pass through PGR_DEBUG_RESOLVE for debugging linker option resolution
            .env(
                "PGR_DEBUG_RESOLVE",
                std::env::var("PGR_DEBUG_RESOLVE").unwrap_or_default(),
            );
        let status = command
            .status()
            .map_err(|e| format!("running {}: {e}", rebuilt[0]))?;
        let bytes = std::fs::metadata(&output_path).map_or(0, |m| m.len());
        if status.success() && bytes > 0 {
            linked += 1;
            // Ad-hoc sign so the reproduced Mach-O rides codesign --verify on
            // the rig (ld itself emits an unsigned object/binary).
            let _ = std::process::Command::new("codesign")
                .args(["-s", "-", "--force"])
                .arg(&output_path)
                .status();
            outputs.push(output_path);
            println!(
                "replay: link-{:04} {} exit 0, {bytes} bytes -> {}",
                snapshot.index,
                args.linker.name(),
                out.join(format!("link-{:04}", snapshot.index)).display()
            );
        } else {
            failed += 1;
            println!(
                "replay: link-{:04} {} {} ({} bytes) — the invocation refused; the snapshot's \
                 argv, cwd and inputs name the shape",
                snapshot.index,
                args.linker.name(),
                status,
                bytes
            );
        }
    }
    let _ = std::env::set_current_dir(&original_cwd);

    // The gate: every reproduced binary rides `codesign --verify --deep
    // --strict` on the Apple rig; elsewhere the skip is the honest line.
    let mut gate_failed = 0usize;
    if let Some(reason) = codesign_skip_reason(host_is_macos, args.no_codesign) {
        println!("codesign: skipped ({reason})");
    } else {
        for output in &outputs {
            let mut gate = Command::new("codesign");
            gate.arg("--verify")
                .arg("--deep")
                .arg("--strict")
                .arg(output);
            match gate.status() {
                Ok(status) if status.success() => {}
                Ok(status) => {
                    gate_failed += 1;
                    println!(
                        "codesign: {} refused ({status}) — the reproduced binary is not \
                         signature-clean",
                        output.display()
                    );
                }
                Err(e) => {
                    gate_failed += 1;
                    println!("codesign: {} did not run: {e}", output.display());
                }
            }
        }
        if gate_failed == 0 {
            println!(
                "gate: codesign --verify --deep --strict clean ({} links)",
                outputs.len()
            );
        }
    }

    println!(
        "replay: {linked} of {} links clean through {} ({failed} refused), outputs in {}",
        snapshots.len(),
        args.linker.name(),
        out.display()
    );
    if failed > 0 || gate_failed > 0 {
        return Err(format!(
            "the replay is not clean: {failed} link(s) refused, {gate_failed} codesign \
             verdict(s) failed — the A1 gate reproduces every recorded link and each must be \
             signature-clean"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_codesign_gate_skips_with_a_named_reason() {
        assert!(
            codesign_skip_reason(true, false).is_none(),
            "the Apple rig runs the gate"
        );
        let reason = codesign_skip_reason(false, false).expect("the foreign host skips");
        assert!(
            reason.contains("macOS-only"),
            "the skip names why: {reason}"
        );
        let reason = codesign_skip_reason(true, true).expect("the flag skips");
        assert!(
            reason.contains("--no-codesign"),
            "the skip names the flag: {reason}"
        );
    }

    #[test]
    fn child_paths_are_absolute_so_the_recorded_cwd_cannot_break_them() {
        let rel = Path::new("tests/corpus/foodtruck/replay/ld/inputs/x");
        let abs = child_path(rel).expect("cwd readable");
        assert!(
            abs.is_absolute(),
            "materialized inputs must be absolute: {abs:?}"
        );
        assert!(abs.ends_with(rel));
        assert_eq!(
            child_path(Path::new("/already/abs")).unwrap(),
            Path::new("/already/abs")
        );
    }

    #[test]
    fn the_linker_binary_resolves_with_its_fix_named() {
        let err = resolve_linker_binary(LinkerChoice::Pgr, None, None, false, false)
            .expect_err("the missing pgr refuses");
        assert!(err.contains("--pgr"), "the refusal names the flag: {err}");
        assert_eq!(
            resolve_linker_binary(
                LinkerChoice::Pgr,
                Some(Path::new("/custom/pgr")),
                None,
                false,
                false
            )
            .expect("the flag serves"),
            PathBuf::from("/custom/pgr")
        );
        let err = resolve_linker_binary(LinkerChoice::Ld, None, None, false, false)
            .expect_err("the foreign host refuses the ld lane");
        assert!(err.contains("--ld"), "the refusal names the flag: {err}");
        assert_eq!(
            resolve_linker_binary(
                LinkerChoice::Ld,
                None,
                Some(Path::new("/usr/bin/ld")),
                false,
                false
            )
            .expect("the flag serves"),
            PathBuf::from("/usr/bin/ld")
        );
        assert_eq!(
            resolve_linker_binary(LinkerChoice::Ld, None, None, true, true)
                .expect("the rig resolves ld"),
            PathBuf::from("ld")
        );
    }
}
