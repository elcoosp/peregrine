//! The `xtask corpus record` command — the corpus gate's recording
//! half: clone the pinned Food Truck sample, build it with `xcodebuild`
//! (`iphonesimulator` `arm64` `Debug`) through the linker shim, and
//! leave one `link-*.json` per linker invocation in the snapshot
//! directory.
//!
//! The record is an Apple-rig command — `xcodebuild` exists nowhere
//! else — and it refuses on any other host with the fix named (the
//! replay, by contrast, runs wherever the linker under replay runs).
//! The pinned values ride the plan: the `apple/sample-food-truck`
//! checkout at `@3954a769e99f`, the simulator SDK, the `arm64` arch,
//! the `Debug` configuration, and the snapshot directory
//! `tests/corpus/foodtruck` ([`DEFAULT_CORPUS_DIR`]).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::corpus::shim::shim_script;
use crate::corpus::snapshot::{
    DEFAULT_CORPUS_DIR, FOOD_TRUCK_REF, FOOD_TRUCK_REPO, list_snapshots,
};

/// The record command's parsed arguments — every value the plan pins
/// carries a flag so a different rig can serve one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordArgs {
    /// The snapshot directory (the default is the plan's
    /// `tests/corpus/foodtruck`).
    pub out: PathBuf,
    /// The sample repository to clone (the default is the plan's
    /// `apple/sample-food-truck`).
    pub repo: String,
    /// The commit to check out (the default is the plan's pinned
    /// `@3954a769e99f` — a full or abbreviated SHA, never a branch).
    pub git_ref: String,
    /// The `.xcodeproj` to build (the default discovers the clone's
    /// project, refusing when the clone carries several).
    pub project: Option<PathBuf>,
    /// The scheme to build (the default discovers one through
    /// `xcodebuild -list`, refusing when the discovery is ambiguous).
    pub scheme: Option<String>,
    /// The build configuration (the plan's `Debug`).
    pub config: String,
    /// The SDK (the plan's `iphonesimulator`).
    pub sdk: String,
    /// The architecture (the plan's `arm64`).
    pub arch: String,
    /// The real linker the shim hands the build to (the default
    /// resolves `xcrun -f ld` on the rig).
    pub real_ld: Option<PathBuf>,
    /// Re-record into a directory that already carries snapshots.
    pub force: bool,
}

/// The record's host-gate verdict: the tools the record needs, present
/// or not. The pure seam the tests pin (a macOS runner's `cargo test`
/// carries `xcodebuild`, so the gate is never exercised by spawning
/// the real command in a test).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ToolPresence {
    /// `git` was found on the `PATH`.
    pub git: bool,
    /// `xcodebuild` was found on the `PATH`.
    pub xcodebuild: bool,
}

/// The host-gate refusal — `Some` when the record cannot run on this
/// host, the fix named in the message. The `xcodebuild` half is the
/// load-bearing one: the corpus records on the Apple rig or not at all.
#[must_use]
pub fn prerequisite_problem(presence: ToolPresence) -> Option<String> {
    if !presence.git {
        return Some(
            "`git` was not found on the PATH — the record clones the sample repository with \
             it; install git and re-run"
                .to_string(),
        );
    }
    if !presence.xcodebuild {
        return Some(
            "`xcodebuild` was not found on the PATH — `xtask corpus record` runs the Apple \
             toolchain and records on the macOS rig (the replay runs anywhere its linker \
             does); run the record on a macOS host with Xcode or the Command Line Tools \
             installed"
                .to_string(),
        );
    }
    None
}

/// Looks one executable up on the `PATH` (the record's own tool probe,
/// refusing before anything spawns).
#[must_use]
pub fn find_on_path(name: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| {
            let candidate = dir.join(name);
            candidate.is_file()
        })
    })
}

/// Validates a pinned ref: a commit SHA (full or abbreviated hex,
/// 7–40 characters) — a branch name would drift, the corpus pins the
/// exact bytes the plan names.
fn validate_ref(r#ref: &str) -> Result<(), String> {
    let sha = r#ref;
    let hex = sha.len() >= 7 && sha.len() <= 40 && sha.chars().all(|c| c.is_ascii_hexdigit());
    if !hex {
        return Err(format!(
            "--ref {sha:?} is not a commit SHA (the corpus pins exact commits — a full or \
             abbreviated hex SHA like {FOOD_TRUCK_REF}, never a branch that drifts)"
        ));
    }
    Ok(())
}

/// Takes one two-token flag's value — the value rides the next token,
/// and the cursor steps past it.
fn take_value(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    let value = args
        .get(*i)
        .cloned()
        .ok_or_else(|| format!("{flag} needs a value (the flags are two-token)"))?;
    *i += 1;
    Ok(value)
}

/// Parses the record command's flags — the two-token flag shape the
/// crate's lanes speak, with `--force` as the one valueless switch.
///
/// # Errors
/// A descriptive message for an unknown flag, a flag missing its value,
/// or a non-SHA `--ref`.
pub fn parse_record_args(args: &[String]) -> Result<RecordArgs, String> {
    let mut parsed = RecordArgs {
        out: PathBuf::from(DEFAULT_CORPUS_DIR),
        repo: FOOD_TRUCK_REPO.to_string(),
        git_ref: FOOD_TRUCK_REF.to_string(),
        project: None,
        scheme: None,
        config: "Debug".to_string(),
        sdk: "iphonesimulator".to_string(),
        arch: "arm64".to_string(),
        real_ld: None,
        force: false,
    };
    let mut i = 0;
    while i < args.len() {
        let token = &args[i];
        match token.as_str() {
            "--force" => {
                parsed.force = true;
                i += 1;
            }
            "--out" => parsed.out = PathBuf::from(take_value(args, &mut i, "--out")?),
            "--repo" => parsed.repo = take_value(args, &mut i, "--repo")?,
            "--ref" => {
                let r#ref = take_value(args, &mut i, "--ref")?;
                validate_ref(&r#ref)?;
                parsed.git_ref = r#ref;
            }
            "--project" => {
                parsed.project = Some(PathBuf::from(take_value(args, &mut i, "--project")?));
            }
            "--scheme" => parsed.scheme = Some(take_value(args, &mut i, "--scheme")?),
            "--config" => parsed.config = take_value(args, &mut i, "--config")?,
            "--sdk" => parsed.sdk = take_value(args, &mut i, "--sdk")?,
            "--arch" => parsed.arch = take_value(args, &mut i, "--arch")?,
            "--real-ld" => {
                parsed.real_ld = Some(PathBuf::from(take_value(args, &mut i, "--real-ld")?));
            }
            other => {
                return Err(format!(
                    "--{other} is not a record flag (the flags are --out --repo --ref \
                     --project --scheme --config --sdk --arch --real-ld --force)"
                ));
            }
        }
    }
    Ok(parsed)
}

/// Runs one command, refusing with its stderr tail when it fails — the
/// git/xcodebuild steps' shared shape.
fn run_checked(mut command: Command, context: &str) -> Result<String, String> {
    let output = command
        .output()
        .map_err(|e| format!("{context}: the process did not run: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if output.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "{context} failed ({}): {}{}",
            output.status,
            stderr.trim(),
            if stderr.trim().is_empty() {
                stdout
            } else {
                String::new()
            }
        ))
    }
}

/// Discovers the clone's Xcode project — a sole project serves, several
/// or none refuse with the fix (`--project`).
fn discover_project(clone: &Path) -> Result<PathBuf, String> {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut stack = vec![clone.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path
                    .file_name()
                    .is_some_and(|n| n != "build" && n != ".git")
                {
                    stack.push(path);
                }
            } else if path.extension().is_some_and(|e| e == "xcodeproj") {
                found.push(path);
            }
        }
    }
    found.sort();
    match found.as_slice() {
        [only] => Ok(only.clone()),
        [] => Err(
            "the clone carries no .xcodeproj — pass --project <path> naming the project to \
             build"
                .to_string(),
        ),
        many => Err(format!(
            "the clone carries {} projects ({}) — pass --project <path> naming the one to \
             build",
            many.len(),
            many.iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// Discovers the scheme through `xcodebuild -list -json` — the reader
/// is the rig's own JSON (the document is the tool's, the schema is
/// Xcode's), and the first scheme serves when the discovery is
/// ambiguous.
///
/// # Errors
/// The tool's refusal, or a document without the expected shape.
fn discover_scheme(project: &Path) -> Result<String, String> {
    let mut command = Command::new("xcodebuild");
    command
        .arg("-list")
        .arg("-json")
        .arg("-project")
        .arg(project);
    let stdout = run_checked(command, "xcodebuild -list")?;
    let doc = crate::corpus::json::Json::parse(&stdout)
        .map_err(|e| format!("xcodebuild -list wrote an unreadable document: {e}"))?;
    doc.get("project")
        .and_then(|p| p.get("schemes"))
        .and_then(crate::corpus::json::Json::as_arr)
        .and_then(|schemes| schemes.first())
        .and_then(crate::corpus::json::Json::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            "xcodebuild -list named no scheme — pass --scheme <name> naming the one to build"
                .to_string()
        })
}

/// Runs the record: clone the pinned sample, check the commit out,
/// generate the shim, build through `xcodebuild`, count the snapshots.
/// Every step refuses with the fix named — a partial corpus is worse
/// than a loud refusal.
///
/// # Errors
/// The host gate's, the clone's, the shim generation's, the build's, or
/// the empty-corpus check's — each names the step and its fix.
/// Builds the record's xcodebuild argv. Pure so a test pins the interception
/// contract: the shim rides ONLY `-fuse-ld=` (the raw-ld level, where clang
/// hands the shim ld-native argv), NEVER `LD=` (the linker-DRIVER setting —
/// overriding it feeds the shim `-Xlinker` driver argv that raw ld rejects:
/// `-objc_abi_version '-Xlinker' not supported`). Xcode 26 requires an
/// explicit `-destination`; the arch rides `ARCHS=` so it never conflicts
/// with the destination the way the `-arch` flag does.
fn xcodebuild_argv(
    args: &RecordArgs,
    project: &Path,
    scheme: &str,
    shim: &Path,
    derived: &Path,
) -> Vec<String> {
    vec![
        "-project".to_string(),
        project.display().to_string(),
        "-scheme".to_string(),
        scheme.to_string(),
        "-configuration".to_string(),
        args.config.clone(),
        "-sdk".to_string(),
        args.sdk.clone(),
        "-destination".to_string(),
        "generic/platform=iOS Simulator".to_string(),
        format!("ARCHS={}", args.arch),
        "ONLY_ACTIVE_ARCH=NO".to_string(),
        "ENABLE_DEBUG_DYLIB=NO".to_string(),
        format!("OTHER_LDFLAGS=-fuse-ld={}", shim.display()),
        "-derivedDataPath".to_string(),
        derived.display().to_string(),
        "build".to_string(),
    ]
}

/// Runs the record command: clone, build through the shim, collect snapshots.
///
/// # Errors
/// The host gate's, the clone's, the shim generation's, the build's, or
/// the empty-corpus check's — each names the step and its fix.
pub fn run_record(args: &RecordArgs) -> Result<(), String> {
    let presence = ToolPresence {
        git: find_on_path("git"),
        xcodebuild: find_on_path("xcodebuild"),
    };
    if let Some(problem) = prerequisite_problem(presence) {
        return Err(problem);
    }

    let out = args.out.canonicalize().unwrap_or_else(|_| args.out.clone());
    if args.out.display().to_string().contains(' ') {
        return Err(format!(
            "--out {} carries a space — the shim path rides an `LD=` build setting, choose a \
             path without spaces",
            args.out.display()
        ));
    }
    fs::create_dir_all(&out).map_err(|e| format!("creating {}: {e}", out.display()))?;
    let existing = list_snapshots(&out).map_err(|e| e.to_string())?;
    if !existing.is_empty() && !args.force {
        return Err(format!(
            "{} already carries {} snapshots — pass --force to re-record (the old corpus is \
             replaced)",
            out.display(),
            existing.len()
        ));
    }

    // Clone and pin: the full history so an abbreviated SHA resolves,
    // then the detached checkout, then the pinned-commit check.
    let build_dir = out.join("build");
    let checkout = build_dir.join("checkout");
    if checkout.exists() {
        fs::remove_dir_all(&checkout)
            .map_err(|e| format!("clearing {}: {e}", checkout.display()))?;
    }
    let mut clone = Command::new("git");
    clone.arg("clone").arg(&args.repo).arg(&checkout);
    run_checked(clone, &format!("cloning {}", args.repo))?;
    let mut checkout_cmd = Command::new("git");
    checkout_cmd
        .arg("-C")
        .arg(&checkout)
        .arg("checkout")
        .arg("--detach")
        .arg(&args.git_ref);
    run_checked(checkout_cmd, &format!("checking out {}", args.git_ref))?;
    let mut head_cmd = Command::new("git");
    head_cmd
        .arg("-C")
        .arg(&checkout)
        .arg("rev-parse")
        .arg("HEAD");
    let head = run_checked(head_cmd, "reading the checked-out commit")?;
    if !head.starts_with(&args.git_ref) {
        return Err(format!(
            "the checkout landed on {head}, not on the pinned {} — the ref is not on this \
             repository's history, check --ref",
            args.git_ref
        ));
    }

    // The real linker: the rig's `ld` through xcrun, or the flag's path.
    let real_ld = if let Some(path) = &args.real_ld {
        path.clone()
    } else {
        let mut xcrun = Command::new("xcrun");
        xcrun.arg("-f").arg("ld");
        PathBuf::from(run_checked(
            xcrun,
            "resolving the real linker (xcrun -f ld)",
        )?)
    };

    // The shim: generated into the snapshot directory, executable, and
    // the build's linker through both `LD=` and `-fuse-ld=`.
    let shim = out.join("pgr-corpus-shim");
    fs::write(&shim, shim_script(&current_exe()?, &real_ld, &out))
        .map_err(|e| format!("writing the shim {}: {e}", shim.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = fs::metadata(&shim)
            .map_err(|e| format!("reading the shim {}: {e}", shim.display()))?
            .permissions();
        perm.set_mode(0o755);
        fs::set_permissions(&shim, perm)
            .map_err(|e| format!("marking the shim executable: {e}"))?;
    }

    let project = match &args.project {
        Some(path) => checkout.join(path),
        None => discover_project(&checkout)?,
    };
    let scheme = if let Some(name) = &args.scheme {
        name.clone()
    } else {
        let discovered = discover_scheme(&project)?;
        println!("record: discovered scheme {discovered:?} (pass --scheme to pin another)");
        discovered
    };

    let derived = build_dir.join("DerivedData");
    let mut xcodebuild = Command::new("xcodebuild");
    xcodebuild.args(xcodebuild_argv(args, &project, &scheme, &shim, &derived));
    println!(
        "record: building {scheme} ({}, {}, {}) through the shim {}",
        args.config,
        args.sdk,
        args.arch,
        shim.display()
    );
    run_checked(xcodebuild, "the xcodebuild build")?;

    let snapshots = list_snapshots(&out).map_err(|e| e.to_string())?;
    if snapshots.is_empty() {
        return Err(
            "the build ran but no linker invocation was recorded — the shim never ran; check \
             that the project's build settings do not override LD/OTHER_LDFLAGS (a workspace \
             or an xcconfig may), and re-record with --force"
                .to_string(),
        );
    }
    for path in &snapshots {
        println!("record: {}", path.display());
    }
    println!(
        "record: {} linker invocation(s) snapshotted into {} — replay with `cargo run -p xtask \
         -- corpus replay --dir {} --linker ld`",
        snapshots.len(),
        out.display(),
        out.display()
    );
    Ok(())
}

/// This process's own executable — the shim script execs it, so the
/// shim keeps working after `cargo run`'s wrapper is gone.
///
/// # Errors
/// The platform's refusal, worded.
fn current_exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("locating the xtask executable: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_gate_names_the_missing_tool() {
        let err = prerequisite_problem(ToolPresence::default()).expect("the empty PATH refuses");
        assert!(
            err.contains("git"),
            "the refusal names the first miss: {err}"
        );
        let err = prerequisite_problem(ToolPresence {
            git: true,
            xcodebuild: false,
        })
        .expect("the missing xcodebuild refuses");
        assert!(
            err.contains("xcodebuild") && err.contains("macOS"),
            "the refusal names the tool and the rig: {err}"
        );
        assert!(
            prerequisite_problem(ToolPresence {
                git: true,
                xcodebuild: true,
            })
            .is_none(),
            "a full rig records"
        );
    }

    #[test]
    fn the_shim_rides_fuse_ld_only_never_the_ld_driver() {
        let args = parse_record_args(&[]).expect("defaults parse");
        let built = xcodebuild_argv(
            &args,
            Path::new("/p/FoodTruck.xcodeproj"),
            "Food Truck",
            Path::new("/snap/pgr-corpus-shim"),
            Path::new("/dd"),
        );
        assert!(
            built
                .iter()
                .any(|a| a == "OTHER_LDFLAGS=-fuse-ld=/snap/pgr-corpus-shim"),
            "the shim rides -fuse-ld (the raw-ld level): {built:?}"
        );
        assert!(
            !built.iter().any(|a| a.starts_with("LD=")),
            "LD= makes the shim the DRIVER; raw ld then rejects -Xlinker built: {built:?}"
        );
        assert!(
            built.iter().any(|a| a == "-destination"),
            "Xcode 26 needs an explicit destination: {built:?}"
        );
        assert!(
            !built.iter().any(|a| a == "-arch"),
            "-arch conflicts with -destination; ARCHS= carries the arch: {built:?}"
        );
        assert!(built.iter().any(|a| a == "ARCHS=arm64"));
    }

    #[test]
    fn a_branch_ref_refuses_and_a_sha_serves() {
        assert!(validate_ref("main").is_err());
        assert!(validate_ref("3954a76").is_ok(), "an abbreviated SHA serves");
        assert!(
            validate_ref(FOOD_TRUCK_REF).is_ok(),
            "the pinned ref serves"
        );
        let long = "0".repeat(41);
        assert!(validate_ref(&long).is_err(), "an oversized ref refuses");
    }
}
