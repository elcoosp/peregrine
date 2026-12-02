//! The instruction lane's binary — the §9.3 per-PR instruction-count
//! job's CI face ("instruction counts and cache-miss counts on a fixed
//! corpus (`perf stat` or valgrind-class tooling on Linux)"). One shape,
//! one ledger: the parent spawns itself under callgrind (the
//! valgrind-class tooling the plan names — its instrumentation needs no
//! performance monitors, the way DHAT needed none for the allocation
//! lane) once per run, each child one gated run in its own process, and
//! parses each child's out-file through the
//! [`pgr_core::instr_count::parse_callgrind_totals`] file face into the
//! run's sample.
//!
//! The lane is a separate *binary* (not a flag on the wall lane's
//! `xtask`) because the seat is process-shaped: the counts are the
//! instrumented process's own (the corpus build's deterministic share
//! rides each sample — a constant the runs' median cancels), and the
//! wall lane's stored walls must never ride an instrumented process.
//! The binaries speak the same flag surface ([`xtask`], the shared
//! machinery) and project the same corpus the same way — the three
//! ledgers' labels name one shape.
//!
//! Every run rides the same gate pair the wall lane rides (the strict
//! verifier beside the determinism comparison — §9.3's correctness
//! half: the lane never records an ungated measurement, and the counts
//! are the gated runs' own), and the ledger line writes to `--out`
//! beside the other lanes'.
//!
//! ```sh
//! cargo run -p xtask --bin xtask-instr -- \
//!     --out /tmp/sweep/many-tiny.instr.json --preset many-tiny --runs 3
//! ```

use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use pgr_core::instr_count::{InstrReport, parse_callgrind_totals};
use pgr_core::link::link_cached;
use pgr_core::sweep::{GatePair, SweepRunGate};
use pgr_core::sweep::{InstrSweepSample, reduce_instrs, write_instr_ledger};
use pgr_emit::sweep::{DeterminismGate, VerifyGate};
use pgr_fixtures::corpus::build_corpus;
use xtask::{
    SweepArgs, apply_sweep_flag, parse_flags, parse_sweep_args, split_corpus, sweep_config,
};

/// The exit code a failure exits with (the other lanes' convention).
const FAILURE_EXIT: i32 = 1;

/// The exit code a malformed command line exits with (the other lanes'
/// convention).
const USAGE_EXIT: i32 = 2;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let child = args.iter().any(|a| a == "--child");
    let rest: Vec<String> = args
        .iter()
        .filter(|a| a.as_str() != "--child")
        .cloned()
        .collect();
    // The command line's surface parses first (the usage errors exit
    // the usage code; the runtime refusals the failure code — the
    // other lanes' discipline).
    let outcome = if child {
        child_mode(&rest).map_err(|message| (FAILURE_EXIT, message))
    } else {
        match parse_flags(&rest) {
            Err(message) => Err((USAGE_EXIT, message)),
            Ok(_) => parent_mode(&rest).map_err(|message| (FAILURE_EXIT, message)),
        }
    };
    if let Err((exit, message)) = outcome {
        eprintln!("pgr-xtask-instr: {message}");
        std::process::exit(exit);
    }
}

/// The child mode: one gated run in one instrumented process. The
/// corpus builds (its deterministic share rides the sample — the
/// honesty the seat contract rides), the link runs, the gate pair
/// ships it (§9.3's correctness half), and the process exits — the
/// out-file callgrind writes at exit is the parent's sample. The
/// parent-side flags (`--out`, `--runs`) ride the parse untouched: the
/// child's shape projection is the parent's, its ledger write the
/// parent's alone.
fn child_mode(args: &[String]) -> Result<(), String> {
    let parsed = parse_sweep_args(args)?;
    let contents = build_corpus(&parsed.spec()).map_err(|e| e.to_string())?;
    let (inputs, archives) = split_corpus(&contents.files)?;
    let cfg = sweep_config();
    let result = link_cached(&inputs, &archives, &cfg, parsed.parallel(), None)
        .map_err(|e| e.to_string())?;

    // The same gate pair the wall lane rides (§9.3's correctness half —
    // the instrumented run never records an ungated measurement).
    let strict = pgr_verify::Options {
        strict_warnings: true,
        skip_hash_recompute: false,
    };
    let mut verify_gate = VerifyGate::new(strict);
    let mut determinism_gate = DeterminismGate::new();
    let mut pair = GatePair::new(&mut verify_gate, &mut determinism_gate);
    pair.on_run(0, &result)
        .map_err(|reason| format!("the child run's gate refused: {reason}"))?;
    Ok(())
}

/// The parent mode: the children spawn under callgrind (one per run),
/// each out-file parses into the run's sample, and the reduction, the
/// ledger and the stored faces write to `--out`.
fn parent_mode(args: &[String]) -> Result<(), String> {
    // The wall lane's gates are faces the wall command carries — the
    // instruction lane prices counts, not walls (the flags refuse: the
    // surface names each lane's own).
    for flag in ["--budgets", "--determinism"] {
        if args.iter().any(|a| a == flag) {
            return Err(format!(
                "{flag} is the wall lane's flag — the instruction lane prices counts (the \
                 wall command's binary carries the gates' faces)"
            ));
        }
    }

    // The instrument: the valgrind binary the lane wraps the children
    // with (--valgrind <path> names one; the PATH's `valgrind` is the
    // default). The instrumented runs' walls ride the samples beside
    // the counts (the counted lane's own — the wall lane's baselines
    // stay the plain sweep's).
    let mut valgrind = PathBuf::from("valgrind");
    let mut parsed = SweepArgs::default();
    let mut flags = parse_flags(args)?;
    flags.retain(|flag| {
        if flag.name == "valgrind" {
            valgrind = PathBuf::from(flag.value);
            false
        } else {
            true
        }
    });
    for flag in &flags {
        apply_sweep_flag(&mut parsed, flag.name, flag.value)?;
    }
    if parsed.runs() == 0 {
        return Err("--runs 0 records nothing — plan at least one run".to_string());
    }
    let out = parsed.out.clone().ok_or_else(|| {
        "the instruction lane needs --out <ledger.json> (the file the job keeps)".to_string()
    })?;
    let runs = parsed.runs();

    // The instrument is present, named or PATH's (the refusal's fix
    // names both faces).
    let probe = Command::new(&valgrind).arg("--version").output();
    if probe.is_err() {
        return Err(
            "the instruction lane runs the gated runs under callgrind — install valgrind \
             (e.g. `apt-get install valgrind`) or name it with --valgrind <path>"
                .to_string(),
        );
    }

    // The per-run out-files live in one temp workspace, removed as they
    // parse (the stored face is the ledger, never the raw files).
    let workspace = std::env::temp_dir().join(format!("pgr-instr-{}", std::process::id()));
    std::fs::create_dir_all(&workspace)
        .map_err(|e| format!("the lane's temp workspace {}: {e}", workspace.display()))?;

    let exe = std::env::current_exe().map_err(|e| format!("the lane's own binary: {e}"))?;
    let mut samples = Vec::with_capacity(runs);
    for run in 0..runs {
        let out_file = workspace.join(format!("callgrind.out.{run}"));
        let started = Instant::now();
        let status = Command::new(&valgrind)
            .arg("-q")
            .arg("--tool=callgrind")
            .arg(format!("--callgrind-out-file={}", out_file.display()))
            .arg(&exe)
            .arg("--child")
            .args(args)
            .status()
            .map_err(|e| format!("the instrumented run-{run} spawn: {e}"))?;
        let wall = started.elapsed();
        if !status.success() {
            return Err(format!(
                "the instrumented run-{run} refused (exit {status}) — the child's stderr names \
                 the gate's or the link's own wording"
            ));
        }
        let text = std::fs::read_to_string(&out_file).map_err(|e| {
            format!(
                "the run-{run} out-file {}: {e} — the instrument wrote no counts",
                out_file.display()
            )
        })?;
        let snapshot = parse_callgrind_totals(&text).map_err(|e| e.to_string())?;
        std::fs::remove_file(&out_file).ok();
        // The out-file face is whole-window (the instrument writes the
        // process's totals at exit): the per-pass rows ride empty here —
        // the honest shape, never fabricated windows. An in-process seat
        // (the client-request face a runner with callgrind's
        // instrumentation in-process feeds) prices them through the
        // library's `run_instr_sweep`.
        samples.push(InstrSweepSample {
            wall,
            snapshot,
            report: InstrReport::default(),
        });
    }
    std::fs::remove_dir(&workspace).ok();

    let label = parsed.label();
    let summary = reduce_instrs(&label, &samples);
    println!(
        "the instruction sweep: {label} — {runs} runs (the instrumented runs' counts; the \
         corpus build's deterministic share rides each sample, the runs' median cancels it)"
    );
    println!(
        "  median instrumented wall  {:?}",
        std::time::Duration::from_micros(summary.median_wall_us)
    );
    println!(
        "  median instructions       {}",
        summary.median_instructions
    );
    println!("  median i1 misses          {}", summary.median_i1_misses);
    println!("  median d1 misses          {}", summary.median_d1_misses);
    println!("  median ll misses          {}", summary.median_ll_misses);
    let written = write_instr_ledger(&label, runs, &summary, &out).map_err(|e| e.to_string())?;
    println!("instr ledger: {} ({written} bytes)", out.display());
    Ok(())
}
