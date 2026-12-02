//! The instruction lane, runnable: the §9.3 per-PR instruction-count
//! job's storage, comparison and waiver faces over one generated
//! corpus — the gated sweep recorded into the strict instruction
//! ledger (`instr_ledger_json`, `write_instr_ledger`,
//! `parse_instr_ledger`, the per-pass rows riding the line beside the
//! whole-window medians), the round-trip walk the reader's own gate
//! pins, and the nightly's "vs baselines" half (`InstrSweepDelta`,
//! the plan's > 3 % waiver rule included — any pass's count priced)
//! rendered between two recorded lanes.
//!
//! A build system drives this seam when it wants the §9.3 instruction
//! counts *stored and compared* — the per-PR job's binary (the
//! `xtask-instr` lane) writes one ledger per shape, and the next
//! nightly's delta reads the pairing. The seat here is the
//! shared-counters seat (the measured-zero honesty: the in-process
//! walk carries no instruction counter — the instrumented run's count
//! is the callgrind out-file face's own, `parse_callgrind_totals`).

use std::time::Duration;

use pgr_core::instr_count::{InstrReport, InstrSnapshot, InstrSource, SharedInstrCounters};
use pgr_core::layout::LinkConfig;
use pgr_core::link::Parallelism;
use pgr_core::sweep::{
    InstrLedger, InstrSweepDelta, InstrSweepSample, SweepPlan, instr_ledger_json,
    parse_instr_ledger, reduce_instrs, run_instr_sweep,
};
use pgr_fixtures::corpus::{CorpusPreset, CorpusSpec, build_corpus};

/// The shared-counters seat's bridge — the seat consumer's own glue
/// (the library never links or spawns valgrind). This file's bridge is
/// the copy the walk owns.
struct SharedSeat(SharedInstrCounters);

impl InstrSource for SharedSeat {
    fn sample(&self) -> InstrSnapshot {
        self.0.snapshot()
    }
}

fn main() {
    // The many-tiny preset, quartered for a runnable walk — the
    // parameters are the sweep's knobs.
    let spec = CorpusSpec {
        objects: Some(8),
        ..CorpusSpec::new(CorpusPreset::ManyTiny)
    };
    let contents = build_corpus(&spec).expect("the corpus builds");
    let inputs: Vec<pgr_core::link::LinkInput> = contents
        .files
        .iter()
        .map(|(name, bytes)| pgr_core::link::LinkInput {
            name: name.clone(),
            bytes: bytes.clone(),
        })
        .collect();
    let cfg = LinkConfig::default();
    let plan = SweepPlan {
        label: "many-tiny (example walk)".to_string(),
        runs: 2,
    };
    let seat = SharedSeat(SharedInstrCounters::new());

    // The gated lane: two runs, the pass-through gate beside the seat
    // (the §9.3 correctness half — the lane never records an ungated
    // measurement; a real walk's gate is the verify + determinism pair
    // the wall lane rides).
    let outcome = run_instr_sweep(
        &inputs,
        &[],
        &cfg,
        Parallelism::Auto,
        &plan,
        &mut (),
        &seat.0,
    )
    .expect("the two-run lane records");
    print!("{}", outcome.render());
    let ledger = outcome.ledger();
    let line = instr_ledger_json(&ledger.label, ledger.runs, &ledger.summary);
    println!("{line}");

    // The stored face round-trips: the reader restores the writer's
    // data exactly (the gate the reader's own tests pin).
    let parsed = parse_instr_ledger(&line).expect("the ledger parses");
    assert_eq!(parsed, ledger, "the reader restores the writer's ledger");

    // The nightly's "vs baselines" half: the previous shape's ledger
    // beside this one's — the delta prices the move in signed permille,
    // and the plan's waiver rule names the breach when a move crosses
    // the > 3 % line. The previous nightly here: a hand-set ledger the
    // walk pairs against (a real nightly's previous ledger is the
    // stored JSON line the last run wrote).
    let previous = InstrLedger {
        label: ledger.label.clone(),
        runs: 2,
        summary: reduce_instrs(
            &ledger.label,
            &[InstrSweepSample {
                wall: Duration::from_millis(20),
                snapshot: InstrSnapshot {
                    instructions: 40_000_000,
                    ..InstrSnapshot::default()
                },
                // The out-file seat carries no per-phase windows — the
                // rows ride empty, the ledger's honest shape under the
                // instrumented-run face (an in-process seat prices
                // them; the waiver rule prices the rows either way).
                report: InstrReport::default(),
            }],
        ),
    };
    let delta = InstrSweepDelta::between(&previous, &parsed).expect("the shapes match");
    print!("{}", delta.render());
    println!("{}", delta.render_json());
    println!(
        "waiver needed: {} — the plan's rule: a PR that regresses any pass's \
         instruction count by > 3 % needs an explicit waiver",
        delta.needs_waiver()
    );
}
