//! The instruction-count seam's bench (the `instr_count` groups): the
//! §9.3 per-PR instruction-count job's own price. The groups pin the
//! seat's sample price (the shared-counters seat — the callgrind
//! out-file face's sample is the file read the lane's binary rides),
//! the file reader's price (the valgrind-class seat's own face, the
//! per-run parse the instruction lane's binary carries), the collector's
//! per-event price (one sample plus one push — the per-pass
//! attribution's per-phase cost over the M54 observation seam), the
//! report's O(rows) render faces, the ledger's O(1) JSON faces, and the
//! counted lane's run beside the wall lane's (the sampling pair's
//! bracketing is the lane's honest overhead — the walls it rides are
//! the counted lane's own, never the plain sweep's).
//!
//! Baseline note (docs/BENCHMARKS.md): recorded as a shape gate on the
//! dev sandbox; the hardware gates own the comparable numbers.

use criterion::{BenchmarkId, Criterion};
use std::fmt::Write as _;
use std::hint::black_box;
use std::time::Duration;

use pgr_core::instr_count::{
    InstrCollector, InstrReport, InstrRow, InstrSnapshot, SharedInstrCounters,
    parse_callgrind_totals,
};
use pgr_core::layout::LinkConfig;
use pgr_core::link::{LinkInput, Parallelism};
use pgr_core::observe::{LinkObserver, Phase, PhaseDetail, PhaseEvent};
use pgr_core::sweep::{
    InstrSweepSample, SweepPlan, instr_ledger_json, reduce_instrs, run_instr_sweep, run_sweep,
};
use pgr_fixtures::corpus::{CorpusPreset, CorpusSpec, build_corpus};

/// One pass completion (the M54 vocabulary's shape — the collector
/// reads only the phase).
fn event(phase: Phase) -> PhaseEvent {
    PhaseEvent {
        phase,
        detail: PhaseDetail::Objects { inputs: 64 },
        elapsed: Duration::from_micros(1),
    }
}

/// The segmented pipeline's phase sequence — the seven rows a real link
/// records.
const PHASES: [Phase; 7] = [
    Phase::Parse,
    Phase::ArchivePull,
    Phase::Intern,
    Phase::Resolve,
    Phase::Liveness,
    Phase::Fold,
    Phase::Layout,
];

/// A fourteen-row report (two link runs' worth — the render faces'
/// O(rows) price at the nightly's own row counts).
fn report_14_rows() -> InstrReport {
    let mut rows = Vec::new();
    for _ in 0..2 {
        for phase in PHASES {
            rows.push(InstrRow {
                phase,
                snapshot: InstrSnapshot {
                    instructions: 1_000_000,
                    i1_misses: 2_000,
                    d1_misses: 8_000,
                    ll_misses: 1_000,
                },
            });
        }
    }
    InstrReport {
        rows,
        total_instructions: 14_000_000,
        total_i1_misses: 28_000,
        total_d1_misses: 112_000,
        total_ll_misses: 14_000,
    }
}

/// One run's sample (the reduction and the JSON faces' price at the
/// nightly's own run counts; the report rides empty — the bench prices
/// the reduction's shape, not a seat's windows).
fn sample(wall_us: u64, instructions: u64) -> InstrSweepSample {
    InstrSweepSample {
        wall: Duration::from_micros(wall_us),
        snapshot: InstrSnapshot {
            instructions,
            ..InstrSnapshot::default()
        },
        report: InstrReport::default(),
    }
}

/// A ten-run sample set with per-pass windows (the seven phases a
/// segmented link reports, the counts descending toward the emit side —
/// the per-phase reduction's price at the nightly's own shape).
fn samples_10_phases() -> Vec<InstrSweepSample> {
    samples_10()
        .into_iter()
        .enumerate()
        .map(|(run, mut s)| {
            s.report = InstrReport {
                rows: PHASES
                    .iter()
                    .map(|phase| InstrRow {
                        phase: *phase,
                        snapshot: InstrSnapshot {
                            instructions: 100_000 * (7 - (run % 7)) as u64,
                            ..InstrSnapshot::default()
                        },
                    })
                    .collect(),
                ..InstrReport::default()
            };
            s
        })
        .collect()
}

/// A ten-run sample set — the §9.3 nightly contract's own count.
fn samples_10() -> Vec<InstrSweepSample> {
    (1..=10).map(|i| sample(100 + i, 1_000_000 + i)).collect()
}

/// The callgrind out-file face's input: a single-part file the reader
/// walks (the header block, the events line, one cost line, the
/// totals) — the format's own shape at the per-run file's size.
fn callgrind_file() -> String {
    let mut s = String::with_capacity(4_096);
    s.push_str("version: 1\ncreator: callgrind-3.23.0\npid: 4242\ncmd: ./xtask-instr\npart: 1\n");
    s.push_str("events: Ir Dr Dw I1mr ILmr D1mr DLmr D1mw DLmw\npositions: line\n");
    for line in 400..1_400 {
        let _ = write!(
            s,
            "ob=(1) /tree/crates/pgr-core/src/link.rs\nfn=(3) pgr_core::link::link_cached\nline {line} 84 5 1 0 1 0 1 0\n"
        );
    }
    s.push_str("totals: 46800000 3240000 2180000 96120 4021 184400 21405 9022 4410 908\n");
    s
}

/// The seat groups: the shared-counters seat's sample price and the
/// callgrind file face's parse price (the out-file's own size at the
/// nightly's per-run files).
fn bench_seats(c: &mut Criterion) {
    let seat = SharedInstrCounters::new();

    let mut group = c.benchmark_group("instr_count");
    group.bench_function("seat/shared_sample", |b| {
        b.iter(|| black_box(seat.snapshot()));
    });
    let file = callgrind_file();
    group.bench_function("seat/callgrind_file_parse", |b| {
        b.iter(|| black_box(parse_callgrind_totals(&file).expect("the fixture parses")));
    });

    let samples = samples_10();
    group.bench_function("reduce/10_runs", |b| {
        b.iter(|| black_box(reduce_instrs("bench-reduce", &samples)));
    });
    let phased = samples_10_phases();
    group.bench_function("reduce/10_runs_7_phases", |b| {
        b.iter(|| black_box(reduce_instrs("bench-reduce", &phased)));
    });
    group.bench_function("ledger/render_json", |b| {
        let summary = reduce_instrs("bench-ledger", &samples);
        b.iter(|| black_box(instr_ledger_json("bench-ledger", 10, &summary)));
    });
    group.bench_function("ledger/render_json_7_phases", |b| {
        let summary = reduce_instrs("bench-ledger", &phased);
        b.iter(|| black_box(instr_ledger_json("bench-ledger", 10, &summary)));
    });

    // The per-pass attribution's own price: the collector's per-event
    // cost over the shared-counters seat (one seat sample plus one push
    // per phase completion — the M54 seam's own), and the report's
    // O(rows) render faces.
    group.bench_with_input(
        BenchmarkId::new("collector", "events_14"),
        &PHASES,
        |b, phases| {
            b.iter(|| {
                let mut collector = InstrCollector::new(&seat);
                for phase in phases.iter().chain(phases.iter()) {
                    collector.on_phase(event(*phase));
                }
                black_box(collector.finish())
            });
        },
    );
    let report = report_14_rows();
    group.bench_function("report/render_14_rows", |b| {
        b.iter(|| black_box(report.render()));
    });
    group.bench_function("report/render_json_14_rows", |b| {
        b.iter(|| black_box(report.render_json()));
    });
    group.finish();
}

/// The lane groups: one sweep run over the quartered many-tiny preset —
/// the wall lane's beside the instruction lane's (the silent seat's
/// plumbing beside the plain sweep's; the sample pair's bracketing is
/// the lane's honest overhead, the walls its own).
fn bench_lanes(c: &mut Criterion) {
    let spec = CorpusSpec {
        objects: Some(8),
        ..CorpusSpec::new(CorpusPreset::ManyTiny)
    };
    let contents = build_corpus(&spec).expect("the corpus builds");
    let inputs: Vec<LinkInput> = contents
        .files
        .iter()
        .map(|(name, bytes)| LinkInput {
            name: name.clone(),
            bytes: bytes.clone(),
        })
        .collect();
    let cfg = LinkConfig::default();
    let plan = SweepPlan {
        label: "bench-lane".to_string(),
        runs: 1,
    };
    let seat = SharedInstrCounters::new();

    let mut group = c.benchmark_group("instr_count");
    group.bench_function("sweep/wall_lane_1_run", |b| {
        b.iter(|| black_box(run_sweep(&inputs, &[], &cfg, Parallelism::Serial, &plan)));
    });
    group.bench_function("sweep/instr_lane_1_run", |b| {
        b.iter(|| {
            black_box(run_instr_sweep(
                &inputs,
                &[],
                &cfg,
                Parallelism::Serial,
                &plan,
                // The pass-through gate the alloc lane's own bench rides
                // (`()` implements the gate trait as the no-op) — the
                // counts' honesty is the gate matrices', not the bench's.
                &mut (),
                &seat,
            ))
        });
    });
    group.finish();
}

fn main() {
    let mut c = Criterion::default();
    bench_seats(&mut c);
    bench_lanes(&mut c);
    c.final_summary();
}
