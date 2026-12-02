//! The utilization bench (M137, the §9.4 thread-utilization chart): the
//! face's price over the timeline shapes the M61/M63/M78 collector
//! produces — the compute walk (one bucket pass over the rows, one row
//! per registry lane) and the chart's render price, the artifact a CI
//! job stores beside the trace file. The walk is O(lanes + rows), the
//! rows are the pipeline's own count (one phase span per phase, one
//! task span per input the pools carried), so the honest expectation is
//! a near-free read-side face; the two corpus sizes exist to show the
//! growth with the row count, not to warn about one.
//!
//! Baseline note (docs/BENCHMARKS.md): recorded as a shape gate on the
//! dev sandbox.

use criterion::{BenchmarkId, Criterion, Throughput};
use std::hint::black_box;

use pgr_core::observe::{Phase, PhaseDetail};
use pgr_core::trace::{TraceLane, TraceReport, TraceSpan, TraceTask};
use pgr_core::utilization::utilization;

/// The pipeline lane's phase rows (the one-shot segmented link's nine —
/// the M68 emit half riding the M54 seam's seven).
const PHASE_SPANS: usize = 9;

/// The parse pool's workers in the small shape (the 64-object link's
/// three-lane pool the trace bench declares).
const SMALL_WORKERS: usize = 3;
/// The parse pool's workers in the wide shape (a 16-lane pool — the
/// many-worker rig shape the chart must not choke on).
const WIDE_WORKERS: usize = 16;

/// Tasks per parse worker (the small shape's 64-object corpus split
/// across the pool; the wide shape multiplies it).
const SMALL_TASKS: usize = 64;
/// Tasks per worker in the wide shape.
const WIDE_TASKS: usize = 32;

/// One pipeline span row (the phase spans ride lane 1, back-to-back —
/// the collector's own reconstruction).
fn span(phase: Phase, detail: PhaseDetail, start: u64, dur: u64) -> TraceSpan {
    TraceSpan {
        phase,
        detail,
        lane: 1,
        start_us: start,
        dur_us: dur,
    }
}

/// The segmented link's nine phase spans in link order (the M68 emit
/// half beside the M54 seven), back-to-back over the 1364 µs axis.
fn pipeline_spans() -> Vec<TraceSpan> {
    vec![
        span(Phase::Parse, PhaseDetail::Objects { inputs: 64 }, 0, 900),
        span(
            Phase::ArchivePull,
            PhaseDetail::Members { pulled: 0 },
            900,
            4,
        ),
        span(Phase::Intern, PhaseDetail::Names { interned: 128 }, 904, 90),
        span(
            Phase::Resolve,
            PhaseDetail::Winners { reused: false },
            994,
            120,
        ),
        span(
            Phase::Liveness,
            PhaseDetail::Live { active: false },
            1114,
            30,
        ),
        span(Phase::Fold, PhaseDetail::Folded { folded: 0 }, 1144, 10),
        span(
            Phase::Layout,
            PhaseDetail::Planned {
                segments: 4,
                sections: 9,
            },
            1154,
            210,
        ),
        span(
            Phase::Emit,
            PhaseDetail::Emitted {
                tiles: 256,
                bytes: 4_194_304,
            },
            1364,
            1_100,
        ),
        span(
            Phase::Flush,
            PhaseDetail::Flushed {
                blocks: 1,
                writers: 4,
            },
            2464,
            400,
        ),
    ]
}

/// The multi-lane document: the pipeline lane's nine phase spans, the
/// parse pool's per-input task rows spread across the workers, the
/// flush's block rows on the writers — the `ts`-ordered task drain the
/// collector keeps (M63/M78), the registry naming every lane (M64).
fn multi_lane_report(workers: usize, tasks_per_worker: usize) -> TraceReport {
    let mut tasks = Vec::with_capacity(workers * tasks_per_worker + 4);
    // The parse pool's rows: worker *w* carries every `workers`-th input
    // (the round-robin the bench's fixed shape stands in for the LPT
    // schedule's), each row 12 µs on its own slice of the parse band.
    for i in 0..workers * tasks_per_worker {
        let worker = i % workers;
        tasks.push(TraceTask {
            phase: Phase::Parse,
            label: format!("obj_{i:03}.o"),
            lane: u64::try_from(worker + 2).unwrap_or(u64::MAX),
            start_us: u64::try_from(i * 14).unwrap_or(u64::MAX),
            dur_us: 12,
        });
    }
    // The writers' rows: four block rows at the flush's start (the M78
    // shape), on the four lanes past the parse pool's.
    for k in 0..4usize {
        tasks.push(TraceTask {
            phase: Phase::Flush,
            label: format!("blocks {k} of 4"),
            lane: u64::try_from(workers + 2 + k).unwrap_or(u64::MAX),
            start_us: 2_464 + u64::try_from(k * 9).unwrap_or(u64::MAX),
            dur_us: 380,
        });
    }
    tasks.sort_by_key(|t| t.start_us);
    let mut lanes = vec![TraceLane {
        id: 1,
        name: "pgr link".to_string(),
    }];
    lanes.extend((0..workers).map(|w| TraceLane {
        id: u64::try_from(w + 2).unwrap_or(u64::MAX),
        name: format!("pgr parse pool {}", w + 1),
    }));
    lanes.extend((0..4usize).map(|k| TraceLane {
        id: u64::try_from(workers + 2 + k).unwrap_or(u64::MAX),
        name: format!("pgr write pool {}", k + 1),
    }));
    TraceReport {
        spans: pipeline_spans(),
        tasks,
        notes: Vec::new(),
        lanes,
    }
}

fn bench_utilization(c: &mut Criterion) {
    let mut group = c.benchmark_group("utilization");
    for (name, workers, tasks_per_worker) in [
        ("8_lanes_205_rows", SMALL_WORKERS, SMALL_TASKS),
        ("21_lanes_525_rows", WIDE_WORKERS, WIDE_TASKS),
    ] {
        let report = multi_lane_report(workers, tasks_per_worker);
        let rows = (report.spans.len() + report.tasks.len()) as u64;
        assert_eq!(
            rows,
            u64::try_from(PHASE_SPANS).unwrap_or(0) + workers as u64 * tasks_per_worker as u64 + 4,
            "the bench's own shape check",
        );
        group.throughput(Throughput::Elements(rows));
        group.bench_with_input(BenchmarkId::new("compute", name), &report, |b, report| {
            b.iter(|| {
                let chart = utilization(black_box(report));
                black_box(chart.lanes.len());
            });
        });
        group.bench_with_input(BenchmarkId::new("render", name), &report, |b, _| {
            let chart = utilization(&report);
            b.iter(|| black_box(black_box(&chart).render().len()));
        });
    }
    group.finish();
}

/// Bench entry point (macro-free so the workspace `missing_docs` lint holds).
fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    bench_utilization(&mut criterion);
    criterion.final_summary();
}
