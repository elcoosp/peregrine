//! The §9.3 per-PR instruction-count seam's per-pass face
//! (`pgr_core::instr_count`) — the gate matrix for the measurement
//! infrastructure's per-pass instruction attribution.
//!
//! Plan fidelity: the performance architecture doc §9.3's first bullet —
//! "**Per-PR (noise-resistant):** instruction counts and cache-miss
//! counts on a fixed corpus (`perf stat` or valgrind-class tooling on
//! Linux), plus allocation counts per pass." — beside the follow-up the
//! instruction lane's own ledger names (docs/BENCHMARKS.md, "Known
//! follow-ups"): "the per-pass attribution of the instruction counts
//! (an in-process seat — callgrind's client requests — is the face that
//! would sample the counts between phases; the lane's runs carry the
//! whole-window shape §9.3's own wording names, 'on a fixed corpus')".
//! The acceptance this matrix pins: a link's per-pass instruction
//! windows ride the M54 observation seam as data — one row per phase,
//! the pass's window, deterministic faces a build system can diff —
//! without moving a byte of the plan (the parity gate), the seat
//! contract the whole-window lane already rides.
//!
//! Gate matrix:
//! * the windows — the counts a seat records between two phase
//!   completions price the pass that ran between them, one row per
//!   phase event, link order, all four families (the instruction count
//!   beside the cache-miss families the plan's bullet names);
//! * the honesty — a seat that never moves records measured zeros, and
//!   a seat that moves backwards (a reset) saturates at zero: a window
//!   is never negative, a count never fabricated;
//! * the wire-up — a real observed link rides the collector (the same
//!   seven phases the M54 matrix pins), and the parity holds: the
//!   observed-and-counted link plans the identical layout;
//! * the faces — the text table and the one-line JSON interchange are
//!   deterministic, the report-JSON escape rules;
//! * the totals — the whole-window count is the seat's own window from
//!   the collection's opening sample to `finish`'s closing one,
//!   saturating (a seat that reset mid-run prices the backwards move at
//!   zero).

use pgr_core::instr_count::{
    InstrCollector, InstrReport, InstrRow, InstrSnapshot, SharedInstrCounters,
};
use pgr_core::layout::LinkConfig;
use pgr_core::link::{LinkInput, Parallelism, link_cached, link_observed};
use pgr_core::observe::{LinkObserver, Phase, PhaseDetail, PhaseEvent};
use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol};

/// One object: a two-instruction `__text` and a `_main` (when `main`) or
/// `_fn_<stem>` definition — the minimal corpus every pass runs over.
fn object(name: &str, stem: &str, main: bool) -> Vec<u8> {
    let mut b = ObjectBuilder::new(name).set_subsections_via_symbols(true);
    let text = b.add_section(ObjectSection::text(
        "__text",
        [0xC0u8, 0x03, 0x5F, 0xD6].repeat(2),
        vec![],
    ));
    b.add_section(ObjectSection::data("__data", vec![0x41u8; 8], vec![]));
    let symbol = if main {
        "_main".to_string()
    } else {
        format!("_{stem}")
    };
    b.add_symbol(ObjectSymbol::Defined {
        name: symbol,
        section_index: text,
        value: 0,
        weak: false,
    });
    b.build().expect("the fixture object builds")
}

/// The two-object corpus (`main.o` carries the entry).
fn corpus() -> Vec<LinkInput> {
    vec![
        LinkInput {
            name: "main.o".to_string(),
            bytes: object("main.o", "main", true),
        },
        LinkInput {
            name: "greet.o".to_string(),
            bytes: object("greet.o", "greet", false),
        },
    ]
}

/// The phase event one pass's completion rides (the detail's own shape
/// is the M54 vocabulary's; the collector reads only the phase).
fn event(phase: Phase) -> PhaseEvent {
    PhaseEvent {
        phase,
        detail: PhaseDetail::Objects { inputs: 2 },
        elapsed: std::time::Duration::from_micros(1),
    }
}

/// A snapshot carrying one instruction count (the other families at
/// their defaults — the window arithmetic prices each family
/// independently).
fn instr(n: u64) -> InstrSnapshot {
    InstrSnapshot {
        instructions: n,
        ..InstrSnapshot::default()
    }
}

/// §9.3 bullet 1 + the lane ledger's named follow-up: "the per-pass
/// attribution of the instruction counts ... is the face that would
/// sample the counts between phases" — the counts a seat records
/// between two phase completions price the pass that ran between them.
/// The seat is bumped between hand-fired phase events (a pipeline's
/// phase completions in link order), and the report's rows must name
/// the pass windows: Parse's window opens at collection and closes at
/// the Parse event, Intern's at the Parse event, and so on — one row
/// per phase, link order, the totals the whole run's window.
#[test]
fn per_pass_windows_carry_the_instruction_counts() {
    let seat = SharedInstrCounters::new();
    let mut collector = InstrCollector::new(&seat);

    // Pass 1's body: the parse's instructions land before its completion.
    seat.record_counts(1_000, 10, 20, 4);
    collector.on_phase(event(Phase::Parse));
    // Pass 2's body: the resolve's instructions land before its event.
    seat.record_counts(600, 6, 12, 2);
    collector.on_phase(event(Phase::Resolve));
    // Pass 3's body: the layout's instructions land before its event.
    seat.record_counts(300, 3, 8, 1);
    collector.on_phase(event(Phase::Layout));

    let report = collector.finish();
    assert_eq!(
        report.rows,
        vec![
            InstrRow {
                phase: Phase::Parse,
                snapshot: InstrSnapshot {
                    instructions: 1_000,
                    i1_misses: 10,
                    d1_misses: 20,
                    ll_misses: 4,
                }
            },
            InstrRow {
                phase: Phase::Resolve,
                snapshot: InstrSnapshot {
                    instructions: 600,
                    i1_misses: 6,
                    d1_misses: 12,
                    ll_misses: 2,
                }
            },
            InstrRow {
                phase: Phase::Layout,
                snapshot: InstrSnapshot {
                    instructions: 300,
                    i1_misses: 3,
                    d1_misses: 8,
                    ll_misses: 1,
                }
            },
        ],
        "each row names the window its pass ran in (the per-pass attribution)"
    );
    assert_eq!(report.total_instructions, 1_900);
    assert_eq!(report.total_i1_misses, 19);
    assert_eq!(report.total_d1_misses, 40);
    assert_eq!(report.total_ll_misses, 7);
}

/// The honesty rule: a seat that never moves records measured zeros —
/// an unmeasured window is zero, never fabricated; and a seat that
/// moves backwards (a reset mid-run) saturates at zero, never negative.
#[test]
fn windows_record_measured_zeros_and_never_go_negative() {
    // A silent seat: the rows ride measured zeros.
    let seat = SharedInstrCounters::new();
    let mut collector = InstrCollector::new(&seat);
    collector.on_phase(event(Phase::Parse));
    collector.on_phase(event(Phase::Intern));
    let report = collector.finish();
    assert!(
        report
            .rows
            .iter()
            .all(|r| r.snapshot == InstrSnapshot::default())
    );

    // A reset mid-run: the window saturates at zero.
    let seat = SharedInstrCounters::new();
    seat.record_counts(5, 1, 1, 1);
    let mut collector = InstrCollector::new(&seat);
    collector.on_phase(event(Phase::Parse));
    seat.reset();
    collector.on_phase(event(Phase::Intern));
    let report = collector.finish();
    assert_eq!(
        report.rows[1].snapshot.instructions, 0,
        "a reset window saturates at zero"
    );
    assert_eq!(
        report.total_instructions, 0,
        "the totals saturate too — the seat went backwards, nothing is fabricated"
    );
}

/// The wire-up: a real observed link rides the collector — the same
/// seven phases the M54 matrix pins, one row each, in link order (the
/// seat rides silently here: the rows are the wire-up's shape, not the
/// counts' — an instrumented seat is the counts').
#[test]
fn a_real_observed_link_rides_the_collector() {
    let inputs = corpus();
    let cfg = LinkConfig::default();
    let seat = SharedInstrCounters::new();
    let mut collector = InstrCollector::new(&seat);
    link_observed(&inputs, &[], &cfg, Parallelism::Auto, None, &mut collector)
        .expect("the two-object corpus links");
    let report = collector.finish();
    let phases: Vec<Phase> = report.rows.iter().map(|r| r.phase).collect();
    assert_eq!(
        phases,
        vec![
            Phase::Parse,
            Phase::ArchivePull,
            Phase::Intern,
            Phase::Resolve,
            Phase::Liveness,
            Phase::Fold,
            Phase::Layout,
        ],
        "one row per phase event, link order (the M54 sequence)"
    );
}

/// The parity gate: the observed-and-counted link plans the identical
/// layout an unobserved one does — measuring never moves a byte (the
/// M54 seam's own contract, re-gated through the collector).
#[test]
fn the_counted_link_plans_the_identical_layout() {
    let inputs = corpus();
    let cfg = LinkConfig::default();
    let plain = link_cached(&inputs, &[], &cfg, Parallelism::Auto, None)
        .expect("the unobserved link plans");
    let seat = SharedInstrCounters::new();
    let mut collector = InstrCollector::new(&seat);
    let counted = link_observed(&inputs, &[], &cfg, Parallelism::Auto, None, &mut collector)
        .expect("the counted link plans");
    assert_eq!(
        plain.layout.file_size, counted.layout.file_size,
        "the observation is read-only (the parity gate — the M54 shape)"
    );
    assert_eq!(
        plain.layout.segments.len(),
        counted.layout.segments.len(),
        "the plan's segment table is identical (the parity gate)"
    );
}

/// The faces: the text table is the deterministic shape a build system
/// diffs line by line, and the JSON interchange is the one-line compact
/// form with the fixed key order (the M55/M58 convention).
#[test]
fn the_report_faces_render_deterministically() {
    let report = InstrReport {
        rows: vec![
            InstrRow {
                phase: Phase::Parse,
                snapshot: InstrSnapshot {
                    instructions: 1_000,
                    i1_misses: 10,
                    d1_misses: 20,
                    ll_misses: 4,
                },
            },
            InstrRow {
                phase: Phase::Layout,
                snapshot: instr(300),
            },
        ],
        total_instructions: 1_300,
        total_i1_misses: 10,
        total_d1_misses: 20,
        total_ll_misses: 4,
    };
    let text = report.render();
    assert!(
        text.contains("instruction report"),
        "the header leads — {text}"
    );
    for (phase, count) in [("parse", "1000"), ("layout", "300"), ("total", "1300")] {
        assert!(text.contains(phase), "every row's phase renders — {text}");
        assert!(
            text.contains(count),
            "the row's instruction count renders — {text}"
        );
    }
    assert_eq!(
        text.lines().count(),
        4,
        "header + one row per phase + total"
    );
    assert_eq!(
        report.render_json(),
        "{\"rows\":[{\"phase\":\"parse\",\"instructions\":1000,\"i1_misses\":10,\"d1_misses\":20,\"ll_misses\":4},{\"phase\":\"layout\",\"instructions\":300,\"i1_misses\":0,\"d1_misses\":0,\"ll_misses\":0}],\"total_instructions\":1300,\"total_i1_misses\":10,\"total_d1_misses\":20,\"total_ll_misses\":4}",
        "the JSON interchange's key order is fixed (the M55/M58 convention)"
    );
}

/// The totals: `finish`'s whole-window count is the seat's own window
/// from the collection's opening sample to the closing one — the run's
/// own whole window (the §9.3 "on a fixed corpus" face), independent of
/// how many phases fired.
#[test]
fn the_totals_are_the_whole_window() {
    let seat = SharedInstrCounters::new();
    let mut collector = InstrCollector::new(&seat);
    seat.record(700);
    collector.on_phase(event(Phase::Parse));
    seat.record(900);
    collector.on_phase(event(Phase::Intern));
    let report = collector.finish();
    assert_eq!(report.rows.len(), 2);
    assert_eq!(report.total_instructions, 1_600);
    assert_eq!(
        report.rows[0].snapshot.instructions, 700,
        "the first window opens at the collection's own sample"
    );
    assert_eq!(report.rows[1].snapshot.instructions, 900);
}
