//! The §9.3 per-PR instruction-count lane (`pgr_core::sweep`'s
//! instruction face) — the stored ledger, the comparison and the
//! waiver gate.
//!
//! Plan fidelity: the performance architecture doc §9.3's first bullet —
//! "**Per-PR (noise-resistant):** instruction counts and cache-miss
//! counts on a fixed corpus (`perf stat` or valgrind-class tooling on
//! Linux), plus allocation counts per pass." — and the bullet's own
//! regression rule: "**A PR that regresses any pass's instruction count
//! by > 3% needs an explicit waiver.**" The acceptance this matrix
//! pins: the instruction counts a seat samples around the gated runs
//! reduce (the same lower-median rule the walls ride) into a stored
//! ledger — one JSON line per shape, the parse restoring the writer's
//! data exactly — and two ledgers pair into a delta whose move prices
//! in signed permille, integer math, the > 3 % waiver named when the
//! move crosses it. The §9.3 correctness half rides the lane itself:
//! the lane never records an ungated measurement (every run ships
//! through the gate pair the wall lane rides), and a seat that never
//! moves records measured zeros.
//!
//! Gate matrix:
//! * the lane — `plan.runs` gated runs, each run's whole-window count
//!   the seat's own, the reduction pure (the same samples answer the
//!   same summary, so a gate pins it without a seat);
//! * the stored face — the JSON line's fixed key order, the
//!   round-trip, the rigid reader (unknown or duplicate keys refuse,
//!   byte-positioned);
//! * the comparison — the delta pairs one shape's own history, the
//!   label mismatch refuses, the move renders in both faces;
//! * the waiver — the plan's > 3 % threshold prices the count's move;
//!   the boundary rides inclusive-below (30 ‰ does not need one, 31 ‰
//!   does).

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use pgr_core::instr_count::{InstrSnapshot, InstrSource, SharedInstrCounters};
use pgr_core::layout::LinkConfig;
use pgr_core::link::{LinkInput, Parallelism};
use pgr_core::sweep::{
    InstrSweepDelta, InstrSweepSample, SweepError, SweepPlan, instr_ledger_json,
    parse_instr_ledger, reduce_instrs, run_instr_sweep, write_instr_ledger,
};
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

/// The pass-through gate: records the runs, refuses nothing (the gate
/// matrices' own shape — the count faces here, not the gates').
struct RecordGate {
    /// The runs the gate saw.
    runs: usize,
}

impl pgr_core::sweep::SweepRunGate for RecordGate {
    fn on_run(&mut self, _run: usize, _result: &pgr_core::link::LinkResult) -> Result<(), String> {
        self.runs += 1;
        Ok(())
    }
}

/// The seat the lane's honesty rides: a scripted seat whose cumulative
/// samples move between the calls — the sample pair's own arithmetic,
/// priced without a real counting harness.
struct ScriptedSeat {
    /// The cumulative samples the seat answers, in call order (a
    /// sequence the runs' sample pairs consume; an exhausted seat
    /// answers the measured zero).
    samples: Mutex<VecDeque<InstrSnapshot>>,
}

impl InstrSource for ScriptedSeat {
    fn sample(&self) -> InstrSnapshot {
        self.samples
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
            .unwrap_or_default()
    }
}

/// §9.3 bullet 1: "instruction counts ... on a fixed corpus" — the lane
/// runs `plan.runs` gated runs over one corpus, each run's whole-window
/// count the seat's own sample pair, the reduction the same
/// lower-median rule the walls ride. A silent seat records measured
/// zeros; a scripted seat prices every window; the gates ride each run
/// (the §9.3 correctness half — the lane never records an ungated
/// measurement).
#[test]
fn the_lane_records_gated_runs_whole_window_counts() {
    let inputs = corpus();
    let cfg = LinkConfig::default();
    let seat = SharedInstrCounters::new();
    let plan = SweepPlan {
        label: "lane-gate".to_string(),
        runs: 3,
    };
    let mut gate = RecordGate { runs: 0 };
    let outcome = run_instr_sweep(
        &inputs,
        &[],
        &cfg,
        Parallelism::Serial,
        &plan,
        &mut gate,
        &seat,
    )
    .expect("the three-run lane records");
    assert_eq!(
        gate.runs, 3,
        "every run rode the gate (§9.3's correctness half)"
    );
    assert_eq!(outcome.samples.len(), 3, "one sample per run");
    assert_eq!(outcome.summary.runs, 3);
    assert_eq!(outcome.label, "lane-gate");
    // The seat stayed silent during the runs (the test drives it around
    // them): the windows ride measured zeros — the honesty rule.
    assert!(
        outcome
            .samples
            .iter()
            .all(|s| s.snapshot == InstrSnapshot::default()),
        "a silent seat's windows are measured zeros — {outcome:?}"
    );

    // A seat the test scripts: the samples move between the calls, so
    // the window prices what the seat answered inside it — the sample
    // pair's own arithmetic (one run: the before-sample 0, the
    // after-sample 1_234).
    let seat = ScriptedSeat {
        samples: Mutex::new(
            [
                InstrSnapshot::default(),
                InstrSnapshot {
                    instructions: 1_234,
                    ..InstrSnapshot::default()
                },
            ]
            .into(),
        ),
    };
    let plan = SweepPlan {
        label: "lane-gate".to_string(),
        runs: 1,
    };
    let mut gate = RecordGate { runs: 0 };
    let outcome = run_instr_sweep(
        &inputs,
        &[],
        &cfg,
        Parallelism::Serial,
        &plan,
        &mut gate,
        &seat,
    )
    .expect("the one-run lane records");
    assert_eq!(
        outcome.samples[0].snapshot.instructions, 1_234,
        "the window prices the seat's move between the samples — the sample pair's own arithmetic"
    );
}

/// The reduction is pure: the same samples answer the same summary —
/// the median wall and the median instruction count, the lower-median
/// rule (integer-exact, no float rounding). A gate pins it without a
/// seat.
#[test]
fn the_reduction_is_pure_and_integer_exact() {
    let samples = vec![
        InstrSweepSample {
            wall: Duration::from_micros(300),
            snapshot: InstrSnapshot {
                instructions: 10,
                ..InstrSnapshot::default()
            },
        },
        InstrSweepSample {
            wall: Duration::from_micros(100),
            snapshot: InstrSnapshot {
                instructions: 30,
                ..InstrSnapshot::default()
            },
        },
        InstrSweepSample {
            wall: Duration::from_micros(200),
            snapshot: InstrSnapshot {
                instructions: 20,
                ..InstrSnapshot::default()
            },
        },
    ];
    let summary = reduce_instrs("pure", &samples);
    assert_eq!(summary.runs, 3);
    assert_eq!(summary.median_wall_us, 200, "the walls' lower median");
    assert_eq!(
        summary.median_instructions, 20,
        "the counts' lower median — the same rule"
    );

    // An even count takes the lower of the two middles.
    let even = vec![
        InstrSweepSample {
            wall: Duration::from_micros(1),
            snapshot: InstrSnapshot {
                instructions: 4,
                ..InstrSnapshot::default()
            },
        },
        InstrSweepSample {
            wall: Duration::from_micros(1),
            snapshot: InstrSnapshot {
                instructions: 8,
                ..InstrSnapshot::default()
            },
        },
    ];
    assert_eq!(
        reduce_instrs("even", &even).median_instructions,
        4,
        "the even count's lower middle"
    );
}

/// The stored face: the JSON line's fixed key order, the write's
/// fresh-path rule, and the reader restoring the writer's data exactly
/// (the round-trip the alloc lane's own gate pins).
#[test]
fn the_stored_ledger_round_trips() {
    let summary = reduce_instrs(
        "many-tiny objects=8 text_kib=2 syms_per_obj=4 archive_members=0",
        &[
            InstrSweepSample {
                wall: Duration::from_micros(1_234),
                snapshot: InstrSnapshot {
                    instructions: 6_400,
                    ..InstrSnapshot::default()
                },
            },
            InstrSweepSample {
                wall: Duration::from_micros(999),
                snapshot: InstrSnapshot {
                    instructions: 6_400,
                    ..InstrSnapshot::default()
                },
            },
        ],
    );
    assert_eq!(
        instr_ledger_json("many-tiny", 2, &summary),
        "{\"label\":\"many-tiny\",\"runs\":2,\"median_wall_us\":999,\"median_instructions\":6400,\"median_i1_misses\":0,\"median_d1_misses\":0,\"median_ll_misses\":0}",
        "the JSON line's key order is fixed (the M55/M58 convention)"
    );

    // The round trip: the parse restores the writer's ledger exactly.
    let line = instr_ledger_json("shape", 2, &summary);
    let parsed = parse_instr_ledger(&line).expect("the ledger parses");
    assert_eq!(parsed.label, "shape");
    assert_eq!(parsed.runs, 2);
    assert_eq!(
        parsed.summary, summary,
        "the reader restores the writer's data"
    );

    // The rigid reader: an unknown key refuses, byte-positioned.
    let unknown = "{\"label\":\"shape\",\"runs\":2,\"median_wall_us\":1,\"median_instructions\":10,\"extra\":0}";
    let refused = parse_instr_ledger(unknown);
    assert!(
        matches!(refused, Err(SweepError::Ledger { at: 78, .. })),
        "unknown keys refuse with the byte — {refused:?}"
    );

    // The write: a fresh path writes; a second write to the same path
    // refuses (the nightly writes one per-shape path per run).
    let dir = std::env::temp_dir().join("pgr-instr-sweep-gate");
    let path = dir.join("ledger.json");
    let _ = std::fs::remove_file(&path);
    let written = write_instr_ledger("shape", 2, &summary, &path).expect("the ledger writes");
    assert!(written > 0);
    assert!(
        matches!(
            write_instr_ledger("shape", 2, &summary, &path),
            Err(SweepError::Exists { .. })
        ),
        "a second write to the same path refuses"
    );
    std::fs::remove_file(&path).expect("the temp ledger cleans up");
}

/// The comparison: two ledgers of one shape pair into a delta — the
/// label mismatch refuses, the move prices in signed permille, integer
/// math, and the plan's waiver rule names the breach: "A PR that
/// regresses any pass's instruction count by > 3% needs an explicit
/// waiver" — 30 ‰ does not need one, 31 ‰ does.
#[test]
fn the_delta_pairs_the_history_and_names_the_waiver() {
    let previous = pgr_core::sweep::InstrLedger {
        label: "shape".to_string(),
        runs: 3,
        summary: pgr_core::sweep::InstrSweepSummary {
            runs: 3,
            median_wall_us: 1_000,
            median_instructions: 1_000,
            ..pgr_core::sweep::InstrSweepSummary::default()
        },
    };

    // +10 ‰ on both faces: no waiver — the move prices honestly.
    let current = pgr_core::sweep::InstrLedger {
        label: "shape".to_string(),
        runs: 3,
        summary: pgr_core::sweep::InstrSweepSummary {
            runs: 3,
            median_wall_us: 1_010,
            median_instructions: 1_010,
            ..pgr_core::sweep::InstrSweepSummary::default()
        },
    };
    let delta = InstrSweepDelta::between(&previous, &current).expect("the shapes match");
    assert_eq!(delta.instructions.permille, 10);
    assert!(
        !delta.needs_waiver(),
        "a 10 ‰ move is under the plan's > 3 % waiver line"
    );

    // A +10 % move: past the line — the waiver names itself (the plan
    // prices > 3 %, and ten percent crossed it).
    let double_digits = pgr_core::sweep::InstrLedger {
        label: "shape".to_string(),
        runs: 3,
        summary: pgr_core::sweep::InstrSweepSummary {
            runs: 3,
            median_wall_us: 1_100,
            median_instructions: 1_100,
            ..pgr_core::sweep::InstrSweepSummary::default()
        },
    };
    let delta = InstrSweepDelta::between(&previous, &double_digits).expect("the shapes match");
    assert_eq!(delta.instructions.permille, 100);
    assert!(
        delta.needs_waiver(),
        "a 10 % regression is past the plan's > 3 % line"
    );

    // Exactly +30 ‰: the plan prices "> 3%" — the boundary rides
    // inclusive-below.
    let at_threshold = pgr_core::sweep::InstrLedger {
        label: "shape".to_string(),
        runs: 3,
        summary: pgr_core::sweep::InstrSweepSummary {
            runs: 3,
            median_wall_us: 1_000,
            median_instructions: 1_030,
            ..pgr_core::sweep::InstrSweepSummary::default()
        },
    };
    let delta = InstrSweepDelta::between(&previous, &at_threshold).expect("the shapes match");
    assert_eq!(delta.instructions.permille, 30);
    assert!(
        !delta.needs_waiver(),
        "exactly 30 ‰ is not > 3 % — no waiver"
    );

    // +31 ‰: the waiver names itself.
    let over = pgr_core::sweep::InstrLedger {
        label: "shape".to_string(),
        runs: 3,
        summary: pgr_core::sweep::InstrSweepSummary {
            runs: 3,
            median_wall_us: 1_000,
            median_instructions: 1_031,
            ..pgr_core::sweep::InstrSweepSummary::default()
        },
    };
    let delta = InstrSweepDelta::between(&previous, &over).expect("the shapes match");
    assert_eq!(delta.instructions.permille, 31);
    assert!(
        delta.needs_waiver(),
        "a 31 ‰ regression needs the plan's explicit waiver"
    );
    let text = delta.render();
    assert!(
        text.contains("waiver"),
        "the text face names the waiver the plan asks for — {text}"
    );
    assert!(
        delta
            .render_json()
            .contains("\"instructions\":{\"previous\":1000,\"current\":1031,\"permille\":31}"),
        "the JSON face's band carries the sides and the move — {}",
        delta.render_json()
    );

    // A cross-shape comparison refuses with both names.
    let other = pgr_core::sweep::InstrLedger {
        label: "other-shape".to_string(),
        runs: 3,
        summary: previous.summary.clone(),
    };
    assert!(
        matches!(
            InstrSweepDelta::between(&previous, &other),
            Err(SweepError::LabelsDiffer { .. })
        ),
        "a cross-shape comparison is a caller mistake"
    );

    // A decrease: the move rides negative — no waiver on an improvement.
    let faster = pgr_core::sweep::InstrLedger {
        label: "shape".to_string(),
        runs: 3,
        summary: pgr_core::sweep::InstrSweepSummary {
            runs: 3,
            median_wall_us: 1_000,
            median_instructions: 500,
            ..pgr_core::sweep::InstrSweepSummary::default()
        },
    };
    let delta = InstrSweepDelta::between(&previous, &faster).expect("the shapes match");
    assert_eq!(delta.instructions.permille, -500);
    assert!(!delta.needs_waiver(), "an improvement never needs a waiver");
}
