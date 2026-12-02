//! The §9.3 per-PR instruction-count seam (`pgr_core::instr_count`) — the
//! gate matrix for the measurement infrastructure's instruction half.
//!
//! Plan fidelity: the performance architecture doc §9.3's first bullet —
//! "**Per-PR (noise-resistant):** instruction counts and cache-miss
//! counts on a fixed corpus (`perf stat` or valgrind-class tooling on
//! Linux), plus allocation counts per pass." — the instruction half the
//! allocation lane's own module doc deferred to the rig job. The plan
//! names valgrind-class tooling for the per-PR face precisely because the
//! counts need no performance monitors: callgrind's instrumentation
//! answers on a dev-class runner the way DHAT answered for the
//! allocation half. The acceptance this matrix pins: a gated link's
//! instruction count rides a seat contract as data — a cumulative,
//! monotonic-by-habit sample, the windows subtracting saturating, the
//! callgrind out-file (the valgrind-class seat's own face) parsing into
//! the same snapshot — deterministic faces a build system can diff,
//! without moving a byte of the plan.
//!
//! Gate matrix:
//! * the seat — cumulative counts sampled through one contract
//!   ([`InstrSource`]), the shared-counters seat the tests and consumers
//!   count through, the windows subtracting saturating;
//! * the honesty — a seat that never moves records measured zeros, and
//!   a seat that moves backwards (a reset) saturates at zero: a window
//!   is never negative, a count never fabricated;
//! * the callgrind file — the valgrind-class seat's out-file face (the
//!   format callgrind writes: an `events:` header, per-part `totals:`
//!   lines) parses into the snapshot; parts sum to the process's whole
//!   count, the reader refuses malformed files with typed errors;
//! * the faces — the callgrind file's reader errors name the line and
//!   the byte, the same reader-convention the ledger readers carry.

use pgr_core::instr_count::{CallgrindError, InstrSnapshot, InstrSource, SharedInstrCounters};

/// The shared-counters seat records cumulative counts and the windows
/// between two samples price the work that ran between them — the seat
/// contract the per-PR job's counts ride (§9.3 bullet 1: "instruction
/// counts ... on a fixed corpus").
#[test]
fn instruction_counts_ride_a_cumulative_seat() {
    let seat = SharedInstrCounters::new();

    // The lane's own shape: the corpus build lands, then the link's
    // passes — the samples bracket the work, the windows price it.
    seat.record(1_000);
    let build = seat.sample();
    seat.record(2_500);
    let link = seat.sample();
    assert_eq!(
        link.window_since(build),
        InstrSnapshot {
            instructions: 2_500,
            i1_misses: 0,
            d1_misses: 0,
            ll_misses: 0,
        },
        "the window prices the work between the samples (§9.3: instruction counts on a fixed corpus)"
    );
    assert_eq!(
        link.window_since(InstrSnapshot::default()),
        link,
        "the whole window prices everything the seat recorded"
    );
}

/// The honesty rule: a seat that never moves records measured zeros —
/// an unmeasured window is zero, never fabricated; and a seat that
/// moves backwards (a reset mid-run) saturates at zero, never negative.
#[test]
fn windows_record_measured_zeros_and_never_go_negative() {
    // A silent seat: the window rides a measured zero.
    let seat = SharedInstrCounters::new();
    let base = seat.sample();
    let after = seat.sample();
    assert_eq!(
        after.window_since(base),
        InstrSnapshot::default(),
        "a silent seat's window is the measured zero — nothing is fabricated"
    );

    // A reset mid-run: the window saturates at zero.
    seat.record(5_000);
    let before_reset = seat.sample();
    seat.reset();
    let after_reset = seat.sample();
    assert_eq!(
        after_reset.window_since(before_reset),
        InstrSnapshot::default(),
        "a seat that moved backwards prices the window at zero — never negative"
    );
}

/// The callgrind out-file — the valgrind-class seat's own face (the
/// plan names valgrind-class tooling; callgrind is its instruction
/// counter) — parses into the snapshot: the `events:` header names the
/// columns, the part's `totals:` line carries the counts, the `Ir`
/// column is the instruction count.
#[test]
fn the_callgrind_file_seat_parses_the_named_valgrind_class_face() {
    // The format callgrind writes: a header block, one part, the
    // events line, cost lines, the part's totals.
    let single = "\
version: 1
creator: callgrind-3.23.0
pid: 4242
cmd: ./xtask-instr --child --preset many-tiny
part: 1

desc: I1 cache: 65536 B, 64 B, 4-way associative
desc: D1 cache: 65536 B, 64 B, 4-way associative
desc: LL cache: 33554432 B, 64 B, 16-way associative

events: Ir Dr Dw I1mr ILmr D1mr DLmr D1mw DLmw
positions: line

ob=(1) /tree/crates/pgr-core/src/link.rs
fn=(12) pgr_core::link::link_cached
line 402 847213 51234 4096 1024 8 4 2 1 0
line 405 96222 7211 512 128 4 2 1 0 0

totals: 46800000 3240000 2180000 96120 4021 184400 21405 9022 4410 908
";
    let parsed = pgr_core::instr_count::parse_callgrind_totals(single)
        .expect("the single-part out-file parses");
    assert_eq!(
        parsed,
        InstrSnapshot {
            instructions: 46_800_000,
            i1_misses: 96_120,
            d1_misses: 184_400 + 9_022,
            ll_misses: 4_021 + 21_405 + 4_410,
        },
        "the Ir column's total is the run's instruction count"
    );

    // Multi-part files (dumps between the parts): the parts are
    // disjoint spans, the sum is the process's whole count.
    let dumped = "\
version: 1
creator: callgrind-3.23.0
pid: 7
cmd: ./xtask-instr --child
part: 1
events: Ir Dr Dw I1mr ILmr D1mr DLmr D1mw DLmw
totals: 1200 500 300 10 1 20 2 3 1
part: 2
events: Ir Dr Dw I1mr ILmr D1mr DLmr D1mw DLmw
totals: 3400 1500 900 30 3 60 6 9 3
";
    let parsed =
        pgr_core::instr_count::parse_callgrind_totals(dumped).expect("the dumped out-file parses");
    assert_eq!(
        parsed,
        InstrSnapshot {
            instructions: 4_600,
            i1_misses: 40,
            d1_misses: 92,
            ll_misses: 16,
        },
        "the parts are disjoint spans — the sum is the process's whole count"
    );
}

/// The reader's robustness: the totals line may ride `TOTALS:` (the
/// classic cachegrind spelling), values may ride hex, and the events
/// header may carry fewer named columns than the file's cost lines.
#[test]
fn the_callgrind_reader_takes_the_classic_spelling_and_hex_values() {
    let classic = "\
events: Ir
TOTALS: 0x1F4
";
    let parsed = pgr_core::instr_count::parse_callgrind_totals(classic)
        .expect("the classic spelling parses");
    assert_eq!(
        parsed,
        InstrSnapshot {
            instructions: 500,
            i1_misses: 0,
            d1_misses: 0,
            ll_misses: 0,
        },
        "TOTALS: rides the same reader and hex values parse"
    );

    // A part whose totals line names fewer values than the events
    // header: the trailing unnamed values are zero.
    let short = "\
events: Ir Dr Dw I1mr ILmr D1mr DLmr D1mw DLmw
totals: 77
";
    let parsed =
        pgr_core::instr_count::parse_callgrind_totals(short).expect("the short totals parse");
    assert_eq!(
        parsed,
        InstrSnapshot {
            instructions: 77,
            i1_misses: 0,
            d1_misses: 0,
            ll_misses: 0,
        },
        "the unnamed trailing columns ride zero — the count is the named one"
    );
}

/// The reader refuses typed: a file with no events header, no totals
/// line, an events header that names no instruction counter, and a
/// malformed totals value — each refusal names the byte and the fix.
#[test]
fn the_callgrind_reader_refuses_typed() {
    let empty = pgr_core::instr_count::parse_callgrind_totals("");
    assert!(
        matches!(empty, Err(CallgrindError::NoEvents)),
        "an empty file names no events header — {empty:?}"
    );

    let header_only = "events: Ir\n";
    let no_totals = pgr_core::instr_count::parse_callgrind_totals(header_only);
    assert!(
        matches!(no_totals, Err(CallgrindError::NoTotals)),
        "a header without a totals line has no count to answer — {no_totals:?}"
    );

    let no_ir = "events: Dr Dw\ntotals: 10 20\n";
    let missing = pgr_core::instr_count::parse_callgrind_totals(no_ir);
    assert!(
        matches!(missing, Err(CallgrindError::MissingEvent { name: "Ir" })),
        "an events header without Ir carries no instruction count — {missing:?}"
    );

    let malformed = "events: Ir\ntotals: 12x3\n";
    let bad = pgr_core::instr_count::parse_callgrind_totals(malformed);
    assert!(
        matches!(bad, Err(CallgrindError::Format { at: 19, .. })),
        "a malformed value refuses with its byte — {bad:?}"
    );
}

/// The seat contract is the file face's own: a parsed out-file's
/// snapshot rides the same window arithmetic the shared seat answers —
/// one contract, every seat.
#[test]
fn the_file_face_rides_the_same_window_arithmetic() {
    let file_snapshot =
        pgr_core::instr_count::parse_callgrind_totals("events: Ir\ntotals: 90000\n")
            .expect("the fixture parses");
    let shared = SharedInstrCounters::new();
    shared.record(90_000);
    assert_eq!(
        file_snapshot.window_since(InstrSnapshot::default()),
        shared.sample().window_since(InstrSnapshot::default()),
        "the file face and the shared seat answer the same contract"
    );
}

/// §9.3 bullet 1's second counter family: "instruction counts **and
/// cache-miss counts** on a fixed corpus" — the callgrind out-file's
/// cache columns map into the snapshot's miss families (I1mr the L1
/// instruction misses; `D1mr` + `D1mw` the L1 data misses; `ILmr` +
/// `DLmr` + `DLmw` the last-level misses), the same file face, the
/// same seat.
#[test]
fn the_cache_miss_family_rides_the_same_file_face() {
    let file = "\
events: Ir Dr Dw I1mr ILmr D1mr DLmr D1mw DLmw
totals: 10000 4000 3000 100 10 40 4 6 2
";
    let parsed =
        pgr_core::instr_count::parse_callgrind_totals(file).expect("the nine-column file parses");
    assert_eq!(
        parsed,
        InstrSnapshot {
            instructions: 10_000,
            i1_misses: 100,
            d1_misses: 46,
            ll_misses: 16,
        },
        "the miss families are their columns' sums (I1mr; D1mr+D1mw; ILmr+DLmr+DLmw)"
    );
    assert_eq!(
        parsed.window_since(InstrSnapshot::default()),
        parsed,
        "the miss families ride the same saturating window arithmetic"
    );
}

/// The honesty rides the miss families too: an events header that
/// names no cache columns (a cost profile the cache simulation did not
/// carry) answers measured zeros — never fabricated misses.
#[test]
fn absent_cache_columns_ride_measured_zeros() {
    let file = "events: Ir\ntotals: 500\n";
    let parsed =
        pgr_core::instr_count::parse_callgrind_totals(file).expect("the Ir-only file parses");
    assert_eq!(
        parsed,
        InstrSnapshot {
            instructions: 500,
            i1_misses: 0,
            d1_misses: 0,
            ll_misses: 0,
        },
        "the unnamed cache columns ride the measured zero — the honesty rule"
    );
}

/// The seat carries the miss families too: the shared-counters seat
/// records the misses the consumer's counting harness feeds, the
/// windows price them with the same saturating arithmetic.
#[test]
fn the_shared_seat_carries_the_miss_families() {
    let seat = SharedInstrCounters::new();
    seat.record_counts(1_000, 10, 20, 30);
    let base = seat.sample();
    seat.record_counts(2_000, 40, 50, 60);
    let after = seat.sample();
    assert_eq!(
        after.window_since(base),
        InstrSnapshot {
            instructions: 2_000,
            i1_misses: 40,
            d1_misses: 50,
            ll_misses: 60,
        },
        "the windows price every family's move — one seat, four counters"
    );
}
