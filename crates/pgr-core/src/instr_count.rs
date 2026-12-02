//! The §9.3 per-PR instruction-count seam (the `pgr_core::instr_count`
//! module) — the measurement infrastructure's instruction half.
//!
//! Plan fidelity: the performance architecture doc §9.3's first bullet —
//! "**Per-PR (noise-resistant):** instruction counts and cache-miss
//! counts on a fixed corpus (`perf stat` or valgrind-class tooling on
//! Linux), plus allocation counts per pass." The allocation half rides
//! the sibling [`crate::alloc_count`] seat; this module is the
//! instruction half a dev-class runner can carry: the plan names
//! valgrind-class tooling for the per-PR face precisely because
//! instruction counts need no performance monitors — callgrind's
//! instrumentation answers on the runner class the tree already sweeps
//! (the perf-monitor faces stay the §9.1 rig job's, the calibrated
//! thresholds its own).
//!
//! Three pieces, one shape (the allocation seam's own):
//!
//! * **The seat** ([`InstrSource`], [`SharedInstrCounters`]) — where the
//!   cumulative counts come from. The named seat is callgrind (the
//!   valgrind-class tooling §9.3 names): its counts ride the process's
//!   out-file, written at process exit, and the file face
//!   ([`parse_callgrind_totals`]) is the bridge — the library never
//!   links or spawns valgrind (the driver's dependency surface stays
//!   lean, perf doc §8), and the instrumentation lives in the wrapper
//!   process. Tests and consumers that count some other way ride
//!   [`SharedInstrCounters`] (the safe atomics seat) instead; every seat
//!   answers one contract — a cumulative, monotonic-by-habit sample the
//!   windows subtract saturating.
//! * **The window** ([`InstrSnapshot::window_since`]) — the run's own
//!   arithmetic: this sample minus the base, saturating. A seat that
//!   never moves records the measured zero; a seat that moves backwards
//!   (a mid-run reset) prices the window at zero rather than
//!   fabricating a negative — a count is never fabricated.
//! * **The file face** ([`parse_callgrind_totals`]) — the reader for the
//!   out-file callgrind writes (the `events:` header naming the cost
//!   columns, one `totals:` line per part, the parts' disjoint spans
//!   summing to the process's whole count). The reader is rigid in the
//!   ledger readers' convention: typed errors naming the byte and the
//!   fix ([`CallgrindError`]), the round trip a gate pins.
//! * **The per-pass attribution** ([`InstrCollector`],
//!   [`InstrReport`]) — the named follow-up the instruction lane's own
//!   ledger carried ("the per-pass attribution of the instruction
//!   counts ... is the face that would sample the counts between
//!   phases"): the collector subscribes to the M54 observation seam
//!   ([`crate::link_observed`] / [`crate::link_from_objects_observed`] /
//!   [`crate::link_reloc_observed`]) and samples the seat at every
//!   phase completion; the saturating difference between consecutive
//!   samples is that pass's window — one row per phase, link order,
//!   all four families, beside the run's whole-window totals. The seat
//!   stays the caller's: a seat that can attribute in-process (the
//!   client-request face a runner with callgrind's instrumentation
//!   in-process feeds, or any consumer's own hook) prices real rows;
//!   a seat that cannot records measured zeros — never fabricated
//!   counts (the allocation seam's own convention,
//!   [`crate::alloc_count`]).
//!
//! The lane around this seam ([`crate::sweep`]'s instruction lane)
//! stores, compares and waives the counts; the per-pass windows ride
//! the lane's runs beside the whole-window face.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use thiserror::Error;

use crate::observe::{LinkObserver, Phase, PhaseEvent};

/// One cumulative sample: the seat's instruction-count total since the
/// process started. The counter is monotonic by habit (a seat that
/// resets saturates the windows at zero — never negative, never
/// fabricated); the window arithmetic subtracts saturating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InstrSnapshot {
    /// The instructions counted so far.
    pub instructions: u64,
    /// The L1 instruction-fetch misses counted so far (callgrind's
    /// `I1mr` column).
    pub i1_misses: u64,
    /// The L1 data misses counted so far (the `D1mr` + `D1mw`
    /// columns' sum).
    pub d1_misses: u64,
    /// The last-level misses counted so far (the `ILmr` + `DLmr` +
    /// `DLmw` columns' sum).
    pub ll_misses: u64,
}

impl InstrSnapshot {
    /// The saturating window between two samples: this sample minus
    /// `base`, each family independently — a seat that moved backwards
    /// prices as zero rather than a negative window (the honesty rule:
    /// a count is never fabricated).
    #[must_use]
    pub fn window_since(self, base: Self) -> Self {
        Self {
            instructions: self.instructions.saturating_sub(base.instructions),
            i1_misses: self.i1_misses.saturating_sub(base.i1_misses),
            d1_misses: self.d1_misses.saturating_sub(base.d1_misses),
            ll_misses: self.ll_misses.saturating_sub(base.ll_misses),
        }
    }
}

/// Where the cumulative counts come from — the seat the lane samples
/// around every gated run. The named seat is callgrind (the
/// valgrind-class tooling §9.3 names): the counts ride the process's
/// out-file, and [`parse_callgrind_totals`] is the bridge — the seat
/// consumer's own glue, so the library never links or spawns valgrind
/// (the driver's dependency surface stays lean, perf doc §8).
/// [`SharedInstrCounters`] is the seat tests and consumers count
/// through.
pub trait InstrSource {
    /// The seat's current cumulative sample. `Relaxed` ordering is the
    /// contract (a measurement, never a synchronization edge); the
    /// sample is the seat's own totals, never re-derived.
    fn sample(&self) -> InstrSnapshot;
}

/// The shared-counters seat: the safe atomics a counting harness (or a
/// test, or a consumer's own hook) records through. The seat counts
/// nothing itself — filling it is the consumer's decision (the
/// callgrind out-file face is the named filler).
#[derive(Debug, Default)]
pub struct SharedInstrCounters {
    /// The instructions recorded so far.
    instructions: AtomicU64,
    /// The L1 instruction misses recorded so far.
    i1_misses: AtomicU64,
    /// The L1 data misses recorded so far.
    d1_misses: AtomicU64,
    /// The last-level misses recorded so far.
    ll_misses: AtomicU64,
}

impl SharedInstrCounters {
    /// An empty seat (the measured-zero baseline).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            instructions: AtomicU64::new(0),
            i1_misses: AtomicU64::new(0),
            d1_misses: AtomicU64::new(0),
            ll_misses: AtomicU64::new(0),
        }
    }

    /// Records one instruction batch (the caller's own units — the seat
    /// aggregates, it does not interpret). The cache-miss families ride
    /// [`Self::record_counts`].
    pub fn record(&self, instructions: u64) {
        self.instructions.fetch_add(instructions, Ordering::Relaxed);
    }

    /// Records one batch across every family (the caller's own units —
    /// the seat aggregates, it does not interpret).
    pub fn record_counts(&self, instructions: u64, i1_misses: u64, d1_misses: u64, ll_misses: u64) {
        self.instructions.fetch_add(instructions, Ordering::Relaxed);
        self.i1_misses.fetch_add(i1_misses, Ordering::Relaxed);
        self.d1_misses.fetch_add(d1_misses, Ordering::Relaxed);
        self.ll_misses.fetch_add(ll_misses, Ordering::Relaxed);
    }

    /// Returns the seat to zero (a mid-run reset — the window
    /// arithmetic prices the backwards move at zero, never negative).
    pub fn reset(&self) {
        self.instructions.store(0, Ordering::Relaxed);
        self.i1_misses.store(0, Ordering::Relaxed);
        self.d1_misses.store(0, Ordering::Relaxed);
        self.ll_misses.store(0, Ordering::Relaxed);
    }

    /// The seat's current sample.
    #[must_use]
    pub fn snapshot(&self) -> InstrSnapshot {
        InstrSnapshot {
            instructions: self.instructions.load(Ordering::Relaxed),
            i1_misses: self.i1_misses.load(Ordering::Relaxed),
            d1_misses: self.d1_misses.load(Ordering::Relaxed),
            ll_misses: self.ll_misses.load(Ordering::Relaxed),
        }
    }
}

impl InstrSource for SharedInstrCounters {
    fn sample(&self) -> InstrSnapshot {
        self.snapshot()
    }
}

/// The event columns the reader maps (callgrind's own tokens): the
/// instruction count, the L1 instruction misses, the L1 data read and
/// write misses, the last-level instruction and data misses.
const IR_EVENT: &str = "Ir";
const I1MR_EVENT: &str = "I1mr";
const ILMR_EVENT: &str = "ILmr";
const D1MR_EVENT: &str = "D1mr";
const DLMR_EVENT: &str = "DLmr";
const D1MW_EVENT: &str = "D1mw";
const DLMW_EVENT: &str = "DLmw";

/// The callgrind out-file reader's refusals — typed, byte-positioned
/// where a byte names the trouble, the ledger readers' convention.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CallgrindError {
    /// The file names no `events:` header — the cost columns are
    /// unknowable, so no count is answerable.
    #[error("the callgrind out-file names no events header — the cost columns are unknowable")]
    NoEvents,
    /// The file carries no part totals — the count the run rode is
    /// missing.
    #[error("the callgrind out-file carries no totals line — the run's count is missing")]
    NoTotals,
    /// The events header names no instruction counter — the file is a
    /// cost profile the instruction seat cannot read.
    #[error(
        "the callgrind out-file's events header names no {name} column — no instruction count rides"
    )]
    MissingEvent {
        /// The column the reader looked for (`Ir`, callgrind's token).
        name: &'static str,
    },
    /// A totals value the reader could not parse, at `at`.
    #[error("invalid callgrind out-file at byte {at}: {detail}")]
    Format {
        /// The byte the reader refused.
        at: usize,
        /// What the reader expected there.
        detail: String,
    },
}

/// One parsed cost value: decimal, or hex with the `0x` prefix (the
/// format's cost lines carry both). `at` is the value's byte position
/// in the whole document — the error's own coordinate.
fn parse_cost(value: &str, at: usize) -> Result<u64, CallgrindError> {
    let trimmed = value.trim();
    let parsed = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        trimmed.parse::<u64>()
    };
    parsed.map_err(|_| CallgrindError::Format {
        at,
        detail: format!("{trimmed:?} is not a cost value (decimal or 0x-hex)"),
    })
}

/// Parses the callgrind out-file (the valgrind-class seat's own face)
/// into the run's instruction-count snapshot. The format's shape: an
/// `events:` header naming the cost columns, then per-part `totals:`
/// lines carrying the counts in the columns' order. The parts are
/// disjoint spans of the process's execution, so their totals sum to
/// the process's whole count; the classic `TOTALS:` spelling rides the
/// same reader. Everything else — the descriptor block, the position
/// and cost lines, the object/function annotations — is the profiler's
/// tree and passes the reader by.
///
/// # Errors
/// [`CallgrindError::NoEvents`] when no header rode,
/// [`CallgrindError::NoTotals`] when no part totals rode,
/// [`CallgrindError::MissingEvent`] when the header names no
/// instruction counter, and [`CallgrindError::Format`] for a totals
/// value the reader could not parse (byte-positioned).
pub fn parse_callgrind_totals(text: &str) -> Result<InstrSnapshot, CallgrindError> {
    let mut columns: Option<Vec<&str>> = None;
    let mut instructions: u64 = 0;
    let mut i1_misses: u64 = 0;
    let mut d1_misses: u64 = 0;
    let mut ll_misses: u64 = 0;
    let mut any_totals = false;
    let mut byte_offset = 0usize;
    for line in text.lines() {
        let line_start = byte_offset;
        byte_offset += line.len() + 1;
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("events:")
            .or_else(|| trimmed.strip_prefix("EVENTS:"))
        {
            columns = Some(rest.split_whitespace().collect());
            continue;
        }
        // The totals line: callgrind writes `totals:` per part; the
        // classic cachegrind spelling `TOTALS:` rides the same reader.
        let is_totals = trimmed.starts_with("totals:") || trimmed.starts_with("TOTALS:");
        if !is_totals {
            continue;
        }
        let cols = columns.as_ref().ok_or(CallgrindError::NoEvents)?;
        // The file is an instruction profile: the events header names
        // the instruction counter (the `cost` lookup prices the other
        // columns by name, the unnamed ones riding measured zeros).
        cols.iter()
            .position(|c| *c == IR_EVENT)
            .ok_or(CallgrindError::MissingEvent { name: IR_EVENT })?;
        let body = trimmed
            .strip_prefix("totals:")
            .or_else(|| trimmed.strip_prefix("TOTALS:"))
            .unwrap_or_default();
        // The values' byte positions: walk the tokens with the cursor
        // the split point's offset in the line gives.
        let mut cursor = line.len() - body.len();
        let mut values: Vec<Option<u64>> = Vec::with_capacity(cols.len());
        for raw in body.split_whitespace() {
            let token_at = line_start + line[cursor..].find(raw).map_or(cursor, |rel| cursor + rel);
            cursor = (token_at - line_start) + raw.len();
            values.push(Some(parse_cost(raw, token_at)?));
        }
        let cost = |name: &str| -> u64 {
            cols.iter()
                .position(|c| *c == name)
                .and_then(|i| values.get(i).copied().flatten())
                .unwrap_or(0)
        };
        instructions = instructions.saturating_add(cost(IR_EVENT));
        i1_misses = i1_misses.saturating_add(cost(I1MR_EVENT));
        d1_misses = d1_misses.saturating_add(cost(D1MR_EVENT).saturating_add(cost(D1MW_EVENT)));
        ll_misses = ll_misses.saturating_add(
            cost(ILMR_EVENT)
                .saturating_add(cost(DLMR_EVENT))
                .saturating_add(cost(DLMW_EVENT)),
        );
        any_totals = true;
    }
    if columns.is_none() {
        return Err(CallgrindError::NoEvents);
    }
    if !any_totals {
        return Err(CallgrindError::NoTotals);
    }
    Ok(InstrSnapshot {
        instructions,
        i1_misses,
        d1_misses,
        ll_misses,
    })
}

/// One pass's instruction window (the per-pass attribution the lane's
/// ledger named): the phase and the counts the seat recorded between
/// the previous phase's completion and this one's — the pass's workers
/// included, the pipeline's phase barriers making the window the pass's
/// body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstrRow {
    /// The phase that completed (the M54 vocabulary — [`Phase::as_str`]
    /// is the token).
    pub phase: Phase,
    /// The window's counts (saturating: never negative — the
    /// instruction count beside the plan's cache-miss families).
    pub snapshot: InstrSnapshot,
}

/// The per-pass instruction report: one row per phase completion, link
/// order, beside the run's whole-window totals — the §9.3 face a build
/// system renders, stores and diffs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstrReport {
    /// One row per phase event, in link order (the seam's own).
    pub rows: Vec<InstrRow>,
    /// The run's whole-window instruction count (the seat's own totals —
    /// the collector's window opens at collection and closes at
    /// `finish`).
    pub total_instructions: u64,
    /// The run's whole-window L1 instruction misses.
    pub total_i1_misses: u64,
    /// The run's whole-window L1 data misses.
    pub total_d1_misses: u64,
    /// The run's whole-window last-level misses.
    pub total_ll_misses: u64,
}

impl InstrReport {
    /// Renders the deterministic text table: the header, one row per
    /// phase, the totals — a build system diffs two reports' shapes
    /// line by line (the values are measurements; the rows and columns
    /// are not).
    #[must_use]
    pub fn render(&self) -> String {
        let mut s = String::with_capacity(32 + self.rows.len() * 64);
        let _ = writeln!(s, "instruction report:");
        for row in &self.rows {
            let _ = writeln!(
                s,
                "  {:<14} {:>10} instr {:>8} i1 {:>8} d1 {:>8} ll",
                row.phase.as_str(),
                row.snapshot.instructions,
                row.snapshot.i1_misses,
                row.snapshot.d1_misses,
                row.snapshot.ll_misses
            );
        }
        let _ = writeln!(
            s,
            "  {:<14} {:>10} instr {:>8} i1 {:>8} d1 {:>8} ll",
            "total",
            self.total_instructions,
            self.total_i1_misses,
            self.total_d1_misses,
            self.total_ll_misses
        );
        s
    }

    /// Renders the one-line JSON interchange: fixed key order (rows,
    /// then the totals), whole numbers only — the M55/M58 convention
    /// (the phase tokens are the vocabulary's own, the numbers carry
    /// no units in the keys).
    #[must_use]
    pub fn render_json(&self) -> String {
        let mut s = String::with_capacity(64 + self.rows.len() * 96);
        s.push_str("{\"rows\":[");
        for (i, row) in self.rows.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "{{\"phase\":\"{}\",\"instructions\":{},\"i1_misses\":{},\"d1_misses\":{},\"ll_misses\":{}}}",
                row.phase.as_str(),
                row.snapshot.instructions,
                row.snapshot.i1_misses,
                row.snapshot.d1_misses,
                row.snapshot.ll_misses
            );
        }
        let _ = write!(
            s,
            "],\"total_instructions\":{},\"total_i1_misses\":{},\"total_d1_misses\":{},\"total_ll_misses\":{}}}",
            self.total_instructions,
            self.total_i1_misses,
            self.total_d1_misses,
            self.total_ll_misses
        );
        s
    }
}

/// The instruction-count collector: samples the seat at every phase
/// completion and keeps the pass windows — the per-pass attribution the
/// instruction lane's ledger named ("the face that would sample the
/// counts between phases"). Feed it to
/// [`crate::link_observed`] / [`crate::link_from_objects_observed`] /
/// [`crate::link_reloc_observed`] beside the face collectors it rides
/// with (an [`crate::observe::ObserverPair`] serves two faces on one
/// event stream), then [`InstrCollector::finish`] into the report.
///
/// The collection is read-only: a counted link plans the identical
/// layout (the parity gate is the M54 seam's own contract), and the
/// counts are the seat's own — the collector samples, never re-derives.
/// The seat stays the caller's: an in-process seat (the client-request
/// face a runner with callgrind's instrumentation in-process feeds, or
/// a consumer's own hook) prices real rows; a seat that cannot sample
/// mid-run records measured zeros — never fabricated counts.
pub struct InstrCollector<'a> {
    /// The seat the windows subtract over.
    source: &'a dyn InstrSource,
    /// The sample the previous window closed on (the first is the
    /// collection's own opening sample).
    prev: InstrSnapshot,
    /// The first sample — the whole-window total's base.
    first: InstrSnapshot,
    /// The windows so far, link order.
    rows: Vec<InstrRow>,
}

impl<'a> InstrCollector<'a> {
    /// Opens the collection on the seat's current sample — the window
    /// the first phase's body fills opens here, at the subscription.
    #[must_use]
    pub fn new(source: &'a dyn InstrSource) -> Self {
        let first = source.sample();
        Self {
            source,
            prev: first,
            first,
            rows: Vec::new(),
        }
    }

    /// Consumes the collection into the report: the rows stay in link
    /// order (the seam's own), the totals are the seat's whole-window
    /// difference (saturating — a seat that reset mid-run prices the
    /// backwards move at zero, the honesty rule).
    #[must_use]
    pub fn finish(self) -> InstrReport {
        let now = self.source.sample();
        let total = now.window_since(self.first);
        InstrReport {
            rows: self.rows,
            total_instructions: total.instructions,
            total_i1_misses: total.i1_misses,
            total_d1_misses: total.d1_misses,
            total_ll_misses: total.ll_misses,
        }
    }
}

impl LinkObserver for InstrCollector<'_> {
    fn on_phase(&mut self, event: PhaseEvent) {
        let now = self.source.sample();
        let window = now.window_since(self.prev);
        self.rows.push(InstrRow {
            phase: event.phase,
            snapshot: window,
        });
        self.prev = now;
    }
}
