//! The shape-sweep harness (the `pgr_core::sweep` seam) — the nightly's
//! measurement core.
//!
//! Plan fidelity: docs/BENCHMARKS.md, "How to read these numbers" —
//! "**Known follow-ups**: … parameterized corpus generator behind an
//! `xtask` for nightly shape sweeps" — the generator
//! (the `pgr_fixtures::corpus` seam) and the `xtask`
//! `corpus` command landed; this module is the sweep they drive. The
//! acceptance contract is the performance architecture doc §9.3: "Nightly
//! (wall-clock, dedicated hardware): full corpus, 10 runs, median and
//! p95, vs baselines. Results stored and charted." — and §9.2's
//! "Baselines to run on every rig … commit the harness".
//!
//! The seam runs the observed pipeline ([`crate::link::link_observed`],
//! the M54 seam) `runs` times over one corpus, records each run's wall
//! and its own per-pass [`crate::time_report::TimeReport`], and reduces
//! the run set with the §9.3 arithmetic: the **median** is the lower
//! middle of the sorted walls (index `(n-1)/2` — integer-exact, no float
//! rounding), the **p95** is the nearest-rank element (`ceil(95·n/100)`,
//! 1-based). The same rules reduce every phase's per-run walls, in the
//! phases' first-seen (link) order — the §9.3 budgets' per-pass rows.
//! The reduction is pure: given the same recorded runs it answers the
//! same summary, so a gate can pin it without a clock.
//!
//! The stored face is the ledger ([`SweepOutcome::render_json`] /
//! [`ledger_json`] / [`write_ledger`]): one deterministic JSON line, the
//! M55/M58 interchange conventions (fixed key order, whole-microsecond
//! walls, the report-JSON escape rules), written with the strict reader
//! [`parse_ledger`] restoring it exactly — the round-trip convention the
//! map and time-report faces ride. A corrupt or hand-edited ledger
//! refuses with the byte position named; the file face refuses an
//! existing ledger (the nightly job writes one per-shape path per run —
//! a second write to the same path is a mistake, never an append).
//!
//! The comparison face is the delta ([`SweepDelta::between`], the §9.3
//! "vs baselines" half): the previous nightly's stored ledger beside the
//! current one's, the bands and the per-phase rows paired by token, the
//! moves in signed permille — integer math, no float rounding (the
//! time-report share column's rule). The render faces are the chart's
//! input; the labels must match, a cross-shape comparison refusing with
//! both names.

use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::alloc_count::{AllocCollector, AllocReport, AllocSource};
use crate::instr_count::{InstrCollector, InstrReport, InstrSnapshot, InstrSource};
use crate::layout::LinkConfig;
use crate::link::{LinkArchive, LinkInput, LinkResult, Parallelism, link_observed};
use crate::observe::{ObserverPair, Phase};
use crate::time_report::{TimeCollector, TimeReport};

use crate::LinkError;

/// The sweep's plan: the shape's label and the run count. The §9.3
/// nightly contract names ten runs; the harness takes any count ≥ 1 (a
/// gate pins the reduction at one, ten and twenty-one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepPlan {
    /// The shape's name — the preset (and overrides) the corpus rode,
    /// rendered verbatim in the ledger.
    pub label: String,
    /// The run count (≥ 1 — zero refuses with the fix).
    pub runs: usize,
}

/// One recorded run: the pipeline's wall time and the per-pass report
/// the run's own [`TimeCollector`] kept (the M54 seam's rows — the sweep
/// adds nothing the pipeline did not report).
#[derive(Debug, Clone)]
pub struct SweepSample {
    /// The run's wall clock (Passes 1–3, the observed pipeline).
    pub wall: Duration,
    /// The per-pass rows the run reported.
    pub report: TimeReport,
}

/// One phase's reduced row: the phase and its per-run median wall, in
/// whole microseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepPhaseRow {
    /// The phase (the M54 vocabulary — [`Phase::as_str`] is the token).
    pub phase: Phase,
    /// The phase's per-run median wall, in µs.
    pub median_us: u64,
}

/// The run set's reduction: the §9.3 face of the sweep — median and p95
/// walls plus one reduced row per phase, in link order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SweepSummary {
    /// The runs the reduction read.
    pub runs: usize,
    /// The median run wall, in µs (the lower middle of the sorted walls).
    pub median_wall_us: u64,
    /// The nearest-rank p95 run wall, in µs.
    pub p95_wall_us: u64,
    /// The fastest run wall, in µs.
    pub min_wall_us: u64,
    /// The slowest run wall, in µs.
    pub max_wall_us: u64,
    /// One row per phase, in first-seen (link) order.
    pub phases: Vec<SweepPhaseRow>,
}

/// The stored face: the label, the run count and the summary — the data
/// [`parse_ledger`] restores from the JSON line the writer emits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepLedger {
    /// The shape's name, verbatim.
    pub label: String,
    /// The run count.
    pub runs: usize,
    /// The reduced summary.
    pub summary: SweepSummary,
}

/// A swept corpus: every run's sample (the wall and the run's own
/// per-pass report) plus the reduction over the run set.
#[derive(Debug, Clone)]
pub struct SweepOutcome {
    /// The shape's name (the plan's label).
    pub label: String,
    /// The run count (the plan's).
    pub runs: usize,
    /// One sample per run, in run order.
    pub samples: Vec<SweepSample>,
    /// The reduction over the samples (the §9.3 face).
    pub summary: SweepSummary,
}

/// The sweep's refusals: the plan's shape, the pipeline's own, the file
/// face's, and the ledger reader's (byte-positioned, the map reader's
/// convention).
#[derive(Debug, Error)]
pub enum SweepError {
    /// The plan carries zero runs — the nightly's contract is runs ≥ 1.
    #[error(
        "the sweep plans {runs} runs — plan at least one run (the §9.3 nightly contract is 10)"
    )]
    Runs {
        /// The refused count.
        runs: usize,
    },
    /// A sweep run's link refused (the pipeline's own wording).
    #[error("the sweep's link refused: {0}")]
    Link(#[from] LinkError),
    /// The ledger file could not be written.
    #[error("the sweep ledger at {path}: {source}")]
    Io {
        /// The path the write refused.
        path: String,
        /// The filesystem's own refusal.
        #[source]
        source: std::io::Error,
    },
    /// The ledger path already exists — the nightly writes one
    /// per-shape path per run, so a second write is a mistake.
    #[error("the sweep ledger {path} already exists — write to a fresh per-shape path")]
    Exists {
        /// The refused path.
        path: String,
    },
    /// The ledger JSON is not the shape the writer emits, at `at`.
    #[error("invalid sweep-ledger JSON at byte {at}: {detail}")]
    Ledger {
        /// The byte the reader refused.
        at: usize,
        /// What the reader expected there.
        detail: String,
    },
    /// A corpus archive refused the format reader's parse (the reader's
    /// own wording, the archive named).
    #[error("the sweep's archive {name}: {source}")]
    Archive {
        /// The archive file's name.
        name: String,
        /// The format reader's refusal.
        #[source]
        source: pgr_format::FormatError,
    },
    /// A run's gate refused (the consumer gate's own wording, the run
    /// named — §9.3's correctness half: the sweep never records an
    /// ungated measurement).
    #[error("the sweep's run-{run} gate refused: {reason}")]
    Gate {
        /// The run the gate refused.
        run: usize,
        /// The gate's own wording, verbatim.
        reason: String,
    },
    /// The two ledgers name different shapes — a cross-shape comparison
    /// is a caller mistake (the delta pairs one shape's own history).
    #[error(
        "the sweep ledgers name different shapes ({previous:?} vs {current:?}) — compare one shape's own history"
    )]
    LabelsDiffer {
        /// The previous ledger's label.
        previous: String,
        /// The current ledger's label.
        current: String,
    },
}

/// The wall's whole microseconds (the interchange's unit — the
/// `time_report` JSON face's own convention).
fn wall_us(d: Duration) -> u64 {
    (d.as_nanos() / 1_000) as u64
}

/// The sorted run set's lower median: index `(n-1)/2` of the ascending
/// walls — integer-exact, no float rounding (an even count takes the
/// lower of the two middles).
fn lower_median(sorted: &[u64]) -> u64 {
    sorted[(sorted.len() - 1) / 2]
}

/// The sorted run set's nearest-rank p95: element `ceil(95·n/100)`
/// (1-based) of the ascending walls — integer math over the rank ceil.
fn nearest_rank_p95(sorted: &[u64]) -> u64 {
    let rank = (95 * sorted.len()).div_ceil(100).max(1);
    sorted[rank - 1]
}

/// Reduces recorded runs into the §9.3 summary: the median and p95 walls
/// plus one reduced row per phase. The phases group in first-seen order
/// (a run's rows are the M54 seam's — link order), each phase's per-run
/// walls reduced with the same lower-median rule. Pure: the same samples
/// answer the same summary.
#[must_use]
pub fn reduce(label: &str, samples: &[SweepSample]) -> SweepSummary {
    let _ = label;
    let mut walls: Vec<u64> = samples.iter().map(|s| wall_us(s.wall)).collect();
    walls.sort_unstable();
    let mut phases: Vec<Phase> = Vec::new();
    let mut per_phase: Vec<Vec<u64>> = Vec::new();
    for s in samples {
        for e in &s.report.phases {
            if let Some(i) = phases.iter().position(|p| *p == e.phase) {
                per_phase[i].push(wall_us(e.elapsed));
            } else {
                phases.push(e.phase);
                per_phase.push(vec![wall_us(e.elapsed)]);
            }
        }
    }
    let rows = phases
        .drain(..)
        .zip(per_phase.drain(..))
        .map(|(phase, mut walls)| {
            walls.sort_unstable();
            SweepPhaseRow {
                phase,
                median_us: lower_median(&walls),
            }
        })
        .collect();
    SweepSummary {
        runs: samples.len(),
        median_wall_us: lower_median(&walls),
        p95_wall_us: nearest_rank_p95(&walls),
        min_wall_us: walls.first().copied().unwrap_or(0),
        max_wall_us: walls.last().copied().unwrap_or(0),
        phases: rows,
    }
}

/// Projects one corpus archive file onto the pipeline's
/// [`LinkArchive`] input — the ranlib table parsed (the S7 pull's own
/// index), the members carried raw, the pull deciding liveness. The
/// §9.2 archive-heavy row's file rides this projection, never the
/// direct inputs (an archive is not a Mach-O object — the parse
/// refusing it is the fix the projection exists to prevent).
///
/// # Errors
/// [`SweepError::Archive`] when the format reader refuses the bytes.
pub fn archive_input(name: &str, bytes: Vec<u8>) -> Result<LinkArchive, SweepError> {
    let parsed = pgr_format::parse_archive(&bytes).map_err(|source| SweepError::Archive {
        name: name.to_string(),
        source,
    })?;
    Ok(LinkArchive {
        name: name.to_string(),
        bytes,
        index: parsed
            .index
            .iter()
            .map(|e| (e.name.clone().into_bytes(), e.member))
            .collect(),
        members: parsed
            .members
            .iter()
            .map(|m| crate::LinkArchiveMember {
                name: m.name.clone(),
                offset: m.offset,
                size: m.size,
            })
            .collect(),
        all_load: false,
    })
}

/// The per-run gate a caller hangs on the sweep — §9.3's correctness
/// half ("performance jobs never gate on unverified output — every
/// benchmark link is also run through `pgr-verify`") as a consumer-side
/// seam, the M67 custom-check shape: the sweep runs the observed
/// pipeline and hands each run's plan to the gate *outside the measured
/// wall* (the gate reads the product, the measurement prices the
/// pipeline — the M54 parity contract holds), and a refusal aborts the
/// sweep ([`SweepError::Gate`], the gate's own wording verbatim). The
/// crate's `()` unit is the pass-through gate — the ungated sweep is
/// this trait's `Ok(())` arm, one shape with no decision copy. The
/// first consumer is `pgr_emit::sweep::VerifyGate` (the strict verifier
/// over each run's fused image).
pub trait SweepRunGate {
    /// One run's product: the plan Passes 1–3 planned (the image is the
    /// emit's to build from it). A refusal aborts the sweep — the
    /// measurement never rides an ungated image.
    ///
    /// # Errors
    /// The gate's own refusal, verbatim — the wording a gate exists to
    /// name (the fix is the gate's, not the sweep's).
    fn on_run(&mut self, run: usize, result: &LinkResult) -> Result<(), String>;
}

impl SweepRunGate for () {
    fn on_run(&mut self, _run: usize, _result: &LinkResult) -> Result<(), String> {
        Ok(())
    }
}

/// Pairs two run gates behind one [`SweepRunGate`] — the observer-pair
/// shape for gates: the nightly rides the strict verifier *and* the
/// determinism comparison, each gate keeping its own stats, either
/// refusal aborting the sweep with its own wording (the run-gate
/// seam's contract, one delegate at a time — the first refusal wins and
/// the second gate never sees the run).
pub struct GatePair<'a, 'b> {
    first: &'a mut dyn SweepRunGate,
    second: &'b mut dyn SweepRunGate,
}

impl<'a, 'b> GatePair<'a, 'b> {
    /// Pairs two run gates behind one [`SweepRunGate`].
    #[must_use]
    pub fn new(first: &'a mut dyn SweepRunGate, second: &'b mut dyn SweepRunGate) -> Self {
        Self { first, second }
    }
}

impl SweepRunGate for GatePair<'_, '_> {
    fn on_run(&mut self, run: usize, result: &LinkResult) -> Result<(), String> {
        self.first.on_run(run, result)?;
        self.second.on_run(run, result)
    }
}

/// Runs the observed pipeline `plan.runs` times over one corpus, handing
/// each run's plan to `gate` outside the measured wall — the gated
/// sweep. See [`run_sweep`] for the measurement contract and
/// [`SweepRunGate`] for the gate's.
///
/// # Errors
/// [`SweepError::Runs`] on a zero-run plan, [`SweepError::Link`] when a
/// run's link refuses (the pipeline's own wording), and
/// [`SweepError::Gate`] when a run's gate refuses (the gate's own
/// wording, the run named).
pub fn run_sweep_gated(
    inputs: &[LinkInput],
    archives: &[LinkArchive],
    cfg: &LinkConfig,
    parallel: Parallelism,
    plan: &SweepPlan,
    gate: &mut dyn SweepRunGate,
) -> Result<SweepOutcome, SweepError> {
    if plan.runs == 0 {
        return Err(SweepError::Runs { runs: plan.runs });
    }
    let mut samples = Vec::with_capacity(plan.runs);
    for run in 0..plan.runs {
        let mut collector = TimeCollector::default();
        let started = Instant::now();
        let result = link_observed(inputs, archives, cfg, parallel, None, &mut collector);
        let wall = started.elapsed();
        // The link result is the pipeline's own product — the sweep
        // records the measurement, the caller's gates own the image.
        let result = result?;
        gate.on_run(run, &result)
            .map_err(|reason| SweepError::Gate { run, reason })?;
        let report = collector.report();
        samples.push(SweepSample { wall, report });
    }
    let summary = reduce(&plan.label, &samples);
    Ok(SweepOutcome {
        label: plan.label.clone(),
        runs: plan.runs,
        samples,
        summary,
    })
}

/// Runs the observed pipeline `plan.runs` times over one corpus and
/// records every run: the wall clock and the run's own
/// [`TimeCollector`] rows. The inputs are borrowed — the pipeline parses
/// them fresh each run (Pass 1's parse is the measured work), and no
/// POI cache rides (the sweep prices the uncached pipeline; a cached
/// sweep is a different measurement). Measuring is read-only: a swept
/// run is the plain observed run's rows (the M54 parity contract).
/// This is the pass-through gate's sweep — the ungated shape of
/// [`run_sweep_gated`]; a correctness gate rides [`SweepRunGate`] (the
/// §9.3 "every benchmark link is also run through `pgr-verify"` half).
///
/// # Errors
/// [`SweepError::Runs`] on a zero-run plan, [`SweepError::Link`] when a
/// run's link refuses (the pipeline's own wording).
pub fn run_sweep(
    inputs: &[LinkInput],
    archives: &[LinkArchive],
    cfg: &LinkConfig,
    parallel: Parallelism,
    plan: &SweepPlan,
) -> Result<SweepOutcome, SweepError> {
    run_sweep_gated(inputs, archives, cfg, parallel, plan, &mut ())
}

impl SweepOutcome {
    /// The stored face: the label, the run count and the summary.
    #[must_use]
    pub fn ledger(&self) -> SweepLedger {
        SweepLedger {
            label: self.label.clone(),
            runs: self.runs,
            summary: self.summary.clone(),
        }
    }

    /// Renders the deterministic text face: the shape, the run count, the
    /// reduced walls and one row per phase — the §9.3 face a human reads
    /// beside the stored JSON line. The walls render through the
    /// time-report's own table (the crate's one copy of the wall text).
    #[must_use]
    pub fn render(&self) -> String {
        let mut s = String::with_capacity(96 + self.summary.phases.len() * 48);
        let _ = writeln!(s, "the shape sweep: {} — {} runs", self.label, self.runs);
        let _ = writeln!(
            s,
            "  median wall  {}   p95 wall  {}   min wall  {}   max wall  {}",
            crate::time_report::wall_text(Duration::from_micros(self.summary.median_wall_us)),
            crate::time_report::wall_text(Duration::from_micros(self.summary.p95_wall_us)),
            crate::time_report::wall_text(Duration::from_micros(self.summary.min_wall_us)),
            crate::time_report::wall_text(Duration::from_micros(self.summary.max_wall_us)),
        );
        for row in &self.summary.phases {
            let _ = writeln!(
                s,
                "  {:<12} {}",
                row.phase.as_str(),
                crate::time_report::wall_text(Duration::from_micros(row.median_us)),
            );
        }
        s
    }

    /// Renders the stored ledger as the deterministic compact JSON line —
    /// [`ledger_json`] over the outcome's own data.
    #[must_use]
    pub fn render_json(&self) -> String {
        ledger_json(&self.label, self.runs, &self.summary)
    }
}

/// Renders the ledger's JSON line: fixed key order, one line, the
/// report-JSON escape rules (the label rides
/// [`crate::map::escape_json`]; the walls ride whole microseconds).
#[must_use]
pub fn ledger_json(label: &str, runs: usize, summary: &SweepSummary) -> String {
    let mut s = String::with_capacity(128 + summary.phases.len() * 40);
    let _ = write!(
        s,
        "{{\"label\":{},\"runs\":{},\"median_wall_us\":{},\"p95_wall_us\":{},\"min_wall_us\":{},\"max_wall_us\":{},\"phases\":[",
        // The escape rides its own quotes (the report-JSON rules).
        crate::map::escape_json(label),
        runs,
        summary.median_wall_us,
        summary.p95_wall_us,
        summary.min_wall_us,
        summary.max_wall_us,
    );
    for (i, row) in summary.phases.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(
            s,
            "{{\"phase\":\"{}\",\"median_us\":{}}}",
            row.phase.as_str(),
            row.median_us
        );
    }
    s.push_str("]}");
    s
}

/// Writes the ledger file: the JSON line plus a trailing newline. The
/// write refuses an existing path (the nightly job writes one per-shape
/// path per run) and creates the parent directories.
///
/// # Errors
/// [`SweepError::Exists`] when the path exists, [`SweepError::Io`] when
/// the filesystem refuses the write.
pub fn write_ledger(
    label: &str,
    runs: usize,
    summary: &SweepSummary,
    path: &Path,
) -> Result<u64, SweepError> {
    if path.exists() {
        return Err(SweepError::Exists {
            path: path.display().to_string(),
        });
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| SweepError::Io {
            path: path.display().to_string(),
            source,
        })?;
    }
    let mut line = ledger_json(label, runs, summary);
    line.push('\n');
    std::fs::write(path, line.as_bytes()).map_err(|source| SweepError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(line.len() as u64)
}

/// Parses the ledger JSON the writer emits — and the same rigid schema
/// any conforming writer produces (keys in any order, the ledger's exact
/// fields, no floats, no trailing commas). The reader restores the
/// writer's data exactly: the round-trip is gated in
/// `tests/shape_sweep.rs`.
///
/// # Errors
/// [`SweepError::Ledger`] on a malformed document (byte-positioned), on
/// unknown, duplicate or missing keys, and on a phase token the M54
/// vocabulary does not name.
pub fn parse_ledger(raw: &str) -> Result<SweepLedger, SweepError> {
    let mut rd = SweepLedgerReader {
        s: raw.as_bytes(),
        pos: 0,
    };
    let ledger = rd.parse_ledger()?;
    rd.skip_ws();
    if rd.pos != rd.s.len() {
        return rd.invalid("trailing bytes after the ledger object");
    }
    Ok(ledger)
}

/// The strict ledger reader: a recursive descent over the schema the
/// writer emits (byte-positioned refusals; integer-only numbers; unknown,
/// duplicate and missing keys refuse) — the map reader's convention.
struct SweepLedgerReader<'a> {
    /// The document bytes.
    s: &'a [u8],
    /// The cursor.
    pos: usize,
}

impl SweepLedgerReader<'_> {
    /// A shape refusal at the current byte.
    fn invalid<T>(&self, detail: impl Into<String>) -> Result<T, SweepError> {
        Err(SweepError::Ledger {
            at: self.pos,
            detail: detail.into(),
        })
    }

    /// Skips the JSON whitespace the compact writer never emits but a
    /// hand-edited document may carry.
    fn skip_ws(&mut self) {
        while matches!(self.s.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    /// The next non-whitespace byte, or an end-of-document refusal.
    fn peek(&mut self) -> Result<u8, SweepError> {
        self.skip_ws();
        match self.s.get(self.pos) {
            Some(&b) => Ok(b),
            None => self.invalid("unexpected end of document"),
        }
    }

    /// Consumes the exact byte `c` (post-whitespace).
    fn expect(&mut self, c: u8) -> Result<(), SweepError> {
        let got = self.peek()?;
        if got != c {
            return self.invalid(format!("expected {:?}, found {:?}", c as char, got as char));
        }
        self.pos += 1;
        Ok(())
    }

    /// The next `"`key`":` pair inside an object: `Ok(None)` on the
    /// object's closing brace, the decoded key otherwise. `first` marks
    /// the object's opening field (a leading or trailing comma is the
    /// malformed shape).
    fn next_key(&mut self, first: bool) -> Result<Option<String>, SweepError> {
        if self.peek()? == b'}' {
            self.pos += 1;
            return Ok(None);
        }
        if !first {
            self.expect(b',')?;
            if self.peek()? == b'}' {
                return self.invalid("trailing comma in object");
            }
        }
        let key = self.parse_string()?;
        self.expect(b':')?;
        Ok(Some(key))
    }

    /// Fills one object's slot, refusing a duplicate key by name (the
    /// `at` is the cursor where the duplicate sat — read before the value
    /// parses).
    fn set<T>(
        at: usize,
        slot: &mut Option<T>,
        name: impl Into<String>,
        value: T,
    ) -> Result<(), SweepError> {
        if slot.is_some() {
            return Err(SweepError::Ledger {
                at,
                detail: format!("duplicate key {:?}", name.into()),
            });
        }
        *slot = Some(value);
        Ok(())
    }

    /// Requires one object's slot to be filled (the missing-field refusal
    /// names the key).
    fn require<T>(slot: Option<T>, name: &str) -> Result<T, SweepError> {
        slot.ok_or_else(|| SweepError::Ledger {
            at: 0,
            detail: format!("missing field {name:?}"),
        })
    }

    /// A JSON string: the writer's escapes decoded, multibyte UTF-8 kept
    /// verbatim, raw control bytes refused.
    fn parse_string(&mut self) -> Result<String, SweepError> {
        self.expect(b'"')?;
        crate::jsonstr::parse_json_string(self.s, &mut self.pos, "the ledger JSON must be UTF-8")
            .map_err(|e| SweepError::Ledger {
                at: e.at,
                detail: e.detail,
            })
    }

    /// A non-negative integer: digits only — the ledger schema carries no
    /// floats or exponents, and every value is u64.
    fn parse_u64(&mut self) -> Result<u64, SweepError> {
        let b = self.peek()?;
        if !b.is_ascii_digit() {
            return self.invalid(format!(
                "expected a non-negative integer, found {:?}",
                b as char
            ));
        }
        let start = self.pos;
        while matches!(self.s.get(self.pos), Some(d) if d.is_ascii_digit()) {
            self.pos += 1;
        }
        let digits =
            std::str::from_utf8(&self.s[start..self.pos]).map_err(|_| SweepError::Ledger {
                at: start,
                detail: "the ledger JSON must be UTF-8".into(),
            })?;
        digits.parse::<u64>().map_err(|_| SweepError::Ledger {
            at: start,
            detail: format!("{digits} exceeds u64"),
        })
    }

    /// The ledger object: the writer's seven fields, any order, each at
    /// most once, none missing.
    fn parse_ledger(&mut self) -> Result<SweepLedger, SweepError> {
        self.expect(b'{')?;
        let mut label: Option<String> = None;
        let mut runs: Option<usize> = None;
        let mut median: Option<u64> = None;
        let mut p95: Option<u64> = None;
        let mut min: Option<u64> = None;
        let mut max: Option<u64> = None;
        let mut phases: Option<Vec<SweepPhaseRow>> = None;
        let mut first = true;
        while let Some(key) = self.next_key(first)? {
            first = false;
            match key.as_str() {
                "label" => Self::set(self.pos, &mut label, "label", self.parse_string()?)?,
                "runs" => {
                    let raw = self.parse_u64()?;
                    let count = usize::try_from(raw).map_err(|_| SweepError::Ledger {
                        at: self.pos,
                        detail: format!("{raw} exceeds usize"),
                    })?;
                    Self::set(self.pos, &mut runs, "runs", count)?;
                }
                "median_wall_us" => {
                    Self::set(self.pos, &mut median, "median_wall_us", self.parse_u64()?)?;
                }
                "p95_wall_us" => Self::set(self.pos, &mut p95, "p95_wall_us", self.parse_u64()?)?,
                "min_wall_us" => Self::set(self.pos, &mut min, "min_wall_us", self.parse_u64()?)?,
                "max_wall_us" => Self::set(self.pos, &mut max, "max_wall_us", self.parse_u64()?)?,
                "phases" => Self::set(self.pos, &mut phases, "phases", self.parse_phases()?)?,
                other => {
                    return Err(SweepError::Ledger {
                        at: self.pos,
                        detail: format!(
                            "unknown key {other:?} — the ledger's fields are the writer's"
                        ),
                    });
                }
            }
        }
        let runs = Self::require(runs, "runs")?;
        Ok(SweepLedger {
            label: Self::require(label, "label")?,
            runs,
            summary: SweepSummary {
                runs,
                median_wall_us: Self::require(median, "median_wall_us")?,
                p95_wall_us: Self::require(p95, "p95_wall_us")?,
                min_wall_us: Self::require(min, "min_wall_us")?,
                max_wall_us: Self::require(max, "max_wall_us")?,
                phases: Self::require(phases, "phases")?,
            },
        })
    }

    /// The phases array: one `{"phase":…,"median_us":…}` row per reduced
    /// phase, the M54 tokens.
    fn parse_phases(&mut self) -> Result<Vec<SweepPhaseRow>, SweepError> {
        self.expect(b'[')?;
        let mut rows = Vec::new();
        if self.peek()? == b']' {
            self.pos += 1;
            return Ok(rows);
        }
        loop {
            self.expect(b'{')?;
            let mut phase: Option<Phase> = None;
            let mut median: Option<u64> = None;
            let mut first = true;
            while let Some(key) = self.next_key(first)? {
                first = false;
                match key.as_str() {
                    "phase" => {
                        let token = self.parse_string()?;
                        match Phase::from_token(&token) {
                            Some(p) => Self::set(self.pos, &mut phase, "phase", p)?,
                            None => {
                                return Err(SweepError::Ledger {
                                    at: self.pos,
                                    detail: format!(
                                        "unknown phase token {token:?} — the M54 vocabulary names the phases"
                                    ),
                                });
                            }
                        }
                    }
                    "median_us" => {
                        Self::set(self.pos, &mut median, "median_us", self.parse_u64()?)?;
                    }
                    other => {
                        return Err(SweepError::Ledger {
                            at: self.pos,
                            detail: format!(
                                "unknown key {other:?} — a phase row's fields are phase and median_us"
                            ),
                        });
                    }
                }
            }
            rows.push(SweepPhaseRow {
                phase: Self::require(phase, "phase")?,
                median_us: Self::require(median, "median_us")?,
            });
            match self.peek()? {
                b',' => {
                    self.pos += 1;
                    if self.peek()? == b']' {
                        return self.invalid("trailing comma in the phases array");
                    }
                }
                b']' => {
                    self.pos += 1;
                    return Ok(rows);
                }
                other => {
                    return self.invalid(format!("expected ',' or ']', found {:?}", other as char));
                }
            }
        }
    }
}

/// One reduced band's move: the previous and current walls (µs) and the
/// signed permille — `(current − previous)` as permille of the previous,
/// positive slower and negative faster. A zero previous renders zero
/// permille rather than dividing by zero (the share column's rule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepBandDelta {
    /// The previous nightly's wall, in µs.
    pub previous_us: u64,
    /// The current nightly's wall, in µs.
    pub current_us: u64,
    /// The signed move, in permille.
    pub permille: i64,
}

/// One phase's paired row: the phase, either nightly's median wall (the
/// side a nightly lacks rides `None`), and the signed permille when both
/// sides rode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepPhaseDelta {
    /// The phase (the M54 vocabulary).
    pub phase: Phase,
    /// The previous nightly's median, in µs (`None` when new).
    pub previous_us: Option<u64>,
    /// The current nightly's median, in µs (`None` when gone).
    pub current_us: Option<u64>,
    /// The signed move, in permille (`None` when one side is absent).
    pub permille: Option<i64>,
}

/// The stored ledgers' comparison (§9.3: "vs baselines"): one shape's
/// own history, the bands and the per-phase rows paired, the moves in
/// signed permille — integer math, no float rounding (the time-report
/// share column's rule). The current ledger's phase order leads; a
/// phase the previous nightly lacked rides `previous_us: None`, a phase
/// it lost trails the paired rows with `current_us: None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepDelta {
    /// The shape's name (the ledgers' shared label).
    pub label: String,
    /// The run counts: the previous and the current nightly's.
    pub runs: (usize, usize),
    /// The median wall's move.
    pub median: SweepBandDelta,
    /// The p95 wall's move.
    pub p95: SweepBandDelta,
    /// The fastest wall's move.
    pub min: SweepBandDelta,
    /// The slowest wall's move.
    pub max: SweepBandDelta,
    /// One row per phase, the current order leading, the lost phases
    /// trailing.
    pub phases: Vec<SweepPhaseDelta>,
}

/// The signed permille move between two walls — integer math on u128
/// with an i64 span (a µs-scale corpus never approaches the bound); a
/// zero previous reads zero.
fn permille_move(previous: u64, current: u64) -> i64 {
    if previous == 0 {
        return 0;
    }
    let move_ = (i128::from(current) - i128::from(previous)) * 1_000 / i128::from(previous);
    let clamp = if move_ > 0 { i64::MAX } else { i64::MIN };
    i64::try_from(move_).unwrap_or(clamp)
}

/// The band delta (the walls always pair — the bands are the summary's).
fn band_delta(previous: u64, current: u64) -> SweepBandDelta {
    SweepBandDelta {
        previous_us: previous,
        current_us: current,
        permille: permille_move(previous, current),
    }
}

/// The phase row delta: the sides pair positionally by phase token; an
/// unmatched side carries `None` and no permille.
fn phase_delta(previous: Option<u64>, current: Option<u64>, phase: Phase) -> SweepPhaseDelta {
    let permille = match (previous, current) {
        (Some(p), Some(c)) => Some(permille_move(p, c)),
        _ => None,
    };
    SweepPhaseDelta {
        phase,
        previous_us: previous,
        current_us: current,
        permille,
    }
}

impl SweepDelta {
    /// Compares one shape's own history: the previous nightly's stored
    /// ledger beside the current one's. The labels must match (a
    /// cross-shape comparison refuses with both names); the phases pair
    /// by token — the current order leads, the lost phases trail.
    ///
    /// # Errors
    /// [`SweepError::LabelsDiffer`] when the two ledgers name different
    /// shapes.
    pub fn between(previous: &SweepLedger, current: &SweepLedger) -> Result<Self, SweepError> {
        if previous.label != current.label {
            return Err(SweepError::LabelsDiffer {
                previous: previous.label.clone(),
                current: current.label.clone(),
            });
        }
        let mut phases = Vec::with_capacity(current.summary.phases.len());
        for row in &current.summary.phases {
            let prior = previous
                .summary
                .phases
                .iter()
                .find(|p| p.phase == row.phase)
                .map(|p| p.median_us);
            phases.push(phase_delta(prior, Some(row.median_us), row.phase));
        }
        for row in &previous.summary.phases {
            if !current.summary.phases.iter().any(|p| p.phase == row.phase) {
                phases.push(phase_delta(Some(row.median_us), None, row.phase));
            }
        }
        Ok(Self {
            label: current.label.clone(),
            runs: (previous.runs, current.runs),
            median: band_delta(
                previous.summary.median_wall_us,
                current.summary.median_wall_us,
            ),
            p95: band_delta(previous.summary.p95_wall_us, current.summary.p95_wall_us),
            min: band_delta(previous.summary.min_wall_us, current.summary.min_wall_us),
            max: band_delta(previous.summary.max_wall_us, current.summary.max_wall_us),
            phases,
        })
    }

    /// Renders the deterministic text face: the shape and the run pair,
    /// one row per band and per phase, the signed permille riding the
    /// last column — the chart's face beside the stored JSON lines. A
    /// new phase renders its wall alone; a lost phase renders the
    /// previous wall alone.
    ///
    /// # Panics
    /// Never: a paired phase row carries both walls by construction (the
    /// `expect` guards an invariant [`SweepDelta::between`] builds — the
    /// arm is unreachable, and the `None`-sided rows take the other
    /// arms).
    #[must_use]
    pub fn render(&self) -> String {
        /// One band's row (the phase rows share the shape).
        fn band(s: &mut String, name: &str, d: &SweepBandDelta) {
            let _ = writeln!(
                s,
                "  {name:<12} {} → {}   ({:+}‰)",
                crate::time_report::wall_text(Duration::from_micros(d.previous_us)),
                crate::time_report::wall_text(Duration::from_micros(d.current_us)),
                d.permille,
            );
        }
        let mut s = String::with_capacity(128 + self.phases.len() * 48);
        let _ = writeln!(
            s,
            "the shape-sweep delta: {} ({} runs → {} runs)",
            self.label, self.runs.0, self.runs.1
        );
        band(&mut s, "median wall", &self.median);
        band(&mut s, "p95 wall", &self.p95);
        band(&mut s, "min wall", &self.min);
        band(&mut s, "max wall", &self.max);
        for row in &self.phases {
            match (row.previous_us, row.current_us) {
                (Some(p), Some(c)) => {
                    let _ = writeln!(
                        s,
                        "  {:<12} {} → {}   ({:+}‰)",
                        row.phase.as_str(),
                        crate::time_report::wall_text(Duration::from_micros(p)),
                        crate::time_report::wall_text(Duration::from_micros(c)),
                        row.permille.expect("both sides rode"),
                    );
                }
                (None, Some(c)) => {
                    let _ = writeln!(
                        s,
                        "  {:<12} (new) → {}",
                        row.phase.as_str(),
                        crate::time_report::wall_text(Duration::from_micros(c)),
                    );
                }
                (Some(p), None) => {
                    let _ = writeln!(
                        s,
                        "  {:<12} {} → (gone)",
                        row.phase.as_str(),
                        crate::time_report::wall_text(Duration::from_micros(p)),
                    );
                }
                (None, None) => {}
            }
        }
        s
    }

    /// Renders the delta as the deterministic compact JSON line: fixed
    /// key order, one line, the report-JSON escape rules (the label
    /// rides [`crate::map::escape_json`]). A new or lost phase's
    /// absent side rides `null` — the chart reads the pairing.
    #[must_use]
    pub fn render_json(&self) -> String {
        let band = |d: &SweepBandDelta| {
            format!(
                "{{\"previous_us\":{},\"current_us\":{},\"permille\":{}}}",
                d.previous_us, d.current_us, d.permille
            )
        };
        let mut s = String::with_capacity(160 + self.phases.len() * 72);
        let _ = write!(
            s,
            "{{\"label\":{},\"runs\":{{\"previous\":{},\"current\":{}}},\"median\":{},\"p95\":{},\"min\":{},\"max\":{},\"phases\":[",
            crate::map::escape_json(&self.label),
            self.runs.0,
            self.runs.1,
            band(&self.median),
            band(&self.p95),
            band(&self.min),
            band(&self.max),
        );
        for (i, row) in self.phases.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let side = |v: Option<u64>| match v {
                Some(us) => us.to_string(),
                None => "null".to_string(),
            };
            let _ = write!(
                s,
                "{{\"phase\":\"{}\",\"previous_us\":{},\"current_us\":{},\"permille\":{}}}",
                row.phase.as_str(),
                side(row.previous_us),
                side(row.current_us),
                match row.permille {
                    Some(p) => p.to_string(),
                    None => "null".to_string(),
                },
            );
        }
        s.push_str("]}");
        s
    }
}

// ── The allocation lane (§9.3 bullet 1: "plus allocation counts per
//    pass" — the per-PR job's allocation half, "counted in CI" the
//    §10.3 M1 gate's own wording) ─────────────────────────────────────
//
// The wall lane measures how long the passes took; the allocation lane
// measures what they allocated — the same corpus, the same runs, the
// same gate seam (§9.3's correctness half: the lane never records an
// ungated measurement), the same reduction arithmetic (the lower
// median), its own stored ledger and delta face. The lane rides the
// [`crate::alloc_count`] seam: the seat is the caller's (the DHAT seat
// the measurement binaries install — the valgrind-class tooling §9.3
// names — or any [`AllocSource`] a consumer counts through), the
// windows are the M54 phase completions', and the collector's own
// bookkeeping (a few pushes) rides the windows with everything else.

/// One allocation-lane run: the run's counted wall (the counted lane's
/// own — the seat's recording rides it) and the run's own per-pass
/// [`AllocReport`] (the M54 windows).
#[derive(Debug, Clone)]
pub struct AllocSweepSample {
    /// The run's wall clock under the recording seat.
    pub wall: Duration,
    /// The run's per-pass allocation windows.
    pub report: AllocReport,
}

/// One phase's reduced allocation row: the phase and its per-run median
/// block and byte counts (the same lower-median rule the walls ride —
/// integer-exact, no float rounding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocSweepPhaseRow {
    /// The phase (the M54 vocabulary — [`Phase::as_str`] is the token).
    pub phase: Phase,
    /// The phase's per-run median allocation count.
    pub median_blocks: u64,
    /// The phase's per-run median byte count.
    pub median_bytes: u64,
}

/// The allocation lane's reduction: the median counted wall beside one
/// reduced row per phase, in link order. Pure: the same samples answer
/// the same summary.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AllocSweepSummary {
    /// The runs the reduction read.
    pub runs: usize,
    /// The median run wall under the recording seat, in µs.
    pub median_wall_us: u64,
    /// One row per phase, in first-seen (link) order.
    pub phases: Vec<AllocSweepPhaseRow>,
}

/// The allocation lane's outcome: every run's sample plus the reduction
/// over the run set.
#[derive(Debug, Clone)]
pub struct AllocSweepOutcome {
    /// The shape's name (the plan's label).
    pub label: String,
    /// The run count (the plan's).
    pub runs: usize,
    /// One sample per run, in run order.
    pub samples: Vec<AllocSweepSample>,
    /// The reduction over the samples.
    pub summary: AllocSweepSummary,
}

/// The allocation lane's stored face: the label, the run count and the
/// reduced summary — the data [`parse_alloc_ledger`] restores from the
/// JSON line [`alloc_ledger_json`] emits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocLedger {
    /// The shape's name, verbatim.
    pub label: String,
    /// The run count.
    pub runs: usize,
    /// The reduced summary.
    pub summary: AllocSweepSummary,
}

/// Reduces the allocation lane's recorded runs into its summary: the
/// median counted wall plus one reduced row per phase (each phase's
/// per-run block and byte counts riding the lower median). Pure: the
/// same samples answer the same summary, so a gate pins it without a
/// seat.
#[must_use]
pub fn reduce_allocs(label: &str, samples: &[AllocSweepSample]) -> AllocSweepSummary {
    let _ = label;
    let mut walls: Vec<u64> = samples.iter().map(|s| wall_us(s.wall)).collect();
    walls.sort_unstable();
    let mut phases: Vec<Phase> = Vec::new();
    let mut per_phase: Vec<Vec<(u64, u64)>> = Vec::new();
    for s in samples {
        for r in &s.report.rows {
            if let Some(i) = phases.iter().position(|p| *p == r.phase) {
                per_phase[i].push((r.blocks, r.bytes));
            } else {
                phases.push(r.phase);
                per_phase.push(vec![(r.blocks, r.bytes)]);
            }
        }
    }
    let rows = phases
        .drain(..)
        .zip(per_phase.drain(..))
        .map(|(phase, mut counts)| {
            counts.sort_unstable();
            let blocks: Vec<u64> = counts.iter().map(|(b, _)| *b).collect();
            let bytes: Vec<u64> = counts.iter().map(|(_, by)| *by).collect();
            AllocSweepPhaseRow {
                phase,
                median_blocks: lower_median(&blocks),
                median_bytes: lower_median(&bytes),
            }
        })
        .collect();
    AllocSweepSummary {
        runs: samples.len(),
        median_wall_us: lower_median(&walls),
        phases: rows,
    }
}

/// Runs the observed pipeline `plan.runs` times over one corpus under a
/// recording seat, handing each run's plan to `gate` outside the
/// counted windows — the allocation lane's gated sweep. Each run
/// subscribes the time collector beside the allocation collector (the
/// M61 observer-pair shape — one event stream, both faces); the
/// collector opens before the link and closes before the gate (the
/// gate's own allocations never ride the totals), and a refused run
/// records nothing.
///
/// # Errors
/// [`SweepError::Runs`] on a zero-run plan, [`SweepError::Link`] when a
/// run's link refuses (the pipeline's own wording), and
/// [`SweepError::Gate`] when a run's gate refuses (the gate's own
/// wording, the run named).
pub fn run_alloc_sweep(
    inputs: &[LinkInput],
    archives: &[LinkArchive],
    cfg: &LinkConfig,
    parallel: Parallelism,
    plan: &SweepPlan,
    gate: &mut dyn SweepRunGate,
    alloc: &dyn AllocSource,
) -> Result<AllocSweepOutcome, SweepError> {
    if plan.runs == 0 {
        return Err(SweepError::Runs { runs: plan.runs });
    }
    let mut samples = Vec::with_capacity(plan.runs);
    for run in 0..plan.runs {
        let mut time = TimeCollector::default();
        let mut allocs = AllocCollector::new(alloc);
        let mut pair = ObserverPair::new(&mut time, &mut allocs);
        let started = Instant::now();
        let result = link_observed(inputs, archives, cfg, parallel, None, &mut pair);
        let wall = started.elapsed();
        let result = result?;
        let report = allocs.finish();
        gate.on_run(run, &result)
            .map_err(|reason| SweepError::Gate { run, reason })?;
        samples.push(AllocSweepSample { wall, report });
    }
    let summary = reduce_allocs(&plan.label, &samples);
    Ok(AllocSweepOutcome {
        label: plan.label.clone(),
        runs: plan.runs,
        samples,
        summary,
    })
}

impl AllocSweepOutcome {
    /// The stored face: the label, the run count and the summary.
    #[must_use]
    pub fn ledger(&self) -> AllocLedger {
        AllocLedger {
            label: self.label.clone(),
            runs: self.runs,
            summary: self.summary.clone(),
        }
    }

    /// Renders the deterministic text face: the shape, the run count,
    /// the median counted wall and one row per phase — the §9.3 face a
    /// human reads beside the stored JSON line. The walls render through
    /// the time-report's own table (the crate's one copy of the wall
    /// text).
    #[must_use]
    pub fn render(&self) -> String {
        let mut s = String::with_capacity(96 + self.summary.phases.len() * 48);
        let _ = writeln!(
            s,
            "the allocation sweep: {} — {} runs",
            self.label, self.runs
        );
        let _ = writeln!(
            s,
            "  median counted wall  {}",
            crate::time_report::wall_text(Duration::from_micros(self.summary.median_wall_us)),
        );
        for row in &self.summary.phases {
            let _ = writeln!(
                s,
                "  {:<14} {:>6} blocks {:>8} bytes",
                row.phase.as_str(),
                row.median_blocks,
                row.median_bytes,
            );
        }
        s
    }
}

/// Renders the allocation ledger's JSON line: fixed key order, one
/// line, the report-JSON escape rules (the label rides
/// [`crate::map::escape_json`]; the counts ride whole numbers).
#[must_use]
pub fn alloc_ledger_json(label: &str, runs: usize, summary: &AllocSweepSummary) -> String {
    let mut s = String::with_capacity(96 + summary.phases.len() * 56);
    let _ = write!(
        s,
        "{{\"label\":{},\"runs\":{},\"median_wall_us\":{},\"phases\":[",
        crate::map::escape_json(label),
        runs,
        summary.median_wall_us,
    );
    for (i, row) in summary.phases.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(
            s,
            "{{\"phase\":\"{}\",\"median_blocks\":{},\"median_bytes\":{}}}",
            row.phase.as_str(),
            row.median_blocks,
            row.median_bytes,
        );
    }
    s.push_str("]}");
    s
}

/// Writes the allocation ledger file: the JSON line plus a trailing
/// newline. The write refuses an existing path (the nightly job writes
/// one per-shape path per run) and creates the parent directories.
///
/// # Errors
/// [`SweepError::Exists`] when the path exists, [`SweepError::Io`] when
/// the filesystem refuses the write.
pub fn write_alloc_ledger(
    label: &str,
    runs: usize,
    summary: &AllocSweepSummary,
    path: &Path,
) -> Result<u64, SweepError> {
    if path.exists() {
        return Err(SweepError::Exists {
            path: path.display().to_string(),
        });
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| SweepError::Io {
            path: path.display().to_string(),
            source,
        })?;
    }
    let mut line = alloc_ledger_json(label, runs, summary);
    line.push('\n');
    std::fs::write(path, line.as_bytes()).map_err(|source| SweepError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(line.len() as u64)
}

/// Parses the allocation ledger JSON the writer emits — the same rigid
/// schema any conforming writer produces (keys in any order, the
/// ledger's exact fields, no floats, no trailing commas). The reader
/// restores the writer's data exactly: the round-trip is gated in
/// `tests/alloc_sweep.rs`.
///
/// # Errors
/// [`SweepError::Ledger`] on a malformed document (byte-positioned), on
/// unknown, duplicate or missing keys, and on a phase token the M54
/// vocabulary does not name.
pub fn parse_alloc_ledger(raw: &str) -> Result<AllocLedger, SweepError> {
    let mut rd = SweepLedgerReader {
        s: raw.as_bytes(),
        pos: 0,
    };
    let ledger = rd.parse_alloc_ledger()?;
    rd.skip_ws();
    if rd.pos != rd.s.len() {
        return rd.invalid("trailing bytes after the ledger object");
    }
    Ok(ledger)
}

impl SweepLedgerReader<'_> {
    /// The allocation ledger object: the writer's four fields, any
    /// order, each at most once, none missing.
    fn parse_alloc_ledger(&mut self) -> Result<AllocLedger, SweepError> {
        self.expect(b'{')?;
        let mut label: Option<String> = None;
        let mut runs: Option<usize> = None;
        let mut median: Option<u64> = None;
        let mut phases: Option<Vec<AllocSweepPhaseRow>> = None;
        let mut first = true;
        while let Some(key) = self.next_key(first)? {
            first = false;
            match key.as_str() {
                "label" => Self::set(self.pos, &mut label, "label", self.parse_string()?)?,
                "runs" => {
                    let raw = self.parse_u64()?;
                    let count = usize::try_from(raw).map_err(|_| SweepError::Ledger {
                        at: self.pos,
                        detail: format!("{raw} exceeds usize"),
                    })?;
                    Self::set(self.pos, &mut runs, "runs", count)?;
                }
                "median_wall_us" => {
                    Self::set(self.pos, &mut median, "median_wall_us", self.parse_u64()?)?;
                }
                "phases" => {
                    Self::set(self.pos, &mut phases, "phases", self.parse_alloc_phases()?)?;
                }
                other => {
                    return Err(SweepError::Ledger {
                        at: self.pos,
                        detail: format!(
                            "unknown key {other:?} — the allocation ledger's fields are the writer's"
                        ),
                    });
                }
            }
        }
        let runs = Self::require(runs, "runs")?;
        Ok(AllocLedger {
            label: Self::require(label, "label")?,
            runs,
            summary: AllocSweepSummary {
                runs,
                median_wall_us: Self::require(median, "median_wall_us")?,
                phases: Self::require(phases, "phases")?,
            },
        })
    }

    /// The phases array: one `{"phase":…,"median_blocks":…,"median_bytes":…}`
    /// row per reduced phase, the M54 tokens.
    fn parse_alloc_phases(&mut self) -> Result<Vec<AllocSweepPhaseRow>, SweepError> {
        self.expect(b'[')?;
        let mut rows = Vec::new();
        if self.peek()? == b']' {
            self.pos += 1;
            return Ok(rows);
        }
        loop {
            self.expect(b'{')?;
            let mut phase: Option<Phase> = None;
            let mut blocks: Option<u64> = None;
            let mut bytes: Option<u64> = None;
            let mut first = true;
            while let Some(key) = self.next_key(first)? {
                first = false;
                match key.as_str() {
                    "phase" => {
                        let token = self.parse_string()?;
                        match Phase::from_token(&token) {
                            Some(p) => Self::set(self.pos, &mut phase, "phase", p)?,
                            None => {
                                return Err(SweepError::Ledger {
                                    at: self.pos,
                                    detail: format!(
                                        "unknown phase token {token:?} — the M54 vocabulary names the phases"
                                    ),
                                });
                            }
                        }
                    }
                    "median_blocks" => {
                        Self::set(self.pos, &mut blocks, "median_blocks", self.parse_u64()?)?;
                    }
                    "median_bytes" => {
                        Self::set(self.pos, &mut bytes, "median_bytes", self.parse_u64()?)?;
                    }
                    other => {
                        return Err(SweepError::Ledger {
                            at: self.pos,
                            detail: format!(
                                "unknown key {other:?} — a phase row's fields are phase, median_blocks and median_bytes"
                            ),
                        });
                    }
                }
            }
            rows.push(AllocSweepPhaseRow {
                phase: Self::require(phase, "phase")?,
                median_blocks: Self::require(blocks, "median_blocks")?,
                median_bytes: Self::require(bytes, "median_bytes")?,
            });
            match self.peek()? {
                b',' => {
                    self.pos += 1;
                    if self.peek()? == b']' {
                        return self.invalid("trailing comma in the phases array");
                    }
                }
                b']' => {
                    self.pos += 1;
                    return Ok(rows);
                }
                other => {
                    return self.invalid(format!("expected ',' or ']', found {:?}", other as char));
                }
            }
        }
    }
}

/// One allocation row's paired move: the phase, either nightly's median
/// block and byte counts (the side a nightly lacks rides `None`), and
/// the signed permille moves when both sides rode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocSweepPhaseDelta {
    /// The phase (the M54 vocabulary).
    pub phase: Phase,
    /// The previous nightly's median blocks (`None` when new).
    pub previous_blocks: Option<u64>,
    /// The current nightly's median blocks (`None` when gone).
    pub current_blocks: Option<u64>,
    /// The blocks' signed move, in permille (`None` when one side is
    /// absent).
    pub blocks_permille: Option<i64>,
    /// The previous nightly's median bytes (`None` when new).
    pub previous_bytes: Option<u64>,
    /// The current nightly's median bytes (`None` when gone).
    pub current_bytes: Option<u64>,
    /// The bytes' signed move, in permille (`None` when one side is
    /// absent).
    pub bytes_permille: Option<i64>,
}

/// The stored allocation ledgers' comparison (§9.3: "vs baselines"): one
/// shape's own history, the median counted wall and the per-phase rows
/// paired by token, the moves in signed permille — integer math, no
/// float rounding. The current ledger's phase order leads; a phase the
/// previous nightly lacked rides `None` previous sides, a phase it lost
/// trails the paired rows with `None` current sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocSweepDelta {
    /// The shape's name (the ledgers' shared label).
    pub label: String,
    /// The run counts: the previous and the current nightly's.
    pub runs: (usize, usize),
    /// The median counted wall's move.
    pub median_wall: SweepBandDelta,
    /// One row per phase, the current order leading, the lost phases
    /// trailing.
    pub phases: Vec<AllocSweepPhaseDelta>,
}

impl AllocSweepDelta {
    /// Compares one shape's own allocation history: the previous
    /// nightly's stored ledger beside the current one's. The labels must
    /// match (a cross-shape comparison refuses with both names); the
    /// phases pair by token — the current order leads, the lost phases
    /// trail.
    ///
    /// # Errors
    /// [`SweepError::LabelsDiffer`] when the two ledgers name different
    /// shapes.
    pub fn between(previous: &AllocLedger, current: &AllocLedger) -> Result<Self, SweepError> {
        if previous.label != current.label {
            return Err(SweepError::LabelsDiffer {
                previous: previous.label.clone(),
                current: current.label.clone(),
            });
        }
        let side = |rows: &[AllocSweepPhaseRow], phase: Phase, blocks: bool| {
            rows.iter().find(|r| r.phase == phase).map(|r| {
                if blocks {
                    r.median_blocks
                } else {
                    r.median_bytes
                }
            })
        };
        let mut phases = Vec::with_capacity(current.summary.phases.len());
        for row in &current.summary.phases {
            let prior_blocks = side(&previous.summary.phases, row.phase, true);
            let prior_bytes = side(&previous.summary.phases, row.phase, false);
            let (blocks_move, bytes_move) = match (prior_blocks, prior_bytes) {
                (Some(prior_b), Some(prior_by)) => (
                    Some(permille_move(prior_b, row.median_blocks)),
                    Some(permille_move(prior_by, row.median_bytes)),
                ),
                _ => (None, None),
            };
            phases.push(AllocSweepPhaseDelta {
                phase: row.phase,
                previous_blocks: prior_blocks,
                current_blocks: Some(row.median_blocks),
                blocks_permille: blocks_move,
                previous_bytes: prior_bytes,
                current_bytes: Some(row.median_bytes),
                bytes_permille: bytes_move,
            });
        }
        for row in &previous.summary.phases {
            if !current.summary.phases.iter().any(|p| p.phase == row.phase) {
                phases.push(AllocSweepPhaseDelta {
                    phase: row.phase,
                    previous_blocks: Some(row.median_blocks),
                    current_blocks: None,
                    blocks_permille: None,
                    previous_bytes: Some(row.median_bytes),
                    current_bytes: None,
                    bytes_permille: None,
                });
            }
        }
        Ok(Self {
            label: current.label.clone(),
            runs: (previous.runs, current.runs),
            median_wall: band_delta(
                previous.summary.median_wall_us,
                current.summary.median_wall_us,
            ),
            phases,
        })
    }

    /// Renders the deterministic text face: the shape and the run pair,
    /// the counted wall's move and one row per phase — the chart's face
    /// beside the stored JSON lines. A new phase renders its counts
    /// alone; a lost phase renders the previous counts alone.
    ///
    /// # Panics
    /// Never: a paired phase row carries both sides by construction (the
    /// `expect` guards an invariant [`AllocSweepDelta::between`] builds
    /// — the arm is unreachable, and the `None`-sided rows take the
    /// other arms).
    #[must_use]
    pub fn render(&self) -> String {
        let mut s = String::with_capacity(96 + self.phases.len() * 64);
        let _ = writeln!(
            s,
            "the allocation-sweep delta: {} ({} runs → {} runs)",
            self.label, self.runs.0, self.runs.1,
        );
        let _ = writeln!(
            s,
            "  median wall  {} → {}   ({:+}‰)",
            crate::time_report::wall_text(Duration::from_micros(self.median_wall.previous_us)),
            crate::time_report::wall_text(Duration::from_micros(self.median_wall.current_us)),
            self.median_wall.permille,
        );
        for row in &self.phases {
            match (row.previous_blocks, row.current_blocks) {
                (Some(p), Some(c)) => {
                    let _ = writeln!(
                        s,
                        "  {:<14} {:>6} → {:>6} blocks   ({:+}‰)",
                        row.phase.as_str(),
                        p,
                        c,
                        row.blocks_permille.expect("both sides rode"),
                    );
                }
                (None, Some(c)) => {
                    let _ = writeln!(s, "  {:<14} (new) → {:>6} blocks", row.phase.as_str(), c);
                }
                (Some(p), None) => {
                    let _ = writeln!(s, "  {:<14} {:>6} → (gone) blocks", row.phase.as_str(), p);
                }
                (None, None) => {}
            }
        }
        s
    }

    /// Renders the delta as the deterministic compact JSON line: fixed
    /// key order, one line, the report-JSON escape rules (the label
    /// rides [`crate::map::escape_json`]). A new or lost phase's absent
    /// sides ride `null` — the chart reads the pairing.
    #[must_use]
    pub fn render_json(&self) -> String {
        let side = |v: Option<u64>| match v {
            Some(n) => n.to_string(),
            None => "null".to_string(),
        };
        let mut s = String::with_capacity(128 + self.phases.len() * 112);
        let median_wall = format!(
            "{{\"previous_us\":{},\"current_us\":{},\"permille\":{}}}",
            self.median_wall.previous_us, self.median_wall.current_us, self.median_wall.permille
        );
        let _ = write!(
            s,
            "{{\"label\":{},\"runs\":{{\"previous\":{},\"current\":{}}},\"median_wall\":{},\"phases\":[",
            crate::map::escape_json(&self.label),
            self.runs.0,
            self.runs.1,
            median_wall,
        );
        for (i, row) in self.phases.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let perm = |v: Option<i64>| match v {
                Some(p) => p.to_string(),
                None => "null".to_string(),
            };
            let _ = write!(
                s,
                "{{\"phase\":\"{}\",\"previous_blocks\":{},\"current_blocks\":{},\"blocks_permille\":{},\"previous_bytes\":{},\"current_bytes\":{},\"bytes_permille\":{}}}",
                row.phase.as_str(),
                side(row.previous_blocks),
                side(row.current_blocks),
                perm(row.blocks_permille),
                side(row.previous_bytes),
                side(row.current_bytes),
                perm(row.bytes_permille),
            );
        }
        s.push_str("]}");
        s
    }
}

// ── The instruction lane (§9.3 bullet 1: "instruction counts and
//    cache-miss counts on a fixed corpus (`perf stat` or valgrind-class
//    tooling on Linux)" — the per-PR job's instruction half, the
//    allocation half's sibling) ───────────────────────────────────────
//
// The wall lane measures how long the passes took and the allocation
// lane measures what they allocated; the instruction lane measures how
// much machine they executed — the plan's noise-resistant signal, the
// one a dev-class runner carries (the plan names valgrind-class
// tooling for exactly this: callgrind's instrumentation needs no
// performance monitors, the way DHAT needed none for the allocation
// half). The lane rides the [`crate::instr_count`] seam: the seat is
// the caller's (the callgrind out-file face the measurement binaries
// parse, or any [`crate::instr_count::InstrSource`] a consumer counts
// through), the windows are the gated runs' own — the sample pair
// brackets the link, the gate's own work never rides the count — and
// the reduction, the stored ledger and the comparison ride the same
// conventions the other two lanes carry (the lower median, the one
// JSON line, the rigid reader, the signed permille).
//
// The plan's regression rule prices this lane's delta: "A PR that
// regresses any pass's instruction count by > 3% needs an explicit
// waiver" — [`InstrSweepDelta::WAIVER_PERMILLE`] is that threshold, the
// whole-window band and the per-phase rows both price against it, and
// the delta names the waiver when a move crosses it.

/// One instruction-lane run: the run's wall clock (the counted lane's
/// own — the sample pair's bracketing rides it), the run's whole-window
/// instruction count (the seat's own sample pair, the gate's work
/// outside the window), and the run's per-pass windows (the collector's
/// rows — the per-pass attribution the lane's ledger named; a seat that
/// can attribute in-process prices them, a seat that cannot records
/// measured zeros).
#[derive(Debug, Clone)]
pub struct InstrSweepSample {
    /// The run's wall clock.
    pub wall: Duration,
    /// The run's whole-window snapshot (the seat's window: the
    /// instruction count the plan prices, the cache-miss families
    /// beside it).
    pub snapshot: InstrSnapshot,
    /// The run's per-pass instruction windows (the
    /// [`crate::instr_count::InstrCollector`]'s rows, link order).
    pub report: InstrReport,
}

/// One phase's reduced instruction row: the phase and its per-run
/// median counts, all four families, the lower-median rule (integer
/// exact, no float rounding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstrSweepPhaseRow {
    /// The phase (the M54 vocabulary — [`Phase::as_str`] is the token).
    pub phase: Phase,
    /// The phase's per-run median instruction count.
    pub median_instructions: u64,
    /// The phase's per-run median L1 instruction misses.
    pub median_i1_misses: u64,
    /// The phase's per-run median L1 data misses.
    pub median_d1_misses: u64,
    /// The phase's per-run median last-level misses.
    pub median_ll_misses: u64,
}

/// One phase's reduced instruction row — the lane's summary carries the
/// run set's medians (the §9.3 face a build system renders, stores and
/// diffs; the counts price the whole corpus, "on a fixed corpus" the
/// plan's own wording) beside one reduced row per phase (the per-pass
/// attribution the lane's ledger named).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstrSweepSummary {
    /// The runs the reduction read.
    pub runs: usize,
    /// The median run wall, in µs.
    pub median_wall_us: u64,
    /// The median run's whole-window instruction count.
    pub median_instructions: u64,
    /// The median run's whole-window L1 instruction misses.
    pub median_i1_misses: u64,
    /// The median run's whole-window L1 data misses.
    pub median_d1_misses: u64,
    /// The median run's whole-window last-level misses.
    pub median_ll_misses: u64,
    /// One reduced row per phase, in first-seen (link) order — the
    /// runs' per-pass windows' medians (empty when no run's seat
    /// attributed).
    pub phases: Vec<InstrSweepPhaseRow>,
}

/// The instruction lane's outcome: every run's sample plus the
/// reduction over the run set.
#[derive(Debug, Clone)]
pub struct InstrSweepOutcome {
    /// The shape's name (the plan's label).
    pub label: String,
    /// The run count (the plan's).
    pub runs: usize,
    /// One sample per run, in run order.
    pub samples: Vec<InstrSweepSample>,
    /// The reduction over the samples.
    pub summary: InstrSweepSummary,
}

/// The instruction lane's stored face: the label, the run count and the
/// reduced summary — the data [`parse_instr_ledger`] restores from the
/// JSON line [`instr_ledger_json`] emits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstrLedger {
    /// The shape's name, verbatim.
    pub label: String,
    /// The run count.
    pub runs: usize,
    /// The reduced summary.
    pub summary: InstrSweepSummary,
}

/// Reduces the instruction lane's recorded runs into its summary: the
/// median wall beside the median whole-window count, both riding the
/// lower-median rule, and one reduced row per phase (the runs' per-pass
/// windows' medians, first-seen link order — each family riding the
/// lower median). Pure: the same samples answer the same summary, so a
/// gate pins it without a seat.
#[must_use]
pub fn reduce_instrs(label: &str, samples: &[InstrSweepSample]) -> InstrSweepSummary {
    let _ = label;
    let mut walls: Vec<u64> = samples.iter().map(|s| wall_us(s.wall)).collect();
    walls.sort_unstable();
    let mut counts: Vec<u64> = samples.iter().map(|s| s.snapshot.instructions).collect();
    counts.sort_unstable();
    let mut i1s: Vec<u64> = samples.iter().map(|s| s.snapshot.i1_misses).collect();
    i1s.sort_unstable();
    let mut d1s: Vec<u64> = samples.iter().map(|s| s.snapshot.d1_misses).collect();
    d1s.sort_unstable();
    let mut lls: Vec<u64> = samples.iter().map(|s| s.snapshot.ll_misses).collect();
    lls.sort_unstable();
    // The per-pass rows: the runs' windows grouped by phase, in
    // first-seen (link) order — the same grouping rule the allocation
    // lane's reduction rides.
    let mut phases: Vec<Phase> = Vec::new();
    let mut per_phase: Vec<Vec<InstrSnapshot>> = Vec::new();
    for s in samples {
        for r in &s.report.rows {
            if let Some(i) = phases.iter().position(|p| *p == r.phase) {
                per_phase[i].push(r.snapshot);
            } else {
                phases.push(r.phase);
                per_phase.push(vec![r.snapshot]);
            }
        }
    }
    let rows = phases
        .drain(..)
        .zip(per_phase.drain(..))
        .map(|(phase, windows)| {
            let mut instructions: Vec<u64> = windows.iter().map(|w| w.instructions).collect();
            instructions.sort_unstable();
            let mut i1: Vec<u64> = windows.iter().map(|w| w.i1_misses).collect();
            i1.sort_unstable();
            let mut d1: Vec<u64> = windows.iter().map(|w| w.d1_misses).collect();
            d1.sort_unstable();
            let mut ll: Vec<u64> = windows.iter().map(|w| w.ll_misses).collect();
            ll.sort_unstable();
            InstrSweepPhaseRow {
                phase,
                median_instructions: lower_median(&instructions),
                median_i1_misses: lower_median(&i1),
                median_d1_misses: lower_median(&d1),
                median_ll_misses: lower_median(&ll),
            }
        })
        .collect();
    InstrSweepSummary {
        runs: samples.len(),
        median_wall_us: lower_median(&walls),
        median_instructions: lower_median(&counts),
        median_i1_misses: lower_median(&i1s),
        median_d1_misses: lower_median(&d1s),
        median_ll_misses: lower_median(&lls),
        phases: rows,
    }
}

/// Runs the pipeline `plan.runs` times over one corpus under an
/// instruction seat — the instruction lane's gated sweep. Each run's
/// whole-window count is the seat's own sample pair (the window opens
/// before the link and closes before the gate — the gate's own work
/// never rides the count), and each run's per-pass windows ride the
/// instruction collector subscribed beside the time collector (the
/// observer-pair shape — one event stream, both faces; the observed
/// pipeline is the same pipeline, the M54 parity contract). A seat that
/// cannot sample mid-run records measured zeros for its rows — never
/// fabricated counts — and a refused run records nothing. §9.3's
/// correctness half: the lane never records an ungated measurement.
///
/// # Errors
/// [`SweepError::Runs`] on a zero-run plan, [`SweepError::Link`] when a
/// run's link refuses (the pipeline's own wording), and
/// [`SweepError::Gate`] when a run's gate refuses (the gate's own
/// wording, the run named).
pub fn run_instr_sweep(
    inputs: &[LinkInput],
    archives: &[LinkArchive],
    cfg: &LinkConfig,
    parallel: Parallelism,
    plan: &SweepPlan,
    gate: &mut dyn SweepRunGate,
    instr: &dyn InstrSource,
) -> Result<InstrSweepOutcome, SweepError> {
    if plan.runs == 0 {
        return Err(SweepError::Runs { runs: plan.runs });
    }
    let mut samples = Vec::with_capacity(plan.runs);
    for run in 0..plan.runs {
        let before = instr.sample();
        let mut time = TimeCollector::default();
        let mut instrs = InstrCollector::new(instr);
        let mut pair = ObserverPair::new(&mut time, &mut instrs);
        let started = Instant::now();
        let result = link_observed(inputs, archives, cfg, parallel, None, &mut pair);
        let wall = started.elapsed();
        let result = result?;
        let after = instr.sample();
        let snapshot = after.window_since(before);
        let report = instrs.finish();
        gate.on_run(run, &result)
            .map_err(|reason| SweepError::Gate { run, reason })?;
        samples.push(InstrSweepSample {
            wall,
            snapshot,
            report,
        });
    }
    let summary = reduce_instrs(&plan.label, &samples);
    Ok(InstrSweepOutcome {
        label: plan.label.clone(),
        runs: plan.runs,
        samples,
        summary,
    })
}

impl InstrSweepOutcome {
    /// The stored face: the label, the run count and the summary.
    #[must_use]
    pub fn ledger(&self) -> InstrLedger {
        InstrLedger {
            label: self.label.clone(),
            runs: self.runs,
            summary: self.summary.clone(),
        }
    }

    /// Renders the deterministic text face: the shape, the run count,
    /// the median wall beside the median count, one row per phase — the
    /// §9.3 face a human reads beside the stored JSON line. The walls
    /// render through the time-report's own table (the crate's one copy
    /// of the wall text).
    #[must_use]
    pub fn render(&self) -> String {
        let mut s = String::with_capacity(96 + self.summary.phases.len() * 56);
        let _ = writeln!(
            s,
            "the instruction sweep: {} — {} runs",
            self.label, self.runs
        );
        let _ = writeln!(
            s,
            "  median wall          {}",
            crate::time_report::wall_text(Duration::from_micros(self.summary.median_wall_us)),
        );
        let _ = writeln!(
            s,
            "  median instructions  {}",
            self.summary.median_instructions
        );
        let _ = writeln!(
            s,
            "  median i1 misses     {}   (L1 instruction fetches)",
            self.summary.median_i1_misses
        );
        let _ = writeln!(
            s,
            "  median d1 misses     {}   (L1 data reads + writes)",
            self.summary.median_d1_misses
        );
        let _ = writeln!(
            s,
            "  median ll misses     {}   (last-level)",
            self.summary.median_ll_misses
        );
        for row in &self.summary.phases {
            let _ = writeln!(
                s,
                "  {:<14} {:>10} instr {:>8} i1 {:>8} d1 {:>8} ll",
                row.phase.as_str(),
                row.median_instructions,
                row.median_i1_misses,
                row.median_d1_misses,
                row.median_ll_misses,
            );
        }
        s
    }
}

/// Renders the instruction ledger's JSON line: fixed key order, one
/// line, the report-JSON escape rules (the label rides
/// [`crate::map::escape_json`]; the counts ride whole numbers; the
/// per-phase rows ride after the whole-window medians — empty when no
/// run's seat attributed, the out-file face's honest shape).
#[must_use]
pub fn instr_ledger_json(label: &str, runs: usize, summary: &InstrSweepSummary) -> String {
    let mut s = String::with_capacity(160 + summary.phases.len() * 96);
    let _ = write!(
        s,
        "{{\"label\":{},\"runs\":{},\"median_wall_us\":{},\"median_instructions\":{},\"median_i1_misses\":{},\"median_d1_misses\":{},\"median_ll_misses\":{},\"phases\":[",
        crate::map::escape_json(label),
        runs,
        summary.median_wall_us,
        summary.median_instructions,
        summary.median_i1_misses,
        summary.median_d1_misses,
        summary.median_ll_misses,
    );
    for (i, row) in summary.phases.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(
            s,
            "{{\"phase\":\"{}\",\"median_instructions\":{},\"median_i1_misses\":{},\"median_d1_misses\":{},\"median_ll_misses\":{}}}",
            row.phase.as_str(),
            row.median_instructions,
            row.median_i1_misses,
            row.median_d1_misses,
            row.median_ll_misses,
        );
    }
    s.push_str("]}");
    s
}

/// Writes the instruction ledger file: the JSON line plus a trailing
/// newline. The write refuses an existing path (the nightly job writes
/// one per-shape path per run) and creates the parent directories.
///
/// # Errors
/// [`SweepError::Exists`] when the path exists, [`SweepError::Io`] when
/// the filesystem refuses the write.
pub fn write_instr_ledger(
    label: &str,
    runs: usize,
    summary: &InstrSweepSummary,
    path: &Path,
) -> Result<u64, SweepError> {
    if path.exists() {
        return Err(SweepError::Exists {
            path: path.display().to_string(),
        });
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| SweepError::Io {
            path: path.display().to_string(),
            source,
        })?;
    }
    let mut line = instr_ledger_json(label, runs, summary);
    line.push('\n');
    std::fs::write(path, line.as_bytes()).map_err(|source| SweepError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(line.len() as u64)
}

/// Parses the instruction ledger JSON the writer emits — the same rigid
/// schema any conforming writer produces (keys in any order, the
/// ledger's exact fields, no floats, no trailing commas). The reader
/// restores the writer's data exactly: the round-trip is gated in
/// `tests/instr_sweep.rs`.
///
/// # Errors
/// [`SweepError::Ledger`] on a malformed document (byte-positioned), on
/// unknown, duplicate or missing keys.
pub fn parse_instr_ledger(raw: &str) -> Result<InstrLedger, SweepError> {
    let mut rd = SweepLedgerReader {
        s: raw.as_bytes(),
        pos: 0,
    };
    let ledger = rd.parse_instr_ledger()?;
    rd.skip_ws();
    if rd.pos != rd.s.len() {
        return rd.invalid("trailing bytes after the ledger object");
    }
    Ok(ledger)
}

impl SweepLedgerReader<'_> {
    /// The instruction ledger object: the writer's fields, any order,
    /// each at most once, none missing (the per-phase rows array
    /// included — the writer always writes it, empty when no run's seat
    /// attributed).
    fn parse_instr_ledger(&mut self) -> Result<InstrLedger, SweepError> {
        self.expect(b'{')?;
        let mut label: Option<String> = None;
        let mut runs: Option<usize> = None;
        let mut median: Option<u64> = None;
        let mut instructions: Option<u64> = None;
        let mut i1: Option<u64> = None;
        let mut d1: Option<u64> = None;
        let mut ll: Option<u64> = None;
        let mut phases: Option<Vec<InstrSweepPhaseRow>> = None;
        let mut first = true;
        while let Some(key) = self.next_key(first)? {
            first = false;
            match key.as_str() {
                "label" => Self::set(self.pos, &mut label, "label", self.parse_string()?)?,
                "runs" => {
                    let raw = self.parse_u64()?;
                    let count = usize::try_from(raw).map_err(|_| SweepError::Ledger {
                        at: self.pos,
                        detail: format!("{raw} exceeds usize"),
                    })?;
                    Self::set(self.pos, &mut runs, "runs", count)?;
                }
                "median_wall_us" => {
                    Self::set(self.pos, &mut median, "median_wall_us", self.parse_u64()?)?;
                }
                "median_instructions" => {
                    Self::set(
                        self.pos,
                        &mut instructions,
                        "median_instructions",
                        self.parse_u64()?,
                    )?;
                }
                "median_i1_misses" => {
                    Self::set(self.pos, &mut i1, "median_i1_misses", self.parse_u64()?)?;
                }
                "median_d1_misses" => {
                    Self::set(self.pos, &mut d1, "median_d1_misses", self.parse_u64()?)?;
                }
                "median_ll_misses" => {
                    Self::set(self.pos, &mut ll, "median_ll_misses", self.parse_u64()?)?;
                }
                "phases" => {
                    Self::set(self.pos, &mut phases, "phases", self.parse_instr_phases()?)?;
                }
                other => {
                    return Err(SweepError::Ledger {
                        at: self.pos,
                        detail: format!(
                            "unknown key {other:?} — the instruction ledger's fields are the writer's"
                        ),
                    });
                }
            }
        }
        let runs = Self::require(runs, "runs")?;
        Ok(InstrLedger {
            label: Self::require(label, "label")?,
            runs,
            summary: InstrSweepSummary {
                runs,
                median_wall_us: Self::require(median, "median_wall_us")?,
                median_instructions: Self::require(instructions, "median_instructions")?,
                median_i1_misses: Self::require(i1, "median_i1_misses")?,
                median_d1_misses: Self::require(d1, "median_d1_misses")?,
                median_ll_misses: Self::require(ll, "median_ll_misses")?,
                phases: Self::require(phases, "phases")?,
            },
        })
    }

    /// The instruction phases array: one
    /// `{"phase":…,"median_instructions":…,"median_i1_misses":…,
    /// "median_d1_misses":…,"median_ll_misses":…}` row per reduced
    /// phase, the M54 tokens.
    fn parse_instr_phases(&mut self) -> Result<Vec<InstrSweepPhaseRow>, SweepError> {
        self.expect(b'[')?;
        let mut rows = Vec::new();
        if self.peek()? == b']' {
            self.pos += 1;
            return Ok(rows);
        }
        loop {
            self.expect(b'{')?;
            let mut phase: Option<Phase> = None;
            let mut instructions: Option<u64> = None;
            let mut i1: Option<u64> = None;
            let mut d1: Option<u64> = None;
            let mut ll: Option<u64> = None;
            let mut first = true;
            while let Some(key) = self.next_key(first)? {
                first = false;
                match key.as_str() {
                    "phase" => {
                        let token = self.parse_string()?;
                        match Phase::from_token(&token) {
                            Some(p) => Self::set(self.pos, &mut phase, "phase", p)?,
                            None => {
                                return Err(SweepError::Ledger {
                                    at: self.pos,
                                    detail: format!(
                                        "unknown phase token {token:?} — the M54 vocabulary names the phases"
                                    ),
                                });
                            }
                        }
                    }
                    "median_instructions" => {
                        Self::set(
                            self.pos,
                            &mut instructions,
                            "median_instructions",
                            self.parse_u64()?,
                        )?;
                    }
                    "median_i1_misses" => {
                        Self::set(self.pos, &mut i1, "median_i1_misses", self.parse_u64()?)?;
                    }
                    "median_d1_misses" => {
                        Self::set(self.pos, &mut d1, "median_d1_misses", self.parse_u64()?)?;
                    }
                    "median_ll_misses" => {
                        Self::set(self.pos, &mut ll, "median_ll_misses", self.parse_u64()?)?;
                    }
                    other => {
                        return Err(SweepError::Ledger {
                            at: self.pos,
                            detail: format!(
                                "unknown key {other:?} — a phase row's fields are the phase token and the four median counts"
                            ),
                        });
                    }
                }
            }
            rows.push(InstrSweepPhaseRow {
                phase: Self::require(phase, "phase")?,
                median_instructions: Self::require(instructions, "median_instructions")?,
                median_i1_misses: Self::require(i1, "median_i1_misses")?,
                median_d1_misses: Self::require(d1, "median_d1_misses")?,
                median_ll_misses: Self::require(ll, "median_ll_misses")?,
            });
            match self.peek()? {
                b',' => {
                    self.pos += 1;
                    if self.peek()? == b']' {
                        return self.invalid("trailing comma in the phases array");
                    }
                }
                b']' => {
                    self.pos += 1;
                    return Ok(rows);
                }
                other => {
                    return self.invalid(format!("expected ',' or ']', found {:?}", other as char));
                }
            }
        }
    }
}

/// One count band's paired move: the two sides and their signed move in
/// permille — integer math, no float rounding. The counts' own band
/// (the walls' band rides [`SweepBandDelta`]'s µs-named fields; a
/// count is not a wall).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstrBandDelta {
    /// The previous nightly's count.
    pub previous: u64,
    /// The current nightly's count.
    pub current: u64,
    /// The signed move, in permille.
    pub permille: i64,
}

/// One phase's paired instruction move: the phase, either nightly's
/// median instruction count (the side a nightly lacks rides `None`),
/// and the signed permille move when both sides rode. The plan's
/// regression rule prices the instruction count — "A PR that regresses
/// any pass's instruction count by > 3% needs an explicit waiver" — so
/// the phase rows carry the count family; the cache-miss families stay
/// the whole-window bands' (the §9.3 bullet prices them on the corpus,
/// not per pass).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstrSweepPhaseDelta {
    /// The phase (the M54 vocabulary).
    pub phase: Phase,
    /// The previous nightly's median instruction count (`None` when
    /// new).
    pub previous_instructions: Option<u64>,
    /// The current nightly's median instruction count (`None` when
    /// gone).
    pub current_instructions: Option<u64>,
    /// The instruction count's signed move, in permille (`None` when
    /// one side is absent).
    pub instructions_permille: Option<i64>,
}

/// The stored instruction ledgers' comparison (§9.3: "vs baselines" and
/// the bullet's own regression rule): one shape's own history, the
/// median wall's move (the µs band) beside the instruction count's move
/// (the count band) and one paired row per phase — the move in signed
/// permille, integer math. The current ledger's phase order leads; a
/// phase the previous nightly lacked rides `None` previous sides, a
/// phase it lost trails the paired rows with `None` current sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstrSweepDelta {
    /// The shape's name (the ledgers' shared label).
    pub label: String,
    /// The run counts: the previous and the current nightly's.
    pub runs: (usize, usize),
    /// The median wall's move.
    pub median_wall: SweepBandDelta,
    /// The instruction count's move (the waiver rule's whole-window
    /// face).
    pub instructions: InstrBandDelta,
    /// The L1 instruction misses' move.
    pub i1_misses: InstrBandDelta,
    /// The L1 data misses' move.
    pub d1_misses: InstrBandDelta,
    /// The last-level misses' move.
    pub ll_misses: InstrBandDelta,
    /// One row per phase, the current order leading, the lost phases
    /// trailing (the per-pass face the plan's "any pass's" rule prices).
    pub phases: Vec<InstrSweepPhaseDelta>,
}

impl InstrSweepDelta {
    /// The plan's own threshold (§9.3's first bullet: "A PR that
    /// regresses any pass's instruction count by > 3% needs an explicit
    /// waiver") — 30 permille, the count band's move pricing against
    /// it.
    pub const WAIVER_PERMILLE: i64 = 30;

    /// Compares one shape's own instruction history: the previous
    /// nightly's stored ledger beside the current one's. The labels
    /// must match (a cross-shape comparison refuses with both names);
    /// the phases pair by token — the current order leads, the lost
    /// phases trail.
    ///
    /// # Errors
    /// [`SweepError::LabelsDiffer`] when the two ledgers name different
    /// shapes.
    pub fn between(previous: &InstrLedger, current: &InstrLedger) -> Result<Self, SweepError> {
        if previous.label != current.label {
            return Err(SweepError::LabelsDiffer {
                previous: previous.label.clone(),
                current: current.label.clone(),
            });
        }
        let count_band = |previous_count: u64, current_count: u64| InstrBandDelta {
            previous: previous_count,
            current: current_count,
            permille: permille_move(previous_count, current_count),
        };
        let prior = |phase: Phase| {
            previous
                .summary
                .phases
                .iter()
                .find(|r| r.phase == phase)
                .map(|r| r.median_instructions)
        };
        let mut phases = Vec::with_capacity(current.summary.phases.len());
        for row in &current.summary.phases {
            let prior_instructions = prior(row.phase);
            let phase_move = prior_instructions.map(|p| permille_move(p, row.median_instructions));
            phases.push(InstrSweepPhaseDelta {
                phase: row.phase,
                previous_instructions: prior_instructions,
                current_instructions: Some(row.median_instructions),
                instructions_permille: phase_move,
            });
        }
        for row in &previous.summary.phases {
            if !current.summary.phases.iter().any(|p| p.phase == row.phase) {
                phases.push(InstrSweepPhaseDelta {
                    phase: row.phase,
                    previous_instructions: Some(row.median_instructions),
                    current_instructions: None,
                    instructions_permille: None,
                });
            }
        }
        Ok(Self {
            label: current.label.clone(),
            runs: (previous.runs, current.runs),
            median_wall: band_delta(
                previous.summary.median_wall_us,
                current.summary.median_wall_us,
            ),
            instructions: count_band(
                previous.summary.median_instructions,
                current.summary.median_instructions,
            ),
            i1_misses: count_band(
                previous.summary.median_i1_misses,
                current.summary.median_i1_misses,
            ),
            d1_misses: count_band(
                previous.summary.median_d1_misses,
                current.summary.median_d1_misses,
            ),
            ll_misses: count_band(
                previous.summary.median_ll_misses,
                current.summary.median_ll_misses,
            ),
            phases,
        })
    }

    /// The plan's waiver rule: the instruction count's move crossed the
    /// plan's 3 % line — the regression needs an explicit waiver. The
    /// rule prices ANY pass ("any pass's instruction count"), so a
    /// per-phase breach names the waiver beside the whole-window one.
    /// An improvement (a negative move) never does.
    #[must_use]
    pub fn needs_waiver(&self) -> bool {
        self.instructions.permille > Self::WAIVER_PERMILLE
            || self.phases.iter().any(|p| {
                p.instructions_permille
                    .is_some_and(|m| m > Self::WAIVER_PERMILLE)
            })
    }

    /// Renders the deterministic text face: the shape and the run pair,
    /// the wall's move beside the count's move, one row per phase —
    /// and, when the plan's threshold crossed, the waiver the rule asks
    /// for, named. A new phase renders its count alone; a lost phase
    /// renders the previous count alone.
    ///
    /// # Panics
    /// Never: a paired phase row carries both sides by construction
    /// (the `expect` guards an invariant [`InstrSweepDelta::between`]
    /// builds — the arm is unreachable, and the `None`-sided rows take
    /// the other arms).
    #[must_use]
    pub fn render(&self) -> String {
        let mut s = String::with_capacity(160 + self.phases.len() * 48);
        let _ = writeln!(
            s,
            "the instruction-sweep delta: {} ({} runs → {} runs)",
            self.label, self.runs.0, self.runs.1,
        );
        let _ = writeln!(
            s,
            "  median wall          {} → {}   ({:+}‰)",
            crate::time_report::wall_text(Duration::from_micros(self.median_wall.previous_us)),
            crate::time_report::wall_text(Duration::from_micros(self.median_wall.current_us)),
            self.median_wall.permille,
        );
        let _ = writeln!(
            s,
            "  instructions         {} → {}   ({:+}‰)",
            self.instructions.previous, self.instructions.current, self.instructions.permille,
        );
        let _ = writeln!(
            s,
            "  i1 misses            {} → {}   ({:+}‰)",
            self.i1_misses.previous, self.i1_misses.current, self.i1_misses.permille,
        );
        let _ = writeln!(
            s,
            "  d1 misses            {} → {}   ({:+}‰)",
            self.d1_misses.previous, self.d1_misses.current, self.d1_misses.permille,
        );
        let _ = writeln!(
            s,
            "  ll misses            {} → {}   ({:+}‰)",
            self.ll_misses.previous, self.ll_misses.current, self.ll_misses.permille,
        );
        for row in &self.phases {
            match (row.previous_instructions, row.current_instructions) {
                (Some(p), Some(c)) => {
                    let _ = writeln!(
                        s,
                        "  {:<14} {:>6} → {:>6} instr   ({:+}‰)",
                        row.phase.as_str(),
                        p,
                        c,
                        row.instructions_permille.expect("both sides rode"),
                    );
                }
                (None, Some(c)) => {
                    let _ = writeln!(s, "  {:<14} (new) → {:>6} instr", row.phase.as_str(), c);
                }
                (Some(p), None) => {
                    let _ = writeln!(s, "  {:<14} {:>6} → (gone) instr", row.phase.as_str(), p);
                }
                (None, None) => {}
            }
        }
        if self.needs_waiver() {
            let _ = writeln!(
                s,
                "  waiver needed: the instruction count moved past the plan's > 3 % waiver \
                 line (§9.3 prices any pass's count — the whole-window band beside the \
                 per-phase rows)",
            );
        }
        s
    }

    /// Renders the delta as the deterministic compact JSON line: fixed
    /// key order, one line, the report-JSON escape rules (the label
    /// rides [`crate::map::escape_json`]). A new or lost phase's absent
    /// sides ride `null` — the chart reads the pairing.
    #[must_use]
    pub fn render_json(&self) -> String {
        let band = |b: &InstrBandDelta| {
            format!(
                "{{\"previous\":{},\"current\":{},\"permille\":{}}}",
                b.previous, b.current, b.permille
            )
        };
        let side = |v: Option<u64>| match v {
            Some(n) => n.to_string(),
            None => "null".to_string(),
        };
        let perm = |v: Option<i64>| match v {
            Some(p) => p.to_string(),
            None => "null".to_string(),
        };
        let mut s = String::with_capacity(288 + self.phases.len() * 112);
        let _ = write!(
            s,
            "{{\"label\":{},\"runs\":{{\"previous\":{},\"current\":{}}},\"median_wall\":{{\"previous_us\":{},\"current_us\":{},\"permille\":{}}},\"instructions\":{},\"i1_misses\":{},\"d1_misses\":{},\"ll_misses\":{},\"phases\":[",
            crate::map::escape_json(&self.label),
            self.runs.0,
            self.runs.1,
            self.median_wall.previous_us,
            self.median_wall.current_us,
            self.median_wall.permille,
            band(&self.instructions),
            band(&self.i1_misses),
            band(&self.d1_misses),
            band(&self.ll_misses),
        );
        for (i, row) in self.phases.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "{{\"phase\":\"{}\",\"previous_instructions\":{},\"current_instructions\":{},\"instructions_permille\":{}}}",
                row.phase.as_str(),
                side(row.previous_instructions),
                side(row.current_instructions),
                perm(row.instructions_permille),
            );
        }
        s.push_str("]}");
        s
    }
}
