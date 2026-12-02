//! The instruction seam's per-pass attribution, runnable: the collector
//! that samples an instruction seat at every phase completion (the M54
//! observation seam — the face the instruction lane's ledger named as
//! its follow-up: "the per-pass attribution of the instruction counts")
//! walked beside one real observed link, both report faces rendered.
//!
//! The seat here is the shared-counters seat fed by the walk's own
//! bridge — a consumer that counts some other way (an in-process seat
//! fed by callgrind's client-request face, the runner with the
//! instrumentation in-process) prices real rows through the same
//! contract; a seat nothing feeds records measured zeros, never
//! fabricated counts. A build system drives this seam when it wants
//! the §9.3 instruction counts *per pass*: one row per phase, link
//! order, the pass's window — the text table a build system diffs and
//! the one-line JSON interchange (the M55/M58 conventions).
//!
//! ```sh
//! cargo run -p pgr-core --example instr_phases
//! ```

use pgr_core::instr_count::{InstrCollector, InstrReport};
use pgr_core::layout::LinkConfig;
use pgr_core::link::Parallelism;
use pgr_core::observe::{LinkObserver, Phase, PhaseDetail, PhaseEvent};
use pgr_fixtures::corpus::{CorpusPreset, CorpusSpec, build_corpus};

/// The segmented pipeline's phase sequence — the rows a real link
/// records, fired here by hand so the walk's seat prices every window.
const PHASES: [Phase; 7] = [
    Phase::Parse,
    Phase::ArchivePull,
    Phase::Intern,
    Phase::Resolve,
    Phase::Liveness,
    Phase::Fold,
    Phase::Layout,
];

fn main() {
    // The hand-fired face: the seat records each pass's own batch (the
    // caller's units — the seat aggregates, it does not interpret), the
    // collector closes each window at the phase completion, and the
    // report renders both faces.
    let seat = pgr_core::instr_count::SharedInstrCounters::new();
    let mut collector = InstrCollector::new(&seat);
    for (i, phase) in PHASES.iter().enumerate() {
        // The pass bodies' counts grow toward the emit-side passes (the
        // walk's own shape — the numbers are the walk's, not a rule).
        seat.record_counts(1_000 * (i as u64 + 1), 10 * (i as u64 + 1), 8, 2);
        collector.on_phase(PhaseEvent {
            phase: *phase,
            detail: PhaseDetail::Objects { inputs: 8 },
            elapsed: std::time::Duration::from_micros(1),
        });
    }
    let report = collector.finish();
    print!("{}", report.render());
    println!("{}", report.render_json());

    // The live face: one generated corpus linked through the observed
    // pipeline, the collector riding it (the parity gate is the M54
    // seam's own contract — the counted link plans the identical
    // layout). The seat stays silent here — the rows ride measured
    // zeros, the honesty the gate matrices pin; a caller whose seat
    // counts in-process sees the link's real per-pass shape.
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
    let mut live = InstrCollector::new(&seat);
    let result = pgr_core::link_observed(&inputs, &[], &cfg, Parallelism::Auto, None, &mut live)
        .expect("the corpus links");
    let live_report: InstrReport = live.finish();
    println!(
        "the plan's whole image: {} bytes — the live walk recorded {} per-pass rows \
         (the silent seat's measured zeros; an in-process seat prices the link's own)",
        result.layout.file_size,
        live_report.rows.len(),
    );
}
