//! The §9.3 per-PR instruction-count seam, runnable: the valgrind-class
//! seat's own file face walked end to end — a callgrind out-file (the
//! format the instrumented run writes at process exit) parsed into the
//! seat contract's snapshot, the windows the arithmetic prices, and the
//! reader's typed refusals demonstrated — beside a real gated link
//! riding the shared-counters seat (the measured-zero honesty: a seat
//! nothing feeds records zeros, never fabricated counts).
//!
//! A build system drives this seam when it wants the §9.3 instruction
//! counts *as data*: the per-PR job's binary (the `xtask-instr` lane)
//! runs the gated runs under callgrind and parses each run's out-file
//! through [`pgr_core::instr_count::parse_callgrind_totals`], and this
//! walk is the seam's own shape.
//!
//! ```sh
//! cargo run -p pgr-core --example instr_report
//! ```

use pgr_core::instr_count::{
    CallgrindError, InstrSnapshot, InstrSource, SharedInstrCounters, parse_callgrind_totals,
};
use pgr_core::layout::{LinkConfig, OutputType};
use pgr_core::link::{LinkInput, Parallelism};
use pgr_fixtures::corpus::{CorpusPreset, CorpusSpec, build_corpus};

/// The shared-counters seat's bridge — the seat consumer's own glue
/// (the library never links or spawns valgrind: the driver's dependency
/// surface stays lean, perf doc §8). This file's bridge is the copy the
/// walk owns; the in-process seat rides the walk, the callgrind file
/// face rides the parse below.
struct SharedSeat(SharedInstrCounters);

impl InstrSource for SharedSeat {
    fn sample(&self) -> InstrSnapshot {
        self.0.snapshot()
    }
}

/// The callgrind out-file the walk parses: the format's own shape (the
/// header block, the events line naming the cost columns, the cost
/// lines, the part's totals) at a per-run file's proportions. A real
/// run's file is the instrumented process's own — written by callgrind
/// at exit, read here by the same reader.
const CALLGRIND_FIXTURE: &str = "\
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

fn main() {
    // The file face: the instrumented run's out-file parses into the
    // seat contract's snapshot — the count the per-PR job's ledger
    // stores.
    let snapshot =
        parse_callgrind_totals(CALLGRIND_FIXTURE).expect("the callgrind out-file parses");
    println!(
        "the callgrind out-file's run: {} instructions, {} i1 / {} d1 / {} ll misses \
         (the events header's columns, the families their sums)",
        snapshot.instructions, snapshot.i1_misses, snapshot.d1_misses, snapshot.ll_misses
    );
    let base = InstrSnapshot {
        instructions: 44_000_000,
        i1_misses: 96_120,
        d1_misses: 193_422,
        ll_misses: 29_836,
    };
    println!(
        "the window since the previous nightly's {}: {} instructions (the saturating          arithmetic the seats' windows ride)",
        base.instructions,
        snapshot.window_since(base).instructions,
    );

    // The reader's refusals, demonstrated (the typed errors the
    // malformed file names).
    for (name, bad) in [
        ("an empty file", ""),
        ("a header without totals", "events: Ir\n"),
        (
            "a header without the instruction counter",
            "events: Dr Dw\ntotals: 10 20\n",
        ),
    ] {
        let refused: Result<InstrSnapshot, CallgrindError> = parse_callgrind_totals(bad);
        println!(
            "the reader refuses {name}: {}",
            refused.expect_err("the fixture refuses")
        );
    }

    // The live face: one generated corpus linked through the pipeline,
    // the shared-counters seat sampled around the link (the same
    // sample pair the lane's runs bracket with). The seat stays silent
    // here — the windows ride measured zeros, the honesty the gate
    // matrices pin; a caller that counts some other way fills it.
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
    let cfg = LinkConfig {
        filetype: OutputType::Execute,
        ..LinkConfig::default()
    };
    let seat = SharedSeat(SharedInstrCounters::new());
    let before = seat.sample();
    let result = pgr_core::link_cached(&inputs, &[], &cfg, Parallelism::Auto, None)
        .expect("the corpus links");
    let after = seat.sample();
    println!(
        "the plan's whole image: {} bytes — the sampled window: {} instructions \
         (the silent seat's measured zero; the instrumented run's count is the \
         out-file face's own)",
        result.layout.file_size,
        after.window_since(before).instructions
    );
}
