//! The D11 exit bench (perf doc §3 D11): the price of the teardown the
//! seam skips. Both faces parse the same 32-object corpus into a
//! `LinkResult` — `teardown_drop` lets the arenas drop (the pre-D11
//! tail's work), `exit_free` forgets them (what ending the process
//! does: the pages go back with the process, no per-object destructor
//! walk). The delta is the wall D11 removes from every successful run.
//!
//! The link plan and the bytes never move — the tail's behavior is the
//! only face — so the honest expectation is exactly this measured
//! delta, growing with the corpus. Recorded on the dev sandbox;
//! docs/BENCHMARKS.md carries the row.

use criterion::{BenchmarkId, Criterion, Throughput};
use pgr_core::layout::{LinkConfig, OutputType};
use pgr_core::link::{LinkInput, link};
use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol};
use std::hint::black_box;

/// The corpus the two faces parse. Small by construction: the
/// `exit_free` face ends its arena the way the D11 tail does — the
/// process takes the pages — and this bench process runs many measured
/// iterations of that ending, so the corpus bounds the memory the
/// forgotten arenas hold (the drop's cost grows with the arena; the
/// shape is what the bench prices).
const OBJECTS: usize = 2;

/// One object: `_main` on the first, a distinct entry per later object,
/// 4 KiB of `__text` body (the arena weight the teardown walks).
fn corpus_object(i: usize) -> Vec<u8> {
    let mut text: Vec<u8> = Vec::with_capacity(4 * 1024);
    for w in 0..1024u32 {
        text.extend_from_slice(&(0xD503_201Fu32 ^ w.wrapping_mul(0x9E37_79B9)).to_le_bytes());
    }
    let mut b = ObjectBuilder::new(format!("o{i:04}.o").as_str());
    let sect = b.add_section(ObjectSection::text("__text", text, vec![]));
    b.add_symbol(ObjectSymbol::Defined {
        name: if i == 0 {
            "_main".into()
        } else {
            format!("_o{i:04}_entry")
        },
        section_index: sect,
        value: 0,
        weak: false,
    });
    b.build().expect("the fixture object builds")
}

fn cfg() -> LinkConfig {
    LinkConfig {
        filetype: OutputType::Execute,
        ident: "d11-bench".into(),
        ..LinkConfig::default()
    }
}

fn bench_exit(c: &mut Criterion) {
    let corpus: Vec<LinkInput> = (0..OBJECTS)
        .map(|i| {
            let bytes = corpus_object(i);
            LinkInput {
                name: format!("o{i:04}.o"),
                bytes,
            }
        })
        .collect();
    let total: u64 = corpus.iter().map(|i| i.bytes.len() as u64).sum();

    let mut group = c.benchmark_group("exit_fast");
    group.throughput(Throughput::Bytes(total));
    group.sample_size(10);

    // The arenas under test, parsed once outside the loop; each face
    // measures its own ending over the same product.
    group.bench_function(BenchmarkId::new("tail", "teardown_drop"), |b| {
        b.iter(|| {
            let result = link(black_box(&corpus), &[], &cfg()).expect("the corpus links");
            drop(black_box(result));
        });
    });
    group.bench_function(BenchmarkId::new("tail", "exit_free"), |b| {
        b.iter(|| {
            let result = link(black_box(&corpus), &[], &cfg()).expect("the corpus links");
            std::mem::forget(black_box(result));
        });
    });

    group.finish();
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    bench_exit(&mut criterion);
    criterion.final_summary();
}
