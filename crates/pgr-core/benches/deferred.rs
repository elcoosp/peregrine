//! D6 deferred-input-mapping bench (perf doc §3 D6): the Pass-1 front
//! half over an **on-disk** corpus, the bytes mapped eagerly (Pass 0
//! read every input before the first parse task ran) beside the bytes
//! deferred (Pass 0 records the window; the per-file task performs the
//! open+read in parallel with the parse — the D6 move). The honest
//! expectation is parity-to-win: the reads ride the pool instead of the
//! serial mapping pass, and the deferred face skips the per-input clone
//! the mapped face pays (the task owns its bytes).
//!
//! The corpus lives in a per-process scratch dir written once before the
//! benches run; both faces link the same 64 objects to one executable.
//! Recorded on the dev sandbox; docs/BENCHMARKS.md carries the row.

use criterion::{BenchmarkId, Criterion, Throughput};
use pgr_core::layout::{LinkConfig, OutputType};
use pgr_core::link::Parallelism;
use pgr_core::link::{DeferredInput, LinkInput, LinkSlot, link, link_slots};
use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol};
use std::hint::black_box;
use std::path::PathBuf;

/// The corpus the two faces share.
const OBJECTS: usize = 64;

/// One object: `_main` on the first, a distinct entry per later object,
/// 16 KiB of `__text` body (the read size the deferral moves).
fn corpus_object(i: usize) -> Vec<u8> {
    let mut text: Vec<u8> = Vec::with_capacity(16 * 1024);
    for w in 0..4096u32 {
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

/// Writes the corpus to a scratch dir; returns `(name, path, size)` —
/// the stat view Pass 0 records.
fn corpus_on_disk() -> Vec<(String, PathBuf, u64)> {
    let dir = std::env::temp_dir().join(format!("pgr_d6_bench_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the bench scratch dir builds");
    (0..OBJECTS)
        .map(|i| {
            let bytes = corpus_object(i);
            let path = dir.join(format!("o{i:04}.o"));
            std::fs::write(&path, &bytes).expect("the corpus file writes");
            let size = std::fs::metadata(&path).expect("the corpus stats").len();
            (format!("o{i:04}.o"), path, size)
        })
        .collect()
}

fn cfg() -> LinkConfig {
    LinkConfig {
        filetype: OutputType::Execute,
        ident: "d6-bench".into(),
        ..LinkConfig::default()
    }
}

fn bench_faces(c: &mut Criterion) {
    let files = corpus_on_disk();
    let total: u64 = files.iter().map(|(_, _, size)| size).sum();

    let mut group = c.benchmark_group("deferred_inputs");
    group.throughput(Throughput::Bytes(total));
    group.sample_size(10);

    let windows: Vec<DeferredInput> = files
        .iter()
        .map(|(name, path, size)| DeferredInput {
            name: name.clone(),
            path: path.clone(),
            offset: 0,
            size: *size,
        })
        .collect();
    let slots: Vec<LinkSlot<'_>> = windows.iter().map(LinkSlot::Deferred).collect();

    // The mapped face's timed body is Pass 0's own work plus the parse:
    // the serial per-file reads first, then the link (the pre-D6 shape).
    group.bench_function(BenchmarkId::new("link_64_objects", "mapped"), |b| {
        b.iter(|| {
            let mapped: Vec<LinkInput> = files
                .iter()
                .map(|(name, path, _)| LinkInput {
                    name: name.clone(),
                    bytes: std::fs::read(path).expect("the corpus reads"),
                })
                .collect();
            let _ = black_box(link(black_box(&mapped), &[], &cfg()).expect("the mapped link"));
        });
    });

    // The deferred face: the tasks read their windows in parallel with
    // the parse (the D6 move).
    group.bench_function(BenchmarkId::new("link_64_objects", "deferred"), |b| {
        b.iter(|| {
            let _ = black_box(
                link_slots(black_box(&slots), &[], &cfg(), Parallelism::Auto)
                    .expect("the deferred link"),
            );
        });
    });

    group.finish();
    let _ = std::fs::remove_dir_all(files[0].1.parent().expect("the scratch parent"));
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    bench_faces(&mut criterion);
    criterion.final_summary();
}
