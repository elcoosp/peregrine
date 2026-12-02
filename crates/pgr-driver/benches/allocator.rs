//! The §10.4 allocator-seat benchmark: the end-to-end link's walls under
//! the shipped allocator, beside the pre-seat rows.
//!
//! Plan fidelity: TDD §10.4 — "`mimalloc` as the global allocator
//! (`mimalloc` crate, secure mode off)" — the §12 M4 scope row's allocator
//! edge, the performance architecture doc §8's allocator row ("Allocator:
//! `mimalloc` (TDD §10.4). Re-measure on macOS in Year 1; the paper's
//! numbers are for Linux") and the mold paper's price the TDD borrows
//! (§2.1.1: "mimalloc worth 1.3×"). The corpus shapes pair with the
//! `pgr-driver/link` bench's recorded rows (docs/BENCHMARKS.md, "Pipeline
//! baselines") — the seat's walls ride the same shapes, the delta the
//! allocator's own price on the wall lane's pipeline. The output bytes are
//! the wall's, not the seat's: the byte-identity gates
//! (`tests/m4_allocator.rs` and every pre-existing determinism gate, now
//! running under the seat) own the bytes.

use criterion::{Criterion, Throughput};
use pgr_fixtures::{ObjectBuilder, ObjectReloc, ObjectSection, ObjectSymbol};

/// One synthetic input object: a text blob with branch relocs, a data
/// section with pointer slots (rebases), and a slice of the corpus-wide
/// symbol space — the `link` bench's object shape, verbatim, so the rows
/// pair with its recorded numbers.
fn bench_object(seed: u64, symbols: usize, text_kib: usize) -> ObjectBuilder {
    let text = vec![0u8; text_kib * 1024];
    let mut b = ObjectBuilder::new(&format!("bench_{seed}.o"));
    let text_idx = b.add_section(ObjectSection::text("__text", text, Vec::new()));
    let data_idx = b.add_section(ObjectSection::data(
        "__data",
        vec![0u8; symbols * 8],
        Vec::new(),
    ));

    for i in 0..symbols {
        b.add_symbol(ObjectSymbol::Defined {
            name: format!("_bench_fn_{seed}_{i}"),
            section_index: text_idx,
            value: (i * 8 % (text_kib * 1024)) as u64,
            weak: false,
        });
    }
    let ref_seed = if seed == 1 { seed } else { seed - 1 };
    for i in 0..symbols {
        b.add_symbol(ObjectSymbol::Undefined {
            name: format!("_bench_fn_{ref_seed}_{i}"),
            weak_ref: false,
        });
    }
    for i in 0..symbols {
        b.section_mut(text_idx)
            .relocs
            .push(ObjectReloc::branch26(i as u32).at(((i * 8) % (text_kib * 1024)) as u32));
        b.section_mut(data_idx)
            .relocs
            .push(ObjectReloc::unsigned(symbols as u32 + i as u32).at((i * 8) as u32));
    }
    if seed == 1 {
        b.add_symbol(ObjectSymbol::Defined {
            name: "_main".into(),
            section_index: text_idx,
            value: 0,
            weak: false,
        });
    }
    b
}

/// Builds the corpus (deterministic; identical bytes every run).
fn bench_corpus(objects: usize, symbols: usize, text_kib: usize) -> (Vec<Vec<u8>>, usize) {
    let mut out = Vec::with_capacity(objects);
    let mut total = 0usize;
    for seed in 1..=objects as u64 {
        let bytes = bench_object(seed, symbols, text_kib).build().unwrap();
        total += bytes.len();
        out.push(bytes);
    }
    (out, total)
}

fn bench_allocator(c: &mut Criterion) {
    let dir = std::env::temp_dir().join("pgr_bench_allocator");
    std::fs::create_dir_all(&dir).unwrap();

    let small = bench_corpus(4, 256, 8);
    let large = bench_corpus(32, 2_048, 32);

    let mut group = c.benchmark_group("pgr-driver/allocator");
    group.sample_size(20);
    group.measurement_time(core::time::Duration::from_secs(4));

    for (name, corpus) in [("small_4_objects", &small), ("large_32_objects", &large)] {
        let files: &Vec<Vec<u8>> = &corpus.0;
        let total: usize = corpus.1;
        let mut opts = pgr_driver::opts::Options::default();
        for (i, bytes) in files.iter().enumerate() {
            let p = dir.join(format!("{name}_obj_{i}.o"));
            std::fs::write(&p, bytes).unwrap();
            opts.inputs.push(p.display().to_string());
        }
        opts.config.ident = (*name).into();
        opts.config.entry_symbol = "_main".into();
        group.throughput(Throughput::Bytes(total as u64));
        group.bench_function((*name).to_string(), |b| {
            b.iter(|| {
                let image = pgr_driver::link_to_bytes(&opts).unwrap();
                std::hint::black_box(image.len());
            });
        });
    }

    group.finish();
}

/// Bench entry point (macro-free so the workspace `missing_docs` lint holds).
fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    bench_allocator(&mut criterion);
    criterion.final_summary();
}
