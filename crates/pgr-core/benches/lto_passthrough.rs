//! The LTO pass-through bench (M5 row): the reloc link's cost across the
//! carrier — a plain corpus (no bitcode inputs, every pre-noun link
//! byte-identical) beside a corpus carrying real bitcode inputs (the
//! `rustc --emit=llvm-bc` fixture bytes; the whole-file carrier rides the
//! parse as `__LLVM,__bitcode`, no parse work of its own). The honest
//! expectation is parity-plus-copy: the carrier adds exactly its own
//! bytes (the merged section's copy), never a pass of its own — the
//! parse the carrier skips is the pre-noun refusal's own work.
//!
//! Baseline note (docs/BENCHMARKS.md): recorded as a shape-parity gate
//! on the dev sandbox, like the knob-parity benches before it.

use criterion::{BenchmarkId, Criterion, Throughput};
use std::hint::black_box;

use pgr_core::layout::{LinkConfig, OutputType};
use pgr_core::link::{LinkInput, link_reloc};
use pgr_emit::build_object_image;
use pgr_fixtures::bitcode;
use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol};

const OBJECTS: usize = 32;
const CARRIERS: usize = 4;

fn reloc_cfg() -> LinkConfig {
    LinkConfig {
        filetype: OutputType::Relocatable,
        ..LinkConfig::default()
    }
}

/// `OBJECTS` arm64 objects: `_main` in the first.
fn plain_corpus() -> Vec<LinkInput> {
    (0..OBJECTS)
        .map(|i| {
            let mut b = ObjectBuilder::new(&format!("plain_{i:03}.o"));
            let text = b.add_section(ObjectSection::text(
                "__text",
                [0xC0u8, 0x03, 0x5F, 0xD6].repeat(if i == 0 { 4 } else { 1 }),
                vec![],
            ));
            b.add_symbol(ObjectSymbol::Defined {
                name: if i == 0 {
                    "_main".into()
                } else {
                    format!("_fn_{i}")
                },
                section_index: text,
                value: 0,
                weak: false,
            });
            LinkInput {
                name: format!("plain_{i:03}.o"),
                bytes: b.build().expect("the bench object builds"),
            }
        })
        .collect()
}

/// The plain corpus beside `CARRIERS` real bitcode inputs (the fixture
/// bytes repeated per input — each rides its own contribution).
fn carrier_corpus() -> Vec<LinkInput> {
    let mut inputs = plain_corpus();
    for i in 0..CARRIERS {
        inputs.push(LinkInput {
            name: format!("carrier_{i}.bc"),
            bytes: bitcode::hello_bc().to_vec(),
        });
    }
    inputs
}

fn bench_lto_passthrough(c: &mut Criterion) {
    // The smoke gates first: the carrier corpus's image carries the
    // `__LLVM,__bitcode` section (the bytes verbatim); the plain corpus
    // plans none.
    let plain = plain_corpus();
    let carried = carrier_corpus();
    let image_of = |inputs: &[LinkInput]| {
        build_object_image(
            &link_reloc(inputs, &[], &reloc_cfg(), pgr_core::Parallelism::Serial)
                .expect("the corpus links"),
            &reloc_cfg(),
        )
        .expect("the image assembles")
    };
    let carried_image = image_of(&carried);
    let plain_image = image_of(&plain);
    assert!(
        find_carrier(&carried_image).is_some(),
        "the carrier corpus carries the __LLVM,__bitcode section"
    );
    assert!(
        find_carrier(&plain_image).is_none(),
        "the plain corpus plans no carrier section"
    );

    let mut group = c.benchmark_group("lto_passthrough");
    group.throughput(Throughput::Elements(OBJECTS as u64));
    let faces = [("no_carrier", &plain), ("with_carriers", &carried)];
    for (name, inputs) in faces {
        group.bench_with_input(
            BenchmarkId::new("reloc_32_objects", name),
            inputs,
            |b, inputs| {
                b.iter(|| {
                    let linked = link_reloc(
                        black_box(inputs),
                        &[],
                        &reloc_cfg(),
                        pgr_core::Parallelism::Serial,
                    )
                    .expect("the corpus links");
                    let image =
                        build_object_image(&linked, &reloc_cfg()).expect("the image assembles");
                    black_box(image.len());
                });
            },
        );
    }
    group.finish();
}

/// The `__LLVM,__bitcode` section's `(offset, size)` in a produced
/// `MH_OBJECT` image, if one rides.
fn find_carrier(image: &[u8]) -> Option<(u64, u64)> {
    let header = pgr_format::MachHeader64::parse(image).ok()?;
    let mut cmds = pgr_format::LoadCommandIter::new(
        image,
        pgr_format::MachHeader64::SIZE,
        header.ncmds,
        header.sizeofcmds,
    )
    .ok()?;
    while let Ok(Some(cmd)) = cmds.next_command() {
        if cmd.kind != pgr_format::LoadCommandKind::Segment64 {
            continue;
        }
        let Ok(seg) = pgr_format::SegmentCommand64::parse(cmd.bytes, 0) else {
            continue;
        };
        let Ok(sects) = seg.sections(image, cmd.offset + pgr_format::SegmentCommand64::SIZE) else {
            continue;
        };
        for s in sects {
            let seg_ok = s.segname.starts_with(b"__LLVM\0");
            let sect_ok = s.sectname.starts_with(b"__bitcode\0");
            if seg_ok && sect_ok {
                return Some((u64::from(s.offset), s.size));
            }
        }
    }
    None
}

/// Bench entry point (macro-free so the workspace `missing_docs` lint holds).
fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    bench_lto_passthrough(&mut criterion);
    criterion.final_summary();
}
