//! The Swift-pull bench (M138): the `-ObjC` pull's Swift half priced
//! beside the faces it rides — the reference-driven default (no probe
//! at all), the M43 metadata scan (the ranlib-index prefix walk), the
//! new section probe (the header-region walk per un-admitted member)
//! and `-all_load` (the parse-everything ceiling) over the same
//! 64-member archive with a quarter of the members carrying a
//! `__swift5_types` reflection section. The honest expectation is the
//! M43 ladder again (default ≤ metadata ≤ probe ≤ `all_load`): the
//! probe reads each member's header region once into an aligned
//! scratch buffer, and the members it admits parse exactly as the
//! other eager faces parse them.
//!
//! Baseline note (docs/BENCHMARKS.md): recorded as a shape-parity gate
//! on the dev sandbox.

use criterion::{BenchmarkId, Criterion, Throughput};
use std::hint::black_box;

use pgr_core::layout::{LinkConfig, OutputType};
use pgr_core::link::{LinkArchive, LinkArchiveMember, LinkInput, link};
use pgr_fixtures::{ArchiveBuilder, ObjectBuilder, ObjectSection, ObjectSymbol};

const OBJECTS: usize = 64;
const SWIFT_MEMBERS: usize = 16;
const METADATA_MEMBERS: usize = 16;

/// Eight direct objects: one `_main` candidate (the first carries it),
/// the rest plain externals. Nothing references the archive — the pull
/// faces are the only admission paths.
fn corpus() -> Vec<LinkInput> {
    (0..8)
        .map(|i| {
            let mut b = ObjectBuilder::new(&format!("obj_{i:02}.o"));
            let text = b.add_section(ObjectSection::text(
                "__text",
                [0xC0u8, 0x03, 0x5F, 0xD6].repeat(2),
                vec![],
            ));
            b.add_symbol(ObjectSymbol::Defined {
                name: if i == 0 {
                    "_main".into()
                } else {
                    format!("_direct_{i:02}")
                },
                section_index: text,
                value: 0,
                weak: false,
            });
            LinkInput {
                name: format!("obj_{i:02}.o"),
                bytes: b.build().expect("the bench object builds"),
            }
        })
        .collect()
}

/// One archive member: a `__text` function per named symbol, plus —
/// when `swift` names one — a non-empty `__TEXT,__swift5_types`
/// reflection section (the Swift static-library member's shape).
fn member(name: &str, symbols: &[&str], swift: bool) -> Vec<u8> {
    let mut b = ObjectBuilder::new(name);
    let text = b.add_section(ObjectSection::text(
        "__text",
        [0xC0u8, 0x03, 0x5F, 0xD6].repeat(symbols.len().max(1)),
        vec![],
    ));
    for (i, sym) in symbols.iter().enumerate() {
        b.add_symbol(ObjectSymbol::Defined {
            name: (*sym).into(),
            section_index: text,
            value: (i as u64) * 8,
            weak: false,
        });
    }
    if swift {
        let _ = b.add_section(ObjectSection {
            name: "__swift5_types".into(),
            segment: "__TEXT".into(),
            align_log2: 3,
            flags: pgr_format::consts::S_REGULAR,
            data: vec![0xA5u8; 16],
            relocs: vec![],
        });
    }
    b.build().expect("the bench member builds")
}

/// `libswift.a`: `SWIFT_MEMBERS` members carry the reflection section,
/// `METADATA_MEMBERS` carry the metadata symbols, the rest are plain —
/// the pull faces admit disjoint member sets over the same archive.
fn archive() -> LinkArchive {
    let mut builder = ArchiveBuilder::new("libswift.a");
    for i in 0..SWIFT_MEMBERS {
        let sym = format!("_swift_{i:03}");
        builder.add_member(
            &format!("swift_{i:03}.o"),
            member(&format!("swift_{i:03}.o"), &[sym.as_str()], true),
        );
    }
    for i in 0..METADATA_MEMBERS {
        let sym = format!("_OBJC_CLASS_$_Class_{i:03}");
        builder.add_member(
            &format!("cat_{i:03}.o"),
            member(&format!("cat_{i:03}.o"), &[sym.as_str()], false),
        );
    }
    for i in 0..(OBJECTS - SWIFT_MEMBERS - METADATA_MEMBERS) {
        let sym = format!("_plain_{i:03}");
        builder.add_member(
            &format!("plain_{i:03}.o"),
            member(&format!("plain_{i:03}.o"), &[sym.as_str()], false),
        );
    }
    let bytes = builder.build();
    let parsed = pgr_format::parse_archive(&bytes).expect("the bench archive parses");
    LinkArchive {
        name: "libswift.a".into(),
        index: parsed
            .index
            .iter()
            .map(|e| (e.name.clone().into_bytes(), e.member))
            .collect(),
        members: parsed
            .members
            .iter()
            .map(|m| LinkArchiveMember {
                name: m.name.clone(),
                offset: m.offset,
                size: m.size,
            })
            .collect(),
        bytes,
        all_load: false,
    }
}

fn bench_swift_objc_pull(c: &mut Criterion) {
    let inputs = corpus();
    let mut arch = archive();
    let mut group = c.benchmark_group("swift_objc_pull");
    group.throughput(Throughput::Elements(OBJECTS as u64));
    for (name, objc, all_load) in [
        ("reference_driven", false, false),
        ("objc_metadata", true, false),
        ("swift_probe", true, false),
        ("all_load", false, true),
    ] {
        arch.all_load = all_load;
        let archives = vec![arch.clone()];
        group.bench_with_input(
            BenchmarkId::new("link_64_members", name),
            &(objc, archives),
            |b, &(objc, ref archives)| {
                b.iter(|| {
                    let cfg = LinkConfig {
                        filetype: OutputType::Execute,
                        objc,
                        ..LinkConfig::default()
                    };
                    let result =
                        link(black_box(&inputs), archives, &cfg).expect("the corpus links");
                    black_box(&result.layout);
                });
            },
        );
    }

    // The probe's own price: the header-region walk per un-admitted
    // member — the one cost the default face never pays.
    let windows: Vec<&[u8]> = {
        let mut w = Vec::new();
        for m in &arch.members {
            let s = m.offset as usize;
            w.push(&arch.bytes[s..s + m.size as usize]);
        }
        w
    };
    group.bench_with_input(
        BenchmarkId::new("probe_walk", "64_members"),
        &windows,
        |b, windows| {
            b.iter(|| {
                for w in black_box(windows) {
                    black_box(pgr_core::objc::member_has_swift_code(w));
                }
            });
        },
    );
    group.finish();
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    bench_swift_objc_pull(&mut criterion);
    criterion.final_summary();
}
