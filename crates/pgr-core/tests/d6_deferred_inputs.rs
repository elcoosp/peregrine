//! D6 — the deferred input-mapping seam (perf doc §3 D6, realized over
//! §4.1's pipeline shape "Pass 1 per-file task: open+mmap → parse →
//! ATOMIZE → intern"): *"Keep Pass 0 serial only for argv and
//! archive/dylib search. Move `open`/`mmap` into the Pass 1 per-file
//! task."*
//!
//! Pass 0 mapped every input's bytes serially before Pass 1 ran — the
//! one structural read the perf doc's v2 pipeline leaves in the wrong
//! pass. The seam moves the read into the per-file task: Pass 0 records
//! the file's identity (path, the byte window the link consumes, the
//! stat size the LPT schedule sorts by) and the task performs the
//! open+read itself, in parallel with the parse.
//!
//! The contract, gated here:
//!
//! * deferred windows plan the identical link — [`link_slots`] over
//!   [`DeferredInput`] windows and [`link`] over the same bytes as
//!   [`LinkInput`]s produce the same parsed objects and the same placed
//!   layout (who reads never moves what the link plans);
//! * a mixed slot list keeps the command-line order (a mapped input
//!   beside deferred windows lands at its own `FileId`);
//! * a universal container defers its family slice's window — the
//!   offset+size window the M70 slice face names, read exactly;
//! * a missing window refuses naming the path (the read failure the
//!   driver renders as its Pass-0 `Io` face);
//! * the serial reference path and the parallel pool path plan the same
//!   link over deferred windows;
//! * the POI cache rides the deferred bytes — content keys computed
//!   post-read, stored and hit across links.
//!
//! The first gate pins the plan's acceptance criterion (the per-file
//! task performs the read and plans the mapped image): it fails red
//! while every input's bytes still cross Pass 0 eagerly.

use pgr_core::layout::{LinkConfig, OutputType};
use pgr_core::link::{
    DeferredInput, LinkInput, LinkSlot, Parallelism, link, link_slots, link_slots_cached,
};
use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol, universal_image};
use std::path::{Path, PathBuf};

/// One object: `_main` on the first, a defined helper per later object.
fn corpus_object(name: &str, entry: &str, helper: Option<&str>) -> Vec<u8> {
    let mut b = ObjectBuilder::new(name);
    let text = b.add_section(ObjectSection::text(
        "__text",
        [0xC0u8, 0x03, 0x5F, 0xD6].repeat(2),
        vec![],
    ));
    b.add_symbol(ObjectSymbol::Defined {
        name: entry.into(),
        section_index: text,
        value: 0,
        weak: false,
    });
    if let Some(helper) = helper {
        b.add_symbol(ObjectSymbol::Defined {
            name: helper.into(),
            section_index: text,
            value: 4,
            weak: false,
        });
    }
    b.build().expect("the fixture object builds")
}

/// The three-object corpus: `_main` references `_helper_a` (resolved
/// against the second object), the third carries its own local helper.
fn corpus() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("a.o", corpus_object("a.o", "_main", None)),
        ("b.o", corpus_object("b.o", "_helper_a", Some("_helper_a2"))),
        ("c.o", corpus_object("c.o", "_entry_c", Some("_helper_c"))),
    ]
}

/// Writes the corpus into `dir`, returning `(name, path, size)` triples
/// (the stat view Pass 0 records).
fn write_corpus(dir: &Path) -> Vec<(&'static str, PathBuf, u64)> {
    corpus()
        .into_iter()
        .map(|(name, bytes)| {
            let path = dir.join(name);
            std::fs::write(&path, &bytes).expect("the corpus file writes");
            let size = std::fs::metadata(&path)
                .expect("the corpus file stats")
                .len();
            (name, path, size)
        })
        .collect()
}

/// The executable link config the gates share.
fn cfg() -> LinkConfig {
    LinkConfig {
        filetype: OutputType::Execute,
        ident: "d6".into(),
        ..LinkConfig::default()
    }
}

/// The plan summary the parity gates compare: every parsed object's
/// bytes and table counts beside the placed layout's section rows.
fn plan_summary(result: &pgr_core::link::LinkResult) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    for obj in &result.objects {
        let _ = writeln!(
            s,
            "obj {} {} bytes symbols {} sections {}",
            obj.name,
            obj.bytes.len(),
            obj.symbols.len(),
            obj.sections.len()
        );
    }
    for placed in &result.layout.sections {
        let _ = writeln!(
            s,
            "section {} {} at {:#x} +{:#x} (file {:#x})",
            placed.seg_name, placed.name, placed.vm_addr, placed.size, placed.file_off
        );
    }
    s
}

/// The acceptance gate: the deferred windows read in the per-file task
/// and plan the mapped image (the D6 move — who reads, never what the
/// link plans).
#[test]
fn deferred_windows_plan_mapped_images() {
    let dir = scratch("parity");
    let files = write_corpus(&dir);
    let mapped: Vec<LinkInput> = corpus()
        .into_iter()
        .map(|(name, bytes)| LinkInput {
            name: name.to_string(),
            bytes,
        })
        .collect();

    let mapped_result = link(&mapped, &[], &cfg()).expect("the mapped corpus links");
    let windows: Vec<DeferredInput> = files
        .iter()
        .map(|(name, path, size)| DeferredInput {
            name: (*name).to_string(),
            path: path.clone(),
            offset: 0,
            size: *size,
        })
        .collect();
    let slots: Vec<LinkSlot<'_>> = windows.iter().map(LinkSlot::Deferred).collect();
    let deferred_result =
        link_slots(&slots, &[], &cfg(), Parallelism::Auto).expect("the deferred corpus links");

    assert_eq!(
        plan_summary(&mapped_result),
        plan_summary(&deferred_result),
        "the deferred windows must plan the mapped image"
    );
}

/// A mapped input beside deferred windows keeps its command-line slot
/// (the mixed list is the driver's real shape: libraries map eagerly,
/// objects defer).
#[test]
fn mixed_slots_keep_command_line_order() {
    let dir = scratch("mixed");
    let files = write_corpus(&dir);
    let corpus = corpus();
    let middle = &corpus[1];

    let mapped_a = LinkInput {
        name: corpus[0].0.to_string(),
        bytes: corpus[0].1.clone(),
    };
    let mapped_c = LinkInput {
        name: corpus[2].0.to_string(),
        bytes: corpus[2].1.clone(),
    };
    let window_b = DeferredInput {
        name: files[1].0.to_string(),
        path: files[1].1.clone(),
        offset: 0,
        size: files[1].2,
    };

    let all_mapped = link(
        &[
            mapped_a.clone(),
            LinkInput {
                name: middle.0.to_string(),
                bytes: middle.1.clone(),
            },
            mapped_c.clone(),
        ],
        &[],
        &cfg(),
    )
    .expect("the mapped corpus links");
    let slots = [
        LinkSlot::Mapped(&mapped_a),
        LinkSlot::Deferred(&window_b),
        LinkSlot::Mapped(&mapped_c),
    ];
    let mixed = link_slots(&slots, &[], &cfg(), Parallelism::Auto).expect("the mixed slots link");

    let mapped_summary = plan_summary(&all_mapped);
    let mixed_summary = plan_summary(&mixed);
    assert_eq!(
        mapped_summary.lines().count(),
        mixed_summary.lines().count(),
        "the mixed list parses every object"
    );
    assert_eq!(
        mapped_summary, mixed_summary,
        "the mixed slot order must match the command-line order"
    );
}

/// A universal container defers its family slice's window: the task
/// reads exactly the offset+size range the fat table names, and the
/// link plans the thin object's image.
#[test]
fn universal_window_defers_the_family_slice() {
    let dir = scratch("fat");
    let thin = corpus_object("thin.o", "_main", None);
    let fat = universal_image(&[(&thin, pgr_format::consts::CPU_TYPE_ARM64)])
        .expect("the fat container builds");
    let path = dir.join("fat.o");
    std::fs::write(&path, &fat).expect("the fat file writes");
    let container = pgr_format::parse_universal(&fat).expect("the fat container parses");
    let arch = container
        .arches
        .iter()
        .find(|a| a.cputype == pgr_format::consts::CPU_TYPE_ARM64)
        .expect("the arm64 slice is listed");

    let mapped = link(
        &[LinkInput {
            name: "thin.o".into(),
            bytes: thin.clone(),
        }],
        &[],
        &cfg(),
    )
    .expect("the thin corpus links");
    let window = DeferredInput {
        name: "thin.o".into(),
        path,
        offset: arch.offset,
        size: arch.size,
    };
    let slots = [LinkSlot::Deferred(&window)];
    let deferred =
        link_slots(&slots, &[], &cfg(), Parallelism::Auto).expect("the fat window links");

    assert_eq!(
        plan_summary(&mapped),
        plan_summary(&deferred),
        "the slice window must plan the thin object's image"
    );
}

/// A window whose file vanished between the stat and the read refuses
/// naming the path — the driver renders the same `reading <path>` face
/// its Pass-0 read failures carried.
#[test]
fn missing_window_refuses_naming_the_path() {
    let window = DeferredInput {
        name: "gone.o".into(),
        path: PathBuf::from("/nonexistent/pgr_d6/gone.o"),
        offset: 0,
        size: 16,
    };
    let slots = [LinkSlot::Deferred(&window)];
    let err =
        link_slots(&slots, &[], &cfg(), Parallelism::Auto).expect_err("the missing window refuses");
    let text = err.to_string();
    assert!(
        text.contains("/nonexistent/pgr_d6/gone.o"),
        "the refusal names the path: {text}"
    );
}

/// The serial reference path reads and plans the same link the pool
/// path does over deferred windows.
#[test]
fn serial_and_parallel_paths_plan_the_same_link() {
    let dir = scratch("lanes");
    let files = write_corpus(&dir);
    let windows: Vec<DeferredInput> = files
        .iter()
        .map(|(name, path, size)| DeferredInput {
            name: (*name).to_string(),
            path: path.clone(),
            offset: 0,
            size: *size,
        })
        .collect();
    let slots: Vec<LinkSlot<'_>> = windows.iter().map(LinkSlot::Deferred).collect();

    let serial =
        link_slots(&slots, &[], &cfg(), Parallelism::Serial).expect("the serial path links");
    let parallel =
        link_slots(&slots, &[], &cfg(), Parallelism::Auto).expect("the parallel path links");

    assert_eq!(
        plan_summary(&serial),
        plan_summary(&parallel),
        "the schedule never changes the outcome"
    );
}

/// The POI cache rides the deferred bytes: the first link stores the
/// parse under the content key computed post-read; the second link's
/// hit plans the identical image.
#[test]
fn poi_cache_rides_the_deferred_bytes() {
    let dir = scratch("cache");
    let files = write_corpus(&dir);
    let windows: Vec<DeferredInput> = files
        .iter()
        .map(|(name, path, size)| DeferredInput {
            name: (*name).to_string(),
            path: path.clone(),
            offset: 0,
            size: *size,
        })
        .collect();
    let slots: Vec<LinkSlot<'_>> = windows.iter().map(LinkSlot::Deferred).collect();

    let cache_dir = dir.join("poi");
    let cache =
        pgr_core::cache::PoiCache::open_limited(&cache_dir, u64::MAX).expect("the cache opens");

    let cold = link_slots_cached(&slots, &[], &cfg(), Parallelism::Auto, Some(&cache))
        .expect("the cold cached link runs");
    let warm = link_slots_cached(&slots, &[], &cfg(), Parallelism::Auto, Some(&cache))
        .expect("the warm cached link runs");

    assert_eq!(
        plan_summary(&cold),
        plan_summary(&warm),
        "the cached hit must plan the fresh parse's image"
    );
}

/// A per-test scratch dir (the corpus files live on disk — the reads
/// the seam gates).
fn scratch(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join("pgr_d6_core").join(format!(
        "{tag}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch dir builds");
    dir
}
