//! M138 — the `-ObjC` pull's Swift half: the plan's M6 row names
//! "**Swift sections and flags**" (architecture doc §10.4) and ld64's own
//! matcher words the section half exactly: "`rdar://problem/34686622`
//! — the `-ObjC` option should cause all swift code in static libraries
//! to be loaded" (apple-opensource/ld64 `macho_relocatable_file.cpp`: a
//! member whose `__TEXT` segment carries a **non-empty** section named
//! `__swift*` rides the `-ObjC` pull). Peregrine's pull read only the
//! ranlib index (M43/M49), so a Swift static-library member — its code
//! reached only through the runtime's reflection sections, no metadata
//! symbol in the index — stayed unparsed. This matrix pins the ld64
//! contract: the probe admits the member under the knob, the default
//! keeps the pre-M138 reference-driven pull, the admission rules are
//! ld64's own (non-empty, `__TEXT`, the `__swift` prefix), the pulled
//! member feeds the fixpoint, `-r` rides the same pull, and two runs
//! plan identical bytes.
//!
//! Gate matrix:
//! * the pull — a Swift-section member nothing references joins the
//!   image under the knob and stays out under the default (the plan's
//!   acceptance criterion, ld64's rdar 34686622 wording);
//! * the plain member stays — a member with no swift sections and no
//!   metadata names is not pulled by the knob (the rule is
//!   swift-or-metadata, not `-all_load`);
//! * the metadata lane still pulls — the M43 index scan rides beside
//!   the probe;
//! * the empty section does not admit — ld64's `size() > 0` test;
//! * the non-`__TEXT` section does not admit — ld64's segname test;
//! * the prefix admits the family — `__swift5_reflstr` pulls the same
//!   member, a non-`__swift` name does not;
//! * the transitive fixpoint — the pulled member's own undefineds keep
//!   pulling their providers;
//! * the relocatable path — `-r` rides the same pull;
//! * the pull record names the decision — the `-why_load` row renders
//!   the Swift admission in its text and JSON faces;
//! * determinism — two runs of the same link are byte-identical.

use pgr_core::layout::{LinkConfig, OutputType};
use pgr_core::link::{LinkArchive, LinkArchiveMember, LinkInput, Parallelism, link, link_reloc};
use pgr_fixtures::{ArchiveBuilder, ObjectBuilder, ObjectSection, ObjectSymbol};

/// An object whose `__text` carries one RET function per named symbol.
fn member(name: &str, symbols: &[&str]) -> Vec<u8> {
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
    b.build().expect("the fixture object builds")
}

/// An object defining the named symbols over RET bodies, carrying one
/// extra `__swift5_*`-style reflection section in the named segment
/// (the Swift static-library member's shape: its code is reached
/// through the runtime's metadata, no static reference exists), and —
/// when `undef` names one — one undefined reference (the transitive
/// provider demand). `swift_size` 0 builds the empty-section control.
fn swift_member(
    name: &str,
    symbols: &[&str],
    seg: &str,
    swift: &str,
    swift_size: usize,
    undef: Option<&str>,
) -> Vec<u8> {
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
    if let Some(undef) = undef {
        b.add_symbol(ObjectSymbol::Undefined {
            name: undef.into(),
            weak_ref: false,
        });
    }
    let _ = b.add_section(ObjectSection {
        name: swift.into(),
        segment: seg.into(),
        align_log2: 3,
        flags: pgr_format::consts::S_REGULAR,
        data: vec![0xA5u8; swift_size],
        relocs: vec![],
    });
    b.build().expect("the fixture object builds")
}

/// Assembles the member bytes into a [`LinkArchive`] the way the driver
/// hands archives to the library (ranlib index + member spans).
fn archive(name: &str, members: &[(&str, Vec<u8>)]) -> LinkArchive {
    let mut builder = ArchiveBuilder::new(name);
    for (member_name, bytes) in members {
        builder.add_member(member_name, bytes.clone());
    }
    let bytes = builder.build();
    let parsed = pgr_format::parse_archive(&bytes).expect("the archive parses");
    LinkArchive {
        name: name.into(),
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

/// `main.o`: `_main` over two RET functions — no reference into the
/// archive at all.
fn direct() -> Vec<LinkInput> {
    let mut b = ObjectBuilder::new("main.o");
    let text = b.add_section(ObjectSection::text(
        "__text",
        [0xC0u8, 0x03, 0x5F, 0xD6].repeat(2),
        vec![],
    ));
    b.add_symbol(ObjectSymbol::Defined {
        name: "_main".into(),
        section_index: text,
        value: 0,
        weak: false,
    });
    vec![LinkInput {
        name: "main.o".into(),
        bytes: b.build().expect("the fixture object builds"),
    }]
}

fn cfg(objc: bool) -> LinkConfig {
    LinkConfig {
        filetype: OutputType::Execute,
        ident: "m138".into(),
        objc,
        ..LinkConfig::default()
    }
}

fn defines_in_image(result: &pgr_core::link::LinkResult, name: &str) -> bool {
    result.layout.symbols.iter().any(|s| {
        s.external
            && s.n_type & pgr_format::consts::N_TYPE != pgr_format::consts::N_UNDF
            && result.interner.bytes(s.name) == name.as_bytes()
    })
}

/// The default archive: a Swift member (reflection section, no
/// metadata symbols, nothing references it), the plain control, the
/// M43 metadata member and the transitive provider the Swift member
/// demands (its reflection walk opens one undefined name).
fn swift_archive() -> LinkArchive {
    archive(
        "libswift.a",
        &[
            (
                "swift.o",
                swift_member(
                    "swift.o",
                    &["_swift_body"],
                    "__TEXT",
                    "__swift5_types",
                    16,
                    Some("_swift_provider"),
                ),
            ),
            ("plain.o", member("plain.o", &["_plain_fn"])),
            ("cat.o", member("cat.o", &["_OBJC_CLASS_$_Cat"])),
            ("provider.o", member("provider.o", &["_swift_provider"])),
        ],
    )
}

fn swift_archive_with(seg: &str, swift: &str, swift_size: usize) -> LinkArchive {
    archive(
        "libswift.a",
        &[
            (
                "swift.o",
                swift_member("swift.o", &["_swift_body"], seg, swift, swift_size, None),
            ),
            ("plain.o", member("plain.o", &["_plain_fn"])),
        ],
    )
}

#[test]
fn the_swift_member_pulls_under_the_knob() {
    // The plan's acceptance criterion (architecture doc §10.4, the M6
    // row's "Swift sections and flags"; ld64 rdar 34686622: "-ObjC
    // option should cause all swift code in static libraries to be
    // loaded"): the member's reflection section admits it under the
    // knob; the default keeps the pre-M138 reference-driven pull.
    let arch = swift_archive();
    let pulled = link(&direct(), &[arch], &cfg(true)).expect("the corpus links");
    assert!(
        defines_in_image(&pulled, "_swift_body"),
        "the swift member rides the -ObjC pull (rdar 34686622)"
    );
    assert!(
        defines_in_image(&pulled, "_swift_provider"),
        "the pulled member's own undefined keeps pulling its provider"
    );

    let default = {
        let arch = swift_archive();
        link(&direct(), &[arch], &cfg(false)).expect("the corpus links")
    };
    assert!(
        !defines_in_image(&default, "_swift_body"),
        "the default keeps the pre-M138 reference-driven pull (the swift \
         member nothing references stays unparsed)"
    );
}

#[test]
fn the_plain_member_stays_out_under_the_knob() {
    // The rule is swift-or-metadata, not `-all_load`: a member with no
    // swift sections and no metadata names keeps the reference-driven
    // rule under the knob.
    let arch = swift_archive();
    let pulled = link(&direct(), &[arch], &cfg(true)).expect("the corpus links");
    assert!(
        !defines_in_image(&pulled, "_plain_fn"),
        "the plain member nothing references stays unparsed under -ObjC"
    );
}

#[test]
fn the_metadata_lane_still_pulls() {
    // M43's index scan rides beside the probe: the metadata member
    // pulls the same way it always did.
    let arch = swift_archive();
    let pulled = link(&direct(), &[arch], &cfg(true)).expect("the corpus links");
    assert!(
        defines_in_image(&pulled, "_OBJC_CLASS_$_Cat"),
        "the M43 metadata lane pulls beside the swift probe"
    );
}

#[test]
fn the_empty_swift_section_does_not_admit() {
    // ld64's test is `sect->size() > 0`: an empty reflection section
    // carries no code the runtime would register.
    let arch = swift_archive_with("__TEXT", "__swift5_types", 0);
    let pulled = link(&direct(), &[arch], &cfg(true)).expect("the corpus links");
    assert!(
        !defines_in_image(&pulled, "_swift_body"),
        "the empty swift section does not admit (ld64's size > 0)"
    );
}

#[test]
fn the_non_text_swift_section_does_not_admit() {
    // ld64's test names the `__TEXT` segment: a `__DATA`-resident
    // `__swift*` section is not the reflection payload the rule reads.
    let arch = swift_archive_with("__DATA", "__swift5_types", 16);
    let pulled = link(&direct(), &[arch], &cfg(true)).expect("the corpus links");
    assert!(
        !defines_in_image(&pulled, "_swift_body"),
        "the non-__TEXT swift section does not admit (ld64's segname test)"
    );
}

#[test]
fn the_prefix_admits_the_family() {
    // ld64 matches the 7-byte `__swift` prefix: any reflection family
    // (`__swift5_reflstr`, `__swift5_entry`, …) admits, and a name
    // outside the prefix does not.
    let arch = swift_archive_with("__TEXT", "__swift5_reflstr", 16);
    let pulled = link(&direct(), &[arch], &cfg(true)).expect("the corpus links");
    assert!(
        defines_in_image(&pulled, "_swift_body"),
        "the __swift prefix admits the whole reflection family"
    );

    let arch = swift_archive_with("__TEXT", "__sw5_types", 16);
    let pulled = link(&direct(), &[arch], &cfg(true)).expect("the corpus links");
    assert!(
        !defines_in_image(&pulled, "_swift_body"),
        "a name outside the __swift prefix does not admit"
    );
}

#[test]
fn the_relocatable_path_rides_the_same_pull() {
    // `-r` consumes pulled members exactly like a segmented link (the
    // M43 rule): the probe rides the shared pull walk.
    let arch = swift_archive();
    let cfg = LinkConfig {
        filetype: OutputType::Relocatable,
        ident: "m138-r".into(),
        objc: true,
        ..LinkConfig::default()
    };
    let rel = link_reloc(&direct(), &[arch], &cfg, Parallelism::Serial).expect("the object links");
    assert!(
        rel.objects.iter().any(|o| o.name == "libswift.a(swift.o)"),
        "the relocatable pull admits the swift member (the object output \
         carries the pulled member verbatim)"
    );
    assert!(
        !rel.objects.iter().any(|o| o.name == "libswift.a(plain.o)"),
        "the relocatable pull still refuses the plain member"
    );
}

#[test]
fn the_pull_record_names_the_decision() {
    // The `-why_load` record (M57) names the decision that admitted
    // the member — the Swift admission is its own row in the text and
    // JSON faces.
    let arch = swift_archive();
    let pulled = link(&direct(), &[arch], &cfg(true)).expect("the corpus links");
    let row = pulled
        .loads
        .members
        .iter()
        .find(|m| m.member == "swift.o")
        .expect("the swift member rides the load report");
    assert!(
        matches!(
            row.decision,
            pgr_core::provenance::LoadDecision::SwiftSections
        ),
        "the swift admission names its own decision, {row:?}"
    );
    let text = pulled.loads.render();
    assert!(
        text.contains("swift sections"),
        "the text face names the swift admission: {text}"
    );
    let json = pulled.loads.render_json();
    assert!(
        json.contains("\"kind\":\"swift_sections\""),
        "the JSON face names the swift admission: {json}"
    );
}

#[test]
fn the_pull_is_deterministic() {
    // Two runs of the same link plan identical bytes (TDD §4.3).
    let image_a = {
        let arch = swift_archive();
        link(&direct(), &[arch], &cfg(true)).expect("the corpus links")
    };
    let image_b = {
        let arch = swift_archive();
        link(&direct(), &[arch], &cfg(true)).expect("the corpus links")
    };
    assert_eq!(
        image_a.layout.header_bytes, image_b.layout.header_bytes,
        "the same corpus under the same flag links to identical headers"
    );
    assert_eq!(
        image_a.layout.symbols.len(),
        image_b.layout.symbols.len(),
        "the probed pull plans the same symbol table twice"
    );
}
