//! Regression test for P2: atom pieces must resolve only their own relocations.

use pgr_core::layout::{LinkConfig, PatchOp};
use pgr_core::link::{LinkInput, Parallelism, link_with};
use pgr_core::resolve::UndefinedPolicy;
use pgr_fixtures::{ObjectBuilder, ObjectReloc, ObjectSection, ObjectSymbol};

#[test]
fn atom_pieces_resolve_only_their_own_relocs() {
    let mut b = ObjectBuilder::new("split.o").set_subsections_via_symbols(true);
    let text = b.add_section(ObjectSection::text(
        "__text",
        vec![0u8; 24],
        vec![
            ObjectReloc::branch26(3).at(0),
            ObjectReloc::branch26(4).at(8),
            ObjectReloc::branch26(5).at(16),
        ],
    ));
    b.add_symbol(ObjectSymbol::Defined {
        name: "_live_a".into(),
        section_index: text,
        value: 0,
        weak: false,
    });
    b.add_symbol(ObjectSymbol::Defined {
        name: "_live_b".into(),
        section_index: text,
        value: 8,
        weak: false,
    });
    b.add_symbol(ObjectSymbol::Defined {
        name: "_dead".into(),
        section_index: text,
        value: 16,
        weak: false,
    });
    b.add_symbol(ObjectSymbol::Undefined {
        name: "_ext_a".into(),
        weak_ref: false,
    });
    b.add_symbol(ObjectSymbol::Undefined {
        name: "_ext_b".into(),
        weak_ref: false,
    });
    b.add_symbol(ObjectSymbol::Undefined {
        name: "_ext_dead".into(),
        weak_ref: false,
    });

    let mut m = ObjectBuilder::new("main.o");
    let mt = m.add_section(ObjectSection::text(
        "__text",
        vec![0u8; 12],
        vec![
            ObjectReloc::branch26(1).at(0),
            ObjectReloc::branch26(2).at(4),
        ],
    ));
    m.add_symbol(ObjectSymbol::Defined {
        name: "_main".into(),
        section_index: mt,
        value: 0,
        weak: false,
    });
    m.add_symbol(ObjectSymbol::Undefined {
        name: "_live_a".into(),
        weak_ref: false,
    });
    m.add_symbol(ObjectSymbol::Undefined {
        name: "_live_b".into(),
        weak_ref: false,
    });

    let cfg = LinkConfig {
        ident: "atom-relocs".into(),
        dead_strip: true,
        undefined_policy: UndefinedPolicy::DynamicLookup,
        ..LinkConfig::default()
    };
    let inputs = vec![
        LinkInput {
            name: "main.o".into(),
            bytes: m.build().unwrap(),
        },
        LinkInput {
            name: "split.o".into(),
            bytes: b.build().unwrap(),
        },
    ];
    let result = link_with(&inputs, &[], &cfg, Parallelism::Auto).unwrap();
    let stubs = result
        .layout
        .sections
        .iter()
        .find(|s| s.name == "__stubs")
        .unwrap();
    assert_eq!(
        stubs.size, 24,
        "two live externals get stubs; the dead one gets none"
    );
    let text = result
        .layout
        .sections
        .iter()
        .find(|s| s.name == "__text")
        .unwrap();
    let split: Vec<_> = text.pieces.iter().filter(|p| p.file.0 == 1).collect();
    assert_eq!(split.len(), 2, "only the two live atoms survive");
    for p in split {
        let br: Vec<_> = p
            .patches
            .iter()
            .filter(|op| matches!(op, PatchOp::Branch26 { .. }))
            .collect();
        assert_eq!(br.len(), 1);
        if let PatchOp::Branch26 { in_offset, .. } = br[0] {
            assert_eq!(*in_offset, 0, "piece-relative branch offset");
        }
    }
}
