//! Deterministic arm64 relocatable-object (`MH_OBJECT`, ".o") builder.
//!
//! The M1 pipeline consumes direct `.o` inputs only (TDD §12 "M1 — Static
//! hello-world"); this builder produces them deterministically, so every
//! downstream test links against byte-identical inputs and no Apple toolchain
//! is required on Linux. The emitted objects follow the exact rules clang
//! does for `-c` output:
//!
//! * one `LC_SEGMENT_64` carrying *all* sections (the LLVM/MC relocatable
//!   convention: anonymous segment name, blob-relative section addresses,
//!   1-based section ordinals counted across the whole file),
//! * `LC_SYMTAB` with locals first, then extern defs, then undefineds,
//! * relocation tables per section, `r_address` section-relative,
//! * `ARM64_RELOC_ADDEND` pairs precede their `PAGE21`/`PAGEOFF12` target,
//! * `ARM64_RELOC_SUBTRACTOR` pairs precede the `UNSIGNED` that carries the
//!   minuend (classic paired-subtraction encoding),
//! * tentative/common symbols are `N_UNDF | N_EXT` with `n_value` = size and
//!   the alignment exponent in `n_desc` (`GET_COMM_ALIGN`).
//!
//! Instruction encodings are real arm64 (ADRP/ADD/B/BL/RET/NOP/MOV), so the
//! relocation applier under test patches words that decode exactly like
//! clang's output.

use crate::{BuildError, pad_name};
use pgr_format::consts::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_BRANCH26, ARM64_RELOC_GOT_LOAD_PAGE21,
    ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_PAGE21, ARM64_RELOC_PAGEOFF12,
    ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_TLVP_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGEOFF12,
    ARM64_RELOC_UNSIGNED, LC_BUILD_VERSION, MH_OBJECT, N_EXT, N_PEXT, N_SECT, N_UNDF, N_WEAK_DEF,
    N_WEAK_REF, PLATFORM_MACOS, RELOC_LENGTH_4, RELOC_LENGTH_8, S_ATTR_DEBUG,
    S_ATTR_PURE_INSTRUCTIONS, S_CSTRING_LITERALS, S_REGULAR, S_THREAD_LOCAL_REGULAR,
    S_THREAD_LOCAL_VARIABLES, S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL, SECTION_TYPE_MASK, TOOL_CLANG,
    VM_PROT_READ, VM_PROT_WRITE, X86_64_RELOC_BRANCH, X86_64_RELOC_GOT_LOAD, X86_64_RELOC_SIGNED,
    X86_64_RELOC_SUBTRACTOR, X86_64_RELOC_TLV, X86_64_RELOC_UNSIGNED,
};
use pgr_format::cursor::pod_read_unaligned_at;
use pgr_format::reloc::RelocationInfo;
use pgr_format::segment::Section64;
use pgr_format::symtab::Nlist64;

/// The fixed mtime every `N_OSO` row the fixture builder emits carries
/// (M129: the debug map's determinism contract — the producer captures
/// the object's mtime at Pass-0 map time, the fixture captures the same
/// one for every object so a corpus links byte-identical regardless of
/// when the fixture ran). The value is the `SOURCE_DATE_EPOCH` Apple's
/// `ld64` honors when set (the deterministic-build convention): a fixed
/// 1 (1970-01-01 00:00:01 UTC) so two fixture runs on different hosts at
/// different wall clocks produce the same `N_OSO` row.
pub const FIXTURE_OSO_MTIME: u64 = 1;

/// A relocation to attach to a section, section-relative.
///
/// Mirrors the fields the applier reads ([`pgr_format::reloc::RelocationInfo`]
/// bit layout) so the fixture table and the parser agree by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectReloc {
    /// Offset of the relocated item within its section.
    pub offset: u32,
    /// `r_symbolnum`: symbol index (`extern`) or 1-based section ordinal.
    pub symbolnum: u32,
    /// PC-relative item.
    pub pcrel: bool,
    /// `r_length` exponent (0=1, 1=2, 2=4, 3=8).
    pub length_log2: u32,
    /// `r_extern`: `symbolnum` names a symbol-table entry.
    pub extern_: bool,
    /// The `ARM64_RELOC_*` type.
    pub rtype: u32,
}

impl ObjectReloc {
    /// 8-byte absolute pointer (`ARM64_RELOC_UNSIGNED`, external).
    #[must_use]
    pub const fn unsigned(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: false,
            length_log2: RELOC_LENGTH_8,
            extern_: true,
            rtype: ARM64_RELOC_UNSIGNED,
        }
    }

    /// `B`/`BL` immediate (`ARM64_RELOC_BRANCH26`, external).
    #[must_use]
    pub const fn branch26(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: true,
            length_log2: RELOC_LENGTH_4,
            extern_: true,
            rtype: ARM64_RELOC_BRANCH26,
        }
    }

    /// ADRP page immediate (`ARM64_RELOC_PAGE21`, external).
    #[must_use]
    pub const fn page21(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: true,
            length_log2: RELOC_LENGTH_4,
            extern_: true,
            rtype: ARM64_RELOC_PAGE21,
        }
    }

    /// ADD/LDR 12-bit page-offset immediate (`ARM64_RELOC_PAGEOFF12`).
    #[must_use]
    pub const fn pageoff12(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: false,
            length_log2: RELOC_LENGTH_4,
            extern_: true,
            rtype: ARM64_RELOC_PAGEOFF12,
        }
    }

    /// Paired `ARM64_RELOC_ADDEND` (carries the addend for page relocs).
    #[must_use]
    pub const fn addend(value: i64) -> Self {
        Self {
            offset: 0,
            // r_symbolnum is the addend for ADDEND entries (never external).
            symbolnum: value as i32 as u32,
            pcrel: false,
            length_log2: RELOC_LENGTH_4,
            extern_: false,
            rtype: ARM64_RELOC_ADDEND,
        }
    }

    /// 8-byte absolute pointer (`X86_64_RELOC_UNSIGNED`, external) —
    /// the chained-fixup food, and the **minuend** member of a
    /// subtractor pair (the `x86_64` pairing: `SUBTRACTOR` names the
    /// subtrahend, this `UNSIGNED` that follows names the minuend).
    #[must_use]
    pub const fn x86_unsigned(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: false,
            length_log2: RELOC_LENGTH_8,
            extern_: true,
            rtype: X86_64_RELOC_UNSIGNED,
        }
    }

    /// `X86_64_RELOC_SUBTRACTOR` — the **subtrahend** of a pair (the
    /// paired `x86_unsigned` that follows names the minuend; LLVM's
    /// Mach-O writer order).
    #[must_use]
    pub const fn x86_subtractor(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: false,
            length_log2: RELOC_LENGTH_8,
            extern_: true,
            rtype: X86_64_RELOC_SUBTRACTOR,
        }
    }

    /// Direct `call`/`jmp` displacement (`X86_64_RELOC_BRANCH`, external,
    /// pcrel, 4 bytes).
    #[must_use]
    pub const fn x86_branch(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: true,
            length_log2: RELOC_LENGTH_4,
            extern_: true,
            rtype: X86_64_RELOC_BRANCH,
        }
    }

    /// Rip-relative displacement (`X86_64_RELOC_SIGNED`, external, pcrel,
    /// 4 bytes) — the addend rides the field bytes in situ.
    #[must_use]
    pub const fn x86_signed(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: true,
            length_log2: RELOC_LENGTH_4,
            extern_: true,
            rtype: X86_64_RELOC_SIGNED,
        }
    }

    /// GOT load through a 32-bit rip-relative displacement
    /// (`X86_64_RELOC_GOT_LOAD`) — the GOT-indirect call shape the
    /// slice-2 record named.
    #[must_use]
    pub const fn x86_got_load(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: true,
            length_log2: RELOC_LENGTH_4,
            extern_: true,
            rtype: X86_64_RELOC_GOT_LOAD,
        }
    }

    /// TLV descriptor access (`X86_64_RELOC_TLV`, pcrel, 4 bytes).
    #[must_use]
    pub const fn x86_tlv(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: true,
            length_log2: RELOC_LENGTH_4,
            extern_: true,
            rtype: X86_64_RELOC_TLV,
        }
    }

    /// Paired `ARM64_RELOC_SUBTRACTOR` (subtrahend; precedes the
    /// `UNSIGNED` naming the minuend — clang's pair order).
    #[must_use]
    pub const fn subtractor(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: false,
            length_log2: RELOC_LENGTH_8,
            extern_: true,
            rtype: ARM64_RELOC_SUBTRACTOR,
        }
    }

    /// ADRP against the symbol's GOT slot (`ARM64_RELOC_GOT_LOAD_PAGE21`).
    #[must_use]
    pub const fn got_page21(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: true,
            length_log2: RELOC_LENGTH_4,
            extern_: true,
            rtype: ARM64_RELOC_GOT_LOAD_PAGE21,
        }
    }

    /// LDR against the symbol's GOT slot (`ARM64_RELOC_GOT_LOAD_PAGEOFF12`).
    #[must_use]
    pub const fn got_pageoff12(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: false,
            length_log2: RELOC_LENGTH_4,
            extern_: true,
            rtype: ARM64_RELOC_GOT_LOAD_PAGEOFF12,
        }
    }

    /// 8-byte absolute pointer to a *section-relative* address
    /// (`r_extern = 0`, `r_symbolnum = section + 1`): the addend lives in
    /// the slot bytes. Exercises the M5 section-target containment paths.
    #[must_use]
    pub const fn unsigned_sect(sect: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sect + 1,
            pcrel: false,
            length_log2: RELOC_LENGTH_8,
            extern_: false,
            rtype: ARM64_RELOC_UNSIGNED,
        }
    }

    /// ADRP page immediate against a section-relative address.
    #[must_use]
    pub const fn page21_sect(sect: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sect + 1,
            pcrel: true,
            length_log2: RELOC_LENGTH_4,
            extern_: false,
            rtype: ARM64_RELOC_PAGE21,
        }
    }

    /// ADD/LDR 12-bit page-offset immediate against a section-relative
    /// address.
    #[must_use]
    pub const fn pageoff12_sect(sect: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sect + 1,
            pcrel: false,
            length_log2: RELOC_LENGTH_4,
            extern_: false,
            rtype: ARM64_RELOC_PAGEOFF12,
        }
    }

    /// ADRP against the symbol's TLV descriptor
    /// (`ARM64_RELOC_TLVP_LOAD_PAGE21`, external — the descriptor is
    /// always a definition in the image being linked; M37).
    #[must_use]
    pub const fn tlvp_page21(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: true,
            length_log2: RELOC_LENGTH_4,
            extern_: true,
            rtype: ARM64_RELOC_TLVP_LOAD_PAGE21,
        }
    }

    /// LDR against the symbol's TLV descriptor
    /// (`ARM64_RELOC_TLVP_LOAD_PAGEOFF12`, external; M37).
    #[must_use]
    pub const fn tlvp_pageoff12(sym: u32) -> Self {
        Self {
            offset: 0,
            symbolnum: sym,
            pcrel: false,
            length_log2: RELOC_LENGTH_8,
            extern_: true,
            rtype: ARM64_RELOC_TLVP_LOAD_PAGEOFF12,
        }
    }

    /// Positions the relocation at `offset` within its section.
    #[must_use]
    pub const fn at(mut self, offset: u32) -> Self {
        self.offset = offset;
        self
    }
}

/// A section of the relocatable object.
#[derive(Debug, Clone)]
pub struct ObjectSection {
    /// Section name without padding (`__text`, `__data`, ...).
    pub name: String,
    /// Owning segment name (`__TEXT`, `__DATA`, ...).
    pub segment: String,
    /// Alignment exponent (`2^align`).
    pub align_log2: u32,
    /// `S_*` flags (type and attributes).
    pub flags: u32,
    /// Section content (ignored for zero-fill sections).
    pub data: Vec<u8>,
    /// Relocation entries (section-relative addresses).
    pub relocs: Vec<ObjectReloc>,
}

impl ObjectSection {
    /// A code section (`__TEXT,__text`).
    #[must_use]
    pub fn text(name: &str, data: Vec<u8>, relocs: Vec<ObjectReloc>) -> Self {
        Self {
            name: name.into(),
            segment: "__TEXT".into(),
            align_log2: 2,
            flags: S_REGULAR | S_ATTR_PURE_INSTRUCTIONS,
            data,
            relocs,
        }
    }

    /// The object-side compact-unwind table (`__LD,__compact_unwind`):
    /// one 32-byte row per function (`pgr_format::CompactUnwindEntry`,
    /// blob-relative addresses — the shape the M34 carriage parses).
    /// The section carries `S_ATTR_DEBUG`, the shape older linkers
    /// ignore and carrying linkers remove.
    #[must_use]
    pub fn compact_unwind(entries: &[pgr_format::CompactUnwindEntry]) -> Self {
        Self {
            name: String::from_utf8_lossy(pgr_format::consts::SECT_COMPACT_UNWIND).into_owned(),
            segment: String::from_utf8_lossy(pgr_format::consts::SEG_COMPACT_UNWIND).into_owned(),
            align_log2: 3,
            flags: S_ATTR_DEBUG,
            data: pgr_format::write_compact_unwind(entries),
            relocs: Vec::new(),
        }
    }

    /// A C-string section (`__TEXT,__cstring`).
    #[must_use]
    pub fn cstring(data: &str) -> Self {
        Self {
            name: "__cstring".into(),
            segment: "__TEXT".into(),
            align_log2: 0,
            flags: S_CSTRING_LITERALS,
            data: format!("{data}\0").into_bytes(),
            relocs: Vec::new(),
        }
    }

    /// A regular data section (`__DATA,<name>`).
    #[must_use]
    pub fn data(name: &str, data: Vec<u8>, relocs: Vec<ObjectReloc>) -> Self {
        Self {
            name: name.into(),
            segment: "__DATA".into(),
            align_log2: 3,
            flags: S_REGULAR,
            data,
            relocs,
        }
    }

    /// A read-only data section (`__TEXT,__const`).
    #[must_use]
    pub fn rodata(name: &str, data: Vec<u8>, relocs: Vec<ObjectReloc>) -> Self {
        Self {
            name: name.into(),
            segment: "__TEXT".into(),
            align_log2: 3,
            flags: S_REGULAR,
            data,
            relocs,
        }
    }

    /// A zero-fill section (`S_ZEROFILL`; occupies VM, no file bytes).
    #[must_use]
    pub fn zerofill(name: &str, size: usize, align_log2: u32) -> Self {
        Self {
            name: name.into(),
            segment: "__DATA".into(),
            align_log2,
            flags: S_ZEROFILL,
            data: Vec::new(),
            relocs: Vec::new(),
        }
        .with_size(size)
    }

    /// Forces a section size (used by [`ObjectSection::zerofill`]).
    fn with_size(mut self, size: usize) -> Self {
        self.data = vec![0u8; size];
        self
    }

    /// A thread-local initializer section (`__DATA,__thread_data`,
    /// `S_THREAD_LOCAL_REGULAR`; M37): the bytes dyld copies into a
    /// thread's TLV area at first access.
    #[must_use]
    pub fn thread_data(data: Vec<u8>) -> Self {
        Self {
            name: "__thread_data".into(),
            segment: "__DATA".into(),
            align_log2: 3,
            flags: S_THREAD_LOCAL_REGULAR,
            data,
            relocs: Vec::new(),
        }
    }

    /// A thread-local descriptor section (`__DATA,__thread_vars`,
    /// `S_THREAD_LOCAL_VARIABLES`; M37): one 16-byte
    /// thunk/initializer descriptor per thread-local variable. The
    /// descriptor slots relocate like any 8-byte pointer (the thunk's
    /// `UNSIGNED` bind, the initializer's `UNSIGNED` rebase).
    #[must_use]
    pub fn thread_vars(data: Vec<u8>, relocs: Vec<ObjectReloc>) -> Self {
        Self {
            name: "__thread_vars".into(),
            segment: "__DATA".into(),
            align_log2: 3,
            flags: S_THREAD_LOCAL_VARIABLES,
            data,
            relocs,
        }
    }

    /// A thread-local zero-fill section (`__DATA,__thread_bss`,
    /// `S_THREAD_LOCAL_ZEROFILL`; M37): occupies VM like
    /// [`ObjectSection::zerofill`], keeps its own section (dyld's TLV
    /// allocation walks it — it never merges into `__common`).
    #[must_use]
    pub fn thread_bss(size: usize, align_log2: u32) -> Self {
        Self {
            name: "__thread_bss".into(),
            segment: "__DATA".into(),
            align_log2,
            flags: S_THREAD_LOCAL_ZEROFILL,
            data: Vec::new(),
            relocs: Vec::new(),
        }
        .with_size(size)
    }
}

/// A symbol of the relocatable object, in declaration order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectSymbol {
    /// Local symbol (`!N_EXT`): name-only entry.
    Local(
        /// Symbol name as written in source.
        String,
    ),
    /// Section-defined local symbol (`N_SECT` without `N_EXT` — the
    /// compilers' static-function shape): the plain local row the
    /// M104 symtab-shaping decision (`-x` / `-keep_local_symbols`)
    /// drops or keeps.
    LocalDefined {
        /// Symbol name.
        name: String,
        /// 0-based index into the builder's section list.
        section_index: usize,
        /// Section-relative address.
        value: u64,
    },
    /// External definition (`N_SECT | N_EXT`).
    Defined {
        /// Symbol name.
        name: String,
        /// 0-based index into the builder's section list.
        section_index: usize,
        /// Section-relative address.
        value: u64,
        /// `N_WEAK_DEF` semantics.
        weak: bool,
    },
    /// Private external definition (`N_SECT | N_EXT | N_PEXT` — the
    /// compilers' `.private_extern`, the input bit the M33 decision
    /// reads).
    DefinedPrivate {
        /// Symbol name.
        name: String,
        /// 0-based index into the builder's section list.
        section_index: usize,
        /// Section-relative address.
        value: u64,
    },
    /// Undefined external reference.
    Undefined {
        /// Symbol name.
        name: String,
        /// `N_WEAK_REF` semantics.
        weak_ref: bool,
    },
    /// Tentative/common symbol (`N_UNDF | N_EXT` with `n_value != 0`).
    Common {
        /// Symbol name.
        name: String,
        /// Requested size in bytes.
        size: u64,
        /// Alignment exponent carried in `n_desc` (`GET_COMM_ALIGN`).
        align_log2: u32,
    },
}

/// A debug-map stab the fixture builder emits, in declaration order
/// (M129: the `ld64`-shaped `n_type` rows the producer's debug-map plan
/// re-addresses onto placed live atoms so `lldb`/`dsymutil` find the
/// DWARF in the `.o` files). The builder emits these as the **first**
/// locals (clang's own order — stabs precede the plain locals, the
/// extern defs and the undefineds); the producer carries them through
/// Pass 1 and re-emits them in the output symtab's locals range.
///
/// The eight variants cover the eight `n_type` values
/// [`pgr_format::consts::stab_kind`] classifies. The `N_OSO` row
/// carries the object path and a **fixed deterministic mtime**
/// ([`FIXTURE_OSO_MTIME`]) so two fixture runs on different hosts at
/// different wall clocks link byte-identical — the determinism contract
/// the double-link byte-identity gate prices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectStab {
    /// Source file (`N_SO`): the per-translation-unit anchor. The
    /// string is the source path; `n_value` is 0 (the closing row of a
    /// pair carries the directory, the opening row the basename — the
    /// builder emits one row per call).
    So {
        /// Source file path (the basename, the directory, or both —
        /// the builder emits what it is told).
        path: String,
    },
    /// Object file (`N_OSO`): the `.o` path `dsymutil` opens. The
    /// `n_value` is the file's mtime; the builder pins it to
    /// [`FIXTURE_OSO_MTIME`] so the row is reproducible.
    Oso {
        /// Object file path.
        path: String,
    },
    /// Function begin (`N_FUN`): the function's name and its
    /// section-relative address. The producer re-addresses the value
    /// onto the placed live atom; the paired end row is a separate
    /// [`ObjectStab::FunEnd`] carrying the function's size as a string.
    Fun {
        /// Function name.
        name: String,
        /// 0-based index into the builder's section list.
        section_index: usize,
        /// Section-relative address.
        value: u64,
    },
    /// Function end (`N_FUN`): the closing row of a `N_FUN` pair. The
    /// string is the function's size as a null-terminated decimal; the
    /// `n_value` is 0.
    FunEnd {
        /// Function size in bytes (emitted as a decimal string).
        size: u64,
    },
    /// Global symbol (`N_GSYM`): a global's name; the debugger resolves
    /// the address through the export table at display time.
    Gsym {
        /// Symbol name.
        name: String,
    },
    /// Static symbol (`N_STSYM`): a file-static's name and its
    /// section-relative address.
    Stsym {
        /// Symbol name.
        name: String,
        /// 0-based index into the builder's section list.
        section_index: usize,
        /// Section-relative address.
        value: u64,
    },
    /// Local symbol (`N_LSYM`): a stack-local or scalar local's name
    /// and a DWARF-location value (the producer carries the value
    /// verbatim — it does not re-address locals).
    Lsym {
        /// Symbol name.
        name: String,
        /// The stab's value (a DWARF location, not an address).
        value: u64,
    },
    /// Begin-scope bracket (`N_BNSYM`): opens a `N_FUN` block; the
    /// `n_value` is the function's section-relative address.
    Bnsym {
        /// 0-based index into the builder's section list.
        section_index: usize,
        /// Section-relative address.
        value: u64,
    },
    /// End-scope bracket (`N_ENSYM`): closes the `N_BNSYM`/`N_FUN`
    /// block; the `n_value` is the function's section-relative address.
    Ensym {
        /// 0-based index into the builder's section list.
        section_index: usize,
        /// Section-relative address.
        value: u64,
    },
}

/// Deterministic arm64 relocatable-object builder.
///
/// Assembles an `MH_OBJECT` image the way clang does: a single
/// `LC_SEGMENT_64` carrying every section (the LLVM/MC relocatable
/// convention — anonymous segment name, section addresses are offsets into
/// the one section-data blob, symbol `n_value`s are blob-relative), the
/// `LC_SYMTAB` grouped locals → extern defs → undefineds / commons, and
/// per-section relocation tables. No clocks, no entropy: the same spec
/// builds byte-identical objects.
#[derive(Debug, Clone)]
pub struct ObjectBuilder {
    /// Source file name (kept only for actionable failure messages).
    name: String,
    sections: Vec<ObjectSection>,
    symbols: Vec<ObjectSymbol>,
    /// M129: the debug-map stabs, in declaration order. Emitted as the
    /// first locals (clang's order); the producer carries them through
    /// Pass 1 and re-emits them in the output symtab's locals range.
    stabs: Vec<ObjectStab>,
    build_version: bool,
    /// `MH_SUBSECTIONS_VIA_SYMBOLS`: the M5 atomizer splits this object's
    /// sections at symbol boundaries.
    subsections: bool,
    /// Declaration indices marked `N_ALT_ENTRY` (they merge into the
    /// preceding atom instead of starting one).
    alt_entries: std::collections::BTreeSet<usize>,
    /// `LC_DATA_IN_CODE` entries (M30): data ranges inside `__text`,
    /// **`__text`-section-relative** (the input-object convention the
    /// linker translates from — the output image's entries are
    /// `__TEXT`-segment-relative). The builder emits what it is told;
    /// the linker's parse validation refuses the shapes that cannot
    /// translate (beyond `__text`, entries without a `__text`).
    data_in_code: Vec<pgr_format::DataInCodeEntry>,
    /// The header's CPU family (M10 rung 5 slice 3: the input surface
    /// names the second family — an `x86_64` object carries `x86_64`
    /// relocations the Pass-1 decode reads).
    cpu: crate::CpuKind,
}

impl ObjectBuilder {
    /// Starts an empty object named `name`.
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            sections: Vec::new(),
            symbols: Vec::new(),
            stabs: Vec::new(),
            build_version: true,
            subsections: false,
            alt_entries: std::collections::BTreeSet::new(),
            data_in_code: Vec::new(),
            cpu: crate::CpuKind::Arm64,
        }
    }

    /// Appends a section and returns the 0-based section index.
    pub fn add_section(&mut self, section: ObjectSection) -> usize {
        self.sections.push(section);
        self.sections.len() - 1
    }

    /// Mutable access to a section (relocations are attached after the fact).
    pub fn section_mut(&mut self, index: usize) -> &mut ObjectSection {
        &mut self.sections[index]
    }

    /// Appends a symbol and returns the declaration index (resolve it to a
    /// relocation-referenced index with [`ObjectBuilder::sym_index`]).
    pub fn add_symbol(&mut self, symbol: ObjectSymbol) -> usize {
        self.symbols.push(symbol);
        self.symbols.len() - 1
    }

    /// Appends a debug-map stab (M129) and returns the declaration
    /// index among the stabs. The builder emits stabs as the **first**
    /// locals (clang's order), so a corpus that links under the
    /// debug-map plan shares one corpus seam with the tests, benches
    /// and the `debug_map_link` consumer example.
    pub fn add_stab(&mut self, stab: ObjectStab) -> usize {
        self.stabs.push(stab);
        self.stabs.len() - 1
    }

    /// Controls whether `LC_BUILD_VERSION` is emitted (clang emits it).
    #[must_use]
    pub const fn set_build_version(mut self, on: bool) -> Self {
        self.build_version = on;
        self
    }

    /// Sets `MH_SUBSECTIONS_VIA_SYMBOLS` on the header (M5 atomization).
    #[must_use]
    pub const fn set_subsections_via_symbols(mut self, on: bool) -> Self {
        self.subsections = on;
        self
    }

    /// Selects the header's CPU family (M10 rung 5 slice 3: the default
    /// stays [`crate::CpuKind::Arm64`]; [`crate::CpuKind::X86_64`] flips
    /// the header words to `CPU_TYPE_X86_64` /
    /// `CPU_SUBTYPE_X86_64_ALL` so the object carries the `x86_64`
    /// relocation alphabet the Pass-1 decode reads).
    #[must_use]
    pub const fn set_cputype(mut self, cpu: crate::CpuKind) -> Self {
        self.cpu = cpu;
        self
    }

    /// Marks symbol `declaration_index` (as returned by [`Self::add_symbol`])
    /// `N_ALT_ENTRY`: it merges into the preceding atom.
    #[must_use]
    pub fn set_alt_entry(mut self, declaration_index: usize) -> Self {
        self.alt_entries.insert(declaration_index);
        self
    }

    /// Names the object's `LC_DATA_IN_CODE` entries (M30): data ranges
    /// inside `__text`, `__text`-section-relative (the convention the
    /// linker's carriage translates from). Emits what it is told — the
    /// linker's parse validation is the gate.
    #[must_use]
    pub fn set_data_in_code(mut self, entries: Vec<pgr_format::DataInCodeEntry>) -> Self {
        self.data_in_code = entries;
        self
    }

    /// M6/D-R3: appends an `_objc_msgSend$<selector>` undefined external
    /// and a `BL` call site targeting it on `text_section`, returning the
    /// new symbol's declaration index (feed it to [`Self::sym_index`] for
    /// the symtab-order index the relocation carries). This is the shared
    /// corpus seam every objc-stubs test, bench and example builds on:
    /// modern clang emits one such undefined per `objc_msgSend` callsite,
    /// and the linker synthesizes a `__TEXT,__objc_stubs` entry per
    /// distinct selector (the call site is a real `BL` whose relocation
    /// resolves through the stub, the selector string dedups into
    /// `__objc_methname`). The `BL` immediate is the zero placeholder
    /// the linker patches at layout time (the same convention the
    /// `branch26` reloc constructor pins); the call lands at
    /// `__text`'s current tail — callers reserve the four bytes first.
    pub fn add_objc_msgsend_call(
        &mut self,
        text_section: usize,
        call_offset: u32,
        selector: &str,
    ) -> usize {
        let name = format!("_objc_msgSend${selector}");
        let sym = self.add_symbol(ObjectSymbol::Undefined {
            name,
            weak_ref: false,
        });
        let reloc = ObjectReloc::branch26(self.sym_index(sym)).at(call_offset);
        self.section_mut(text_section).relocs.push(reloc);
        sym
    }

    /// M6/D-R3: the bytes a `BL` placeholder occupies at a callsite (the
    /// zero-immediate `BL` the linker patches — `0x9400_0000`, the arm64
    /// `BL` base the reloc applies the 26-bit delta into). The fixture's
    /// `__text` carries one such word per `objc_msgSend` callsite so the
    /// relocation has a real instruction to patch.
    pub const OBJC_MSGSEND_CALL_BYTES: [u8; 4] = 0x9400_0000u32.to_le_bytes();

    /// The builder's object name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Assembles the relocatable object.
    ///
    /// Layout (the relocatable convention — no segments/pages, no fixups):
    /// header | load commands | one section-data blob | relocation tables |
    /// symtab | strtab. Section addresses and symbol `n_value`s are
    /// offsets into the blob; zero-fill sections advance the blob address
    /// but commit no file bytes.
    ///
    /// # Errors
    /// A [`BuildError`] when the spec exceeds a Mach-O object limit
    /// (section/symbol counts) or a relocation references a missing
    /// symbol or a section beyond the section table.
    pub fn build(&self) -> Result<Vec<u8>, BuildError> {
        if self.sections.len() > u8::MAX as usize {
            return Err(BuildError(format!("{}: too many sections", self.name)));
        }
        if self.symbols.len() >= u16::MAX as usize {
            return Err(BuildError(format!("{}: too many symbols", self.name)));
        }

        // ---- load command sizing ----------------------------------------
        let mut ncmds = 2u32; // LC_SEGMENT_64 + LC_SYMTAB
        let mut sizeofcmds = 72 + 80 * self.sections.len() + 24;
        if self.build_version {
            sizeofcmds += 32;
            ncmds += 1;
        }
        if !self.data_in_code.is_empty() {
            // M30: the data-in-code carriage — one linkedit-data command.
            sizeofcmds += 16;
            ncmds += 1;
        }
        let header_len = 32 + sizeofcmds;

        // ---- placement: one blob of section data --------------------------
        // LLVM convention: section `addr` values are offsets into the blob,
        // symbol `n_value`s are blob-relative, and the blob starts right
        // after the load commands. Zero-fill sections advance the blob
        // cursor but commit no bytes.
        let mut placed: Vec<(u64, u64)> = Vec::new(); // (blob addr, size)
        let mut blob = 0u64;
        for sec in &self.sections {
            blob = align_up(blob, 1u64 << sec.align_log2.min(14));
            let size = sec.data.len() as u64;
            placed.push((blob, size));
            blob += size;
        }
        let blob_span = blob;
        let mut rel_offs: Vec<u64> = Vec::with_capacity(self.sections.len());
        for sec in &self.sections {
            if sec.relocs.is_empty() {
                rel_offs.push(0);
                continue;
            }
            blob = align_up(blob, 4);
            rel_offs.push(header_len as u64 + blob);
            blob += sec.relocs.len() as u64 * 8;
        }
        let symoff = align_up(header_len as u64 + blob, 8);

        // ---- symbol table (grouped: locals, defs, undefs/commons) --------
        let mut strtab: Vec<u8> = vec![0];
        let mut entries: Vec<(u32, u8, u8, u16, u64)> = Vec::new();
        let push_sym = |strtab: &mut Vec<u8>,
                        entries: &mut Vec<(u32, u8, u8, u16, u64)>,
                        name: &str,
                        n_type: u8,
                        n_sect: u8,
                        n_desc: u16,
                        value: u64| {
            let strx = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            entries.push((strx, n_type, n_sect, n_desc, value));
        };
        // M129: the debug-map stabs emit as the **first** locals (clang's
        // order — stabs precede the plain locals, the extern defs and the
        // undefineds). The `N_OSO` row carries the fixed mtime
        // (`FIXTURE_OSO_MTIME`) so the row is reproducible; the
        // section-bearing stabs (`N_FUN`/`N_STSYM`/`N_BNSYM`/`N_ENSYM`)
        // carry the blob-relative address the producer re-addresses onto
        // the placed live atom. The producer carries these through Pass 1
        // and re-emits them in the output symtab's locals range.
        for stab in &self.stabs {
            match stab {
                ObjectStab::So { path } => {
                    push_sym(
                        &mut strtab,
                        &mut entries,
                        path,
                        pgr_format::consts::N_SO,
                        0,
                        0,
                        0,
                    );
                }
                ObjectStab::Oso { path } => {
                    push_sym(
                        &mut strtab,
                        &mut entries,
                        path,
                        pgr_format::consts::N_OSO,
                        0,
                        0,
                        FIXTURE_OSO_MTIME,
                    );
                }
                ObjectStab::Fun {
                    name,
                    section_index,
                    value,
                } => {
                    let blob_addr = placed.get(*section_index).map_or(0, |(addr, _)| *addr);
                    push_sym(
                        &mut strtab,
                        &mut entries,
                        name,
                        pgr_format::consts::N_FUN,
                        (*section_index + 1) as u8,
                        0,
                        blob_addr + *value,
                    );
                }
                ObjectStab::FunEnd { size } => {
                    // The closing row of a N_FUN pair: the name is the
                    // function's size as a decimal string, n_value is 0.
                    let size_str = size.to_string();
                    push_sym(
                        &mut strtab,
                        &mut entries,
                        &size_str,
                        pgr_format::consts::N_FUN,
                        0,
                        0,
                        0,
                    );
                }
                ObjectStab::Gsym { name } => {
                    push_sym(
                        &mut strtab,
                        &mut entries,
                        name,
                        pgr_format::consts::N_GSYM,
                        0,
                        0,
                        0,
                    );
                }
                ObjectStab::Stsym {
                    name,
                    section_index,
                    value,
                } => {
                    let blob_addr = placed.get(*section_index).map_or(0, |(addr, _)| *addr);
                    push_sym(
                        &mut strtab,
                        &mut entries,
                        name,
                        pgr_format::consts::N_STSYM,
                        (*section_index + 1) as u8,
                        0,
                        blob_addr + *value,
                    );
                }
                ObjectStab::Lsym { name, value } => {
                    push_sym(
                        &mut strtab,
                        &mut entries,
                        name,
                        pgr_format::consts::N_LSYM,
                        0,
                        0,
                        *value,
                    );
                }
                ObjectStab::Bnsym {
                    section_index,
                    value,
                } => {
                    let blob_addr = placed.get(*section_index).map_or(0, |(addr, _)| *addr);
                    push_sym(
                        &mut strtab,
                        &mut entries,
                        "",
                        pgr_format::consts::N_BNSYM,
                        (*section_index + 1) as u8,
                        0,
                        blob_addr + *value,
                    );
                }
                ObjectStab::Ensym {
                    section_index,
                    value,
                } => {
                    let blob_addr = placed.get(*section_index).map_or(0, |(addr, _)| *addr);
                    push_sym(
                        &mut strtab,
                        &mut entries,
                        "",
                        pgr_format::consts::N_ENSYM,
                        (*section_index + 1) as u8,
                        0,
                        blob_addr + *value,
                    );
                }
            }
        }
        for (decl_i, sym) in self.symbols.iter().enumerate() {
            match sym {
                ObjectSymbol::Local(name) => {
                    let n_desc = u16::from(self.alt_entries.contains(&decl_i))
                        * pgr_format::consts::N_ALT_ENTRY;
                    push_sym(&mut strtab, &mut entries, name, 0, 0, n_desc, 0);
                }
                // M104: the section-defined local (`N_SECT` without
                // `N_EXT`) — the static-function shape the symtab-shaping
                // decision reads. Blob-relative like every section symbol.
                ObjectSymbol::LocalDefined {
                    name,
                    section_index,
                    value,
                } => {
                    let n_desc = u16::from(self.alt_entries.contains(&decl_i))
                        * pgr_format::consts::N_ALT_ENTRY;
                    let blob_addr = placed.get(*section_index).map_or(0, |(addr, _)| *addr);
                    push_sym(
                        &mut strtab,
                        &mut entries,
                        name,
                        N_SECT,
                        (*section_index + 1) as u8,
                        n_desc,
                        blob_addr + *value,
                    );
                }
                _ => {}
            }
        }
        for (decl_i, sym) in self.symbols.iter().enumerate() {
            let (name, section_index, value, weak, n_type) = match sym {
                ObjectSymbol::Defined {
                    name,
                    section_index,
                    value,
                    weak,
                } => (name, *section_index, *value, *weak, N_EXT | N_SECT),
                // M33: the private-extern input bit — the compilers'
                // `.private_extern` the layout's decision reads.
                ObjectSymbol::DefinedPrivate {
                    name,
                    section_index,
                    value,
                } => (name, *section_index, *value, false, N_EXT | N_SECT | N_PEXT),
                _ => continue,
            };
            let mut n_desc = if weak { N_WEAK_DEF } else { 0 };
            if self.alt_entries.contains(&decl_i) {
                n_desc |= pgr_format::consts::N_ALT_ENTRY;
            }
            let blob_addr = placed.get(section_index).map_or(0, |(addr, _)| *addr);
            push_sym(
                &mut strtab,
                &mut entries,
                name,
                n_type,
                (section_index + 1) as u8,
                n_desc,
                blob_addr + value,
            );
        }
        for sym in &self.symbols {
            match sym {
                ObjectSymbol::Undefined { name, weak_ref } => {
                    let n_desc = if *weak_ref { N_WEAK_REF } else { 0 };
                    push_sym(
                        &mut strtab,
                        &mut entries,
                        name,
                        N_EXT | N_UNDF,
                        0,
                        n_desc,
                        0,
                    );
                }
                ObjectSymbol::Common {
                    name,
                    size,
                    align_log2,
                } => {
                    let n_desc = ((*align_log2 as u16) & 0x0f) << 8;
                    push_sym(
                        &mut strtab,
                        &mut entries,
                        name,
                        N_EXT | N_UNDF,
                        0,
                        n_desc,
                        *size,
                    );
                }
                _ => {}
            }
        }
        let nsyms = entries.len() as u32;
        let stroff = symoff + u64::from(nsyms) * 16;
        // M30: the data-in-code payload rides the file tail (after the
        // string table), 4-aligned like every linkedit-data stream.
        let mut dice_bytes = Vec::with_capacity(self.data_in_code.len() * 8);
        for e in &self.data_in_code {
            dice_bytes.extend_from_slice(&e.offset.to_le_bytes());
            dice_bytes.extend_from_slice(&e.length.to_le_bytes());
            dice_bytes.extend_from_slice(&e.kind.to_le_bytes());
        }
        let dice_off = align_up(stroff + strtab.len() as u64, 4);
        let file_len = dice_off + dice_bytes.len() as u64;

        // ---- assemble ------------------------------------------------------
        let mut buf = vec![0u8; file_len as usize];
        buf[0..4].copy_from_slice(&pgr_format::consts::MH_MAGIC_64.to_le_bytes());
        buf[4..8].copy_from_slice(&self.cpu.cputype().to_le_bytes());
        buf[8..12].copy_from_slice(&self.cpu.subtype_all().to_le_bytes());
        buf[12..16].copy_from_slice(&MH_OBJECT.to_le_bytes());
        buf[16..20].copy_from_slice(&ncmds.to_le_bytes());
        buf[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());
        buf[24..28].copy_from_slice(
            &u32::from(self.subsections)
                .wrapping_mul(pgr_format::consts::MH_SUBSECTIONS_VIA_SYMBOLS)
                .to_le_bytes(),
        );

        let mut lc = 32usize;
        let w32 = |buf: &mut [u8], at: usize, v: u32| {
            buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
        };
        let w64 = |buf: &mut [u8], at: usize, v: u64| {
            buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
        };

        // Single anonymous segment carrying every section (LLVM/MC
        // convention). `filesize` is 0 for relocatable objects; prots and
        // flags are advisory (consumers ignore them for MH_OBJECT).
        w32(&mut buf, lc, pgr_format::consts::LC_SEGMENT_64);
        w32(&mut buf, lc + 4, 72 + 80 * self.sections.len() as u32);
        // segname stays zeroed (anonymous).
        w64(&mut buf, lc + 24, 0); // vmaddr: 0 in relocatable objects
        w64(&mut buf, lc + 32, blob_span);
        w64(&mut buf, lc + 40, header_len as u64); // fileoff: blob start
        w64(&mut buf, lc + 48, 0); // filesize: 0 (relocatable)
        w32(&mut buf, lc + 56, VM_PROT_READ | VM_PROT_WRITE);
        w32(&mut buf, lc + 60, VM_PROT_READ);
        w32(&mut buf, lc + 64, self.sections.len() as u32);
        w32(&mut buf, lc + 68, 0); // flags
        lc += 72;
        for (i, sec) in self.sections.iter().enumerate() {
            let (addr, size) = placed[i];
            let zerofill = matches!(
                sec.flags & SECTION_TYPE_MASK,
                S_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
            );
            let mut sect = [0u8; 80];
            sect[0..16].copy_from_slice(&pad_name(sec.name.as_bytes()));
            sect[16..32].copy_from_slice(&pad_name(sec.segment.as_bytes()));
            w64(&mut sect, 32, addr); // blob-relative address
            w64(&mut sect, 40, size);
            w32(
                &mut sect,
                48,
                if zerofill {
                    0
                } else {
                    (header_len as u64 + addr) as u32
                },
            );
            w32(&mut sect, 52, sec.align_log2);
            w32(&mut sect, 56, rel_offs[i] as u32);
            w32(&mut sect, 60, sec.relocs.len() as u32);
            w32(&mut sect, 64, sec.flags);
            buf[lc..lc + 80].copy_from_slice(&sect);
            lc += 80;
        }
        if self.build_version {
            w32(&mut buf, lc, LC_BUILD_VERSION);
            w32(&mut buf, lc + 4, 32);
            w32(&mut buf, lc + 8, PLATFORM_MACOS);
            w32(&mut buf, lc + 12, 0x000c_0000); // minos 12.0.0
            w32(&mut buf, lc + 16, 0x000e_0400); // sdk 14.4.0
            w32(&mut buf, lc + 20, 1);
            w32(&mut buf, lc + 24, TOOL_CLANG);
            w32(&mut buf, lc + 28, 0x000f_0200);
            lc += 32;
        }
        w32(&mut buf, lc, pgr_format::consts::LC_SYMTAB);
        w32(&mut buf, lc + 4, 24);
        w32(&mut buf, lc + 8, symoff as u32);
        w32(&mut buf, lc + 12, nsyms);
        w32(&mut buf, lc + 16, stroff as u32);
        w32(&mut buf, lc + 20, strtab.len() as u32);
        lc += 24;
        if !self.data_in_code.is_empty() {
            // M30: the data-in-code command (the entry stream's file
            // position rides the payload tail below).
            w32(&mut buf, lc, pgr_format::consts::LC_DATA_IN_CODE);
            w32(&mut buf, lc + 4, 16);
            w32(&mut buf, lc + 8, dice_off as u32);
            w32(&mut buf, lc + 12, dice_bytes.len() as u32);
            lc += 16;
        }
        debug_assert_eq!(lc, header_len, "load command assembly must match sizing");

        // ---- section data --------------------------------------------------
        for (i, sec) in self.sections.iter().enumerate() {
            let (addr, size) = placed[i];
            let zerofill = matches!(
                sec.flags & SECTION_TYPE_MASK,
                S_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
            );
            if !zerofill && size > 0 {
                let at = header_len + addr as usize;
                buf[at..at + size as usize].copy_from_slice(&sec.data);
            }
        }

        // ---- relocation tables ----------------------------------------------
        for (i, sec) in self.sections.iter().enumerate() {
            if sec.relocs.is_empty() {
                continue;
            }
            let mut at = rel_offs[i] as usize;
            for r in &sec.relocs {
                let mut info = r.symbolnum & 0x00ff_ffff;
                if r.pcrel {
                    info |= 1 << 24;
                }
                info |= (r.length_log2 & 0x3) << 25;
                if r.extern_ {
                    info |= 1 << 27;
                }
                info |= (r.rtype & 0xf) << 28;
                buf[at..at + 4].copy_from_slice(&r.offset.to_le_bytes());
                buf[at + 4..at + 8].copy_from_slice(&info.to_le_bytes());
                at += 8;
            }
        }

        // ---- symbol table + strtab -------------------------------------------
        for (i, (strx, ty, sect, desc, value)) in entries.iter().enumerate() {
            let at = symoff as usize + i * 16;
            buf[at..at + 4].copy_from_slice(&strx.to_le_bytes());
            buf[at + 4] = *ty;
            buf[at + 5] = *sect;
            buf[at + 6..at + 8].copy_from_slice(&desc.to_le_bytes());
            buf[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        }
        let st = stroff as usize;
        buf[st..st + strtab.len()].copy_from_slice(&strtab);
        if !dice_bytes.is_empty() {
            let at = dice_off as usize;
            buf[at..at + dice_bytes.len()].copy_from_slice(&dice_bytes);
        }

        Ok(buf)
    }

    /// The relocation-referenced symbol index (`r_symbolnum`) for the symbol
    /// declared at `builder_index`.
    ///
    /// The symtab groups locals → defs → undefineds/commons, so declaration
    /// order differs from table order; this recomputes the mapping.
    #[must_use]
    pub fn sym_index(&self, builder_index: usize) -> u32 {
        // Table order: stabs first (the leading locals), then every local
        // (name-only and section-defined alike), then every def, then
        // undefineds/commons in declaration order — declaration order
        // across groups does not survive the grouping.
        let base = self.stabs.len();
        let total_locals = self
            .symbols
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    ObjectSymbol::Local(_) | ObjectSymbol::LocalDefined { .. }
                )
            })
            .count();
        let total_defs = self
            .symbols
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    ObjectSymbol::Defined { .. } | ObjectSymbol::DefinedPrivate { .. }
                )
            })
            .count();
        let mut locals = 0usize;
        let mut defs = 0usize;
        for (i, sym) in self.symbols.iter().enumerate() {
            match sym {
                ObjectSymbol::Local(_) | ObjectSymbol::LocalDefined { .. } => {
                    if i == builder_index {
                        return (base + locals) as u32;
                    }
                    locals += 1;
                }
                ObjectSymbol::Defined { .. } | ObjectSymbol::DefinedPrivate { .. } => {
                    if i == builder_index {
                        return (base + total_locals + defs) as u32;
                    }
                    defs += 1;
                }
                _ => {}
            }
        }
        let prior_undef = self.symbols[..builder_index]
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    ObjectSymbol::Undefined { .. } | ObjectSymbol::Common { .. }
                )
            })
            .count();
        (base + total_locals + total_defs + prior_undef) as u32
    }
}

/// Alignment helper (shared with the image builder).
fn align_up(v: u64, a: u64) -> u64 {
    v.div_ceil(a) * a
}

/// Reads a single `nlist_64` entry from an object's `LC_SYMTAB`.
///
/// # Errors
/// Returns the format error when the symtab is out of bounds or absent.
pub fn read_sym(bytes: &[u8], index: usize) -> Result<Nlist64, pgr_format::FormatError> {
    let header = pgr_format::MachHeader64::parse(bytes)?;
    let mut it = pgr_format::LoadCommandIter::new(
        bytes,
        pgr_format::MachHeader64::SIZE,
        header.ncmds,
        header.sizeofcmds,
    )?;
    while let Some(cmd) = it.next_command()? {
        if cmd.kind == pgr_format::LoadCommandKind::Symtab {
            let st = pgr_format::SymtabCommand::parse(cmd.bytes, 0)?;
            return pod_read_unaligned_at::<Nlist64>(bytes, st.symoff as usize + index * 16);
        }
    }
    Err(pgr_format::FormatError::Invalid {
        offset: 0,
        what: "object has no LC_SYMTAB",
        value: 0,
    })
}

/// Reads a section record by its 0-based ordinal across the file, plus the
/// owning segment's file offset (section data lives at
/// `seg.fileoff + sect.offset` under the one-section-per-segment convention).
///
/// # Errors
/// Returns the format error when the object is malformed or the ordinal
/// is out of range (the sibling [`read_sym`]'s typed face — a fixture
/// read-back refuses with the offset and the what, never a bare
/// string).
pub fn read_section(
    bytes: &[u8],
    ordinal: usize,
) -> Result<(Section64, u64), pgr_format::FormatError> {
    let header = pgr_format::MachHeader64::parse(bytes)?;
    let mut it = pgr_format::LoadCommandIter::new(
        bytes,
        pgr_format::MachHeader64::SIZE,
        header.ncmds,
        header.sizeofcmds,
    )?;
    let mut seen = 0usize;
    while let Some(cmd) = it.next_command()? {
        if cmd.kind == pgr_format::LoadCommandKind::Segment64 {
            let seg = pgr_format::SegmentCommand64::parse(cmd.bytes, 0)?;
            let sects = seg.sections(cmd.bytes, pgr_format::SegmentCommand64::SIZE)?;
            for s in sects {
                if seen == ordinal {
                    return Ok((*s, seg.fileoff));
                }
                seen += 1;
            }
        }
    }
    Err(pgr_format::FormatError::Invalid {
        offset: 0,
        what: "section ordinal out of range",
        value: u64::try_from(ordinal).unwrap_or(u64::MAX),
    })
}

/// Parses the relocation table of the section with the given 0-based ordinal.
///
/// # Errors
/// Returns the format error when the table is out of bounds.
pub fn read_relocs(
    bytes: &[u8],
    ordinal: usize,
) -> Result<Vec<RelocationInfo>, pgr_format::FormatError> {
    let (sect, _) = read_section(bytes, ordinal)?;
    let mut out = Vec::with_capacity(sect.nreloc as usize);
    for i in 0..sect.nreloc as usize {
        let r = RelocationInfo::parse(bytes, sect.reloff as usize + i * 8)?;
        out.push(r);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{
        FIXTURE_OSO_MTIME, ObjectBuilder, ObjectReloc, ObjectSection, ObjectStab, ObjectSymbol,
        read_relocs, read_section, read_sym,
    };
    use pgr_format::consts::{
        ARM64_RELOC_BRANCH26, ARM64_RELOC_PAGE21, ARM64_RELOC_UNSIGNED, N_EXT, N_SECT, N_TYPE,
        N_UNDF, N_WEAK_DEF, N_WEAK_REF, S_ZEROFILL, get_comm_align, get_library_ordinal,
    };
    use pgr_format::consts::{N_BNSYM, N_ENSYM, N_FUN, N_GSYM, N_LSYM, N_OSO, N_SO, N_STSYM};
    use pgr_format::summarize;

    /// A minimal valid object: one code section, one def.
    fn minimal() -> ObjectBuilder {
        let mut b = ObjectBuilder::new("minimal.o");
        b.add_section(ObjectSection::text(
            "__text",
            vec![0xC0, 0x03, 0x5F, 0xD6], // ret
            Vec::new(),
        ));
        b.add_symbol(ObjectSymbol::Defined {
            name: "_main".into(),
            section_index: 0,
            value: 0,
            weak: false,
        });
        b
    }

    #[test]
    fn minimal_object_parses() {
        let bytes = minimal().build().unwrap();
        let s = summarize(&bytes).unwrap();
        assert_eq!(s.segments, 1);
        assert_eq!(s.sections, 1);
        assert_eq!(s.symbols, 1);
        assert_eq!(s.external_symbols, 1);
        assert!(!s.has_chained_fixups);
    }

    #[test]
    fn symbols_are_grouped_locals_defs_undefs() {
        let mut b = ObjectBuilder::new("grouped.o");
        let text = b.add_section(ObjectSection::text(
            "__text",
            vec![0xC0, 0x03, 0x5F, 0xD6],
            Vec::new(),
        ));
        b.add_symbol(ObjectSymbol::Local("_l1".into()));
        b.add_symbol(ObjectSymbol::Defined {
            name: "_main".into(),
            section_index: text,
            value: 0,
            weak: false,
        });
        b.add_symbol(ObjectSymbol::Defined {
            name: "_helper".into(),
            section_index: text,
            value: 0,
            weak: false,
        });
        b.add_symbol(ObjectSymbol::Undefined {
            name: "_undef1".into(),
            weak_ref: false,
        });
        b.add_symbol(ObjectSymbol::Common {
            name: "_common1".into(),
            size: 32,
            align_log2: 4,
        });
        let bytes = b.build().unwrap();
        // Order: _l1, _main, _helper, _undef1, _common1
        let s0 = read_sym(&bytes, 0).unwrap();
        let s3 = read_sym(&bytes, 3).unwrap();
        let s4 = read_sym(&bytes, 4).unwrap();
        assert_eq!(s0.n_type & N_EXT, 0, "local is not external");
        assert_eq!(s3.n_type & N_TYPE, N_UNDF);
        assert_eq!(s3.n_value, 0, "undefined n_value is 0");
        assert_eq!(s4.n_type & N_TYPE, N_UNDF);
        assert_eq!(s4.n_value, 32, "common size lives in n_value");
        assert_eq!(get_comm_align(s4.n_desc), 4);
        assert_eq!(get_library_ordinal(s4.n_desc), 4);
        let _ = N_SECT;
    }

    #[test]
    fn reloc_table_roundtrips() {
        let mut b = ObjectBuilder::new("relocs.o");
        let text = b.add_section(ObjectSection::text(
            "__text",
            vec![0; 16],
            vec![
                ObjectReloc::addend(0x1234).at(0),
                ObjectReloc::page21(0).at(0),
                ObjectReloc::branch26(1).at(4),
            ],
        ));
        b.add_symbol(ObjectSymbol::Defined {
            name: "_main".into(),
            section_index: text,
            value: 0,
            weak: false,
        });
        b.add_symbol(ObjectSymbol::Undefined {
            name: "_ext".into(),
            weak_ref: false,
        });
        let bytes = b.build().unwrap();
        let relocs = read_relocs(&bytes, 0).unwrap();
        assert_eq!(relocs.len(), 3);
        // ADDEND pair member: addend carried in r_symbolnum, not external.
        assert_eq!(relocs[0].symbolnum() as i32, 0x1234);
        assert!(!relocs[0].is_extern());
        // PAGE21 references the external symbol 0.
        assert_eq!(relocs[1].rtype(), ARM64_RELOC_PAGE21);
        assert!(relocs[1].pcrel());
        assert!(relocs[1].is_extern());
        // BRANCH26 references the undefined symbol 1.
        assert_eq!(relocs[2].rtype(), ARM64_RELOC_BRANCH26);
        assert_eq!(relocs[2].symbolnum(), 1);
    }

    #[test]
    fn zerofill_sections_carry_no_bytes() {
        let mut b = ObjectBuilder::new("bss.o");
        b.add_section(ObjectSection::zerofill("__bss", 64, 4));
        b.add_symbol(ObjectSymbol::Defined {
            name: "_zeroed".into(),
            section_index: 0,
            value: 0,
            weak: false,
        });
        let bytes = b.build().unwrap();
        let (sect, _seg_fileoff) = read_section(&bytes, 0).unwrap();
        assert_eq!(sect.size, 64);
        assert_eq!(
            sect.flags & pgr_format::consts::SECTION_TYPE_MASK,
            S_ZEROFILL
        );
        assert_eq!(sect.offset, 0, "zerofill section carries no file offset");
    }

    #[test]
    fn builds_are_deterministic() {
        let a = minimal().build().unwrap();
        let b2 = minimal().build().unwrap();
        assert_eq!(a, b2);
    }

    #[test]
    fn section_ordinals_count_across_segments() {
        let mut b = ObjectBuilder::new("multi.o");
        let text = b.add_section(ObjectSection::text(
            "__text",
            vec![0xC0, 0x03, 0x5F, 0xD6],
            Vec::new(),
        ));
        let data = b.add_section(ObjectSection::data("__data", vec![1, 2, 3, 4], Vec::new()));
        let cstr = b.add_section(ObjectSection::cstring("hello"));
        assert_ne!(text, data);
        assert_ne!(data, cstr);
        let bytes = b.build().unwrap();
        let (s1, _) = read_section(&bytes, 1).unwrap();
        assert_eq!(s1.name().unwrap(), "__data");
        let (s2, _) = read_section(&bytes, 2).unwrap();
        assert_eq!(s2.name().unwrap(), "__cstring");
        b.add_symbol(ObjectSymbol::Defined {
            name: "_main".into(),
            section_index: text,
            value: 0,
            weak: false,
        });
        let bytes = b.build().unwrap();
        let sym = read_sym(&bytes, 0).unwrap();
        assert_eq!(sym.n_sect, 1, "external def records its 1-based section");
    }

    #[test]
    fn weak_defs_and_weak_refs_record_desc_bits() {
        let mut b = ObjectBuilder::new("weak.o");
        let text = b.add_section(ObjectSection::text(
            "__text",
            vec![0xC0, 0x03, 0x5F, 0xD6],
            Vec::new(),
        ));
        b.add_symbol(ObjectSymbol::Defined {
            name: "_weakfn".into(),
            section_index: text,
            value: 0,
            weak: true,
        });
        b.add_symbol(ObjectSymbol::Undefined {
            name: "_weakref".into(),
            weak_ref: true,
        });
        let bytes = b.build().unwrap();
        let s0 = read_sym(&bytes, 0).unwrap();
        assert_eq!(s0.n_desc & N_WEAK_DEF, N_WEAK_DEF);
        let s1 = read_sym(&bytes, 1).unwrap();
        assert_eq!(s1.n_desc & N_WEAK_REF, N_WEAK_REF);
    }

    #[test]
    fn unsigned_pointer_reloc_roundtrip() {
        let mut b = ObjectBuilder::new("ptr.o");
        let text = b.add_section(ObjectSection::text(
            "__text",
            vec![0xC0, 0x03, 0x5F, 0xD6],
            Vec::new(),
        ));
        let data = b.add_section(ObjectSection::data("__data", vec![0; 8], Vec::new()));
        b.section_mut(data)
            .relocs
            .push(ObjectReloc::unsigned(0).at(0));
        b.add_symbol(ObjectSymbol::Defined {
            name: "_main".into(),
            section_index: text,
            value: 0,
            weak: false,
        });
        let bytes = b.build().unwrap();
        let relocs = read_relocs(&bytes, 1).unwrap();
        assert_eq!(relocs.len(), 1);
        assert_eq!(relocs[0].rtype(), ARM64_RELOC_UNSIGNED);
        assert_eq!(relocs[0].length_log2(), 3);
        assert_eq!(relocs[0].r_address, 0);
    }

    #[test]
    fn sym_index_follows_table_grouping() {
        let mut b = ObjectBuilder::new("idx.o");
        let text = b.add_section(ObjectSection::text(
            "__text",
            vec![0xC0, 0x03, 0x5F, 0xD6],
            Vec::new(),
        ));
        let l0 = b.add_symbol(ObjectSymbol::Local("_l1".into()));
        let d0 = b.add_symbol(ObjectSymbol::Defined {
            name: "_d1".into(),
            section_index: text,
            value: 0,
            weak: false,
        });
        let u0 = b.add_symbol(ObjectSymbol::Undefined {
            name: "_u1".into(),
            weak_ref: false,
        });
        let c0 = b.add_symbol(ObjectSymbol::Common {
            name: "_c1".into(),
            size: 8,
            align_log2: 3,
        });
        assert_eq!(b.sym_index(l0), 0);
        assert_eq!(b.sym_index(d0), 1);
        assert_eq!(b.sym_index(u0), 2);
        assert_eq!(b.sym_index(c0), 3);
    }

    /// A stab-carrying object: the M129 debug-map seam — `N_SO`, `N_OSO`,
    /// a `N_FUN` begin/end pair, `N_GSYM`, `N_STSYM`, `N_LSYM` and the
    /// `N_BNSYM`/`N_ENSYM` bracket, in declaration order (clang's order).
    fn stab_object() -> ObjectBuilder {
        let mut b = ObjectBuilder::new("stab.o").set_subsections_via_symbols(true);
        let text = b.add_section(ObjectSection::text(
            "__text",
            [0xC0u8, 0x03, 0x5F, 0xD6].repeat(2),
            Vec::new(),
        ));
        b.add_symbol(ObjectSymbol::Defined {
            name: "_main".into(),
            section_index: text,
            value: 0,
            weak: false,
        });
        b.add_stab(ObjectStab::So {
            path: "main.c".into(),
        });
        b.add_stab(ObjectStab::Oso {
            path: "stab.o".into(),
        });
        b.add_stab(ObjectStab::Fun {
            name: "_main".into(),
            section_index: text,
            value: 0,
        });
        b.add_stab(ObjectStab::FunEnd { size: 8 });
        b.add_stab(ObjectStab::Gsym {
            name: "_main".into(),
        });
        b.add_stab(ObjectStab::Stsym {
            name: "_static_var".into(),
            section_index: text,
            value: 4,
        });
        b.add_stab(ObjectStab::Lsym {
            name: "local_int:1".into(),
            value: 0,
        });
        b.add_stab(ObjectStab::Bnsym {
            section_index: text,
            value: 0,
        });
        b.add_stab(ObjectStab::Ensym {
            section_index: text,
            value: 0,
        });
        b
    }

    #[test]
    fn stab_rows_emit_as_first_locals_with_the_named_n_type() {
        let bytes = stab_object().build().unwrap();
        // The stabs emit as the first 8 locals, before `_main` (the
        // extern def) — clang's order. Each row carries its named
        // `n_type` (the `N_STAB` bit set) and the `stab_kind` classifies
        // it back to the kind the producer's debug-map plan routes on.
        let expected = [
            N_SO, N_OSO, N_FUN, N_FUN, N_GSYM, N_STSYM, N_LSYM, N_BNSYM, N_ENSYM,
        ];
        assert_eq!(expected.len(), 9);
        for (i, want) in expected.iter().enumerate() {
            let sym = read_sym(&bytes, i).unwrap();
            assert_eq!(
                sym.n_type, *want,
                "stab row {i}: n_type 0x{:02x} not the named kind 0x{:02x}",
                sym.n_type, want
            );
            assert!(sym.is_stab(), "stab row {i}: N_STAB bit not set");
        }
    }

    #[test]
    fn n_oso_carries_the_fixed_deterministic_mtime() {
        let bytes = stab_object().build().unwrap();
        let oso = read_sym(&bytes, 1).unwrap();
        assert_eq!(oso.n_type, N_OSO);
        // The mtime is the fixed constant — two fixture runs on
        // different hosts at different wall clocks produce the same row
        // (the determinism contract the double-link byte-identity gate
        // prices).
        assert_eq!(oso.n_value, FIXTURE_OSO_MTIME);
        // A second build reproduces the same bytes.
        let again = stab_object().build().unwrap();
        assert_eq!(bytes, again, "the stab object builds byte-identical");
    }

    #[test]
    fn n_fun_begin_end_pair_carries_address_then_size_string() {
        let bytes = stab_object().build().unwrap();
        let begin = read_sym(&bytes, 2).unwrap();
        assert_eq!(begin.n_type, N_FUN);
        assert_eq!(begin.n_sect, 1, "the N_FUN begin row names its section");
        assert_eq!(begin.n_value, 0, "the N_FUN begin row carries the address");
        let end = read_sym(&bytes, 3).unwrap();
        assert_eq!(end.n_type, N_FUN);
        assert_eq!(end.n_sect, 0, "the N_FUN end row carries no section");
        assert_eq!(end.n_value, 0, "the N_FUN end row carries a zero value");
    }

    #[test]
    fn stab_section_rows_carry_blob_relative_addresses() {
        let bytes = stab_object().build().unwrap();
        // N_STSYM at row 5: blob_addr(0) + value(4) = 4.
        let stsym = read_sym(&bytes, 5).unwrap();
        assert_eq!(stsym.n_type, N_STSYM);
        assert_eq!(stsym.n_sect, 1);
        assert_eq!(stsym.n_value, 4);
        // N_BNSYM at row 7 and N_ENSYM at row 8: the bracket pair.
        let bnsym = read_sym(&bytes, 7).unwrap();
        assert_eq!(bnsym.n_type, N_BNSYM);
        let ensym = read_sym(&bytes, 8).unwrap();
        assert_eq!(ensym.n_type, N_ENSYM);
        assert_eq!(
            bnsym.n_value, ensym.n_value,
            "the bracket pair shares the address"
        );
    }

    #[test]
    fn stab_object_has_no_stabs_when_none_declared() {
        // A stab-free object emits zero stab rows — the producer's
        // debug-map plan skips the whole map when the input carries none
        // (the pre-M129 shape, byte-identical).
        let mut b = ObjectBuilder::new("plain.o");
        let text = b.add_section(ObjectSection::text(
            "__text",
            vec![0xC0, 0x03, 0x5F, 0xD6],
            Vec::new(),
        ));
        b.add_symbol(ObjectSymbol::Defined {
            name: "_main".into(),
            section_index: text,
            value: 0,
            weak: false,
        });
        let bytes = b.build().unwrap();
        let sym = read_sym(&bytes, 0).unwrap();
        assert!(
            !sym.is_stab(),
            "the plain object's first row is the def, not a stab"
        );
    }

    #[test]
    fn objc_msgsend_call_emits_the_undefined_and_branch_reloc() {
        // The shared corpus seam: one `_objc_msgSend$<sel>` undefined plus
        // a `BL` call site whose branch26 reloc targets it. The linker's
        // objc-stub synthesizer reads exactly this shape (the modern clang
        // per-callsite symbol ld64 resolves by stub synthesis).
        let mut b = ObjectBuilder::new("objc.o").set_subsections_via_symbols(true);
        let text = b.add_section(ObjectSection::text(
            "__text",
            [0xC0u8, 0x03, 0x5F, 0xD6]
                .iter()
                .chain(&ObjectBuilder::OBJC_MSGSEND_CALL_BYTES)
                .copied()
                .collect(),
            Vec::new(),
        ));
        b.add_symbol(ObjectSymbol::Defined {
            name: "_main".into(),
            section_index: text,
            value: 0,
            weak: false,
        });
        let sym = b.add_objc_msgsend_call(text, 4, "count");
        let bytes = b.build().unwrap();
        // The undefined lands in the symtab's undefined group; its name
        // carries the selector suffix the synthesizer splits off.
        let idx = b.sym_index(sym) as usize;
        let s = read_sym(&bytes, idx).unwrap();
        assert_eq!(
            s.n_type & N_TYPE,
            N_UNDF,
            "the msgSend reference is undefined"
        );
        assert_eq!(s.n_type & N_EXT, N_EXT);
        assert_eq!(s.n_value, 0);
        let _ = s;
        // The branch26 reloc rides the text section, at the call offset.
        let (text_sect, _) = read_section(&bytes, 0).unwrap();
        let relocs = read_relocs(&bytes, 0).unwrap();
        let bl = relocs
            .iter()
            .find(|r| r.r_address == 4)
            .expect("the call site carries a reloc at offset 4");
        assert_eq!(bl.rtype(), ARM64_RELOC_BRANCH26);
        assert!(bl.is_extern());
        assert_eq!(bl.symbolnum(), idx as u32);
        // The placeholder word is the arm64 BL base the linker patches.
        let data_off = text_sect.offset as usize;
        assert_eq!(
            &bytes[data_off + 4..data_off + 8],
            ObjectBuilder::OBJC_MSGSEND_CALL_BYTES,
            "the call site carries the BL placeholder"
        );
    }
}
