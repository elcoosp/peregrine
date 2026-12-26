//! Pass 1 — parse & intern (TDD §5 Pass 1, minimal M1 shape).
//!
//! Per input file, materializes the per-file arena the later passes consume:
//! input sections (with decoded relocations) and the typed symbol table.
//! Relocations are *located here* and applied in Pass 4 (emit); pair
//! decoding (`ADDEND`→page relocs, `SUBTRACTOR`→`UNSIGNED`) happens once,
//! here, exactly like the spec demands.
//!
//! Input lifetime: the caller holds the object bytes for the whole link (the
//! M4 `InputArena`); all cross-references are byte ranges, never pointers.

use crate::LinkError;
use crate::ids::{FileId, StringId};
use pgr_format::consts::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_BRANCH26, ARM64_RELOC_GOT_LOAD_PAGE21,
    ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_PAGE21, ARM64_RELOC_PAGEOFF12,
    ARM64_RELOC_POINTER_TO_GOT, ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_TLVP_LOAD_PAGE21,
    ARM64_RELOC_TLVP_LOAD_PAGEOFF12, ARM64_RELOC_UNSIGNED, N_EXT, N_STAB, N_TYPE, N_UNDF,
    N_WEAK_DEF, N_WEAK_REF, S_THREAD_LOCAL_VARIABLES, S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL,
    SECTION_TYPE_MASK, X86_64_RELOC_BRANCH, X86_64_RELOC_GOT, X86_64_RELOC_GOT_LOAD,
    X86_64_RELOC_SIGNED, X86_64_RELOC_SIGNED_1, X86_64_RELOC_SIGNED_2, X86_64_RELOC_SIGNED_4,
    X86_64_RELOC_SUBTRACTOR, X86_64_RELOC_TLV, X86_64_RELOC_UNSIGNED,
};
use rayon::prelude::*;

/// Inputs at or above this size split their Pass 1 work across the pool
/// (giant-object threshold, perf doc §4.1: default 64 MiB, "tunable").
pub const GIANT_OBJECT_BYTES: u64 = 64 << 20;
/// Symbol tables at or above this count split the same way (a small file can
/// still carry a huge symtab after section stripping).
pub const GIANT_SYMS: usize = 1 << 20;
use pgr_format::header::MachHeader64;
use pgr_format::load_command::{LoadCommandIter, LoadCommandKind};
use pgr_format::reloc::RelocationInfo;
use pgr_format::segment::{Section64, SegmentCommand64};

/// The decoded relocation kinds the emit path can apply (TDD §3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocKind {
    /// 8-byte absolute pointer slot → chained fixup (rebase or bind).
    Unsigned,
    /// `B`/`BL` 26-bit branch immediate.
    Branch26,
    /// ADRP page immediate, with its paired `ADDEND`.
    Page21 {
        /// Addend carried by the paired `ADDEND` entry.
        addend: i64,
    },
    /// ADD/LDR/STR 12-bit page-offset immediate, with its paired `ADDEND`.
    PageOff12 {
        /// Addend carried by the paired `ADDEND` entry.
        addend: i64,
    },
    /// ADRP against the symbol's synthetic GOT slot, with its paired
    /// `ADDEND` (M2: the slot is synthesized in `__DATA_CONST,__got`).
    GotLoadPage21 {
        /// Addend carried by the paired `ADDEND` entry.
        addend: i64,
    },
    /// LDR against the symbol's synthetic GOT slot, with its paired
    /// `ADDEND` (M2).
    GotLoadPageOff12 {
        /// Addend carried by the paired `ADDEND` entry.
        addend: i64,
    },
    /// A pointer whose value is the symbol's GOT slot address (M2: the
    /// slot becomes a chained rebase targeting the GOT slot's vaddr).
    PointerToGot,
    /// A 4-byte relative pointer (`arm64` `POINTER_TO_GOT` with a 4-byte
    /// PC-relative field — the Swift `__swift5_typeref` references): the
    /// field stores `target - slot`, resolved at link time for in-image
    /// targets and through a synthesized GOT cell for external ones
    /// (ld64 indirects the external shape through `__constg_swiftt`;
    /// Peregrine's `__got` cells carry the same bound pointer). No dyld
    /// fixup rides the field itself.
    Rel32,
    /// ADRP against the symbol's TLV descriptor (M37: the descriptor is
    /// a `__thread_vars` definition in this image — the load patches
    /// directly against its vaddr, no GOT slot, no chain slot).
    TlvpLoadPage21,
    /// LDR against the symbol's TLV descriptor (M37: imm12 scaled by the
    /// access size, the same LDR (immediate, unsigned offset) encoding
    /// the GOT-load pageoff12 patches).
    TlvpLoadPageOff12,
    /// Paired subtraction: this relocation's `target` is the *subtrahend*;
    /// the preceding `SUBTRACTOR` named the minuend.
    Subtractor {
        /// The minuend target from the paired `SUBTRACTOR` entry.
        minuend: RelocTarget,
    },
    /// Direct `call`/`jmp` 32-bit displacement (`x86_64`
    /// `X86_64_RELOC_BRANCH`, M10 rung 5 slice 3). The patch writes
    /// `target + embedded − site` (the in-situ field reconstructs the
    /// addend); an external target refuses — the `x86_64` shape carries
    /// no stub lane, the fix is the GOT-indirect call.
    Branch32,
    /// Rip-relative 32-bit displacement (`x86_64` `X86_64_RELOC_SIGNED`,
    /// slice 3): `embedded` is the site's in-situ field (the addend is
    /// `embedded + 4`, the pcrel base the site + 4). An external target
    /// refuses with the GOT-indirect fix named.
    RipRel32 {
        /// The site's in-situ 4-byte field, as clang wrote it.
        embedded: i64,
    },
    /// GOT reference through a 32-bit rip-relative displacement (`x86_64`
    /// `X86_64_RELOC_GOT_LOAD`/`GOT`, slice 3): the disp32 names the
    /// synthesized `__DATA_CONST,__got` slot; the bind rides the slot's
    /// chained word, never the callsite.
    GotRipRel32 {
        /// The site's in-situ 4-byte field.
        embedded: i64,
    },
    /// TLV descriptor access through a 32-bit rip-relative displacement
    /// (`x86_64` `X86_64_RELOC_TLV`, slice 3 — M37 one family over): the
    /// disp32 names the `__thread_vars` descriptor's placed vaddr.
    TlvRipRel32 {
        /// The site's in-situ 4-byte field.
        embedded: i64,
    },
}

/// What a relocation refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocTarget {
    /// An external symbol (interned name).
    Extern(StringId),
    /// A local symbol within the same input file (symbol table index).
    Local(usize),
    /// A section of the same input file (0-based local ordinal).
    Section(usize),
}

/// A decoded, pair-resolved relocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedReloc {
    /// Section-relative offset of the relocated item.
    pub offset: u32,
    /// Decoded kind (pairs already merged).
    pub kind: RelocKind,
    /// What the relocation names.
    pub target: RelocTarget,
    /// True when PC-relative.
    pub pcrel: bool,
    /// `r_length` exponent.
    pub length_log2: u32,
    /// Addend from the section data (for `ARM64_RELOC_UNSIGNED` and similar).
    pub addend: i64,
    /// For `RelocTarget::Extern`: the direct symbol-table index from
    /// `r.symbolnum()`. Avoids ambiguous `StringId` lookup when the object
    /// carries duplicate symbol names (M34 compact-unwind resolution).
    pub sym_idx: Option<usize>,
}

/// One input section of a relocatable object.
#[derive(Debug, Clone)]
pub struct InputSection {
    /// Section name (`__text`...).
    pub name: String,
    /// Owning segment name (`__TEXT`...).
    pub segment: String,
    /// `S_*` type/attribute flags.
    pub flags: u32,
    /// Alignment exponent.
    pub align_log2: u32,
    /// Section `addr`: the base symbol `n_value`s are relative to. Nonzero
    /// under the LLVM single-segment convention where the address is the
    /// section's offset into the object's section-data blob.
    pub addr: u64,
    /// Byte range within the object (empty for zero-fill sections).
    pub data: core::ops::Range<u64>,
    /// Virtual size (== byte length except zero-fill).
    pub size: u64,
    /// True for `S_ZEROFILL` (no file bytes).
    pub zerofill: bool,
    /// Raw `relocation_info` table (pairs decoded after symbol parsing).
    raw_relocs: Vec<RelocationInfo>,
    /// Decoded relocation table (populated by [`InputObject::finish`]).
    pub relocs: Vec<DecodedReloc>,
}

impl InputSection {
    /// The input bytes backing this section.
    #[must_use]
    pub fn bytes<'a>(&self, file: &'a [u8]) -> &'a [u8] {
        if self.zerofill {
            &[]
        } else {
            file.get(self.data.start as usize..self.data.end as usize)
                .unwrap_or(&[])
        }
    }

    /// The raw relocation table (pre-pair-decode; M6 POI cache access).
    pub(crate) fn raw_relocs(&self) -> &[RelocationInfo] {
        &self.raw_relocs
    }

    /// Rebuilds a section from its decoded parts (M6 POI cache path).
    pub(crate) fn from_parts(p: SectionParts) -> Self {
        Self {
            name: p.name,
            segment: p.segment,
            flags: p.flags,
            align_log2: p.align_log2,
            addr: p.addr,
            data: p.data,
            size: p.size,
            zerofill: p.zerofill,
            raw_relocs: p.raw_relocs,
            relocs: Vec::new(),
        }
    }
}

/// The decoded parts of one input section (the POI cache's rebuild shape).
pub(crate) struct SectionParts {
    /// Section name.
    pub name: String,
    /// Owning segment name.
    pub segment: String,
    /// `S_*` flags.
    pub flags: u32,
    /// Alignment exponent.
    pub align_log2: u32,
    /// Section `addr` (LLVM single-segment convention).
    pub addr: u64,
    /// Byte range within the object.
    pub data: core::ops::Range<u64>,
    /// Virtual size.
    pub size: u64,
    /// True for `S_ZEROFILL`.
    pub zerofill: bool,
    /// Raw relocation table.
    pub raw_relocs: Vec<RelocationInfo>,
}

/// One symbol table entry of a relocatable object, typed once (Pass 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputSymbol {
    /// Interned name (patched by [`InputObject::finish`] after interning).
    pub name: StringId,
    /// True when `N_EXT`.
    pub external: bool,
    /// True for stabs (skipped everywhere).
    pub stab: bool,
    /// 0-based defining section (`N_SECT`), `None` otherwise.
    pub section: Option<usize>,
    /// `n_value`: address / common size.
    pub value: u64,
    /// `N_WEAK_DEF`.
    pub weak_def: bool,
    /// `N_WEAK_REF`.
    pub weak_ref: bool,
    /// Common-symbol alignment exponent (`GET_COMM_ALIGN`) when tentative.
    pub common_align: Option<u32>,
    /// `N_ALT_ENTRY` (`n_desc)`: merges into the preceding atom (M5/D1).
    pub alt_entry: bool,
    /// `N_PEXT` (`n_type`): the compilers' private-extern bit — the
    /// input shape the M33 keep-private-externs decision reads (the
    /// pre-M33 tree dropped it, exporting private externs publicly).
    pub pext: bool,
}

impl InputSymbol {
    /// True when this is an external definition (`N_SECT | N_EXT`).
    #[must_use]
    pub const fn is_defined(&self) -> bool {
        self.external && self.section.is_some()
    }
    /// True when this is a tentative/common symbol.
    #[must_use]
    pub const fn is_common(&self) -> bool {
        self.external && self.section.is_none() && !self.stab && self.value != 0
    }

    /// True when this is a plain undefined external.
    #[must_use]
    pub const fn is_undefined(&self) -> bool {
        self.external && self.section.is_none() && !self.stab && self.value == 0
    }
}

/// One debug-map stab carried through Pass 1 (M129: the `ld64`-shaped
/// `n_type` rows the producer's debug-map plan re-addresses onto placed
/// live atoms so `lldb`/`dsymutil` find the DWARF in the `.o` files).
///
/// The Pass 1 parser already classifies each `Nlist64` as a stab via
/// [`InputSymbol::stab`]; this struct carries the **typed** stab the
/// producer re-emits: the [`StabKind`](pgr_format::consts::StabKind), the raw
/// name bytes (interned in
/// `finish` like the symbol names), the 1-based `n_sect` (for the
/// section-bearing stabs the plan re-addresses), the `n_desc` and the
/// `value`. The `value` is section-relative for section stabs (`N_FUN`,
/// `N_STSYM`, `N_BNSYM`, `N_ENSYM`), the mtime for `N_OSO`, and 0 or a
/// DWARF location for the name-only stabs (`N_SO`, `N_GSYM`, `N_LSYM`).
///
/// Kept in **file order** (the symtab's table order) so the debug-map
/// plan emits a deterministic sequence: file order, symbol order — the
/// same order the input carried, the contract `dsymutil` walks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputStab {
    /// The classified stab kind (one of the eight the producer emits).
    pub kind: pgr_format::consts::StabKind,
    /// Interned name (patched by [`InputObject::finish`] after
    /// interning; `StringId(0)` until then).
    pub name: StringId,
    /// Raw name bytes in table order (drained into the global interner).
    pub name_bytes: Vec<u8>,
    /// 1-based defining section index for section-bearing stabs; 0 for
    /// the name-only stabs. The plan re-addresses section stabs onto
    /// the placed live atom in this section.
    pub n_sect: u8,
    /// `n_desc` (carried verbatim — the stab descriptor).
    pub n_desc: u16,
    /// `n_value`: section-relative (section stabs), the mtime (`N_OSO`),
    /// or 0 / a DWARF location (name-only stabs).
    pub value: u64,
}

/// The decoded parts of one parsed object (the POI cache's rebuild shape).
pub(crate) struct ObjectParts {
    /// Command-line identity.
    pub file: FileId,
    /// File name.
    pub name: String,
    /// Input sections (raw relocations included).
    pub sections: Vec<InputSection>,
    /// Symbol table.
    pub symbols: Vec<InputSymbol>,
    /// Symbol names in table order.
    pub symbol_names: Vec<Vec<u8>>,
    /// D1 atom ranges per section.
    pub atoms: Vec<Vec<core::ops::Range<u64>>>,
    /// M30 — the cached parse's `LC_DATA_IN_CODE` entries (the same
    /// `__text`-section-relative stream the fresh parse carries).
    pub data_in_code: Vec<pgr_format::DataInCodeEntry>,
    /// M34 — the cached parse's `__LD,__compact_unwind` rows (the
    /// same address-space table the fresh parse carries).
    pub compact_unwind: Vec<pgr_format::CompactUnwindEntry>,
    /// True when the compact-unwind table carries relocations that must be
    /// resolved in `finish` before validation can run. When set, the parse
    /// stores the raw entries and defers normalization/validation to the
    /// post-finish phase.
    pub compact_unwind_deferred: bool,
    /// M129 — the cached parse's debug-map stabs (the same typed rows
    /// the fresh parse carries, in file order).
    pub stabs: Vec<InputStab>,
    /// `MH_SUBSECTIONS_VIA_SYMBOLS`.
    pub subsections_via_symbols: bool,
    /// True for archive members.
    pub from_archive: bool,
    /// The archive the member came from.
    pub archive_name: String,
    /// Linker options from `LC_LINKER_OPTION` load commands.
    pub linker_options: Vec<String>,
}

/// A parsed relocatable object (Pass 1 arena).
#[derive(Debug, Clone)]
pub struct InputObject {
    /// Command-line identity.
    pub file: FileId,
    /// File name (diagnostics only).
    pub name: String,
    /// The raw object bytes (caller-owned for the whole link).
    pub bytes: Vec<u8>,
    /// Input sections in file order (the file's `n_sect` numbering).
    pub sections: Vec<InputSection>,
    /// Symbol table in file order.
    pub symbols: Vec<InputSymbol>,
    /// Symbol names in table order (drained into the global interner).
    symbol_names: Vec<Vec<u8>>,
    /// M5: true when this object is an archive member (its definitions rank
    /// as [`crate::resolve::Rank::ArchiveStrong`]/[`crate::resolve::Rank::ArchiveWeak`]
    /// and lose to direct command-line objects).
    pub from_archive: bool,
    /// The archive this member came from (diagnostics only; empty for
    /// direct inputs).
    pub archive_name: String,
    /// `MH_SUBSECTIONS_VIA_SYMBOLS` (D1): sections split at symbol
    /// boundaries.
    pub subsections_via_symbols: bool,
    /// Linker options from `LC_LINKER_OPTION` load commands (Swift emits
    /// `-framework`, `-lswiftCore`, etc. here).
    pub linker_options: Vec<String>,
    /// D1 atom table: per input section, the atom ranges (section-relative,
    /// sorted). Empty when [`Self::compute_atoms`] was not run or the header
    /// flag is absent.
    pub atoms: Vec<Vec<core::ops::Range<u64>>>,
    /// M30 — the object's `LC_DATA_IN_CODE` entries: the data ranges the
    /// debugger reads inside `__text`, **`__text`-section-relative** (the
    /// input convention; the layout translates them onto the output
    /// `__TEXT`-relative stream). Validated at parse — a stream the
    /// object cannot vouch for refuses with the typed error, never
    /// rides silently.
    pub data_in_code: Vec<pgr_format::DataInCodeEntry>,
    /// M34 — the object's `__LD,__compact_unwind` table: one 32-byte
    /// row per function (`pgr_format::CompactUnwindEntry`), the
    /// unwind metadata the Pass-1 sweep kept dropping (the `__LD`
    /// segment rides the debug-ish skip). Validated at parse — a row
    /// annotating bytes the object does not carry, or a dangling
    /// personality/LSDA reference, refuses with the typed error.
    pub compact_unwind: Vec<pgr_format::CompactUnwindEntry>,
    /// True when the compact-unwind table carries relocations that must be
    /// resolved in `finish` before validation can run. When set, the parse
    /// stores the raw entries and defers normalization/validation to the
    /// post-finish phase.
    pub compact_unwind_deferred: bool,
    /// M129 — the object's debug-map stabs: the `ld64`-shaped `n_type`
    /// rows the producer's debug-map plan re-addresses onto placed live
    /// atoms so `lldb`/`dsymutil` find the DWARF in the `.o` files. In
    /// file order (the symtab's table order — the deterministic
    /// sequence `dsymutil` walks). Captured at parse, interned in
    /// `finish` (the name bytes ride the same interner the symbol
    /// names ride).
    pub stabs: Vec<InputStab>,
}

/// One parallel-decode worker result (the symbol table slice).
type DecodedPart = Result<(Vec<InputSymbol>, Vec<Vec<u8>>), LinkError>;

impl InputObject {
    /// Rebuilds a parsed object from cached parts (M6 POI cache path).
    /// The section tables carry their raw relocations; `finish` re-runs
    /// exactly as on a fresh parse.
    pub(crate) fn from_parts(p: ObjectParts) -> Self {
        Self {
            file: p.file,
            name: p.name,
            bytes: Vec::new(),
            sections: p.sections,
            symbols: p.symbols,
            symbol_names: p.symbol_names,
            from_archive: p.from_archive,
            archive_name: p.archive_name,
            subsections_via_symbols: p.subsections_via_symbols,
            atoms: p.atoms,
            data_in_code: p.data_in_code,
            compact_unwind: p.compact_unwind,
            compact_unwind_deferred: p.compact_unwind_deferred,
            stabs: p.stabs,
            linker_options: p.linker_options,
        }
    }

    /// Builds the LTO pass-through carrier (M5 row, the "LTO object
    /// pass-through" noun; the scope line: "bitcode/LTO object lowering
    /// (pass-through only)" — TDD §49). A bitcode input is not a Mach-O
    /// object — the parse has nothing to read, the resolve nothing to
    /// bind — so it rides the link as a whole-file carrier: one
    /// `__LLVM,__bitcode` section owning the file's exact bytes, no
    /// symbols, no relocations. ld64's pass-through face (the
    /// bitcode-build-flow embedding, `ld(1)`'s `__LLVM,__bundle`
    /// wording): the arch is decided when the bitcode is lowered, never
    /// when the bytes ride, so the carrier is family-agnostic by
    /// construction. The dead-strip sweep roots the carrier section by
    /// name (`deadstrip::compute`) — the bytes are an identity
    /// obligation, never GC material. The section alignment is the
    /// bitstream's 4-byte word (an assumption the verifier's `Lto`
    /// family does not gate on; the bytes' content is the consumer's
    /// business).
    #[must_use]
    pub(crate) fn pass_through_carrier(file: FileId, name: &str, bytes: Vec<u8>) -> Self {
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        Self {
            file,
            name: name.to_string(),
            bytes,
            sections: vec![InputSection {
                name: String::from("__bitcode"),
                segment: String::from("__LLVM"),
                flags: pgr_format::consts::S_REGULAR,
                align_log2: 2,
                addr: 0,
                data: 0..size,
                size,
                zerofill: false,
                raw_relocs: Vec::new(),
                relocs: Vec::new(),
            }],
            symbols: Vec::new(),
            symbol_names: Vec::new(),
            from_archive: false,
            archive_name: String::new(),
            subsections_via_symbols: false,
            linker_options: Vec::new(),
            atoms: Vec::new(),
            data_in_code: Vec::new(),
            compact_unwind: Vec::new(),
            compact_unwind_deferred: false,
            stabs: Vec::new(),
        }
    }

    /// Parses one relocatable object.
    ///
    /// # Errors
    /// [`LinkError::Parse`] on malformed Mach-O; [`LinkError::Unsupported`]
    /// on input constructs the pipeline does not link (scattered relocs,
    /// relocation types outside the arm64 and `x86_64` alphabets, GOT-based
    /// references).
    pub fn parse(file: FileId, name: &str, bytes: Vec<u8>) -> Result<Self, LinkError> {
        let fail = |msg: String| LinkError::Parse {
            file: name.to_string(),
            message: msg,
        };
        let unsupported = |msg: String| LinkError::Unsupported {
            file: name.to_string(),
            message: msg,
        };

        let header = MachHeader64::parse(&bytes)
            .map_err(|e| fail(format!("not a valid Mach-O image: {e}")))?;
        if header.filetype != pgr_format::consts::MH_OBJECT {
            return Err(unsupported(format!(
                "file type {} is not MH_OBJECT (M1 links direct .o inputs only)",
                header.filetype
            )));
        }

        // ---- sweep 1: sections + symtab command ----------------------------
        let mut sections: Vec<InputSection> = Vec::new();
        let mut symtab = None;
        let mut dice: Vec<pgr_format::DataInCodeEntry> = Vec::new();
        let mut linker_options: Vec<String> = Vec::new();
        let mut it =
            LoadCommandIter::new(&bytes, MachHeader64::SIZE, header.ncmds, header.sizeofcmds)
                .map_err(|e| fail(format!("load command walk failed: {e}")))?;
        while let Some(cmd) = it
            .next_command()
            .map_err(|e| fail(format!("load command walk failed: {e}")))?
        {
            match cmd.kind {
                LoadCommandKind::Segment64 => {
                    let seg = SegmentCommand64::parse(cmd.bytes, 0)
                        .map_err(|e| fail(format!("segment command: {e}")))?;
                    let sects = seg
                        .sections(cmd.bytes, SegmentCommand64::SIZE)
                        .map_err(|e| fail(format!("section table: {e}")))?;
                    for s in sects {
                        sections.push(convert_section(s, &bytes, &fail)?);
                    }
                }
                LoadCommandKind::Symtab if symtab.is_none() => {
                    symtab = Some(
                        pgr_format::SymtabCommand::parse(cmd.bytes, 0)
                            .map_err(|e| fail(format!("LC_SYMTAB: {e}")))?,
                    );
                }
                // M30: the data-in-code stream the object carries —
                // decoded through the format reader (the payload-width
                // refusal rides that gate) and validated against the
                // section table once the walk completes.
                LoadCommandKind::LinkeditData(pgr_format::consts::LC_DATA_IN_CODE) => {
                    let lc = pgr_format::LinkeditDataCommand::parse(cmd.bytes)
                        .map_err(|e| fail(format!("LC_DATA_IN_CODE: {e}")))?;
                    let payload = lc
                        .data(&bytes)
                        .map_err(|e| fail(format!("LC_DATA_IN_CODE payload: {e}")))?;
                    dice = pgr_format::read_data_in_code(payload)
                        .map_err(|e| fail(format!("data-in-code: {e}")))?;
                }
                LoadCommandKind::LinkerOption => {
                    // LC_LINKER_OPTION: count followed by null-terminated strings
                    let cmd_bytes = cmd.bytes;
                    if cmd_bytes.len() < 12 {
                        continue; // malformed, skip
                    }
                    let count = u32::from_le_bytes([
                        cmd_bytes[8],
                        cmd_bytes[9],
                        cmd_bytes[10],
                        cmd_bytes[11],
                    ]) as usize;
                    let mut offset = 12;
                    for _ in 0..count {
                        if offset >= cmd_bytes.len() {
                            break;
                        }
                        let end = cmd_bytes[offset..]
                            .iter()
                            .position(|&b| b == 0)
                            .map_or(cmd_bytes.len(), |p| offset + p);
                        if end > offset {
                            let s = String::from_utf8_lossy(&cmd_bytes[offset..end]).to_string();
                            linker_options.push(s);
                        }
                        offset = end + 1;
                    }
                }
                _ => {}
            }
        }

        // ---- M34: the compact-unwind table ---------------------------------
        // The `__LD,__compact_unwind` section (S_ATTR_DEBUG — the shape
        // older linkers ignore and carrying linkers remove) decodes
        // through the format reader (the 32-byte-width refusal rides
        // that gate) and validates against the section table below.
        let mut compact_unwind: Vec<pgr_format::CompactUnwindEntry> = Vec::new();
        let mut compact_unwind_deferred = false;
        if let Some(idx) = sections
            .iter()
            .position(|s| s.name == "__compact_unwind" && s.size > 0)
        {
            let table = &sections[idx];
            let payload = bytes
                .get(table.data.start as usize..table.data.end as usize)
                .ok_or_else(|| {
                    fail(
                        "the __LD,__compact_unwind table leaves the object's bytes — \
                         the section is malformed"
                            .into(),
                    )
                })?;
            compact_unwind = pgr_format::read_compact_unwind(payload)
                .map_err(|e| fail(format!("compact unwind: {e}")))?;

            // Always defer validation: validate_compact_unwind runs at finish()
            // with resolved relocations and catches the same issues.
            compact_unwind_deferred = true;
        }

        // ---- data-in-code validation (M30) ---------------------------------
        // The entries annotate `__text`: without the section there is
        // nothing to annotate, and a range past the section's bytes
        // annotates data the object does not carry. Both refuse with
        // the fix — the stream never rides silently.
        if !dice.is_empty() {
            let text = sections
                .iter()
                .find(|s| s.segment == "__TEXT" && s.name == "__text");
            let Some(text) = text else {
                return Err(fail(
                    "data-in-code entries annotate __text, but the object carries no __text \
                     section — drop the LC_DATA_IN_CODE stream or link an object with code"
                        .into(),
                ));
            };
            for (i, e) in dice.iter().enumerate() {
                if u64::from(e.offset) + u64::from(e.length) > text.size {
                    return Err(fail(format!(
                        "data-in-code entry {i} (offset {:#x}, {} bytes) is beyond the \
                         __text section ({:#x} bytes) — the stream must annotate bytes \
                         the object carries",
                        e.offset, e.length, text.size
                    )));
                }
            }
        }

        // ---- compact-unwind validation (M34) --------------------------------
        // The rows annotate the object's own bytes: a function range
        // must sit inside `__text` (the code section the carriage
        // translates from), a personality reference names a function
        // inside `__text`, an LSDA reference names data inside some
        // `__TEXT` section — and every range carries bytes. A table the
        // object cannot vouch for refuses with the fix, never rides
        // silently. The blob-relative addresses normalize to their
        // carrying section's base (the one subtraction the symbol
        // values take — the LLVM single-segment convention and the
        // legacy per-section convention collapse the same way), so the
        // carriage's lookups read the same section-relative space.
        // If the table carries relocations (compact_unwind_deferred),
        // validation is deferred until after finish() resolves them.
        if !compact_unwind.is_empty() && !compact_unwind_deferred {
            let text = sections
                .iter()
                .enumerate()
                .find(|(_, s)| s.segment == "__TEXT" && s.name == "__text");
            let Some((_, text)) = text else {
                return Err(fail(
                    "compact-unwind rows annotate __text, but the object carries no __text \
                     section — drop the __LD,__compact_unwind table or link an object with code"
                        .into(),
                ));
            };
            let in_text = |v: u64, len: u64, what: &str| -> Result<u64, LinkError> {
                if v >= text.addr && v + len <= text.addr + text.size {
                    Ok(v - text.addr)
                } else {
                    Err(fail(format!(
                        "compact-unwind {what} ({v:#x}, {len} bytes) in the object's \
                         __LD,__compact_unwind table is beyond the __text section \
                         ({:#x} bytes at {:#x}) — the table must annotate bytes the \
                         object carries",
                        text.size, text.addr
                    )))
                }
            };
            let normalized = compact_unwind
                .iter()
                .enumerate()
                .map(|(i, e)| {
                    if e.range_length == 0 {
                        return Err(fail(format!(
                            "compact-unwind row {i} carries a zero-length range — drop the row \
                             or fix the function's extent"
                        )));
                    }
                    let range_start =
                        in_text(e.range_start, u64::from(e.range_length), "function range")?;
                    let personality = if e.personality == 0 {
                        0
                    } else {
                        in_text(e.personality, 4, "personality reference")?
                    };
                    // The LSDA address stays blob-relative (the carriage
                    // normalizes it onto the covering section's base —
                    // the coverage gate here refuses anything no
                    // __TEXT section vouches for).
                    if e.lsda != 0
                        && !sections.iter().any(|s| {
                            s.segment == "__TEXT"
                                && s.size > 0
                                && s.addr <= e.lsda
                                && e.lsda < s.addr + s.size
                        })
                    {
                        return Err(fail(format!(
                            "compact-unwind row {i} names an LSDA ({:#x}) outside every \
                             __TEXT section the object carries — the table must annotate \
                             bytes the object carries",
                            e.lsda
                        )));
                    }
                    let lsda = e.lsda;
                    Ok(pgr_format::CompactUnwindEntry {
                        range_start,
                        range_length: e.range_length,
                        encoding: e.encoding,
                        personality,
                        lsda,
                    })
                })
                .collect::<Result<Vec<_>, LinkError>>()?;
            // The rows binary-search in the section's consumers: a
            // duplicate function range is the malformed shape the
            // carriage cannot carry (the synthesizer refuses it too —
            // the refusal lands here, at the input boundary).
            // M142: some compilers emit duplicate entries for the same
            // function (e.g., different encodings). Deduplicate by keeping
            // the first entry per function start.
            let mut sorted = normalized;
            sorted.sort_by_key(|e| e.range_start);
            let mut deduped: Vec<pgr_format::CompactUnwindEntry> = Vec::new();
            for e in sorted {
                if deduped
                    .last()
                    .is_none_or(|last: &pgr_format::CompactUnwindEntry| {
                        last.range_start != e.range_start
                    })
                {
                    deduped.push(e);
                }
            }
            compact_unwind = deduped;
        } else if compact_unwind_deferred {
            // Validation deferred: entries carry raw (unresolved) values.
            // finish() will resolve relocations, then post-finish validation runs.
        }

        // ---- sweep 2: symbol table -----------------------------------------
        let st = symtab.ok_or_else(|| fail("relocatable object has no LC_SYMTAB".into()))?;
        let strtab = bytes
            .get(st.stroff as usize..st.stroff as usize + st.strsize as usize)
            .ok_or_else(|| fail("string table out of bounds".into()))?;
        // Giant objects (perf doc §4.1): decode the symbol table in
        // deterministic index chunks on the compute pool. The chunk boundaries
        // are a pure function of `nsyms`, so the concatenated result — and
        // every later pass — is schedule-independent.
        let (symbols, names) = if Self::is_giant(&bytes, st.nsyms as usize) {
            Self::decode_symbols_chunked(&bytes, &st, strtab, &sections, &fail)?
        } else {
            Self::decode_symbols(&bytes, &st, strtab, &sections, 0..st.nsyms as usize, &fail)?
        };
        // M129: the debug-map stabs — a separate sweep over the symtab
        // for the rows `stab_kind` classifies (the symbol decode above
        // skips stabs via `InputSymbol::stab`). Carried in file order
        // (the symtab's table order — the deterministic sequence
        // `dsymutil` walks); interned in `finish` like the symbol names.
        let stabs = Self::decode_stabs(&bytes, &st, strtab, &sections, &fail)?;

        let obj = Self {
            file,
            name: name.to_string(),
            bytes,
            sections,
            symbols,
            symbol_names: names,
            from_archive: false,
            archive_name: String::new(),
            subsections_via_symbols: header.flags & pgr_format::consts::MH_SUBSECTIONS_VIA_SYMBOLS
                != 0,
            atoms: Vec::new(),
            data_in_code: dice,
            compact_unwind,
            compact_unwind_deferred,
            stabs,
            linker_options,
        };
        Ok(obj)
    }

    /// M129: the debug-map stab sweep — walks the symtab once for the
    /// rows [`pgr_format::consts::stab_kind`] classifies, in file order.
    /// Each captured stab carries its typed
    /// [`StabKind`](pgr_format::consts::StabKind), the raw name
    /// bytes (interned in [`InputObject::finish`]), the 1-based `n_sect`
    /// (for the section-bearing stabs the plan re-addresses), the
    /// `n_desc` and the `value` (section-relative — normalized the same
    /// way the symbol decode normalizes it). Stabs the producer does
    /// not emit (`N_BINCL`, `N_SOL`, …) classify as `None` and are
    /// skipped — the producer never re-addresses a row it cannot
    /// re-emit.
    fn decode_stabs<F: Fn(String) -> LinkError>(
        bytes: &[u8],
        st: &pgr_format::SymtabCommand,
        strtab: &[u8],
        sections: &[InputSection],
        fail: &F,
    ) -> Result<Vec<InputStab>, LinkError> {
        let nsyms = st.nsyms as usize;
        let mut stabs = Vec::new();
        for i in 0..nsyms {
            let off = st.symoff as usize + i * 16;
            let raw: pgr_format::symtab::Nlist64 =
                pgr_format::cursor::pod_read_unaligned_at(bytes, off)
                    .map_err(|e| fail(format!("stab {i}: {e}")))?;
            let Some(kind) = pgr_format::consts::stab_kind(raw.n_type) else {
                continue;
            };
            let name_bytes: &[u8] = if (raw.n_strx as usize) < strtab.len() {
                let rest = &strtab[raw.n_strx as usize..];
                let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                &rest[..end]
            } else {
                b""
            };
            // Normalize section-bearing stab values to section-relative
            // (the same normalization the symbol decode applies): the
            // LLVM single-segment convention carries blob-relative
            // `n_value`s and nonzero section addresses. The plan
            // re-addresses the section-relative value onto the placed
            // live atom in this section.
            let value = if raw.n_sect > 0 && raw.n_sect as usize <= sections.len() {
                let base = sections[raw.n_sect as usize - 1].addr;
                if raw.n_value < base {
                    return Err(fail(format!(
                        "stab {i}: n_value {:#x} below section base {:#x}",
                        raw.n_value, base
                    )));
                }
                raw.n_value - base
            } else {
                raw.n_value
            };
            stabs.push(InputStab {
                kind,
                name: StringId(0), // patched by `finish` after interning
                name_bytes: name_bytes.to_vec(),
                n_sect: raw.n_sect,
                n_desc: raw.n_desc,
                value,
            });
        }
        Ok(stabs)
    }

    /// D1 atomization (M5): fills the atom table for every section —
    /// `S_CSTRING_LITERALS` sections split at their NUL terminators (D4),
    /// `S_4BYTE_LITERALS`/`S_8BYTE_LITERALS`/`S_16BYTE_LITERALS` sections
    /// split at their fixed 4/8/16-byte widths (D4 completion, M131 — the
    /// dedup and dead-strip passes need one atom per literal value),
    /// `MH_SUBSECTIONS_VIA_SYMBOLS` sections at symbol boundaries (D1,
    /// `N_ALT_ENTRY` merges into the preceding atom; only when the link
    /// dead-strips — merging needs only the string split), everything else
    /// stays one whole-section atom. A pure function of the parsed input.
    pub fn compute_atoms(&mut self, split_symbols: bool) {
        self.atoms = Vec::with_capacity(self.sections.len());
        for sect in &self.sections {
            if sect.zerofill || sect.size == 0 {
                self.atoms.push(Vec::new());
                continue;
            }
            if sect.flags & pgr_format::consts::SECTION_TYPE_MASK
                == pgr_format::consts::S_CSTRING_LITERALS
            {
                // D4: one atom per NUL-terminated literal (an unterminated
                // tail forms one string — malformed input stays linkable).
                let data = &self.bytes[sect.data.start as usize..sect.data.end as usize];
                let mut ranges: Vec<core::ops::Range<u64>> = Vec::new();
                let mut i = 0u64;
                while i < sect.size {
                    let end = data[i as usize..]
                        .iter()
                        .position(|&b| b == 0)
                        .map_or(sect.size, |p| i + p as u64 + 1);
                    if end > i {
                        ranges.push(i..end);
                    }
                    i = end;
                }
                self.atoms.push(ranges);
                continue;
            }
            if let Some(width) = pgr_format::consts::literal_atom_width(sect.flags) {
                // D4 completion (M131): one atom per fixed-width literal
                // (4/8/16 bytes). A trailing partial atom (malformed input
                // whose size is not a whole multiple of the width) keeps its
                // own range so the section stays linkable — the dedup pass
                // reads the bytes the range names, never assuming the width.
                let w = u64::from(width);
                let mut ranges: Vec<core::ops::Range<u64>> = Vec::new();
                let mut i = 0u64;
                while i < sect.size {
                    let end = (i + w).min(sect.size);
                    ranges.push(i..end);
                    i = end;
                }
                self.atoms.push(ranges);
                continue;
            }
            if !self.subsections_via_symbols || !split_symbols {
                self.atoms.push(core::iter::once(0..sect.size).collect());
                continue;
            }
            let mut starts: Vec<u64> = vec![0];
            for sym in &self.symbols {
                if sym.alt_entry || sym.stab {
                    continue;
                }
                if sym.section == Some(self.atoms.len()) && sym.value > 0 && sym.value < sect.size {
                    starts.push(sym.value);
                }
            }
            starts.sort_unstable();
            starts.dedup();
            let mut ranges: Vec<core::ops::Range<u64>> = Vec::with_capacity(starts.len());
            for (i, &s) in starts.iter().enumerate() {
                let end = starts.get(i + 1).copied().unwrap_or(sect.size);
                if end > s {
                    ranges.push(s..end);
                }
            }
            if ranges.is_empty() {
                ranges.push(0..sect.size);
            }
            self.atoms.push(ranges);
        }
    }

    /// The atom ranges of one section (borrowed — the table is always
    /// materialized by [`Self::compute_atoms`]).
    #[must_use]
    pub fn atoms_of(&self, sect: usize) -> &[core::ops::Range<u64>] {
        self.atoms.get(sect).map_or(&[][..], Vec::as_slice)
    }

    /// True when this object's symbol table is big enough to split across
    /// the pool (giant-object splitting, perf doc §4.1: whole-module Rust
    /// and Swift objects otherwise serialize Pass 1).
    fn is_giant(bytes: &[u8], nsyms: usize) -> bool {
        bytes.len() as u64 >= GIANT_OBJECT_BYTES || nsyms >= GIANT_SYMS
    }

    /// Decodes symbols `[lo, hi)` of the table (a pure function of the
    /// inputs — the chunked path concatenates these ranges in order).
    fn decode_symbols<F: Fn(String) -> LinkError + Sync>(
        bytes: &[u8],
        st: &pgr_format::SymtabCommand,
        strtab: &[u8],
        sections: &[InputSection],
        range: core::ops::Range<usize>,
        fail: &F,
    ) -> Result<(Vec<InputSymbol>, Vec<Vec<u8>>), LinkError> {
        // The pre-allocation is bounded by what the file could hold (symbols
        // are 16 bytes on disk): a mutated `nsyms` yields per-entry read
        // errors, never a multi-GiB `Vec` (M7 fuzzing-at-scale hardening).
        let cap = range.len().min(bytes.len() / 16 + 1);
        let mut symbols = Vec::with_capacity(cap);
        let mut names: Vec<Vec<u8>> = Vec::with_capacity(cap);
        for i in range {
            let off = st.symoff as usize + i * 16;
            let raw: pgr_format::symtab::Nlist64 =
                pgr_format::cursor::pod_read_unaligned_at(bytes, off)
                    .map_err(|e| fail(format!("symbol {i}: {e}")))?;
            let name_bytes: &[u8] = if (raw.n_strx as usize) < strtab.len() {
                let rest = &strtab[raw.n_strx as usize..];
                let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                &rest[..end]
            } else {
                b""
            };
            names.push(name_bytes.to_vec());

            let stab = raw.n_type & N_STAB != 0;
            let external = raw.n_type & N_EXT != 0;
            let ntype = raw.n_type & N_TYPE;
            let (section, common_align) = if !stab && external && ntype == N_UNDF {
                if raw.n_value != 0 {
                    (None, Some(pgr_format::consts::get_comm_align(raw.n_desc)))
                } else {
                    (None, None)
                }
            } else if !stab && ntype == pgr_format::consts::N_SECT && raw.n_sect > 0 {
                if raw.n_sect as usize > sections.len() {
                    return Err(fail(format!(
                        "symbol {i}: defining section {} out of range (file has {})",
                        raw.n_sect,
                        sections.len()
                    )));
                }
                (Some(raw.n_sect as usize - 1), None)
            } else {
                (None, None)
            };
            // Normalize the value to *section-relative*: the LLVM
            // single-segment convention carries blob-relative `n_value`s and
            // nonzero section addresses; the legacy per-section convention
            // has addr == 0. One subtraction covers both.
            let value = match section {
                Some(idx) => {
                    let base = sections[idx].addr;
                    if raw.n_value < base {
                        return Err(fail(format!(
                            "symbol {i}: n_value {:#x} below section base {:#x}",
                            raw.n_value, base
                        )));
                    }
                    raw.n_value - base
                }
                None => raw.n_value,
            };
            symbols.push(InputSymbol {
                name: StringId(0), // patched by `finish` after interning
                external,
                stab,
                section,
                value,
                weak_def: raw.n_desc & N_WEAK_DEF != 0,
                weak_ref: raw.n_desc & N_WEAK_REF != 0,
                common_align,
                alt_entry: raw.n_desc & pgr_format::consts::N_ALT_ENTRY != 0,
                pext: raw.n_type & pgr_format::consts::N_PEXT != 0,
            });
        }
        Ok((symbols, names))
    }

    /// Chunked symbol decode for giant objects: fixed index ranges decoded
    /// in parallel, concatenated in ascending index order (deterministic).
    fn decode_symbols_chunked<F: Fn(String) -> LinkError + Sync>(
        bytes: &[u8],
        st: &pgr_format::SymtabCommand,
        strtab: &[u8],
        sections: &[InputSection],
        fail: &F,
    ) -> Result<(Vec<InputSymbol>, Vec<Vec<u8>>), LinkError> {
        let nsyms = st.nsyms as usize;
        let workers = crate::pool::worker_count();
        let chunk_count = (workers * 4).clamp(2, 256);
        let chunk_len = nsyms.div_ceil(chunk_count).max(1);
        let bounds: Vec<usize> = (0..=nsyms).step_by(chunk_len).collect();
        let ranges: Vec<core::ops::Range<usize>> = bounds
            .windows(2)
            .map(|w| w[0]..w[1])
            .filter(|r| !r.is_empty())
            .collect();
        let parts: Vec<DecodedPart> = crate::pool::compute_pool().install(|| {
            ranges
                .par_iter()
                .map(|r| Self::decode_symbols(bytes, st, strtab, sections, r.clone(), fail))
                .collect()
        });
        // Same 16-bytes-per-symbol bound as the serial decode.
        let cap = nsyms.min(bytes.len() / 16 + 1);
        let mut symbols = Vec::with_capacity(cap);
        let mut names = Vec::with_capacity(cap);
        for part in parts {
            let (mut s, mut n) = part?;
            symbols.append(&mut s);
            names.append(&mut n);
        }
        Ok((symbols, names))
    }

    /// Symbol names in table order, handed to the global interner build.
    ///
    /// Drained by [`crate::link`]; [`InputObject::finish`] patches the ids.
    #[doc(hidden)]
    pub fn take_symbol_names(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.symbol_names)
    }

    /// M129: stab name bytes in file order, handed to the global interner
    /// build beside the symbol names. Drains each stab's `name_bytes`
    /// in place (the stab struct stays, the name is re-patched by
    /// [`InputObject::finish_stabs`]).
    #[doc(hidden)]
    pub fn take_stab_names(&mut self) -> Vec<Vec<u8>> {
        self.stabs
            .iter_mut()
            .map(|s| core::mem::take(&mut s.name_bytes))
            .collect()
    }

    /// Borrows the raw symbol names (pre-intern). The S7 pull fixpoint reads
    /// them without draining ([`InputObject::take_symbol_names`] hands the
    /// batch to the interner later).
    #[doc(hidden)]
    #[must_use]
    pub fn peek_symbol_names(&self) -> &[Vec<u8>] {
        &self.symbol_names
    }

    /// Patches interned ids and decodes relocation pairs (Pass 1 phase C).
    ///
    /// `name_ids[i]` is the [`StringId`] for table position `i`.
    ///
    /// # Errors
    /// [`LinkError::Parse`] on malformed relocation tables;
    /// [`LinkError::Unsupported`] on relocation constructs M1 rejects.
    pub fn finish(&mut self, name_ids: &[StringId]) -> Result<(), LinkError> {
        let fail = |msg: String| LinkError::Parse {
            file: self.name.clone(),
            message: msg,
        };
        let unsupported = |msg: String| LinkError::Unsupported {
            file: self.name.clone(),
            message: msg,
        };
        for (i, s) in self.symbols.iter_mut().enumerate() {
            s.name = *name_ids
                .get(i)
                .ok_or_else(|| fail(format!("symbol {i}: missing interner entry")))?;
        }

        // Pair rules: arm64 (TDD §3.5) — ADDEND precedes its
        // PAGE21/PAGEOFF12, SUBTRACTOR precedes the UNSIGNED that carries
        // the subtrahend; x86_64 (M10 rung 5 slice 3) — SUBTRACTOR precedes
        // the UNSIGNED that carries the minuend (LLVM's writer order, the
        // two families' conventions differ).
        for si in 0..self.sections.len() {
            let mut decoded: Vec<DecodedReloc> = Vec::new();
            let table = core::mem::take(&mut self.sections[si].raw_relocs);
            let mut i = 0usize;
            while i < table.len() {
                let r = table[i];
                if r.is_scattered() {
                    return Err(unsupported(
                        "scattered relocation (not generated by modern clang)".into(),
                    ));
                }
                // The relocation alphabets are per-family namespaces (the
                // two families' r_type words collide — `0` is arm64
                // UNSIGNED and x86_64 UNSIGNED alike, `2` arm64 BRANCH26 and
                // x86_64 BRANCH): the object's own header keys the decode
                // (M10 rung 5 slice 3).
                i += match self.cpu_family(&fail)? {
                    crate::cpu::CpuFamily::Arm64 => {
                        self.decode_arm64_reloc(si, &table, i, &mut decoded, &fail)?
                    }
                    crate::cpu::CpuFamily::X86_64 => {
                        self.decode_x86_64_reloc(si, &table, i, &mut decoded, &fail)?
                    }
                };
            }
            decoded.sort_by_key(|d| d.offset);
            self.sections[si].relocs = decoded;
        }

        // Resolve compact-unwind entry fields that carry ARM64_RELOC_UNSIGNED
        // relocations. The parse reads raw bytes (zeros), so the entries have
        // zero range_start/personality/lsda until we patch them here using
        // the decoded relocations and the symbol table (now fully available).
        self.resolve_compact_unwind_relocations();

        Ok(())
    }

    /// Resolves `ARM64_RELOC_UNSIGNED` relocations on the `__LD,__compact_unwind`
    /// section's entry fields. Each 32-byte entry has relocatable fields at:
    /// - `range_start`: offset 0 (8 bytes)
    /// - `personality`: offset 16 (8 bytes)
    /// - `lsda`: offset 24 (8 bytes)
    ///
    /// The relocations in the section target these exact offsets.
    fn resolve_compact_unwind_relocations(&mut self) {
        // The entry size is 32 bytes (COMPACT_UNWIND_ENTRY_SIZE)
        const ENTRY_SIZE: u32 = 32;

        // Find the __LD,__compact_unwind section
        let cu_section_idx = self
            .sections
            .iter()
            .position(|s| s.segment == "__LD" && s.name == "__compact_unwind");
        let Some(cu_section_idx) = cu_section_idx else {
            return; // no compact-unwind section
        };

        // Check if there are relocations and entries to resolve
        if self.sections[cu_section_idx].relocs.is_empty() || self.compact_unwind.is_empty() {
            return;
        }

        // Clone the relocations to avoid borrowing issues
        let relocs = self.sections[cu_section_idx].relocs.clone();
        let entry_count = self.compact_unwind.len();

        // For each entry, resolve any relocations on its fields
        for entry_idx in 0..entry_count {
            let base_off = entry_idx as u32 * ENTRY_SIZE;

            // Resolve range_start (offset 0, 8 bytes)
            Self::resolve_field_at_offset(
                base_off,
                &relocs,
                &self.symbols,
                entry_idx,
                &mut self.compact_unwind,
                |e| &mut e.range_start,
            );

            // Resolve personality (offset 16, 8 bytes)
            Self::resolve_field_at_offset(
                base_off + 16,
                &relocs,
                &self.symbols,
                entry_idx,
                &mut self.compact_unwind,
                |e| &mut e.personality,
            );

            // Resolve lsda (offset 24, 8 bytes)
            Self::resolve_field_at_offset(
                base_off + 24,
                &relocs,
                &self.symbols,
                entry_idx,
                &mut self.compact_unwind,
                |e| &mut e.lsda,
            );
        }
    }

    /// Resolves a u64 field at `field_off` within the compact-unwind section
    /// by finding `ARM64_RELOC_UNSIGNED` relocations that target this field.
    /// `ARM64_RELOC_UNSIGNED` semantics: symbols[reloc.sym].value + reloc.addend.
    fn resolve_field_at_offset<F: Fn(&mut pgr_format::CompactUnwindEntry) -> &mut u64>(
        field_off: u32,
        relocs: &[DecodedReloc],
        symbols: &[InputSymbol],
        entry_idx: usize,
        compact_unwind: &mut [pgr_format::CompactUnwindEntry],
        field_accessor: F,
    ) {
        // Check each relocation to see if it targets this 8-byte field
        // The field spans [field_off, field_off + 8)
        for reloc in relocs {
            if matches!(reloc.kind, RelocKind::Unsigned)
                && reloc.offset >= field_off
                && reloc.offset < field_off + 8
            {
                // Get the symbol value via the direct sym index (avoids
                // ambiguous StringId lookup when the object carries
                // duplicate symbol names — M34 compact-unwind resolution).
                // Static functions resolve as Local targets carrying the
                // same symtab index; skipping them leaves the parsed zero
                // field and collapses every static function's row.
                let sym_idx = match reloc.target {
                    RelocTarget::Extern(_) => reloc.sym_idx,
                    RelocTarget::Local(idx) => Some(idx),
                    RelocTarget::Section(_) => None,
                };
                if let Some(sym_idx) = sym_idx {
                    if let Some(sym) = symbols.get(sym_idx) {
                        // ARM64_RELOC_UNSIGNED: value + addend (addend from section data)
                        let resolved = sym.value.wrapping_add(reloc.addend as u64);
                        // Update the field in the entry
                        if entry_idx < compact_unwind.len() {
                            let field = field_accessor(&mut compact_unwind[entry_idx]);
                            *field = resolved;
                        }
                        // Only the first matching relocation applies (should be at most one per field)
                        break;
                    }
                }
            }
        }
    }

    /// Validates the compact-unwind table after `finish()` has resolved relocations.
    /// This runs when `compact_unwind_deferred` is true. The entries at this point
    /// carry section-relative values (resolved from relocations), so validation
    /// checks section-relative constraints directly.
    ///
    /// # Errors
    /// [`LinkError::Parse`] if the table is malformed.
    pub fn validate_compact_unwind(&mut self) -> Result<(), LinkError> {
        if !self.compact_unwind_deferred {
            return Ok(());
        }
        // Clear the flag so we don't re-validate.
        self.compact_unwind_deferred = false;

        if self.compact_unwind.is_empty() {
            return Ok(());
        }

        // Find the __text section for range validation.
        let text = self
            .sections
            .iter()
            .find(|s| s.segment == "__TEXT" && s.name == "__text");
        let Some(text) = text else {
            return Err(LinkError::Parse {
                file: self.name.clone(),
                message: "compact-unwind rows annotate __text, but the object carries no __text \
                          section — drop the __LD,__compact_unwind table or link an object with code"
                    .into(),
            });
        };

        let text_size = text.size;

        // Entries are now section-relative (resolved from relocations).
        // Validate each entry.
        for (i, e) in self.compact_unwind.iter().enumerate() {
            if e.range_length == 0 {
                return Err(LinkError::Parse {
                    file: self.name.clone(),
                    message: format!(
                        "compact-unwind row {i} carries a zero-length range — drop the row \
                         or fix the function's extent"
                    ),
                });
            }
            // range_start is section-relative; check it's within __text
            if e.range_start + u64::from(e.range_length) > text_size {
                return Err(LinkError::Parse {
                    file: self.name.clone(),
                    message: format!(
                        "compact-unwind function range ({:#x}, {} bytes) in the object's \
                         __LD,__compact_unwind table is beyond the __text section \
                         ({:#x} bytes) — the table must annotate bytes the object carries",
                        e.range_start, e.range_length, text_size
                    ),
                });
            }
            // personality is section-relative; check it's within __text
            if e.personality != 0 && e.personality >= text_size {
                return Err(LinkError::Parse {
                    file: self.name.clone(),
                    message: format!(
                        "compact-unwind personality reference ({:#x}) in the object's \
                         __LD,__compact_unwind table is beyond the __text section \
                         ({:#x} bytes) — the table must annotate bytes the object carries",
                        e.personality, text_size
                    ),
                });
            }
            // lsda is section-relative; check it's within some __TEXT section
            if e.lsda != 0
                && !self.sections.iter().any(|s| {
                    s.segment == "__TEXT"
                        && s.size > 0
                        && s.addr <= e.lsda
                        && e.lsda < s.addr + s.size
                })
            {
                return Err(LinkError::Parse {
                    file: self.name.clone(),
                    message: format!(
                        "compact-unwind row {i} names an LSDA ({:#x}) outside every \
                         __TEXT section the object carries — the table must annotate \
                         bytes the object carries",
                        e.lsda
                    ),
                });
            }
        }

        // Check for duplicate range_start (one row per function).
        // M142: some compilers emit duplicate entries for the same
        // function. Deduplicate by keeping the first entry per function start.
        let mut sorted = self.compact_unwind.clone();
        sorted.sort_by_key(|e| e.range_start);
        let mut deduped: Vec<pgr_format::CompactUnwindEntry> = Vec::new();
        for e in sorted {
            if deduped
                .last()
                .is_none_or(|last: &pgr_format::CompactUnwindEntry| {
                    last.range_start != e.range_start
                })
            {
                deduped.push(e);
            }
        }
        // Replace with sorted (normalized) entries.
        self.compact_unwind = deduped;
        Ok(())
    }

    /// Decodes one arm64 relocation (pair rules TDD §3.5) at
    /// `table[i]`, pushing into `decoded`; returns the table advance
    /// (1 or 2 — the paired forms consume their leader).
    ///
    /// # Errors
    /// [`LinkError::Parse`] on malformed pair shapes;
    /// [`LinkError::Unsupported`] on constructs the arm64 alphabet does
    /// not link.
    fn decode_arm64_reloc(
        &self,
        si: usize,
        table: &[RelocationInfo],
        i: usize,
        decoded: &mut Vec<DecodedReloc>,
        fail: &dyn Fn(String) -> LinkError,
    ) -> Result<usize, LinkError> {
        let _ = si;
        let unsupported = |msg: String| LinkError::Unsupported {
            file: self.name.clone(),
            message: msg,
        };
        let r = table[i];
        match r.rtype() {
            ARM64_RELOC_ADDEND => {
                // r_symbolnum carries the addend value here, not a
                // symbol/section reference.
                let addend = i64::from(r.symbolnum() as i32);
                let Some(r2) = table.get(i + 1) else {
                    return Err(fail(
                        "ADDEND relocation is not followed by its target".into(),
                    ));
                };
                let kind = match r2.rtype() {
                    ARM64_RELOC_PAGE21 => RelocKind::Page21 { addend },
                    ARM64_RELOC_PAGEOFF12 => RelocKind::PageOff12 { addend },
                    ARM64_RELOC_GOT_LOAD_PAGE21 => RelocKind::GotLoadPage21 { addend },
                    ARM64_RELOC_GOT_LOAD_PAGEOFF12 => RelocKind::GotLoadPageOff12 { addend },
                    other => {
                        return Err(fail(format!(
                            "ADDEND pair target is relocation type {other}, not a                                      PAGE/GOT-load reference"
                        )));
                    }
                };
                let t2 = self.reloc_target(*r2, &fail)?;
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind,
                    target: t2,
                    pcrel: r2.pcrel(),
                    length_log2: r2.length_log2(),
                    addend: 0,
                    sym_idx: if r2.is_extern() {
                        Some(r2.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(2)
            }
            ARM64_RELOC_SUBTRACTOR => {
                // The pair's value is `UNSIGNED symbol - SUBTRACTOR symbol`:
                // clang emits SUBTRACTOR against the field-side anchor (the
                // local label at the slot) and UNSIGNED against the target
                // (the metadata a relative pointer names), so the
                // SUBTRACTOR member is the subtrahend — the same naming the
                // x86_64 decode below carries.
                let subtrahend = self.reloc_target(r, &fail)?;
                let Some(r2) = table.get(i + 1) else {
                    return Err(fail(
                        "SUBTRACTOR relocation is not followed by its UNSIGNED".into(),
                    ));
                };
                if r2.rtype() != ARM64_RELOC_UNSIGNED {
                    return Err(fail(
                        "SUBTRACTOR pair target is not an UNSIGNED relocation".into(),
                    ));
                }
                if r2.length_log2() != 2 && r2.length_log2() != 3 {
                    return Err(fail(
                        "SUBTRACTOR pair must relocate a 4- or 8-byte pointer".into(),
                    ));
                }
                let minuend = self.reloc_target(*r2, &fail)?;
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind: RelocKind::Subtractor { minuend },
                    target: subtrahend,
                    pcrel: false,
                    length_log2: r2.length_log2(),
                    addend: 0,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(2)
            }
            ARM64_RELOC_UNSIGNED => {
                if r.pcrel() {
                    return Err(unsupported(
                        "PC-relative UNSIGNED is not a standalone arm64 construct".into(),
                    ));
                }
                if r.length_log2() != 3 {
                    return Err(unsupported(format!(
                        "UNSIGNED relocation of {} byte(s) (only 8-byte pointers chain)",
                        r.length()
                    )));
                }
                let target = self.reloc_target(r, &fail)?;
                // Read the addend from the section data at the relocation offset.
                // ARM64_RELOC_UNSIGNED relocates an 8-byte pointer; the addend
                // is the 8-byte value at the relocation site in the section data.
                let section_data_start = self.sections[si].data.start as usize;
                let reloc_offset = r.r_address as usize;
                let addend_bytes = self
                    .bytes
                    .get(section_data_start + reloc_offset..section_data_start + reloc_offset + 8)
                    .and_then(|b| <[u8; 8]>::try_from(b).ok())
                    .ok_or_else(|| {
                        fail(format!(
                            "UNSIGNED relocation addend at {:#x} leaves the object's bytes",
                            section_data_start + reloc_offset
                        ))
                    })?;
                let addend = i64::from_le_bytes(addend_bytes);
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind: RelocKind::Unsigned,
                    target,
                    pcrel: false,
                    length_log2: r.length_log2(),
                    addend,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(1)
            }
            ARM64_RELOC_BRANCH26 => {
                let target = self.reloc_target(r, &fail)?;
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind: RelocKind::Branch26,
                    target,
                    pcrel: true,
                    length_log2: r.length_log2(),
                    addend: 0,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(1)
            }
            ARM64_RELOC_PAGE21 | ARM64_RELOC_PAGEOFF12 => {
                // Standalone PAGE21/PAGEOFF12 (no ADDEND pair): the addend
                // is zero; clang emits the paired form with ADDEND, this
                // shape appears in Swift objects.
                let target = self.reloc_target(r, &fail)?;
                let kind = if r.rtype() == ARM64_RELOC_PAGE21 {
                    RelocKind::Page21 { addend: 0 }
                } else {
                    RelocKind::PageOff12 { addend: 0 }
                };
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind,
                    target,
                    pcrel: r.pcrel(),
                    length_log2: r.length_log2(),
                    addend: 0,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(1)
            }
            ARM64_RELOC_GOT_LOAD_PAGE21 | ARM64_RELOC_GOT_LOAD_PAGEOFF12 => {
                // Standalone GOT-load (no ADDEND pair): the addend
                // is zero; clang emits the paired form, this shape
                // appears in hand-built objects.
                let target = self.reloc_target(r, &fail)?;
                let kind = if r.rtype() == ARM64_RELOC_GOT_LOAD_PAGE21 {
                    RelocKind::GotLoadPage21 { addend: 0 }
                } else {
                    RelocKind::GotLoadPageOff12 { addend: 0 }
                };
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind,
                    target,
                    pcrel: r.pcrel(),
                    length_log2: r.length_log2(),
                    addend: 0,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(1)
            }
            ARM64_RELOC_POINTER_TO_GOT => {
                let target = self.reloc_target(r, &fail)?;
                // The 4-byte PC-relative shape is Swift's indirect
                // reference (the `__swift5_typeref` 0x02 entries): it
                // still names a GOT cell — a rebase cell when the
                // target is in-image — which the runtime
                // dereferences; only the field width differs from the
                // 8-byte shape.
                let kind = if r.length_log2() == 2 && r.pcrel() {
                    RelocKind::Rel32
                } else {
                    RelocKind::PointerToGot
                };
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind,
                    target,
                    pcrel: r.pcrel(),
                    length_log2: r.length_log2(),
                    addend: 0,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(1)
            }
            ARM64_RELOC_TLVP_LOAD_PAGE21 | ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => {
                // Standalone TLV descriptor load (M37): clang emits
                // `adrp x8, _x@TLVPPAGE` / `ldr x8, [x8, _x@TLVPLOFF]`
                // against the descriptor symbol — no ADDEND pair, the
                // addend is zero.
                let target = self.reloc_target(r, &fail)?;
                let kind = if r.rtype() == ARM64_RELOC_TLVP_LOAD_PAGE21 {
                    RelocKind::TlvpLoadPage21
                } else {
                    RelocKind::TlvpLoadPageOff12
                };
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind,
                    target,
                    pcrel: r.pcrel(),
                    length_log2: r.length_log2(),
                    addend: 0,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(1)
            }
            other => Err(unsupported(format!(
                "relocation type {other} is not an arm64 construct Peregrine links"
            ))),
        }
    }
    /// Decodes one `x86_64` relocation (M10 rung 5 slice 3, the
    /// pointer-shaped input surface) at `table[i]`, pushing into
    /// `decoded`; returns the table advance (1 or 2 — the subtractor
    /// pair consumes its leader).
    ///
    /// # Errors
    /// [`LinkError::Parse`] on malformed pair shapes;
    /// [`LinkError::Unsupported`] on the forms the pointer-shaped
    /// honesty line refuses (the SIGNED addend-correction family, the
    /// narrow pointer slots).
    fn decode_x86_64_reloc(
        &self,
        si: usize,
        table: &[RelocationInfo],
        i: usize,
        decoded: &mut Vec<DecodedReloc>,
        fail: &dyn Fn(String) -> LinkError,
    ) -> Result<usize, LinkError> {
        let unsupported = |msg: String| LinkError::Unsupported {
            file: self.name.clone(),
            message: msg,
        };
        let r = table[i];
        match r.rtype() {
            X86_64_RELOC_UNSIGNED => {
                // The x86_64 pointer slot (slice 3): the same
                // chained-fixup food as the arm64 UNSIGNED — only
                // the word family the payload declares differs.
                if r.pcrel() {
                    return Err(unsupported(
                        "PC-relative UNSIGNED is not a standalone x86_64 construct".into(),
                    ));
                }
                if r.length_log2() != 3 {
                    return Err(unsupported(format!(
                        "UNSIGNED relocation of {} byte(s) (only 8-byte pointers chain)",
                        r.length()
                    )));
                }
                let target = self.reloc_target(r, &fail)?;
                // Read the addend from the section data at the relocation offset.
                let section_data_start = self.sections[si].data.start as usize;
                let reloc_offset = r.r_address as usize;
                let addend_bytes = self
                    .bytes
                    .get(section_data_start + reloc_offset..section_data_start + reloc_offset + 8)
                    .and_then(|b| <[u8; 8]>::try_from(b).ok())
                    .ok_or_else(|| {
                        fail(format!(
                            "UNSIGNED relocation addend at {:#x} leaves the object's bytes",
                            section_data_start + reloc_offset
                        ))
                    })?;
                let addend = i64::from_le_bytes(addend_bytes);
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind: RelocKind::Unsigned,
                    target,
                    pcrel: false,
                    length_log2: r.length_log2(),
                    addend,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(1)
            }
            X86_64_RELOC_SUBTRACTOR => {
                // The x86_64 pairing order (LLVM's Mach-O writer):
                // the SUBTRACTOR names the **subtrahend** and the
                // paired UNSIGNED that follows names the **minuend**
                // — the arm64 pairing above names them the same way.
                // The result rides the pair member's width:
                // an 8-byte difference patches a plain `Write64`, a
                // 4-byte one a `Disp32`.
                let subtrahend = self.reloc_target(r, &fail)?;
                let Some(r2) = table.get(i + 1) else {
                    return Err(fail(
                        "SUBTRACTOR relocation is not followed by its UNSIGNED".into(),
                    ));
                };
                if r2.rtype() != X86_64_RELOC_UNSIGNED || r2.pcrel() {
                    return Err(fail(
                        "SUBTRACTOR pair target is not an UNSIGNED relocation".into(),
                    ));
                }
                if r2.length_log2() != 3 && r2.length_log2() != 2 {
                    return Err(fail(
                        "SUBTRACTOR pair must relocate a 4- or 8-byte difference".into(),
                    ));
                }
                let minuend = self.reloc_target(*r2, &fail)?;
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind: RelocKind::Subtractor { minuend },
                    target: subtrahend,
                    pcrel: false,
                    length_log2: r2.length_log2(),
                    addend: 0,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(2)
            }
            X86_64_RELOC_BRANCH => {
                if !r.pcrel() {
                    return Err(fail("BRANCH relocation is not PC-relative".into()));
                }
                if r.length_log2() != 2 {
                    return Err(fail(
                        "BRANCH relocation must be a 4-byte displacement".into(),
                    ));
                }
                let target = self.reloc_target(r, &fail)?;
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind: RelocKind::Branch32,
                    target,
                    pcrel: true,
                    length_log2: r.length_log2(),
                    addend: 0,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(1)
            }
            X86_64_RELOC_SIGNED => {
                let target = self.reloc_target(r, &fail)?;
                let embedded = self.in_situ_field(si, r.r_address, &fail)?;
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind: RelocKind::RipRel32 { embedded },
                    target,
                    pcrel: r.pcrel(),
                    length_log2: r.length_log2(),
                    addend: 0,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(1)
            }
            X86_64_RELOC_GOT_LOAD | X86_64_RELOC_GOT => {
                // Both GOT forms ride the same disp32-to-slot shape
                // (mold-macho's x86_64 treatment): the bind travels
                // in the slot's chained word.
                let target = self.reloc_target(r, &fail)?;
                let embedded = self.in_situ_field(si, r.r_address, &fail)?;
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind: RelocKind::GotRipRel32 { embedded },
                    target,
                    pcrel: r.pcrel(),
                    length_log2: r.length_log2(),
                    addend: 0,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(1)
            }
            X86_64_RELOC_TLV => {
                let target = self.reloc_target(r, &fail)?;
                let embedded = self.in_situ_field(si, r.r_address, &fail)?;
                decoded.push(DecodedReloc {
                    offset: r.r_address,
                    kind: RelocKind::TlvRipRel32 { embedded },
                    target,
                    pcrel: r.pcrel(),
                    length_log2: r.length_log2(),
                    addend: 0,
                    sym_idx: if r.is_extern() {
                        Some(r.symbolnum() as usize)
                    } else {
                        None
                    },
                });
                Ok(1)
            }
            X86_64_RELOC_SIGNED_1 | X86_64_RELOC_SIGNED_2 | X86_64_RELOC_SIGNED_4 => {
                // The addend-correction family is outside the
                // pointer-shaped input surface (the in-situ algebra
                // above covers plain SIGNED only): refused with the
                // type named, never a silent mis-decode.
                Err(unsupported(format!(
                    "relocation type {} is the x86_64 SIGNED addend-correction family \
                     (SIGNED_1/2/4) — outside the pointer-shaped input surface; compile \
                     with the plain SIGNED or GOT-indirect forms",
                    r.rtype()
                )))
            }
            other => Err(unsupported(format!(
                "relocation type {other} is not an `x86_64` construct Peregrine links \
                     (the pointer-shaped surface: UNSIGNED, SUBTRACTOR pairs, BRANCH, \
                     SIGNED, GOT_LOAD/GOT, TLV)"
            ))),
        }
    }

    /// M129: patches the interned [`StringId`]s onto the debug-map stabs
    /// (Pass 1 phase C — the stab-name twin of [`InputObject::finish`]).
    /// `stab_name_ids[i]` is the [`StringId`] for stab table position
    /// `i`, in the order [`InputObject::take_stab_names`] drained.
    pub fn finish_stabs(&mut self, stab_name_ids: &[StringId]) {
        for (i, s) in self.stabs.iter_mut().enumerate() {
            if let Some(&id) = stab_name_ids.get(i) {
                s.name = id;
            }
        }
    }

    /// The object's own CPU family, read from its header (the relocation
    /// alphabets are per-family namespaces — the `r_type` words collide,
    /// so the decode keys on it).
    fn cpu_family(
        &self,
        fail: &dyn Fn(String) -> LinkError,
    ) -> Result<crate::cpu::CpuFamily, LinkError> {
        let header = MachHeader64::parse(&self.bytes)
            .map_err(|e| fail(format!("not a valid Mach-O image: {e}")))?;
        crate::cpu::CpuFamily::of_cputype(header.cputype).ok_or_else(|| {
            fail(format!(
                "cputype {:#x} is not a CPU family Peregrine carries (the arm64 and \
                 x86_64 alphabets are the linked ones)",
                header.cputype
            ))
        })
    }

    /// Resolves one relocation's target to an interned name or local section.
    fn reloc_target(
        &self,
        r: RelocationInfo,
        fail: &dyn Fn(String) -> LinkError,
    ) -> Result<RelocTarget, LinkError> {
        if r.is_extern() {
            let idx = r.symbolnum() as usize;
            let sym = self
                .symbols
                .get(idx)
                .ok_or_else(|| fail(format!("relocation references symbol index {idx}")))?;
            if sym.external {
                Ok(RelocTarget::Extern(sym.name))
            } else {
                // Local symbol within this object file (referenced by symbol table index)
                Ok(RelocTarget::Local(idx))
            }
        } else {
            let ord = r.symbolnum() as usize;
            if ord == 0 || ord > self.sections.len() {
                return Err(fail(format!(
                    "relocation section ordinal {ord} out of range (1..={})",
                    self.sections.len()
                )));
            }
            Ok(RelocTarget::Section(ord - 1))
        }
    }

    /// Reads the 4-byte in-situ field at section-relative `offset` (the
    /// Mach-O `x86_64` addend carrier — the displacement bytes clang
    /// wrote into the instruction, M10 rung 5 slice 3). The field
    /// reconstructs the relocation's addend at apply time
    /// (`embedded + 4` against the site + 4 pcrel base), so the decoder
    /// captures it here where the object bytes are at hand.
    fn in_situ_field(
        &self,
        si: usize,
        offset: u32,
        fail: &dyn Fn(String) -> LinkError,
    ) -> Result<i64, LinkError> {
        let at = self.sections[si].data.start as usize + offset as usize;
        let field = self
            .bytes
            .get(at..at + 4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .ok_or_else(|| fail(format!(
                "relocation field at {at:#x} leaves the object's bytes — the section is malformed"
            )))?;
        Ok(i64::from(i32::from_le_bytes(field)))
    }
}

// `symbol_names` is private with accessors so the transient Vec never leaks
// into user copies of the struct.

/// Reads a `Section64` into the arena form (raw relocs kept for pairing).
fn name16(field: &[u8; 16]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn convert_section(
    s: &Section64,
    file_bytes: &[u8],
    fail: &dyn Fn(String) -> LinkError,
) -> Result<InputSection, LinkError> {
    let s_type = s.flags & SECTION_TYPE_MASK;
    let zerofill = s_type == S_ZEROFILL || s_type == S_THREAD_LOCAL_ZEROFILL;
    let size = s.size;
    let name = name16(&s.sectname);
    let segment = name16(&s.segname);
    // M37: the TLV descriptor section's contract is the 16-byte
    // descriptor stride dyld's unwinder-adjacent allocator walks — a
    // section the object cannot vouch for refuses at parse, the fix
    // named (regenerate the object; clang emits one 16-byte
    // thunk/initializer pair per thread-local variable).
    if s_type == S_THREAD_LOCAL_VARIABLES && size % 16 != 0 {
        return Err(fail(format!(
            "TLV descriptor section {segment},{name}: size {size} is not a multiple of the \
             16-byte descriptor stride — regenerate the object (clang emits one 16-byte \
             thunk/initializer pair per thread-local variable)"
        )));
    }

    let mut data = 0u64..0u64;
    if !zerofill && size > 0 {
        let start = u64::from(s.offset);
        let end = start
            .checked_add(size)
            .ok_or_else(|| fail(format!("section {name}: size overflow")))?;
        if end > file_bytes.len() as u64 {
            return Err(fail(format!(
                "section {name}: file range [{start:#x}, {end:#x}) exceeds the file"
            )));
        }
        data = start..end;
    }
    // The relocation pre-allocation is bounded by the bytes the file can
    // hold (8 bytes per entry): a mutated `nreloc` (the link_object fuzzer
    // drove it to 2³⁰ = 8 GiB) yields per-entry read errors instead.
    let reloc_cap = (s.nreloc as usize).min(file_bytes.len() / 8 + 1);
    let mut raw_relocs = Vec::with_capacity(reloc_cap);
    for i in 0..s.nreloc as usize {
        let off = s.reloff as usize + i * 8;
        let r = RelocationInfo::parse(file_bytes, off)
            .map_err(|e| fail(format!("section {name}: relocation {i}: {e}")))?;
        raw_relocs.push(r);
    }
    Ok(InputSection {
        name,
        segment,
        flags: s.flags,
        align_log2: s.align.min(14),
        addr: s.addr,
        data,
        size,
        zerofill,
        raw_relocs,
        relocs: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::InputObject;
    use crate::ids::FileId;
    use pgr_fixtures::{ObjectBuilder, ObjectSection, ObjectSymbol};

    /// Giant-object splitting (perf doc §4.1): the chunked symbol decoder
    /// must produce exactly the serial decode for any chunk boundaries —
    /// exercised here against the real fixture builder with a table large
    /// enough to split several ways (`GIANT_SYMS` would gate at 2²⁰; the
    /// chunked path is driven directly so the mechanism is testable at
    /// CI-friendly sizes).
    #[test]
    fn chunked_symbol_decode_equals_the_serial_decode() {
        let nsyms = 5_000usize;
        let mut b = ObjectBuilder::new("giant.o");
        let text = b.add_section(ObjectSection::text("__text", vec![0u8; 64], Vec::new()));
        for i in 0..nsyms {
            b.add_symbol(ObjectSymbol::Defined {
                name: format!("_giant_fn_{i:06}"),
                section_index: text,
                value: (i % 16) as u64,
                weak: false,
            });
        }
        let bytes = b.build().unwrap();
        let obj = InputObject::parse(FileId(0), "giant.o", bytes.clone()).unwrap();

        // Re-derive the symtab command + strtab from the parsed layout the
        // same way parse() does, then decode ranges and compare.
        let header = pgr_format::header::MachHeader64::parse(&bytes).unwrap();
        let mut it = pgr_format::load_command::LoadCommandIter::new(
            &bytes,
            pgr_format::header::MachHeader64::SIZE,
            header.ncmds,
            header.sizeofcmds,
        )
        .unwrap();
        let mut st = None;
        while let Some(cmd) = it.next_command().unwrap() {
            if let pgr_format::load_command::LoadCommandKind::Symtab = cmd.kind {
                st = Some(pgr_format::SymtabCommand::parse(cmd.bytes, 0).unwrap());
            }
        }
        let st = st.unwrap();
        let strtab = &bytes[st.stroff as usize..st.stroff as usize + st.strsize as usize];
        let fail = |msg: String| crate::LinkError::Parse {
            file: "giant.o".into(),
            message: msg,
        };

        // Serial reference over the whole table.
        let (all_syms, all_names) =
            InputObject::decode_symbols(&bytes, &st, strtab, &obj.sections, 0..nsyms, &fail)
                .unwrap();
        assert_eq!(all_syms.len(), nsyms);
        assert_eq!(all_names.len(), nsyms);

        // Chunked: overlapping-free ranges decoded separately, concatenated
        // in ascending order — must equal the serial decode exactly.
        let mut chunk_syms = Vec::new();
        let mut chunk_names = Vec::new();
        let mut lo = 0usize;
        for hi in [777usize, 1501, 4321, nsyms] {
            let (mut s, mut n) =
                InputObject::decode_symbols(&bytes, &st, strtab, &obj.sections, lo..hi, &fail)
                    .unwrap();
            chunk_syms.append(&mut s);
            chunk_names.append(&mut n);
            lo = hi;
        }
        assert_eq!(chunk_syms.len(), all_syms.len());
        for (a, b) in chunk_syms.iter().zip(&all_syms) {
            assert_eq!(
                (a.section, a.value, a.external, a.weak_def, a.weak_ref),
                (b.section, b.value, b.external, b.weak_def, b.weak_ref)
            );
        }
        assert_eq!(chunk_names, all_names);
        // The gate constants stay tuned for the P0 rig (64 MiB / 2²⁰ syms);
        // const asserts keep the tuning contract visible without tripping
        // the assertions-on-constants lint.
        const {
            assert!(super::GIANT_OBJECT_BYTES >= 1 << 25);
            assert!(super::GIANT_SYMS >= 1 << 19);
        }
    }
}
