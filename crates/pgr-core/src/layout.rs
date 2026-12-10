//! Pass 3 — layout & address assignment (TDD §5 Pass 3, §8).
//!
//! Output sections are bucketed by `(segment, section_name)` in the fixed
//! canonical order (`__TEXT`: `__text, __const, __cstring, __chain_starts`;
//! `__DATA_CONST`: `__const, __got`; `__DATA`: `__data, __bss, __common`),
//! input sections become *pieces* (M1 keeps whole sections as pieces —
//! symbol-boundary atomization joins with `-dead_strip` at M5), segments
//! follow the 16 KiB packing contract and the constant-delta scheme
//! (`vmaddr = fileoff + 0x1_0000_0000`), and `__LINKEDIT` chunks take the
//! fixed ld64-compatible order (§8.2) with the signature last.
//!
//! The patch plan is *fully resolved* here: every patch carries absolute
//! operands, so Pass 4 (emit) only writes bits into the output buffer.
//!
//! Address/fixed-point structure (§5 Pass 3 step 3): `__chain_starts` lives
//! in `__TEXT` but its size depends on the fixup packing, which depends on
//! `__DATA` addresses. Head counts and page-relative slot offsets are
//! invariant under 16 KiB-aligned address shifts, so one re-run converges.

use crate::LinkError;
use crate::fixups::{FixupKind, FixupPlan, FixupSlot};
use crate::ids::{FileId, StringId};
use crate::init_offsets::version_string;
use crate::interner::Interner;
use crate::object::{InputObject, RelocKind, RelocTarget};
use crate::resolve::{Def, Rank, Resolution, UndefinedPolicy};
use pgr_format::consts::{
    BIND_SPECIAL_DYLIB_FLAT_LOOKUP, BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE, INDIRECT_SYMBOL_LOCAL,
    MH_BINDS_TO_WEAK, MH_TWOLEVEL, MH_WEAK_DEFINES, N_ABS, N_EXT, N_PEXT, N_SECT, N_UNDF,
    N_WEAK_DEF, N_WEAK_REF, REFERENCED_DYNAMICALLY, S_ATTR_PURE_INSTRUCTIONS,
    S_ATTR_SOME_INSTRUCTIONS, S_CSTRING_LITERALS, S_LITERAL_POINTERS, S_NON_LAZY_SYMBOL_POINTERS,
    S_REGULAR, S_SYMBOL_STUBS, S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_VARIABLES,
    S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL, SECTION_TYPE_MASK, STUB_SIZE_ARM64, VM_PROT_EXECUTE,
    VM_PROT_READ, VM_PROT_WRITE, is_literal_section,
};
use rayon::prelude::*;

/// The output image kind (M3): `-static`/dynamic executables, `-dylib`
/// dylibs and `-bundle` bundles. The kind drives the file type, the image
/// base (`0x1_0000_0000` for executables, `0` for dylibs/bundles), the load
/// command set (`LC_MAIN`/`LC_LOAD_DYLINKER` only for executables,
/// `LC_ID_DYLIB` only for dylibs) and the header flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputType {
    /// `MH_EXECUTE` (the M1/M2 default).
    #[default]
    Execute,
    /// `MH_DYLIB` (`-dylib`): exports its defined externs, carries
    /// `LC_ID_DYLIB`, no entry point.
    Dylib,
    /// `MH_BUNDLE` (`-bundle`): dlopen-able, no `LC_ID_DYLIB`, no entry
    /// point.
    Bundle,
    /// `MH_OBJECT` (`-r`, M10 rung 1): a relocatable object — the same
    /// shape the pipeline consumes as input. Sections merge at their
    /// declared alignments (no pages), relocation entries are preserved
    /// (re-pointed at the output symbol table), undefined externals stay
    /// open, and no fixups/signature/entry point exist. The emit lives in
    /// `pgr-emit` (`build_object_image`); Pass 3's segment layout never
    /// runs on this path.
    Relocatable,
}

impl OutputType {
    /// The Mach-O file type for this output kind.
    #[must_use]
    pub const fn filetype(self) -> u32 {
        match self {
            Self::Execute => pgr_format::consts::MH_EXECUTE,
            Self::Dylib => pgr_format::consts::MH_DYLIB,
            Self::Bundle => pgr_format::consts::MH_BUNDLE,
            Self::Relocatable => pgr_format::consts::MH_OBJECT,
        }
    }

    /// True when the image loads as a program (entry point + dylinker).
    #[must_use]
    pub const fn is_executable(self) -> bool {
        matches!(self, Self::Execute)
    }
}

/// M114 — the typed UUID-source alphabet: the answer to "what identity
/// does the output carry" — the pair of faces the M32/M99 bool pair
/// carried (`uuid: bool`, the suppression; `named_uuid`, the named
/// value) typed as one decision with three values. The default
/// ([`UuidSource::Content`]) keeps every pre-M114 link byte-identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UuidSource {
    /// The content-derived derivation (the M32 pattern's default): the
    /// first 16 bytes of SHA-256 over the zeroed-UUID page-hash table —
    /// the reproducible-builds face (the same corpus derives the same
    /// identity). `-uuid <uuid>` replaces the derived bytes under this
    /// face (the M99 override rides it).
    #[default]
    Content,
    /// The random identity (ld64's `-random_uuid`): 16 bytes the emit
    /// draws at emit time (`UUIDv4` — the RFC 4122 version and variant
    /// bits set over the system CSPRNG). The identity is per-emit, never
    /// deterministic — that is the decision's own contract; the
    /// reproducible face is [`UuidSource::Content`].
    Random,
    /// The `-no_uuid` suppression (the M32 decision): no `LC_UUID`
    /// command at all — the plan offset names the absent sentinel (`0`,
    /// the convention every `__LINKEDIT` offset field shares).
    None,
}

impl UuidSource {
    /// The wire byte (v65) and the surface alphabet's order.
    #[must_use]
    pub const fn wire(self) -> u8 {
        match self {
            Self::Content => 0,
            Self::Random => 1,
            Self::None => 2,
        }
    }

    /// The source from the wire byte (`None` off the alphabet — an old
    /// server reading a new client's alphabet refuses the request as a
    /// malformed frame, the M107 reversed-admits shape).
    #[must_use]
    pub const fn from_wire(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Content),
            1 => Some(Self::Random),
            2 => Some(Self::None),
            _ => None,
        }
    }

    /// The output carries an `LC_UUID` command exactly when the source
    /// plans one — the [`UuidSource::None`] face is the M32 suppression
    /// (the sizing, the header assembly and the emit patch paths all
    /// consult this one predicate, never a second decision copy).
    #[must_use]
    pub const fn carries_command(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Link configuration the layout pass consumes (driver-derived).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkConfig {
    /// Identifier embedded in the code signature (output-path leaf).
    pub ident: String,
    /// Output image kind (M3; executables remain the default).
    pub filetype: OutputType,
    /// Entry symbol name (`-e`, default `_main`; executables only).
    pub entry_symbol: String,
    /// `LC_BUILD_VERSION` platform (M10 rung 2: driver-selected —
    /// `macos`, `ios`, `tvos`, `watchos` or `visionos` via
    /// `-platform_version`; macOS was the only linked platform at M1).
    pub platform: u32,
    /// Packed minimum OS version (`X.Y.Z` → `(X<<16)|(Y<<8)|Z`).
    pub minos: u32,
    /// Packed SDK version.
    pub sdk: u32,
    /// Emit `LC_LOAD_DYLINKER` (verifier-clean images; true-static binaries
    /// omit it — M1 keeps it, matching the M0 fixtures). Dylibs and bundles
    /// never carry it.
    pub dynamic_linker: bool,
    /// `-no_fixup_chains` disables the chained-fixups payload.
    pub fixup_chains: bool,
    /// `-no_adhoc` skips the ad-hoc signature.
    pub adhoc: bool,
    /// Input dylibs in `LC_LOAD_DYLIB`/`LC_REEXPORT_DYLIB` order (M2;
    /// parsed `.tbd` stubs, M3 Mach-O dylib scans).
    pub dylibs: Vec<crate::resolve::Dylib>,
    /// `-flat_namespace`: binds carry the flat-lookup ordinal and the
    /// image drops `MH_TWOLEVEL` (M2).
    pub flat_namespace: bool,
    /// `-undefined error|dynamic_lookup` (M2).
    pub undefined_policy: UndefinedPolicy,
    /// `-rpath` entries in command order (`LC_RPATH` per entry).
    pub rpaths: Vec<String>,
    /// `-source_version A.B.C.D.E` (packed; `LC_SOURCE_VERSION` when set).
    pub source_version: Option<u64>,
    /// M3 `-install_name` (dylibs): the `LC_ID_DYLIB` string. Defaults to
    /// the output path in the driver when unset.
    pub install_name: Option<String>,
    /// M3 `-current_version` (dylibs, packed).
    pub current_version: u32,
    /// M3 `-compatibility_version` (dylibs, packed).
    pub compatibility_version: u32,
    /// M3 `-exported_symbols_list`, M14-widened: when set, ONLY the
    /// names these patterns select export (an exact name or a `*` glob —
    /// see [`crate::export_filter`]; the M3 exact-name subset is the
    /// all-exact form of the same seam).
    pub exported_only: Option<Vec<crate::export_filter::SymbolPattern>>,
    /// M3 `-unexported_symbols_list`, M14-widened: names the patterns
    /// select are removed from the export surface (marked `N_PEXT` in
    /// the symtab, absent from the trie).
    pub unexported: Vec<crate::export_filter::SymbolPattern>,
    /// M3 `-mark_dead_strippable_dylib`: sets `MH_DEAD_STRIPPABLE_DYLIB`.
    pub dead_strippable: bool,
    /// M5 `-dead_strip`: drop unreferenced atoms (D12; roots are the entry,
    /// `-u` load symbols, all extern defs for dylibs/bundles,
    /// `__mod_init_func` and `S_ATTR_NO_DEAD_STRIP` sections).
    pub dead_strip: bool,
    /// M5 `-u`/`-load` symbol names (raw bytes): liveness roots that also
    /// seed the archive pull loop (a member defining one of these is
    /// pulled even when nothing references it).
    pub load_symbols: Vec<Vec<u8>>,
    /// M39 — the make-undefined decisions: the `-U <name>` symbols
    /// treated as undefined *as they are linked* (see
    /// [`crate::make_undefined`]). The default (the empty table) keeps
    /// every pre-M39 link byte-identical. A marked name never installs
    /// in Pass 2 — its symtab row, export-trie node and `__common` slot
    /// drop, the defining atom loses its liveness root — and its
    /// references follow [`Self::undefined_policy`] like any unresolved
    /// name. The table validates its names' grammar at construction and
    /// the link re-checks that every mark lands on a definition (the
    /// vacuous decision refuses with the fix); the relocatable output
    /// refuses the knob (its input symbol table rides verbatim — the
    /// driver refuses at parse time, [`crate::link::link_reloc`]
    /// re-checks so no library caller can plan the shape either).
    pub make_undefined: crate::make_undefined::MakeUndefined,
    /// M6 `-icf`: identical-code-folding level (default `None`, ld64's
    /// documented default; see [`crate::icf`]).
    pub icf: crate::icf::IcfMode,
    /// M8-c slack-aware layout (§7.3 "layout stability"): when `Some`, every
    /// user-content output section reserves growth room (the policy's
    /// padding) so an incremental relink usually reuses its placement. The
    /// default `None` keeps the v1.0 exact packing — clean links stay
    /// bit-deterministic either way (padding is a pure function of size).
    pub layout_slack: Option<crate::slack::SlackPolicy>,
    /// M9 cross-link anchors (§7.3 "layout stability"): the padded sizes the
    /// *previous* link reserved, consulted when slack is active so a changed
    /// section keeps its on-disk size while its content fits (the in-place
    /// patch tier's precondition). Empty by default — with no anchors the
    /// M8-c recomputed-pad behavior is reproduced exactly.
    pub slack_anchor: Vec<crate::slack::SlackAnchor>,
    /// M9 tier-2a import anchor (§7.3 step 5): the previous link's recorded
    /// import table. When set, the chained-fixups planner keeps every
    /// recorded bind ordinal and appends genuinely new imports — an edit
    /// that adds a bind no longer renumbers the table. `None` (the default,
    /// and every clean link) keeps first-use assignment bit-for-bit. The
    /// M6 classic path (`-no_fixup_chains`) ignores the anchor: its bind
    /// opcodes stay first-use (the tier-2a scope is the chained payload).
    pub stable_imports: Option<Vec<crate::stable_imports::StableImport>>,
    /// M9 tier-2a signature-boundary anchor: the previous link's `sig_off`.
    /// With slack active, the `__LINKEDIT` tail reservation keeps the
    /// signature where it was while the chunk stream grows into the
    /// reserved gap — the precondition for patching symtab/import growth in
    /// place. The boundary moves again (and the §7.3 ladder observes it)
    /// only when the chunks outgrow the reservation. `None` computes the
    /// boundary from the chunk stream alone (every clean link).
    pub sig_anchor: Option<u64>,
    /// M9 GA rung — the resolve's record-side wiring, capture half: record
    /// the Pass-2 snapshot into
    /// [`LinkResult::resolve_snapshot`](crate::link::LinkResult::resolve_snapshot)
    /// so the M9 link record can carry it (the v5 section). Off on every
    /// clean link: the capture is a whole-parse walk only the record side
    /// needs.
    pub record_resolution: bool,
    /// M9 GA rung — the resolve's record-side wiring, reuse half: the
    /// previous link's recorded Pass-2 state (the record's v5 snapshot
    /// section plus its v3 digest table). When set, Pass 2 plans through
    /// the recorded decisions ([`crate::resolve_reuse`]) and falls back to
    /// the full install whenever the reuse shape guard or the replay
    /// refuses (§7.3's bottom rung — always available, always correct).
    /// `None` (every clean link) resolves in full.
    pub resolve_reuse: Option<crate::resolve_reuse::ResolveReuseSeed>,
    /// M10 rung 4, slice 2 — the chain word family Pass 3 encodes (the
    /// producer half of the arm64e rung; the read side walks both since
    /// slice 1). The default
    /// [`FixupPointerFormat::Offset64`](crate::fixups::FixupPointerFormat::Offset64)
    /// is the M2-locked
    /// encoding (TDD §7.2): every clean link is byte-identical to the
    /// pre-seam planner. The classic opcode path (`fixup_chains = false`)
    /// does not read this — the opcode streams have one word shape.
    /// Under the `x86_64` family ([`CpuFamily::X86_64`](crate::cpu::CpuFamily::X86_64))
    /// the producer derives `DYLD_CHAINED_PTR_64` words regardless — the
    /// rung's word family is the CPU's — and the `Arm64e` override beside
    /// `x86_64` refuses (the arm64e shapes are the arm64 CPU's, TDD §15.4).
    pub chain_word_format: crate::fixups::FixupPointerFormat,
    /// M10 rung 5, slice 2 — the CPU family the image is produced for
    /// (the producer half of the `x86_64` rung; the read side admits the
    /// family since slice 1, TDD §15.8). The default
    /// [`CpuFamily::Arm64`](crate::cpu::CpuFamily::Arm64) is every
    /// pre-slice link — byte-identical. The family rides the header's
    /// `cputype`/`cpusubtype` words, the segment packing's page constant
    /// (4 KiB under `x86_64` — the M10 row's "4 KiB constants, same tree")
    /// and the chain word family the fixup planner encodes
    /// (`DYLD_CHAINED_PTR_64`, VM-address rebases). The arm64-only
    /// machine-code lanes (`__stubs`/`__objc_stubs` synthesis from
    /// Branch26 callsites) refuse under `x86_64` with the fix named — the
    /// GOT-indirect call `x86_64` clang emits needs no stub lane. The input
    /// surface stays arm64 this rung (slice 1's honesty, unchanged).
    pub cpu: crate::cpu::CpuFamily,
    /// M11 rung 1 — `-order_file`: the parsed order file's rank table
    /// (see [`crate::order`]). When set, the ordered buckets go
    /// atom-granular (the rank names symbols, so pieces must be
    /// symbol-boundary atoms to receive one) and every user-content
    /// bucket applies the ranks as a *stable sort* (TDD §8.4): ranked
    /// pieces land first in rank order, unranked pieces keep the
    /// canonical input order behind them. Synthetic sections
    /// (`__got`/`__stubs`/`__chain_starts` — contract-coupled to the
    /// fixup plan's first-use ordinals), `__common` (name-sorted
    /// allocation) and `__cstring` (the D4 dedup remap) keep their own
    /// order — the rank-based subset orders content, not contracts.
    /// `None` (every clean link) packs exactly as before, bit-for-bit.
    pub symbol_order: Option<crate::order::SymbolOrder>,
    /// M15 — the image base: the `__PAGEZERO` vmsize an executable link
    /// plans with (the constant-delta base `vmaddr = fileoff + vmsize`;
    /// see [`crate::pagezero`]). The default
    /// ([`PageZero::default_image`](crate::pagezero::PageZero::default_image))
    /// is the 4 GiB Mach-O arm64 constant every pre-M15 link planned
    /// with — byte-identical — and a `-pagezero_size` override names a
    /// different one. The fixup planner, the export trie and the
    /// verifier's segment contract all read the same value; dylibs,
    /// bundles and relocatable outputs carry no `__PAGEZERO`
    /// ([`PageZero::base_for`](crate::pagezero::PageZero::base_for)).
    pub pagezero: crate::pagezero::PageZero,
    /// M16 — the initializer form: the M1-locked classic pointer
    /// sections, or the `-init_offsets` transform that replaces them
    /// with a `__TEXT,__init_offsets` section of u32 offsets from the
    /// image's load address (see [`crate::init_offsets`]). The default
    /// is [`InitOffsets::Classic`](crate::init_offsets::InitOffsets::Classic)
    /// — every pre-M16 link is byte-identical; the named form validates
    /// against the chained-fixups floor at construction
    /// ([`InitOffsets::from_flag`](crate::init_offsets::InitOffsets::from_flag))
    /// and the layout re-checks both refusals (the relocatable output,
    /// the floor) so no caller can link a shape dyld cannot consume.
    pub init_offsets: crate::init_offsets::InitOffsets,
    /// M17 — the segment protections: the per-segment `maxprot`/`initprot`
    /// pairs an image plans with (see [`crate::segprot`]). The default
    /// ([`SegProts::default`](crate::segprot::SegProts::default) — the empty
    /// table) keeps the layout's house pairs (`__TEXT` RX/RX,
    /// `__DATA_CONST`/`__DATA` RW/RW, `__LINKEDIT` R/R) — every pre-M17
    /// link is byte-identical — and a `-segprot` decision names a
    /// different pair for one planned segment. The values are validated at
    /// construction ([`SegProt::from_bits`](crate::segprot::SegProt::from_bits)),
    /// so a [`crate::segprot::SegProts`] in hand is always a legal table; the segment
    /// packing reads it through
    /// [`SegProts::prot_for`](crate::segprot::SegProts::prot_for) and the
    /// `LC_SEGMENT_64` emit copies the planned pair.
    pub seg_prots: crate::segprot::SegProts,
    /// M18 — the stack reserve: the `LC_MAIN.stacksize` an executable
    /// link plans with (see [`crate::stack_size`]). The default (`None`)
    /// keeps the pre-M18 zero — dyld falls back to its own main-thread
    /// default when the field is zero, so every pre-M18 link is
    /// byte-identical — and a `-stack_size` override names a different
    /// reserve. The value is validated at construction
    /// ([`StackSize::from_override`](crate::stack_size::StackSize::from_override));
    /// non-executable outputs refuse the knob (no `LC_MAIN`, no field
    /// to land on — a refusal, never a silently dropped decision).
    pub stack_size: Option<crate::stack_size::StackSize>,
    /// M19 — the dylib/bundle preferred load address: the `__TEXT`
    /// vmaddr a non-executable image plans with (see
    /// [`crate::image_base`]). The default (`None`) keeps the M3
    /// hard-coded zero — every pre-M19 dylib link is byte-identical —
    /// and an `-image_base` override names a different one. The value
    /// is validated at construction
    /// ([`ImageBase::from_override`](crate::image_base::ImageBase::from_override));
    /// executables refuse the knob (the base is `__PAGEZERO`'s job —
    /// [`PageZero`](crate::pagezero::PageZero) owns that decision) and
    /// the relocatable output refuses it too (no segments) — the
    /// layout's re-check backs the driver surface's earlier refusal.
    pub image_base: Option<crate::image_base::ImageBase>,
    /// M124 — the first segment's base address: ld64's `-seg1addr <address>`
    /// (see [`crate::seg1addr`]) — the explicit override of the
    /// constant-delta floor. The default (`None`) keeps the
    /// kind-table base ([`PageZero`](crate::pagezero::PageZero) for
    /// executables, [`ImageBase`](crate::image_base::ImageBase) for
    /// dylibs — every pre-M124 link byte-identical) and a named
    /// override shifts the first segment (`__TEXT` for a dylib; the
    /// `__PAGEZERO` vmsize *and* the `__TEXT` vmaddr at once for an
    /// executable — the constant-delta contract `vmaddr = fileoff +
    /// base` holds either way). The value is validated at construction
    /// ([`Seg1Addr::from_override`](crate::seg1addr::Seg1Addr::from_override));
    /// bundles refuse the knob (the loader resolves the base) and the
    /// relocatable output refuses it too (no segments) — one base knob
    /// per output kind, never two (`-seg1addr` beside `-pagezero_size`
    /// or `-image_base` names the same floor twice and the driver
    /// surface refuses the pair) — the layout's re-check backs the
    /// driver surface's earlier refusal.
    pub seg1addr: Option<crate::seg1addr::Seg1Addr>,
    /// M20 — the dylib umbrella region: the `-sub_umbrella` /
    /// `-sub_library` members an umbrella dylib names beside its
    /// `LC_ID_DYLIB` (see [`crate::umbrella`]). The default (the empty
    /// table) keeps every pre-M20 link byte-identical; each member is
    /// validated at construction
    /// ([`UmbrellaMember::from_flag`](crate::umbrella::UmbrellaMember::from_flag),
    /// duplicates refuse on [`Umbrella::push`](crate::umbrella::Umbrella::push)),
    /// so an [`Umbrella`](crate::umbrella::Umbrella) in hand is always a
    /// legal region; executables, bundles and the relocatable output
    /// refuse the knob (the region is a dylib's identity block) — the
    /// layout's re-check backs the driver surface's earlier refusal.
    pub umbrella: crate::umbrella::Umbrella,
    /// M21 — the dylib client list: the `-sub_client` names a dylib
    /// emits as the `LC_SUB_CLIENT` commands of its identity block (see
    /// [`crate::sub_client`]). The default (the empty list) keeps every
    /// pre-M21 link byte-identical; each name is validated at
    /// construction
    /// ([`SubClientEntry::from_flag`](crate::sub_client::SubClientEntry::from_flag),
    /// duplicates refuse on
    /// [`SubClient::push`](crate::sub_client::SubClient::push)), so a
    /// [`SubClient`](crate::sub_client::SubClient) in hand is always a
    /// legal list; executables, bundles and the relocatable output
    /// refuse the knob (the clients are a dylib's identity block, like
    /// the M20 region) — the layout's re-check backs the driver
    /// surface's earlier refusal.
    pub sub_clients: crate::sub_client::SubClient,
    /// M22 — the dyld-environment list: the `-dyld_env` pairs an
    /// executable emits as the `LC_DYLD_ENVIRONMENT` commands dyld
    /// reads from the main executable (see [`crate::dyld_env`]). The
    /// default (the empty list) keeps every pre-M22 link
    /// byte-identical; each pair is validated at construction
    /// ([`DyldEnvEntry::from_flag`](crate::dyld_env::DyldEnvEntry::from_flag),
    /// duplicate variables refuse on
    /// [`DyldEnv::push`](crate::dyld_env::DyldEnv::push)), so a
    /// [`DyldEnv`](crate::dyld_env::DyldEnv) in hand is always a legal
    /// list; dylibs, bundles and the relocatable output refuse the
    /// knob (dyld reads the command from the main executable only) —
    /// the layout's re-check backs the driver surface's earlier
    /// refusal.
    pub dyld_envs: crate::dyld_env::DyldEnv,
    /// M24 — the symbol-alias table: the `-alias <alias_name>
    /// <definition_name>` pairs an image exports as additional symtab
    /// rows and trie nodes, each pointing at the same definition as the
    /// named symbol (see [`crate::alias`]). The default (the empty
    /// table) keeps every pre-M24 link byte-identical; each pair is
    /// validated at construction
    /// ([`Alias::from_parts`](crate::alias::Alias::from_parts),
    /// duplicate alias names refuse on
    /// [`AliasTable::push`](crate::alias::AliasTable::push)), so an
    /// [`AliasTable`](crate::alias::AliasTable) in hand is always a
    /// legal list; the relocatable output refuses the knob (the object
    /// surface carries the input symtab verbatim) and the layout
    /// re-checks the two image-shaped refusals (an alias of a name no
    /// input defines; an alias name already defined — one symtab row
    /// per external name).
    pub aliases: crate::alias::AliasTable,
    /// M25 — the bundle's host: the `-bundle_loader <path>` executable a
    /// bundle binds its undefined references against (see
    /// [`crate::bundle_loader`]). The binds ride the main-executable
    /// ordinal (`BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE`, `0xFF`) — no
    /// `LC_LOAD_DYLIB` command is emitted (the host is the image's own
    /// process, not a dylib it loads). The default (`None`) keeps every
    /// pre-M25 link byte-identical; the surface is validated at
    /// construction
    /// ([`BundleLoader::new`](crate::bundle_loader::BundleLoader::new)),
    /// so a [`BundleLoader`](crate::bundle_loader::BundleLoader) in hand
    /// is always a legal surface; only a bundle binds against a host —
    /// executables, dylibs and the relocatable output refuse the knob —
    /// the layout's re-check backs the driver surface's earlier refusal.
    pub bundle_loader: Option<crate::bundle_loader::BundleLoader>,
    /// M26 — the loader path: the `-dylinker <path>` executable an
    /// executable's `LC_LOAD_DYLINKER` names instead of the hard-coded
    /// `/usr/lib/dyld` (see [`crate::dylinker`]). The kernel execs
    /// whatever the command names, so the decision is validated at
    /// construction
    /// ([`Dylinker::from_flag`](crate::dylinker::Dylinker::from_flag):
    /// non-empty, NUL-free, absolute — the loader path resolves from
    /// the process root at exec time). The default (`None`) keeps
    /// every pre-M26 link byte-identical — naming `/usr/lib/dyld`
    /// explicitly plans the same bytes — and only an executable
    /// carries the command (the §8.2 loader-configuration adjacency;
    /// the same contract M22's environment commands ride): a dylib, a
    /// bundle and the relocatable output refuse the knob — the
    /// layout's re-check backs the driver surface's earlier refusal.
    pub dylinker: Option<crate::dylinker::Dylinker>,
    /// M27 — the PIE decision: `-no_pie` drops the `MH_PIE` flag the
    /// header assembly sets on every executable (ld64's knob for a
    /// fixed-address load). The default (`false`) keeps every pre-M27
    /// link byte-identical — the bit is loader-level, not
    /// fixup-level, so the classic opcode path plans the same word —
    /// and only an executable carries the flag (a dylib or a bundle
    /// is loaded by the kernel itself, and the relocatable output
    /// carries no loader semantics at all): the non-executable
    /// outputs refuse the knob — the layout's re-check backs the
    /// driver surface's earlier refusal.
    pub no_pie: bool,
    /// M122 — the PIE positive-form twin: `-pie` is the explicit-decision
    /// mirror of the M27 `-no_pie` knob (ld64's flag "Force the creation
    /// of an `MH_PIE` file" — the M120 `-executable` pattern over the PIE
    /// bit). The default (`false`) keeps every pre-M122 link
    /// byte-identical — the bit the executable already carries rides
    /// unchanged — and the named decision holds the bit ON even when a
    /// `-no_pie` arrived earlier on the command line (last-wins, the M102
    /// `-bind_at_load`/`-no_bind_at_load` pair shape: the emit reads
    /// `cfg.pie || !cfg.no_pie`). The bit is loader-level, not
    /// fixup-level, so the classic opcode path plans the same flag word —
    /// and only an executable carries the flag (a dylib or a bundle is
    /// loaded by the kernel itself, the relocatable output carries no
    /// loader semantics at all): the non-executable outputs refuse the
    /// knob — the layout's re-check backs the driver surface's earlier
    /// refusal (the M27 refusal shape, mirrored exactly).
    pub pie: bool,
    /// M125 — the CPU subtype override: ld64's `-force_cpusubtype_ALL`
    /// ("Force the cpusubtype to `CPU_SUBTYPE_ARM64_ALL`") forces the
    /// output's `mach_header_64.cpusubtype` word to
    /// `CPU_SUBTYPE_ARM64_ALL` regardless of the input objects'
    /// subtypes. The default (`false`) keeps every pre-M125 link
    /// byte-identical — the segmented path already writes
    /// `CPU_SUBTYPE_ARM64_ALL` (the arm64 ALL subtype every pre-M125
    /// image carried), so the knob is byte-identity (the M122 `-pie`
    /// pattern over the cpusubtype word): the named decision carries
    /// the same ALL the default does. Executable, dylib and bundle
    /// outputs accept the knob (the header word is the producer's to
    /// name); the relocatable output refuses it (the object's header is
    /// the input's, verbatim — the M104/M105/M117 pattern, `link_reloc`
    /// and the layout's re-check backing the driver surface's
    /// `ForceCpuSubtypeConflict`). The verifier's read-side backstop
    /// accepts the ALL shape without warning (the `check_header` gate
    /// warns only on a non-ALL subtype).
    pub force_cpusubtype_all: bool,
    /// M126 — the output image's atomization decision:
    /// `-allow_subsections_via_symbols`/`-no_allow_subsections_via_symbols`
    /// (ld64's flags "Turn on/off the `MH_SUBSECTIONS_VIA_SYMBOLS` bit
    /// in the output mach-O header"). The segmented path's
    /// `build_header` reads the bool — `true` ORs
    /// `MH_SUBSECTIONS_VIA_SYMBOLS` into the output's
    /// `mach_header_64.flags` word (the atomization the dead-strip and
    /// ICF passes already read from *input* objects since M5; the
    /// output decision names whether the *producer* marks its own
    /// image atomizable). The default (`false`) keeps every pre-M126
    /// link byte-identical — the segmented path never set the bit, so
    /// the named `false` face is the pre-knob shape (byte-identity, the
    /// M122 `-pie` pattern over the flags word). The relocatable output
    /// refuses the knob (the object's header is the input's, verbatim —
    /// the M104/M105/M117 pattern, `link_reloc` and the layout's
    /// re-check backing the driver surface's
    /// `SubsectionsViaSymbolsConflict`). The verifier's read-side
    /// backstop accepts the bit without warning.
    pub subsections_via_symbols: bool,
    /// M127 — the dylib's export-interposability decision:
    /// `-interposable` (ld64's flag marks a dylib's exports as
    /// interposable — the loader consults `MH_WEAK_DEFINES |
    /// MH_BINDS_TO_WEAK` on the image's `mach_header_64.flags` word to
    /// treat every export as overridable at runtime). The segmented
    /// path's `build_header` reads the bool — `true` ORs both bits into
    /// the flags word regardless of whether the dylib already carries
    /// weak defines. The default (`false`) keeps every pre-M127 link
    /// byte-identical — the bits ride the weak-define presence the M2
    /// trie already priced; a dylib with no weak defines never carried
    /// the bits, so the named `false` face is the pre-knob shape
    /// (byte-identity, the M122 `-pie` pattern over the flags word). The
    /// knob is a dylib's decision — an executable, a bundle and the
    /// relocatable output all refuse it (the M104/M105/M117 pattern,
    /// `link_reloc` and the layout's re-check backing the driver
    /// surface's `InterposableConflict`). The verifier's read-side
    /// backstop accepts the bits without warning.
    pub interposable: bool,
    /// M128 — the app-extension-safe decision:
    /// `-application_extension` (ld64's flag marks the image as
    /// app-extension-safe — the loader consults `MH_APP_EXTENSION_SAFE`
    /// on the image's `mach_header_64.flags` word for the App Store's
    /// sandbox compatibility contract). The segmented path's
    /// `build_header` reads the bool — `true` ORs the bit into the
    /// flags word. The default (`false`) keeps every pre-M128 link
    /// byte-identical — the segmented path never set the bit, so the
    /// named `false` face is the pre-knob shape (byte-identity, the M122
    /// `-pie` pattern over the flags word). The relocatable output
    /// refuses the knob (the object's header is the input's, verbatim —
    /// the M104/M105/M117 pattern, `link_reloc` and the layout's
    /// re-check backing the driver surface's
    /// `ApplicationExtensionConflict`). The verifier's read-side
    /// backstop accepts the bit without warning.
    pub application_extension: bool,
    /// M28 — the section-alignment floors: the `-sectalign <seg> <sect>
    /// <align>` decisions the packing engine reads when it aligns each
    /// output section (see [`crate::sect_align`]). The decision is a
    /// *floor*, not a replacement — the planned alignment is the max of
    /// the input's and the named one — and the default (an empty table)
    /// keeps every pre-M28 link byte-identical. The grammar is
    /// validated at construction
    /// ([`SectAlign::from_flag`](crate::sect_align::SectAlign::from_flag):
    /// a section-bearing segment, a name that survives the 16-byte
    /// `section_64` field, a power of two up to the 0x4000 page), and
    /// the relocatable output refuses the knob outright — its sections
    /// are the input's, carried verbatim (`link_reloc`'s re-check backs
    /// the driver surface's earlier refusal).
    pub sect_aligns: crate::sect_align::SectAlignTable,
    /// M29 — the header-region floor: the `-headerpad <n>` minimum the
    /// header and its load commands occupy before the first `__TEXT`
    /// section (see [`crate::header_pad`]). The flag rode the driver
    /// surface as an advisory no-op since M1; M29 promotes it to the
    /// packing loop's decision — the reserved region grows to at least
    /// the named floor, the space `install_name_tool` grows install
    /// names in. The default (`None`) keeps every pre-M29 link
    /// byte-identical — a floor at or below the natural size plans the
    /// same bytes — and the relocatable output refuses the knob (its
    /// sections are the input's, carried verbatim; `link_reloc`'s
    /// re-check backs the driver surface's earlier refusal).
    pub header_pad: Option<crate::header_pad::HeaderPad>,
    /// M30 — the data-in-code carriage: the `LC_DATA_IN_CODE` streams
    /// the inputs carry (the debugger's data-inside-code ranges) ride
    /// the atom map onto the output `__LINKEDIT` (the TDD §8.2 order's
    /// "function starts → data-in-code" slot, right after
    /// `LC_FUNCTION_STARTS`). The default (`true`) carries the
    /// metadata whenever an input names it — an entry-free corpus
    /// plans the pre-M30 bytes exactly — and `-no_data_in_code` (a
    /// driver-surface no-op since M1) is the suppression decision: no
    /// command, no `__LINKEDIT` slot. There is no output-kind
    /// conflict — every segmented output (executable, dylib, bundle)
    /// can carry the stream; the relocatable path stops at Pass 2
    /// (the decision simply never fires there).
    pub data_in_code: bool,
    /// M31 — the function-starts suppression: `-no_function_starts`
    /// drops the output's `LC_FUNCTION_STARTS` command (no
    /// `__LINKEDIT` slot, no ULEB stream, `sizeofcmds` 16 bytes
    /// narrower). The flag rode the driver surface as an accepted
    /// no-op since M1; the default (`true`) keeps every pre-M31 link
    /// byte-identical — the command rides even when its stream is
    /// empty (the always-carried shape the verifier validates only
    /// when present). There is no output-kind conflict: every
    /// segmented output can suppress, and the relocatable object's
    /// header carries no function-starts command at all.
    pub function_starts: bool,
    /// M32/M114 — the UUID source: the typed alphabet the two faces the
    /// bool pair carried (the M32 suppression, the M99 named value) hid.
    /// Three values: [`UuidSource::Content`] (the default — the
    /// content-derived derivation from the page hashes, the M32
    /// pattern's reproducible face), [`UuidSource::Random`]
    /// (`-random_uuid` — a fresh identity the emit draws at emit time,
    /// ld64's random-UUID face), and [`UuidSource::None`] (`-no_uuid` —
    /// the M32 suppression, no `LC_UUID` command at all, the absent
    /// sentinel). The default keeps every pre-M114 link byte-identical —
    /// the derivation stays content-derived. The conflicts (the layout's
    /// re-check backs the driver surface's refusals so every caller pays
    /// them): a named value refuses beside both the `None` face (two
    /// answers to one question — the M99 conflict) and the `Random` face
    /// (a draw and a name are two answers to the same question), and the
    /// relocatable output refuses both the named value and the `Random`
    /// face (its header carries no `LC_UUID` command at all — the M32
    /// shape, no field to land on; `link_reloc` backs it).
    pub uuid_source: UuidSource,
    /// M99 — the named output UUID: `-uuid <uuid>` — the emit decision
    /// the two-pass UUID patch reads under the [`UuidSource::Content`]
    /// face: the named 16 bytes ride the `LC_UUID` field the header
    /// already plans, replacing the content-derived derivation (the
    /// page hashes still hash the zeroed field — the signature's
    /// content contract is unchanged; only the identity bytes are the
    /// config's own choice). The parse validates the 8-4-4-4-12 hex
    /// form; the library carries the parsed bytes. The default (`None`)
    /// keeps every pre-M99 link byte-identical — the derivation stays
    /// content-derived. Every segmented output kind carries the knob:
    /// the verifier's UUID contract is structural, so a named value is
    /// the config's own choice, never a defect (the `-no_adhoc`
    /// carve-out pattern).
    pub named_uuid: Option<[u8; 16]>,
    /// M33 — the private-extern decision: `-keep_private_externs`
    /// holds an input private-extern definition (`N_PEXT`, the
    /// compilers' `.private_extern`) external (`N_EXT | N_SECT |
    /// N_PEXT`, exported like any other definition) instead of the
    /// default **conversion** into a local (`N_SECT | N_PEXT`, the
    /// same row the export filter's hidden path emits, absent from the
    /// export trie, counted in the dysymtab locals range). The flag
    /// rode the driver surface as an accepted no-op since M1; the
    /// pre-M33 tree dropped the input bit at parse, exporting private
    /// externs publicly. The decision only fires on the input
    /// `N_PEXT` bit — a corpus without private externs plans the
    /// pre-M33 bytes under either decision.
    pub keep_private_externs: bool,
    /// M36 — the compact-unwind suppression: `-no_compact_unwind`
    /// drops the output `__TEXT,__unwind_info` section (no synthetic
    /// piece, no section slot — the pre-M34 bytes exactly). The
    /// default (`true`) keeps every pre-M36 link byte-identical: the
    /// M34 carriage rides whenever an input carries the
    /// `__LD,__compact_unwind` table, and the M35 rung compresses the
    /// qualifying rows. There is no output-kind conflict: every
    /// segmented output can suppress, and the relocatable path stops
    /// at Pass 2 (the decision simply never fires there). The
    /// suppression is a Pass-3 decision — never a parse blindfold: the
    /// parse still validates the table, and a broken table refuses
    /// with the knob set.
    pub compact_unwind: bool,
    /// M38 — the install-name auto-floor: `-headerpad_max_install_names`
    /// grows the reserved header region past its natural size by every
    /// load-dylib command's room to grow its install name to the longest
    /// install name in the image (+1 NUL, 8-byte aligned) — the space
    /// `install_name_tool` needs to rewrite any install name in place
    /// (see [`crate::header_pad::install_names_growth`]). The default
    /// (`false`) keeps every pre-M38 link byte-identical; the floor
    /// composes with `-headerpad` (both are minimums — the bigger wins);
    /// the relocatable output refuses the knob (the layout's re-check
    /// backs the driver surface's earlier refusal).
    pub header_pad_max_install_names: bool,
    /// M40 — the export-trie suppression: `-no_exported_symbols` drops
    /// the output's `LC_DYLD_EXPORTS_TRIE` command (no `__LINKEDIT`
    /// slot, no trie bytes, `sizeofcmds` 16 bytes narrower). ld64's
    /// flag: the export surface is `dlsym`/debugger-facing on a main
    /// executable — its dylib partners bind *into their own* tries,
    /// never the executable's — so a program nothing binds against
    /// through its exports can name the build off and skip the walk.
    /// The default (`true`) keeps every pre-M40 link byte-identical —
    /// the command rides even when its trie is empty (the
    /// always-carried shape, like the M31 function starts). The knob is
    /// an executable decision: a dylib's trie *is* the two-level
    /// contract its clients bind through and a bundle's is the
    /// dlopen/`dlsym` surface, so both refuse with the fix, the
    /// relocatable output carries no `__LINKEDIT` commands at all, and
    /// a link carrying re-export dylibs refuses (the REEXPORT nodes
    /// ride the trie — the layout's re-check backs the driver surface's
    /// earlier refusal).
    pub exported_symbols: bool,
    /// M41 — the dedup toggle: `-no_deduplicate` turns the D4
    /// `__cstring` merge off — every input literal rides the output
    /// verbatim (one whole-section piece per input
    /// `S_CSTRING_LITERALS` section, every symbol on its own instance —
    /// the pre-D4 shape). The default (`true`) keeps every pre-M41 link
    /// byte-identical: identical literals still merge into one
    /// canonical copy and the duplicates' references remap onto it (the
    /// M5/D4 contract). The knob is a Pass-3 decision — never a parse
    /// blindfold: the parse still splits cstring sections into atoms
    /// (liveness and the POI cache are flag-independent), dead-strip
    /// still drops dead literals under either decision (the knob
    /// widens the merge off, never the strip), and there is no
    /// output-kind conflict — the relocatable output never engaged the
    /// merge (its sections are the input's, verbatim), so `-r` plans
    /// the same bytes under both decisions.
    pub deduplicate: bool,
    /// M42 — the unused-dylib drop: `-dead_strip_dylibs` removes every
    /// input dylib no referenced name binds against *as it is linked* —
    /// the two-level bind names its provider, so a dylib whose exports
    /// nothing references cannot serve a bind — and the kept list
    /// compacts the two-level ordinals onto it (symtab `n_desc` rows,
    /// the chained-fixups import table and the classic opcode binds all
    /// read the compacted table). The default (`false`) keeps every
    /// pre-M42 link byte-identical: every input dylib rides its
    /// `LC_LOAD_DYLIB` command regardless of use, ld64's shape. The
    /// re-export dylibs always ride (their `LC_REEXPORT_DYLIB` command
    /// is an identity obligation and their REEXPORT nodes join the
    /// export trie), and every dylib a dynamic-lookup reference could
    /// reach rides (the flat bind names no provider — the loader may
    /// reach any loaded image's exports). The knob is a Pass-2-to-3
    /// decision — the driver refuses it on the relocatable output (the
    /// object carries no load commands) and under `-flat_namespace`
    /// (the flat bind names no provider), and
    /// [`crate::link::link_reloc`] re-checks so no library caller can
    /// plan the shape either.
    pub dead_strip_dylibs: bool,
    /// M43 — the `-ObjC` archive pull: archive members implementing an
    /// Objective-C class or category ride the pull even though nothing
    /// in the link references them (ld64's man-page rule — the `ObjC`
    /// runtime registers the metadata by section address at load time,
    /// so no static reference exists to seed the S7 fixpoint). The
    /// decision rides the ranlib index every link already parses: a
    /// member whose index entry names a class, metaclass or category
    /// metadata symbol ([`crate::objc::OBJC_METADATA_PREFIXES`]) joins
    /// the pull in member file order, and its own undefineds continue
    /// the fixpoint. The default (`false`) keeps every pre-M43 link
    /// byte-identical: the pull stays reference-driven and the
    /// unreferenced member stays unparsed. There is no output-kind
    /// conflict — the relocatable output consumes pulled members exactly
    /// like a segmented one (its object carries the member's sections
    /// verbatim), so `-r` rides the same pull.
    pub objc: bool,
    /// M115 — the `ObjC` category-merging optimization: ld64's default-on
    /// transform (the M43 `-ObjC` pattern's optimization). A category
    /// whose base class rides the image registers through its base
    /// class's registration — the `__objc_catlist`/`__objc_nlcatlist`
    /// registration section the metadata family names folds away (the
    /// classification consults the resolution's own winners and the
    /// entries' relocation-bound names; a section the classifier cannot
    /// parse, or one carrying any entry whose base class arrives at
    /// load time, rides verbatim). `-no_objc_category_merging` disables
    /// the merge — categories stay as separate sections, every
    /// load-time byte the input carried. Corpora without mergeable
    /// categories link byte-identical under either face (every
    /// pre-knob link included). The relocatable output refuses the
    /// disabling knob (the object's sections are the input's, verbatim
    /// — the M104/M105 pattern; `link_reloc` re-checks). The decision
    /// rides the daemon wire v66 (one byte, round-trip gated) and the
    /// ladder's replay re-plans the shape the config names (a flip
    /// falls back on the skeleton move — the M81 pattern).
    pub objc_category_merging: bool,
    /// M46 — the export-dynamic roots: `-export_dynamic` — ld64's
    /// liveness rule, *"Preserves all global symbols in main
    /// executables during dead stripping"* (the `ld` man page) — is the
    /// decision the dead-strip root set reads (see
    /// [`crate::deadstrip`]): every global definition in the image (an
    /// `N_SECT` def or a common) roots the mark phase, so a
    /// plugin-style main executable keeps its unreferenced entry points
    /// (the `dlsym` surface is a runtime contract the static fixpoint
    /// cannot see). The default (`false`) keeps every pre-M46 link
    /// byte-identical: the roots stay the entry, the `-u` marks, the
    /// aliases and the sections' own attributes. The knob is an
    /// executable decision — a dylib's and a bundle's strip already
    /// roots every definition (the export surface is the contract) and
    /// the relocatable output strips nothing (its symbol table is the
    /// input's, verbatim) — so all three refuse the knob with the fix
    /// (the layout's re-check backs the driver surface's earlier
    /// refusal, and [`crate::link::link_reloc`] re-checks too).
    pub export_dynamic: bool,
    /// M47 — the branch-island suppression: `-no_branch_islands` —
    /// ld64's knob (`fAllowBranchIslands`, on by default) is the
    /// decision the M6 veneer fixed point reads (see
    /// [`crate::thunks`]): when the flag names the suppression, the
    /// layout stops planning a veneer for an out-of-range `B`/`BL`,
    /// and a branch the ±128 MiB `imm26` window cannot reach refuses
    /// the link with the site named (ld64 reports the same condition
    /// when islands are disabled). The default (`true`) keeps every
    /// pre-M47 link byte-identical — the veneer set stays a pure
    /// function of the placed addresses. There is no output-kind
    /// conflict: every segmented output plans branches, the
    /// relocatable output resolves none (its relocations ride
    /// verbatim), so `-r` never reads the decision (the M41/M43
    /// inert-for-relocatable shape).
    pub branch_islands: bool,
    /// M48 — the dylib initializer: `-init <symbol>` — ld64's flag
    /// ("Specifies the name of an initializer to be called by dyld when
    /// the image is loaded") is the decision the header assembly reads:
    /// the resolved initializer's address rides `LC_ROUTINES_64` (the
    /// 72-byte `routines_command_64` — dyld's `hasInitializer` walk
    /// reads the command before the `__mod_init_func` sections), and
    /// the name resolves like the entry seam's (an unresolved one
    /// refuses with the `Symbol` error). The default (`None`) keeps
    /// every pre-M48 link byte-identical — no command rides. The knob
    /// is a dylib decision (ld64: "-init can only be used with
    /// -dynamiclib"): an executable's initializer surface is `LC_MAIN`
    /// (its entry), a bundle dlopens without a dylib initializer, and
    /// the relocatable output carries no load commands at all — all
    /// three refuse the knob with the fix (the layout's re-check and
    /// [`crate::link::link_reloc`] back the driver surface's earlier
    /// refusal).
    pub init_symbol: Option<String>,
    /// M98 — the dylib terminator: `-term <symbol>` — the sibling
    /// decision M48's `-init` left empty is the Pass-3 identity decision
    /// the header assembly reads: the resolved terminator's image-space
    /// vaddr rides `term_address` in the SAME `LC_ROUTINES_64` the
    /// initializer composes into (one command, two fields — `-init` +
    /// `-term` never plan a duplicate; dyld reads one routines command,
    /// calling the initializer when the image loads and the terminator
    /// when it unloads). The legacy `init_module` slot (byte 16) carries
    /// the terminator: a fixed-point layout has no module table to index
    /// — M48 writes the slot zero — so the two addresses stay adjacent,
    /// the command the 72-byte shape dyld already walks. The name
    /// resolves like the entry seam's (an unresolved one refuses with
    /// the `Symbol` error). The default (`None`) keeps every pre-M98
    /// link byte-identical — the command rides exactly when either half
    /// names a symbol. The knob is a dylib decision like `-init`: an
    /// executable terminates through its runtime (no load command names
    /// the routine), a bundle dlopens without a dylib terminator, and
    /// the relocatable output carries no load commands at all — all
    /// three refuse the knob with the fix (the layout's re-check and
    /// [`crate::link::link_reloc`] back the driver surface's earlier
    /// refusal).
    pub term_symbol: Option<String>,
    /// M50 — the weak-import refusal: `-no_weak_imports` — ld64's flag
    /// ("Don't allow weak imports"; the dylibs pass refuses every bind
    /// whose target is a runtime lookup) is the Pass-2 decision the
    /// resolve's undefined walk reads: a weak reference (`N_WEAK_REF`,
    /// the referrer's symtab bit) that no input, no dylib and no loader
    /// resolves — a bind dyld must look up at runtime — refuses the
    /// link with the symbol named, under the `-undefined error` lane
    /// (where weak imports used to fall to the lookup silently) and
    /// under `-undefined dynamic_lookup` alike. The default (`false`)
    /// keeps every pre-M50 link byte-identical: an unresolvable weak
    /// reference rides dyld's runtime lookup exactly as it did. A weak
    /// reference that *resolves at link time* — against an input
    /// definition or a dylib export, weak-loaded or not — is not a
    /// runtime lookup and never refuses: the knob prices the lookup,
    /// not the weakness. The relocatable output never reads the
    /// decision: its undefineds stay open, `-r` resolves nothing (the
    /// M41/M43/M47 inert-for-relocatable shape).
    pub no_weak_imports: bool,
    /// M51 — the stack-execution decision: `-allow_stack_execute` —
    /// ld64's flag ("Marks executable so that all stacks in the task
    /// will be given stack execution privilege", the pthread stacks
    /// included) is the header decision the flag-word assembly reads:
    /// the named decision ORs `MH_ALLOW_STACK_EXECUTION` into the
    /// executable's header flags (the kernel maps the main thread's
    /// and every pthread's stack executable). The default (`false`)
    /// keeps every pre-M51 link byte-identical — the bit rides no
    /// image. The knob is an executable decision — the kernel loads a
    /// dylib or a bundle itself and the relocatable output carries no
    /// loader semantics at all, so the non-executable outputs refuse
    /// it with the fix (the layout's re-check backs the driver
    /// surface's earlier refusal; the same shape the M27 PIE decision
    /// rides, one flag word over).
    pub allow_stack_execute: bool,
    /// M102 — the bind-at-load decision: `-bind_at_load` — ld64's flag
    /// ("Bind all undefined symbols at load time, before main runs") is
    /// the header decision the flag-word assembly reads: the named
    /// decision ORs `MH_BINDATLOAD` into the executable's header flags
    /// (dyld binds every undefined symbol when the image loads, before
    /// `main` runs — the `dlopen(RTLD_NOW)` contract the executable
    /// promises its host). The pair's negative face
    /// (`-no_bind_at_load`) drops the bit, which is ld64's own default:
    /// the flag word stays bitless unless named, so the default keeps
    /// every pre-M102 link byte-identical. The bit is header-level, not
    /// fixup-level — the classic opcode path plans the same word. The
    /// knob is an executable decision — the load-time bind contract
    /// belongs to the image dyld execs, a dylib's and a bundle's binds
    /// ride their own loads and the relocatable output carries no
    /// loader semantics at all, so the non-executable outputs refuse it
    /// with the fix (the layout's re-check backs the driver surface's
    /// earlier refusal; the same shape the M27 PIE and M51
    /// stack-execution decisions ride, one flag word over).
    pub bind_at_load: bool,
    /// M104 — the symtab-shaping decision: `-keep_local_symbols` / `-x`
    /// — the other half of the local-symbol contract (M33 named the
    /// filter-hidden shape). The output symtab's plain local-symbol
    /// subrange — the rows without `N_EXT` set (`N_SECT & ~N_EXT`: the
    /// section-defined statics plus the name-only locals that ride
    /// absolute) — rides by default (`true`, ld64's own default:
    /// `kLocalSymbolsAll`), and `-x` names the drop: the subrange
    /// leaves the output symtab, the string table shrinks with the
    /// names, and the subrange math follows. The keep face is the
    /// default's mirror, so every pre-knob link is byte-identical (the
    /// last flag wins at the parse). The drop touches the symtab only —
    /// the function-starts stream still covers the local functions
    /// (ld64 strips the symtab rows, never the start addresses). The
    /// filter-hidden rows (the M3 export filter's and M33's
    /// `N_SECT | N_PEXT` shapes) are the export machinery's product,
    /// never input locals: they ride either way. The relocatable
    /// output's symtab is the input's, verbatim — the drop face refuses
    /// there (the layout's re-check and `link_reloc` back the driver
    /// refusal, the M102/M39 pattern); the keep face never refuses.
    pub keep_local_symbols: bool,
    /// M105 — the debug-section suppression: `-S` — ld64's flag ("Strip
    /// debug symbols") names the Pass-1 classification's debug shapes.
    /// The `__LLVM*`/`__LD`/`__DWARF` segments the M1 sweep already kept
    /// out are debug metadata always; the `__debug_*` section names and
    /// the `S_ATTR_DEBUG` attribute widen the class to the shapes the
    /// segment-name rule misses, under the named decision. The default
    /// (`false`) keeps every pre-M105 link byte-identical: the
    /// name/attribute sections bucket as normal load-time bytes, their
    /// symtab entries ride. Under `-S` the debug pieces drop (no
    /// bucket, no placed bytes), the symtab's entries into them drop
    /// with them (a row whose section never ships must not dangle), and
    /// the `LC_FUNCTION_STARTS` and `LC_DATA_IN_CODE` commands drop —
    /// the M31/M30 suppression pattern composed under one decision. The
    /// synthetic `__unwind_info` still synthesizes (the runtime's walk
    /// table is load-time metadata, not debug). The relocatable
    /// output's sections are the input's, verbatim — the decision
    /// refuses there (the layout's re-check and `link_reloc` back the
    /// driver refusal, the M102/M39 pattern).
    pub strip_debug: bool,
    /// M107 — the commons resolution policy: `-commons <policy>` —
    /// ld64's common-symbol treatment ("Specifies how commons (aka
    /// tentative definitions) are resolved with respect to dylibs", the
    /// `ld` man page) is the Pass-2 decision the resolver's
    /// common-symbol walk reads
    /// ([`crate::resolve::Resolution::apply_commons_policy`]): the
    /// tentative's fate is the policy's decision — the default
    /// ([`CommonsPolicy::UseDylibs`](crate::resolve::CommonsPolicy::UseDylibs))
    /// keeps every pre-knob link byte-identical (the tentative rides as
    /// a local definition, the house rank order), `search_dylibs` lets
    /// a dylib's definition replace the tentative, `use_extern` rides
    /// the common as an external reference, `error` refuses the
    /// dylib-export conflict with the symbol named. The non-default
    /// policies are final-image decisions — the relocatable output's
    /// symtab is the input's, verbatim — and refuse there (the layout's
    /// re-check and `link_reloc` back the driver refusal, the M104/M105
    /// pattern); the default never refuses. The verifier's symtab
    /// contract stays unchanged (common symbols are a dyld-consumed
    /// surface, never a format defect).
    pub commons: crate::resolve::CommonsPolicy,
    /// M108 — the multiply-defined symbol resolution policy:
    /// `-multiply_defined <policy>` — ld64's duplicate-symbol treatment
    /// ("How to handle multiply defined symbols", the `ld` man page) is
    /// the Pass-2 decision the resolver's install walk reads at the
    /// collision site (`Resolution::install_sect_def`, private to the pass):
    /// the default
    /// ([`MultiplyDefinedPolicy::Error`](crate::resolve::MultiplyDefinedPolicy::Error))
    /// escalates exactly as it always has (the refusal, the symbol named
    /// — every pre-knob link byte-identical), `warning` and `suppress`
    /// keep the first definition (command-line order) and derive the
    /// collision entries the driver's exit policy surfaces, and
    /// `dynamic_lookup` leaves the duplicated name unresolved (the
    /// references ride the flat-lookup slot — the M103 undefined face
    /// pattern). The non-default policies are final-image decisions —
    /// the relocatable output's symtab is the input's, verbatim — and
    /// refuse there (the layout's re-check and `link_reloc` back the
    /// driver refusal, the M104/M105/M107 pattern); the default never
    /// refuses.
    pub multiply_defined: crate::resolve::MultiplyDefinedPolicy,
    /// M109 — the warnings-as-errors exit policy: `-fatal_warnings` /
    /// `-no_fatal_warnings` — ld64's flag ("Make warnings into errors",
    /// the `ld` man page) is the driver's exit decision the config
    /// carries so every lane (the cold link, the resident session, the
    /// ladder's replay) plans the same exit shape. The bytes never
    /// move — the policy is the exit's, not the image's: the default
    /// (`false`) keeps every pre-knob link byte-identical (warnings
    /// print, the link exits 0), the escalation turns any advisory
    /// face's product into a hard failure. The relocatable output
    /// refuses the knob (the object's shape is the input's, verbatim —
    /// every advisory face that would warn beside `-r` is already
    /// refused there, the M104/M105/M107/M108 pattern — so there is
    /// nothing left to elevate; the layout's re-check and `link_reloc`
    /// back the driver refusal).
    pub fatal_warnings: bool,
    /// M133 — the advisory faces' print suppression: `-w` — ld64's flag
    /// ("Suppress warnings", the `ld` man page) is the driver's print
    /// decision the config carries so every lane (the cold link, the
    /// resident session, the ladder's replay) prints the same shape. The
    /// bytes never move — the decision is the print face's, never the
    /// image's and never the exit's: the default (`false`) keeps every
    /// pre-knob link byte-identical (the faces print, the tally counts),
    /// the suppression silences the `pgr: warning:` lines while the
    /// tally keeps counting (the M109 escalation reads the count, not
    /// the stderr — `-w` composes with `-fatal_warnings`, ld64's own
    /// composition: the suppressed warnings still elevate). The
    /// relocatable output refuses the knob (the object's shape is the
    /// input's, verbatim — every advisory face that would warn beside
    /// `-r` is already refused there, the M104/M105/M107/M108/M109
    /// pattern — so there is nothing left to suppress; the layout's
    /// re-check and `link_reloc` back the driver refusal).
    pub suppress_warnings: bool,
    /// M134 — the loaded-object inventory face: `-whatsloaded` — ld64's
    /// flag ("Print the names of all object files loaded", the `ld` man
    /// page) is the driver's inventory decision the config carries so
    /// every lane (the cold link, the resident session, the ladder's
    /// replay) renders the same face. The bytes never move — the face is
    /// a measurement over the objects Pass 1 actually loaded (the
    /// explicit objects beside the archive members the S7 pull
    /// admitted), never a layout product: the default (`false`) keeps
    /// every pre-knob link byte-identical (nothing prints), the named
    /// decision prints one name per loaded object in the walk's own
    /// order. The face applies to every output kind (an `-r` object's
    /// inventory is its own inputs — the knob carries no relocatable
    /// refusal), and it composes with `-w` (the suppression is the
    /// advisory faces' decision, never the inventory's).
    pub whats_loaded: bool,
    /// M116 — the common-symbol advisory: `-warn_commons` — ld64's
    /// face ("Print a warning whenever a tentative definition in an
    /// object file is found [and an external symbol by the same name is
    /// also found]", the `ld64` man page; "This often means that the
    /// extern keyword is missing from a variable declaration in a header
    /// file") is the advisory decision the Pass-2 walk reads (see
    /// [`crate::resolve::Resolution::apply_warn_commons`]): for every
    /// input common symbol (`N_UNDF | N_EXT`, non-zero value) whose name
    /// the finished resolution landed on a definition — a local one (the
    /// common's own coalesced ride included) or a linked dylib's export —
    /// the walk records the landing and the driver's advisory face
    /// tallies it, prints it to stderr and exits 0 (the M103/M108
    /// warning-face pattern, the M109 tally reading it). The decision is
    /// orthogonal to the M107 `CommonsPolicy` — it never changes the
    /// resolution policy itself. The default (`false`) records nothing
    /// and keeps every pre-knob link byte-identical (the advisory is a
    /// measurement, never a layout product). The relocatable output
    /// refuses the knob: the object's symtab is the input's, verbatim
    /// (there is no resolution landing to advise about — the surface's
    /// knob refusal mirrored exactly, the M104/M105/M112 pattern; the
    /// layout's re-check and `link_reloc` back the driver refusal).
    pub warn_commons: bool,
    /// M117 — the init/term section suppression: `-no_inits` — the
    /// decision the Pass-3 classification and the header assembly read:
    /// the `__mod_init_func` (`S_MOD_INIT_FUNC_POINTERS`),
    /// `__mod_term_func` (`S_MOD_TERM_FUNC_POINTERS`) and
    /// `__init_offsets` (`S_INIT_FUNC_OFFSETS`) sections drop from the
    /// output entirely — no bucket, no placed bytes, no fixup slots —
    /// overriding the M16 transform (no synthetic `__init_offsets`
    /// piece plans) and the M52 dead-strip roots (the sections never
    /// place, roots or not). The `LC_ROUTINES_64` command (M48 `-init`
    /// / M98 `-term`) drops from the header: no init/term machinery
    /// remains for it to name. The default (`false`) keeps every
    /// pre-knob link byte-identical, and a corpus without init/term
    /// sections links byte-identical under either face. The relocatable
    /// output refuses the knob: the object's sections are the input's,
    /// verbatim (the surface's knob refusal mirrored exactly, the
    /// M104/M105 pattern — the layout's re-check and `link_reloc` back
    /// the driver refusal).
    pub no_inits: bool,
    /// M118 — the `DTrace` `DOF` section processing: `-dtrace` — the
    /// decision the Pass-1 classification, the Pass-4 emit and the
    /// verifier's read-side backstop read. A `__dtrace_dof`
    /// (`S_DTRACE_DOF`) section is recognized as a dtrace payload —
    /// distinct from the generic `S_ATTR_DEBUG` debug class (the
    /// section rides its regular bucket as load-time bytes, never the
    /// debug-drop the `-S` strip applies, the M105/M118 distinction) —
    /// and under the decision the emit validates its `DOF` header (the
    /// identification magic and the bounds, the `DTrace` consumer's first
    /// walk gates) before the section links into the output. The
    /// verifier backstops the contract read-side on every
    /// `S_DTRACE_DOF` section in the output (the producer's gate
    /// mirrored, the M115 read-side-backstop shape — a malformed header
    /// the producer never saw still reports). The default (`false`)
    /// carries a `__dtrace_dof` section's bytes verbatim (no emit
    /// validation; the read-side backstop still gates) and keeps every
    /// pre-knob link byte-identical; a corpus without a `__dtrace_dof`
    /// section links byte-identical under either face. The relocatable
    /// output refuses the knob: the object's sections are the input's,
    /// verbatim (the surface's knob refusal mirrored exactly, the
    /// M104/M105 pattern — the layout's re-check and `link_reloc` back
    /// the driver refusal).
    pub dtrace: bool,
    /// M119 — the dylib module contract policy:
    /// `-single_module`/`-multi_module` — ld64's dylib module-table shape
    /// (the `LC_DYSYMTAB` module table `modtaboff`/`nmodtab` the
    /// two-level-namespace machinery rides; see
    /// [`crate::resolve::ModulePolicy`]). The decision touches Pass 2
    /// (the resolver's undefined walk — under
    /// [`ModulePolicy::SingleModule`](crate::resolve::ModulePolicy::SingleModule)
    /// unresolved strong, two-level, non-weak references escalate to error
    /// regardless of the configured `-undefined` face; weak refs and
    /// flat-namespace refs ride the dynamic-lookup slot, the M103 pattern)
    /// and Pass 4 (the `LC_DYSYMTAB` emit shape — one
    /// [`pgr_format::DylibModule64`] entry whose subranges mirror the
    /// `LC_DYSYMTAB`'s locals/extdefs, the whole image as one module; the
    /// module table is dylib-only — executables and bundles keep the
    /// legacy `nmodtab = 0` shape either way). The default
    /// ([`ModulePolicy::MultiModule`](crate::resolve::ModulePolicy::MultiModule)) keeps every pre-knob link
    /// byte-identical (the legacy table peregrine never carried); the
    /// relocatable output refuses the knob (the object's symtab is the
    /// input's, verbatim — the surface's knob refusal mirrored exactly,
    /// the M104/M105/M117 pattern — the layout's re-check and `link_reloc`
    /// back the driver refusal).
    pub module_policy: crate::resolve::ModulePolicy,
    /// M120 — the explicit filetype override: `-executable` — ld64's flag
    /// ("Force the creation of an `MH_EXECUTE` file") is the Pass-0 decision
    /// that forces [`OutputType::Execute`] regardless of any `-dylib`/
    /// `-bundle` inference earlier on the command line (or sets the default,
    /// which is already `Execute` — every pre-M120 link byte-identical).
    /// The decision rides the filetype the layout and emit already key on
    /// (`__PAGEZERO`, `LC_MAIN`, `LC_LOAD_DYLINKER` and the
    /// no-`LC_ID_DYLIB` contract all gate on
    /// [`OutputType::is_executable`], so forcing `Execute` makes the
    /// executable shape fire unchanged), and a separate one-byte advisory
    /// carries the *explicit* decision over the wire (the resident lane
    /// plans the same executable shape — the parity gate is byte-identical,
    /// the M81 pattern). The layout re-check refuses an `LC_ID_DYLIB`
    /// install name beside the override (an executable's identity is
    /// `LC_MAIN`, never `LC_ID_DYLIB` — the contract the verifier's
    /// read-side executable gate mirrors) and the relocatable output refuses
    /// the knob (`-r` keeps its refusal — the object's filetype is the
    /// input's, verbatim — the surface's knob refusal mirrored exactly, the
    /// M104/M105/M117 pattern — the layout's re-check and `link_reloc` back
    /// the driver refusal).
    pub executable: bool,
    /// M121 — the duplicate-symbol advisory: `-warn_duplicate` — ld64's
    /// flag ("Cause ld to print a warning when a duplicate symbol
    /// definition is found") is the advisory decision the Pass-2 resolver's
    /// duplicate-strong tally reads. Distinct from `-multiply_defined
    /// warning` (which changes the resolution policy to first-wins),
    /// `-warn_duplicate` is purely advisory: it tallies the duplicate
    /// strong definitions found during Pass 2 resolve (the
    /// [`crate::resolve::Resolution::warn_duplicate_open`] walk, the same
    /// collision the `multiply_defined` policy prices) and the driver's
    /// advisory face emits a warning to stderr, but the resolution policy
    /// itself is unchanged (the default `error` still applies unless
    /// overridden — under the default a duplicate strong definition still
    /// refuses the link; the advisory rides the non-default faces the way
    /// the M108/M116 warning faces do). The default (`false`) records
    /// nothing and keeps every pre-M121 link byte-identical: the advisory
    /// is a measurement, never a layout product — the bytes never move.
    /// The relocatable output refuses the knob: the object's symtab is the
    /// input's, verbatim (the surface's knob refusal mirrored exactly, the
    /// M104/M105/M116 pattern — the layout's re-check and `link_reloc` back
    /// the driver refusal).
    pub warn_duplicate: bool,
    /// M136 — the unused-dylib advisory: `-warn_unused_dylibs` /
    /// `-no_warn_unused_dylibs` — ld64's face ("Warn about dylibs that
    /// are linked by no symbols are used from them", the `ld` man page).
    /// The decision gates the driver's print face over
    /// [`crate::resolve::Resolution::unused_dylibs`] — the M42 drop's
    /// own used-marks predicate made nameable read-side (re-exports and
    /// hidden dylibs exempt, the dynamic-lookup escape silent, a
    /// needed-marked survivor names beside the drop). The default
    /// (`false`) prints nothing and keeps every pre-M136 link
    /// byte-identical: the advisory is a measurement, never a layout
    /// product — the bytes never move. The relocatable output refuses
    /// the knob: the object carries no dylib load commands to advise
    /// about (the M116/M121 advisory shape — the layout's re-check and
    /// `link_reloc` back the driver refusal).
    pub warn_unused_dylibs: bool,
    /// M111 — the read-only-relocations policy:
    /// `-read_only_relocs <policy>` — ld64's policy for relocations in
    /// read-only segments (the W^X contract's other half; see
    /// [`crate::resolve::ReadOnlyRelocsPolicy`]). The decision touches
    /// Pass 3's fixup planning: after the plan converges, every chained
    /// fixup and classic opcode whose target segment's `initprot` (from
    /// `-segprot` or the house defaults) lacks `VM_PROT_WRITE` fires
    /// the policy — `error` refuses the link (the M17 segprot gate's
    /// W^X contract, the fix names the segment), `warning` derives the
    /// advisory entries the driver's exit policy surfaces, `suppress`
    /// rides silently. The `warning` and `suppress` faces plan the
    /// identical image; the relocatable output refuses the non-default
    /// faces (its sections are the input's, verbatim — the M104/M105
    /// refusal shape); the verifier's structural contract stays
    /// unchanged (the read-side backstop — the image's own W^X walk —
    /// is the producer's mirror, never a policy reader).
    pub read_only_relocs: crate::resolve::ReadOnlyRelocsPolicy,
    /// M123 — the weak-reference-mismatches policy:
    /// `-weak_reference_mismatches <policy>` — ld64's policy for a
    /// symbol referenced both weakly and strongly across the input set
    /// (the `N_WEAK_REF` bit on a symbol's `n_desc` — the weak-import
    /// contract's resolve-side cousin). A typed three-value alphabet:
    /// `error` (the peregrine default — the link refuses when a name's
    /// reference sites mix weak and strong, the M108 refusal shape),
    /// `weak` (the advisory face records the mismatch, the resolution
    /// policy itself unchanged — the bytes never move, the M109/M116
    /// pattern), `non-weak` (the advisory face records the mismatch the
    /// other way — the M103/M108 pattern's twin). The decision is a
    /// measurement, never a layout product; the relocatable output
    /// refuses the non-default faces (the object's symtab is the
    /// input's, verbatim — the M104/M105/M111 pattern); the verifier's
    /// structural contract stays unchanged (the M109 producer-side-only
    /// pattern).
    pub weak_reference_mismatches: crate::resolve::WeakReferenceMismatchesPolicy,
    /// M112 — the link-statistics report: `-print_statistics` — ld64's
    /// flag ("Print statistics about the linker's performance") is the
    /// report decision the driver's exit face reads: the counts the
    /// link's own passes already had in hand — the objects Pass 1 parsed
    /// and the names the interner batched (the M54 observation seam's
    /// phase details, [`crate::statistics::StatsCollector`] reading them),
    /// the fixups Pass 3 planned and the bytes the emit produced (the
    /// layout and the image) — and the wall time the run took, rendered
    /// to stderr at the end of the link. The default (`false`) keeps
    /// every pre-knob link byte-identical: the report is a measurement,
    /// never a layout product — the bytes never move. The relocatable
    /// output refuses the knob: the object path has no full-emit layout
    /// or fixup planning to report in the same way (the surface's knob
    /// refusal mirrored exactly, the M104/M105 pattern — the layout's
    /// re-check and `link_reloc` back the driver refusal).
    pub print_statistics: bool,
    /// M113 — the reference trace: `-t` — ld64's reference tracing ("Print
    /// a trace of all symbol references") is the resolve's trace face the
    /// M54 observation seam carries: a new
    /// [`crate::observe::LinkObserver::on_reference`] event per symbol
    /// Pass 2's resolve visits (the name as the resolver saw it, the
    /// input that carries it — one event per visit, in the walk's own
    /// order, both resolve paths riding: the full install's walk and the
    /// resolve-reuse replay's reference re-walk), printed to stderr by
    /// the driver. The default (`false`) keeps every pre-knob link
    /// byte-identical: the trace is a measurement, never a layout
    /// product — the bytes never move. The relocatable output refuses
    /// the knob: the object's symtab is the input's, verbatim (the
    /// surface's knob refusal mirrored exactly, the M104/M105/M112
    /// pattern — the layout's re-check and `link_reloc` back the driver
    /// refusal).
    pub trace_refs: bool,
    /// M52 — the dead-strip init/term roots: `-no_dead_strip_inits_and_terms`
    /// — ld64's flag ("The linker never dead strips initialization and
    /// termination routines") is the Pass-2 decision the dead-strip root
    /// set reads (see [`crate::deadstrip`]): the termination-pointer
    /// sections (`S_MOD_TERM_FUNC_POINTERS`) join the
    /// initialization-pointer sections' whole-section root treatment, so
    /// a term routine nothing references survives `-dead_strip`. The
    /// default (`false`) keeps every pre-M52 link byte-identical — the
    /// init half has been the house default since M5 (the
    /// `__mod_init_func` sections are roots; the flag never changes
    /// them), and an unreferenced term routine strips exactly as it did.
    /// There is no output-kind conflict: without `-dead_strip` the
    /// decision never fires (nothing strips either way), and the
    /// relocatable output strips nothing (its symbol table is the
    /// input's, verbatim — the M41/M43/M47 inert-for-relocatable shape).
    pub no_dead_strip_inits_and_terms: bool,
    /// M53 — the section renames: `-rename_section <fromSeg> <fromSect>
    /// <toSeg> <toSect>` — ld64's flag ("Renames section
    /// orgSegment/orgSection to newSegment/newSection") is the Pass-3
    /// decision the section classification reads (see
    /// [`crate::rename`]): the first entry naming an input section's
    /// `(segment, name)` pair renames it before grouping, so the section
    /// groups with its new name and lands in the new segment — the
    /// protections follow the segment the way ld64's reader-level rename
    /// does. The default (the empty table) keeps every pre-M53 link
    /// byte-identical — the classification pair rides every link it
    /// always did. There is no output-kind conflict: every linked
    /// output's sections ride the same buckets, and the relocatable
    /// output never reads the table (its section table is the input's,
    /// verbatim — the M41/M43/M47 inert-for-relocatable shape).
    pub renames: crate::rename::SectionRenames,
    /// M91 — the cstring literal ranks: `-sectorder `__TEXT` __cstring
    /// <file>` — ld64's cstring mode (`parseOrderFile` with
    /// `cstring = true`, the face [`crate::order::classify_section_order`]
    /// names) — ranks the `S_CSTRING_LITERALS` sections' literals by
    /// their escape-decoded content (see [`crate::order::CstringOrder`]).
    /// The D4 canonical instances sort by content rank — a stable pass,
    /// the unranked literals keeping their first-use order behind them —
    /// and the instance remap lands every duplicate on the single output
    /// copy whatever the ranks say. The default (`None`) keeps every
    /// pre-M91 link byte-identical — the merge and its order unchanged.
    /// There is no output-kind conflict: the relocatable output refuses
    /// the rank surface at parse (the M11 shape — no segment layout to
    /// rank), and the resident lane serves the table since M91 (wire
    /// v48 carries it beside the rank table).
    pub cstring_order: Option<crate::order::CstringOrder>,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            ident: String::new(),
            filetype: OutputType::Execute,
            entry_symbol: "_main".into(),
            platform: pgr_format::consts::PLATFORM_MACOS,
            minos: 0x000c_0000, // 12.0.0
            sdk: 0x000e_0400,   // 14.4.0
            dynamic_linker: true,
            fixup_chains: true,
            adhoc: true,
            dylibs: Vec::new(),
            flat_namespace: false,
            undefined_policy: UndefinedPolicy::default(),
            rpaths: Vec::new(),
            source_version: None,
            install_name: None,
            current_version: 0,
            compatibility_version: 0,
            exported_only: None,
            unexported: Vec::new(),
            dead_strippable: false,
            dead_strip: false,
            load_symbols: Vec::new(),
            make_undefined: crate::make_undefined::MakeUndefined::new(),
            icf: crate::icf::IcfMode::default(),
            layout_slack: None,
            slack_anchor: Vec::new(),
            stable_imports: None,
            sig_anchor: None,
            record_resolution: false,
            resolve_reuse: None,
            chain_word_format: crate::fixups::FixupPointerFormat::Offset64,
            cpu: crate::cpu::CpuFamily::Arm64,
            symbol_order: None,
            pagezero: crate::pagezero::PageZero::default(),
            init_offsets: crate::init_offsets::InitOffsets::default(),
            seg_prots: crate::segprot::SegProts::default(),
            stack_size: None,
            image_base: None,
            seg1addr: None,
            umbrella: crate::umbrella::Umbrella::new(),
            sub_clients: crate::sub_client::SubClient::new(),
            dyld_envs: crate::dyld_env::DyldEnv::new(),
            aliases: crate::alias::AliasTable::new(),
            bundle_loader: None,
            dylinker: None,
            no_pie: false,
            pie: false,
            force_cpusubtype_all: false,
            subsections_via_symbols: false,
            interposable: false,
            application_extension: false,
            allow_stack_execute: false,
            bind_at_load: false,
            keep_local_symbols: true,
            strip_debug: false,
            commons: crate::resolve::CommonsPolicy::default(),
            multiply_defined: crate::resolve::MultiplyDefinedPolicy::default(),
            fatal_warnings: false,
            suppress_warnings: false,
            whats_loaded: false,
            warn_commons: false,
            no_inits: false,
            dtrace: false,
            module_policy: crate::resolve::ModulePolicy::default(),
            executable: false,
            warn_duplicate: false,
            warn_unused_dylibs: false,
            read_only_relocs: crate::resolve::ReadOnlyRelocsPolicy::default(),
            weak_reference_mismatches: crate::resolve::WeakReferenceMismatchesPolicy::default(),
            print_statistics: false,
            trace_refs: false,
            no_dead_strip_inits_and_terms: false,
            renames: crate::rename::SectionRenames::default(),
            cstring_order: None,
            sect_aligns: crate::sect_align::SectAlignTable::default(),
            header_pad: None,
            data_in_code: true,
            function_starts: true,
            uuid_source: UuidSource::Content,
            named_uuid: None,
            keep_private_externs: false,
            compact_unwind: true,
            header_pad_max_install_names: false,
            exported_symbols: true,
            deduplicate: true,
            dead_strip_dylibs: false,
            objc: false,
            objc_category_merging: true,
            export_dynamic: false,
            branch_islands: true,
            init_symbol: None,
            term_symbol: None,
            no_weak_imports: false,
        }
    }
}

impl LinkConfig {
    /// Effective multiply-defined policy accounting for `-no_deduplicate`.
    /// When dedup is off, ld64 does not error on strong-strong duplicate
    /// symbols between direct objects (first wins, silent) — matching
    /// `-multiply_defined suppress`. This covers Swift module object files
    /// whose symbols duplicate those in per-source object files.
    #[must_use]
    pub fn effective_multiply_defined(&self) -> crate::resolve::MultiplyDefinedPolicy {
        if !self.deduplicate
            && self.multiply_defined == crate::resolve::MultiplyDefinedPolicy::Error
        {
            crate::resolve::MultiplyDefinedPolicy::Suppress
        } else {
            self.multiply_defined
        }
    }
}

/// A resolved patch operand: emit applies these mechanically (TDD §3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchOp {
    /// ADRP: encode `page_delta` (signed 21-bit page count) at `in_offset`.
    Adrp {
        /// Patch position, piece-relative.
        in_offset: u32,
        /// Signed page delta (target page − pc page, in 4 KiB pages).
        page_delta: i64,
    },
    /// ADD/LDR/STR imm12: encode `imm12` at `in_offset`.
    PageOff12 {
        /// Patch position, piece-relative.
        in_offset: u32,
        /// The 12-bit page-offset immediate.
        imm12: u32,
    },
    /// `B`/`BL` imm26: encode `delta = target - pc` (4-aligned, ±128 MiB).
    Branch26 {
        /// Patch position, piece-relative.
        in_offset: u32,
        /// PC of the branch (diagnostics / range check).
        pc: u64,
        /// Signed byte delta to the target.
        delta: i64,
    },
    /// 8-byte absolute write (subtractor results).
    Write64 {
        /// Patch position, piece-relative.
        in_offset: u32,
        /// The resolved 64-bit value.
        value: u64,
    },
    /// 4-byte absolute write (for 32-bit UNSIGNED relocations).
    Write32 {
        /// Patch position, piece-relative.
        in_offset: u32,
        /// The resolved 32-bit value.
        value: u32,
    },
    /// 4-byte signed displacement write (the `x86_64` rel32 forms —
    /// `BRANCH`/`SIGNED`/GOT/TLV disp32 patches and 4-byte subtractor
    /// results; M10 rung 5 slice 3).
    Disp32 {
        /// Patch position, piece-relative.
        in_offset: u32,
        /// The resolved signed displacement.
        value: i64,
    },
}

impl PatchOp {
    fn offset_mut(&mut self) -> &mut u32 {
        match self {
            Self::Adrp { in_offset, .. }
            | Self::PageOff12 { in_offset, .. }
            | Self::Branch26 { in_offset, .. }
            | Self::Write64 { in_offset, .. }
            | Self::Write32 { in_offset, .. }
            | Self::Disp32 { in_offset, .. } => in_offset,
        }
    }
}

/// One contribution to an output section: a whole input section (M1) or a
/// zero-fill chunk (commons).
#[derive(Debug, Clone)]
pub struct Piece {
    /// Owning input file.
    pub file: FileId,
    /// Input section index within its file (`usize::MAX` for commons).
    pub in_sect: usize,
    /// Byte range in the input object (empty for zero-fill pieces).
    pub in_range: core::ops::Range<u64>,
    /// Destination offset within the output section.
    pub offset: u64,
    /// Piece size in bytes.
    pub size: u64,
    /// Piece alignment exponent.
    pub align_log2: u32,
    /// True when the piece is zero-filled.
    pub zerofill: bool,
    /// The common symbol this piece allocates (`__common` pieces only).
    pub common_name: Option<StringId>,
    /// Fully-resolved patches (piece-relative offsets).
    pub patches: Vec<PatchOp>,
    /// Chained-fixup pointer slots: `(piece-relative offset, kind)`.
    pub fixup_slots: Vec<(u32, FixupKind)>,
    /// Synthetic content (M2 `__got`/`__stubs` slots): emit copies these
    /// bytes instead of input data, then applies `patches`.
    pub synth: Option<SynthPiece>,
}

/// A synthetic output piece: what it is and the exact bytes emit writes
/// before applying `patches`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthPiece {
    /// The synthetic slot's identity.
    pub kind: SynthKind,
    /// Bytes emit copies into the output (then patches).
    pub bytes: Vec<u8>,
}

/// A synthetic output piece's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SynthKind {
    /// One `__DATA_CONST,__got` slot binding `name` (or rebasing to it).
    GotSlot {
        /// The referenced symbol.
        name: StringId,
    },
    /// One `__TEXT,__stubs` entry jumping through `name`'s GOT slot.
    StubSlot {
        /// The called symbol.
        name: StringId,
    },
    /// M6/D-R3: one `__TEXT,__objc_stubs` entry — a fixed-stride
    /// (`OBJC_STUB_SIZE_ARM64`-byte) arm64 stub that loads the selector
    /// (through the callsite's `__objc_selrefs` slot, which the `ObjC`
    /// runtime rewrites to the canonical SEL at image-init time) into
    /// `x1`, the IMP (from a `__got` slot bound to `_objc_msgSend`)
    /// into `x16`, and branches. `callsite` is the
    /// `_objc_msgSend$<selector>` name the stub resolves.
    ObjcStubSlot {
        /// The `_objc_msgSend$<selector>` callsite name this stub resolves.
        callsite: StringId,
    },
    /// M6/D-R3: one deduped `__TEXT,__objc_methname` selector string —
    /// a NUL-terminated cstring the callsite's `__objc_selrefs` slot
    /// points at (the slot's rebase target; the stub reaches the
    /// selector through the slot, never directly). `callsite` is the
    /// `_objc_msgSend$<selector>` name whose suffix is the selector
    /// string (the piece's `synth.bytes` carry the NUL-terminated
    /// suffix).
    ObjcMethname {
        /// The callsite name whose selector suffix this methname carries.
        callsite: StringId,
    },
    /// One synthesized `__DATA,__objc_selrefs` slot for an
    /// `_objc_msgSend$<selector>` callsite: an 8-byte rebase to the
    /// callsite's `__objc_methname` string. The `ObjC` runtime registers
    /// every selref slot at image-init time and rewrites it to the
    /// canonical SEL — the stub's `ldr x1` reads the slot, so the
    /// dispatched selector is canonical. Without the slot the stub
    /// would pass the raw methname address, which the runtime rejects
    /// as an unregistered selector.
    SelrefSlot {
        /// The `_objc_msgSend$<selector>` callsite name this slot serves.
        callsite: StringId,
    },
    /// M6 branch veneer: `adrp x16/add x16/br x16` reaching `target`
    /// through ADRP's ±4 GiB window, inserted right after the branch site
    /// `(file, input section, reloc offset)` (see [`crate::thunks`]).
    Veneer {
        /// The branch site this veneer serves (identity + redirect key).
        site: (u32, usize, u32),
        /// What the original branch referenced.
        target: RelocTarget,
    },
    /// M16: the whole `__TEXT,__init_offsets` section — one synthetic
    /// piece whose u32 entries Pass 3 fills with the resolved initializers'
    /// offsets from the image's load address (see [`crate::init_offsets`];
    /// the pointer sections it replaces never reach the buckets).
    InitOffsets,
    /// M34: the whole `__TEXT,__unwind_info` section — one synthetic
    /// piece Pass 3 fills with the translated compact-unwind rows'
    /// synthesis (see [`crate::unwind`]; the input
    /// `__LD,__compact_unwind` table the rows come from never reaches
    /// the buckets — the `__LD` segment rides the debug-ish skip).
    UnwindInfo,
    /// The synthesized `___isPlatformVersionAtLeast` body (one
    /// `__TEXT,__text` piece, see `availability_template`): packs the
    /// requested `{platform, major, minor, patch}` into the pair
    /// `__availability_version_check` reads, calls it through its GOT
    /// slot, and falls back to comparing the request against the
    /// embedded deployment target when the slot binds null (the ld64
    /// helper shape). The piece's address is the resolution's
    /// synthetic definition address for the name.
    AvailabilityFunc,
}

/// An output section with its placed pieces.
#[derive(Debug, Clone)]
pub struct PlacedSection {
    /// Output section name (`__text`...).
    pub name: String,
    /// Owning output segment name.
    pub seg_name: String,
    /// Merged `S_*` flags.
    pub flags: u32,
    /// Section alignment exponent (max over pieces).
    pub align_log2: u32,
    /// Absolute vaddr of the section start.
    pub vm_addr: u64,
    /// Section size in bytes.
    pub size: u64,
    /// File offset (0 for zero-fill sections).
    pub file_off: u64,
    /// True when zero-fill (`S_ZEROFILL` output).
    pub zerofill: bool,
    /// Placed pieces, in canonical (file, section) order.
    pub pieces: Vec<Piece>,
}

/// One `LC_SEGMENT_64` plan entry.
#[derive(Debug, Clone)]
pub struct SegmentPlan {
    /// Segment name.
    pub name: String,
    /// vaddr start.
    pub vmaddr: u64,
    /// Virtual size (covers zero-fill tails).
    pub vmsize: u64,
    /// File offset.
    pub fileoff: u64,
    /// File-backed size.
    pub filesize: u64,
    /// Maximum protection.
    pub maxprot: u32,
    /// Initial protection.
    pub initprot: u32,
    /// Indices (into `Layout::sections`) of this segment's sections.
    pub sections: Vec<usize>,
}

/// `__LINKEDIT` chunk plan (§8.2 fixed order: fixup payload → trie →
/// function starts → symtab → strtab → UUID → signature).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkeditPlan {
    /// File offset of the chained-fixups payload (0 when absent).
    pub fixup_payload_off: u64,
    /// Payload size in bytes.
    pub fixup_payload_size: usize,
    /// Export trie file offset.
    pub trie_off: u64,
    /// Export trie size.
    pub trie_size: usize,
    /// Function-starts file offset.
    pub func_starts_off: u64,
    /// Function-starts size.
    pub func_starts_size: usize,
    /// Data-in-code file offset (M30; 0 when absent).
    pub data_in_code_off: u64,
    /// Data-in-code size in bytes (0 when absent).
    pub data_in_code_size: usize,
    /// Symbol table file offset.
    pub sym_off: u64,
    /// Symbol table size.
    pub sym_size: usize,
    /// String table file offset.
    pub str_off: u64,
    /// String table size.
    pub str_size: usize,
    /// Indirect symbol table file offset (0 when empty).
    pub indirect_off: u64,
    /// Indirect symbol table size in bytes (0 when empty).
    pub indirect_size: usize,
    /// M119: `LC_DYSYMTAB` module table file offset (0 when the table is
    /// absent — the `-multi_module` default and every non-dylib output;
    /// one 56-byte [`pgr_format::DylibModule64`] entry under
    /// `-single_module` dylib). The emit writes the entry's bytes at this
    /// offset; the `LC_DYSYMTAB` carries it in `modtaboff`.
    pub modtab_off: u64,
    /// Byte offset of the `LC_UUID` uuid field inside the header bytes
    /// (`0` when the M32 suppression names the command off — the
    /// absent sentinel every `__LINKEDIT` offset field shares).
    pub uuid_at: u64,
    /// Code signature file offset (16-aligned).
    pub sig_off: u64,
    /// Code signature size.
    pub sig_size: u64,
    /// Classic rebase stream file offset (0 when absent — M6 legacy).
    pub dyld_rebase_off: u64,
    /// Classic rebase stream size.
    pub dyld_rebase_size: usize,
    /// Classic bind stream file offset (0 when absent — M6 legacy).
    pub dyld_bind_off: u64,
    /// Classic bind stream size.
    pub dyld_bind_size: usize,
}

/// One output symbol-table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputSymbol {
    /// Interned name.
    pub name: StringId,
    /// `n_type` byte (`N_EXT | N_SECT` for defs, locals keep `N_SECT`/abs).
    pub n_type: u8,
    /// 1-based output section index (0 for absolute).
    pub n_sect: u8,
    /// `n_desc` (`N_WEAK_DEF` passthrough).
    pub n_desc: u16,
    /// Output vaddr (or absolute value).
    pub value: u64,
    /// True when the entry belongs in the dysymtab extdef subrange.
    pub external: bool,
}

/// The final Pass 3 product: everything Pass 4 needs to write bytes.
#[derive(Debug, Clone)]
pub struct Layout {
    /// Echo of the config identifier (the signature's identity string).
    pub ident: String,
    /// M114: echo of the config's UUID source (the face the emit
    /// two-pass patch serves — the `Random` face draws at emit time,
    /// the `Content` face derives or writes the named bytes, the `None`
    /// face never reaches the emit). The incremental patch paths and
    /// the record read the echo — one source, no re-derivation.
    pub uuid_source: UuidSource,
    /// M99: echo of the config's named-UUID decision (the 16 bytes the
    /// emit two-pass patch writes instead of the content-derived
    /// derivation; `None` keeps the derivation). The incremental patch
    /// paths and the record read the echo — one source, no re-derivation.
    pub named_uuid: Option<[u8; 16]>,
    /// M118: echo of the config's `-dtrace` decision (the face the emit
    /// serves — under the decision the emit validates every
    /// `__dtrace_dof` section's `DOF` header before the bytes link into
    /// the output; the off face carries the section verbatim, the
    /// verifier's read-side backstop gating either way). The emit reads
    /// the echo — one source, no re-derivation.
    pub dtrace: bool,
    /// M119: echo of the config's `-single_module`/`-multi_module`
    /// decision (the face the resolver and the emit serve — under
    /// [`crate::resolve::ModulePolicy::SingleModule`] the resolver's
    /// undefined walk escalates strong, two-level, non-weak references
    /// to error, and the emit writes one `LC_DYSYMTAB` module-table entry
    /// whose subranges mirror the `LC_DYSYMTAB`'s locals/extdefs; the
    /// default face keeps every pre-knob link byte-identical). The
    /// resolver reads the echo through the config; the emit reads the
    /// `module_table` bytes — one source, no re-derivation.
    pub module_policy: crate::resolve::ModulePolicy,
    /// M119: the assembled `LC_DYSYMTAB` module-table bytes (one
    /// 56-byte [`pgr_format::DylibModule64`] entry under
    /// `-single_module` dylib, empty otherwise). The emit writes the
    /// bytes at [`LinkeditPlan::modtab_off`]; the `LC_DYSYMTAB` carries
    /// the offset and the count in `modtaboff`/`nmodtab`. Empty under the
    /// default (the legacy table peregrine never carried — every pre-knob
    /// link byte-identical).
    pub module_table: Vec<u8>,
    /// The Mach-O file type (`MH_EXECUTE`/`MH_DYLIB`/`MH_BUNDLE`).
    pub filetype: u32,
    /// M11 rung 1: the order-file entries that matched **no** placed
    /// piece, in entry order (raw name bytes). Empty without an order
    /// file and whenever every entry ranked something — the driver
    /// surfaces it as the ld64-style advisory (a rank that landed
    /// nowhere is a typo, not an error).
    pub order_unmatched: Vec<Vec<u8>>,
    /// M91: the cstring rank entries that matched **no** placed
    /// literal, in rank order (the decoded content bytes). Empty without
    /// a `-sectorder `__TEXT` __cstring` table and whenever every entry
    /// ranked something — the same advisory face, the literal's wording.
    pub cstring_order_unmatched: Vec<Vec<u8>>,
    /// M111: the read-only-relocation advisory entries the `warning`
    /// face derived — one deterministic `"bind of _name at 0x… in
    /// segment …"` entry per fixup whose target segment's initial
    /// mapping lacks `VM_PROT_WRITE`, sorted. Empty under the default
    /// `error` face (its product is the refusal) and under `suppress`
    /// (the ride is silent) — the driver's exit policy prints the
    /// entries and still exits 0.
    pub read_only_relocs: Vec<String>,
    /// The image base (`__PAGEZERO` vmsize for executables, `0` for
    /// dylibs/bundles): every absolute fixup/trie address is relative to it.
    pub image_base: u64,
    /// Output segments in command order (PAGEZERO first, LINKEDIT last).
    pub segments: Vec<SegmentPlan>,
    /// Output sections in file order.
    pub sections: Vec<PlacedSection>,
    /// `__LINKEDIT` chunk plan.
    pub linkedit: LinkeditPlan,
    /// M6 legacy fixups: the classic `LC_DYLD_INFO_ONLY` opcode streams
    /// (`None` when the image uses chained fixups or carries no slots).
    pub dyld_info: Option<crate::dyld_info::DyldInfoPlan>,
    /// Header + load-command bytes (the UUID field is zeroed when the
    /// command rides; emit patches it after hashing — the M32
    /// suppression leaves no uuid field at all).
    pub header_bytes: Vec<u8>,
    /// Byte offset of the `LC_MAIN` entryoff field inside the header bytes
    /// (executables only; 0 otherwise).
    pub entryoff_at: u64,
    /// Total file size.
    pub file_size: u64,
    /// Entry point offset within `__TEXT` (executables only).
    pub entryoff: u64,
    /// `__TEXT` vmsize (the signature's execSegLimit).
    pub text_vmsize: u64,
    /// Output symbol table in emission order.
    pub symbols: Vec<OutputSymbol>,
    /// Export trie bytes (full trie: defined externs + re-exports, M3).
    pub trie: Vec<u8>,
    /// Function-starts ULEB delta stream.
    pub func_starts: Vec<u8>,
    /// Data-in-code entries (M30): the input `LC_DATA_IN_CODE` streams
    /// translated onto the output `__TEXT`-relative offsets, encoded
    /// (8 bytes per entry). Empty when no input carries the metadata
    /// or the decision suppresses it.
    pub data_in_code: Vec<u8>,
    /// String table bytes.
    pub strtab: Vec<u8>,
    /// Per-symbol `n_strx` (parallel to `symbols`).
    pub str_offsets: Vec<u32>,
    /// Indirect symbol table (`__got` slots then `__stubs` slots).
    pub indirect_syms: Vec<u32>,
    /// Fixup plan (payload, slot words, imports, `__chain_starts` mirror).
    pub fixups: FixupPlan,
    /// Coalesced copy runs covering every byte-carrying input piece (M4,
    /// perf doc §4.3) — the fused tile emit's copy list, sorted by `dst`.
    pub runs: Vec<CopyRun>,
    /// Per-file D8 resolution tables (M4, perf doc §3 D8), parallel to the
    /// input objects (empty when `layout()` ran without objects).
    pub resolved: Vec<ResolvedFile>,
}

/// One coalesced copy (M4, perf doc §4.3 "copy-run coalescing"): contiguous
/// input bytes from one object landing at one contiguous output range.
/// Pass 3 emits the run list alongside the pieces; the fused tile emit
/// (pgr-emit Pass 4 v2) copies runs instead of walking pieces, turning
/// millions of small `memcpy`s into thousands of large ones. Runs never
/// cover synthetic or zero-fill pieces (those stay zero / carry their own
/// bytes) and never overlap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyRun {
    /// Owning input file.
    pub file: FileId,
    /// Byte range in the input object.
    pub src: core::ops::Range<u64>,
    /// Absolute output file offset.
    pub dst: u64,
}

/// Per-file flat resolution table (M4, perf doc §3 D8): the final output
/// vaddr of every input symbol and input section, materialized once after
/// placement and read by the relocation scan — one file-local array load
/// replaces the map walks of M1–M3. Emit's patch stream carries absolute
/// operands already, so this table is the *only* resolution de-indirection
/// the pipeline needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedFile {
    /// Input symbol index → output vaddr (0 when not an in-image definition).
    pub syms: Box<[u64]>,
    /// Input section index → output vaddr (0 when unplaced or zero-fill).
    pub sects: Box<[u64]>,
}

/// One output bucket: `(segment, name, merged flags, zerofill)`.
type BucketTable = Vec<(String, String, u32, bool)>;

/// GOT/stub synthesis needs gathered from a full reloc scan (M2).
#[derive(Debug, Default)]
struct SynthNeeds {
    /// GOT slots in first-use order (one per referenced name; the slot
    /// binds or rebases depending on the resolution).
    got: Vec<StringId>,
    /// Stub slots in first-use order (dylib calls).
    stubs: Vec<StringId>,
    /// Names every GOT slot is for (parallel to `got`, dedup helper).
    got_set: std::collections::BTreeSet<u32>,
    /// Names with stubs (dedup helper).
    stub_set: std::collections::BTreeSet<u32>,
    /// M6/D-R3: the `_objc_msgSend$<selector>` callsite names, in
    /// first-use order — one `__objc_stubs` entry per distinct name
    /// (the selector suffix dedups into `__objc_methname`).
    objc_stubs: Vec<StringId>,
    /// M6/D-R3: the dedup helper for `objc_stubs` (the interned name id).
    objc_stub_set: std::collections::BTreeSet<u32>,
    /// M6/D-R3: the interned name id of `_objc_msgSend` (the runtime
    /// dispatcher the paired `__got` slot binds). Interned once on the
    /// first msgSend callsite; `None` carries the no-objc-stub corpus.
    objc_msgsend_id: Option<StringId>,
    /// A live relocation named `___isPlatformVersionAtLeast`: the
    /// linker-defined availability helper rides one synthesized
    /// `__TEXT,__text` piece (see [`SynthKind::AvailabilityFunc`]),
    /// and its paired `__got` slot (for
    /// `__availability_version_check`) already rides `got`.
    platform_version_func: bool,
    /// Address-taken atom starts: `(file, section, section-relative
    /// value)` triples named by absolute relocations (`Page21`,
    /// `PageOff12`, `Unsigned`, `Branch26`, the GOT-load shapes —
    /// anything materializing the target's address, as opposed to
    /// pair-relative results). Placement aligns these starts: the
    /// consumer reads the target at its absolute address, and Swift
    /// records' low-bit indirect protocol assumes even field
    /// addresses. Dead atoms' relocations mark too (a superset —
    /// extra pads before record starts are safe; missing marks are
    /// not).
    taken: std::collections::BTreeSet<(u32, usize, u64)>,
}

impl SynthNeeds {
    fn push_got(&mut self, id: StringId) {
        if self.got_set.insert(id.0) {
            self.got.push(id);
        }
    }

    fn push_stub(&mut self, id: StringId) {
        self.push_got(id);
        if self.stub_set.insert(id.0) {
            self.stubs.push(id);
        }
    }

    /// M6/D-R3: records one `_objc_msgSend$<selector>` callsite and (on
    /// the first one) the paired `_objc_msgSend` GOT slot the stub
    /// branches through. Dedupes on the callsite name so the corpus's
    /// repeated callsites of the same selector plan exactly one stub.
    fn push_objc_stub(&mut self, callsite: StringId, msgsend: StringId) {
        if self.objc_msgsend_id.is_none() {
            self.objc_msgsend_id = Some(msgsend);
            self.push_got(msgsend);
        }
        if self.objc_stub_set.insert(callsite.0) {
            self.objc_stubs.push(callsite);
        }
    }
}

/// Scans every relocation of every input (Pass 3 step 0): classifies
/// external references into GOT/stub synthesis needs and direct binds, and
/// rejects the constructs a dynamic link cannot represent (direct page
/// relocs to externals — clang emits GOT-load relocs for those).
fn scan_needs(
    objects: &[InputObject],
    res: &mut Resolution,
    interner: &Interner,
    live: &crate::deadstrip::LiveSet,
    cfg: &LinkConfig,
) -> Result<SynthNeeds, LinkError> {
    let mut needs = SynthNeeds::default();
    for obj in objects {
        for (si, in_sect) in obj.sections.iter().enumerate() {
            for r in &in_sect.relocs {
                // Address-taken marks (placement alignment): absolute
                // relocations materialize their target's address, so
                // the target atom start aligns; pair-relative results
                // (`Subtractor`, `Branch32`, `RipRel32`) shift with
                // their field and mark nothing. Dead atoms mark too
                // (a superset — safe).
                if matches!(
                    r.kind,
                    RelocKind::Unsigned
                        | RelocKind::Branch26
                        | RelocKind::Page21 { .. }
                        | RelocKind::PageOff12 { .. }
                        | RelocKind::GotLoadPage21 { .. }
                        | RelocKind::GotLoadPageOff12 { .. }
                        | RelocKind::GotRipRel32 { .. }
                        | RelocKind::PointerToGot
                        | RelocKind::Rel32
                        | RelocKind::TlvpLoadPage21
                        | RelocKind::TlvpLoadPageOff12
                ) {
                    match r.target {
                        RelocTarget::Local(sym_idx) => {
                            if let Some(sym) = obj.symbols.get(sym_idx)
                                && let Some(s) = sym.section
                            {
                                needs.taken.insert((obj.file.0, s, sym.value));
                            }
                        }
                        RelocTarget::Extern(id) => {
                            if let Some(d) = res.def(id)
                                && let Some(s) = d.section
                            {
                                needs.taken.insert((d.file.0, s, d.value));
                            }
                        }
                        RelocTarget::Section(_) => {}
                    }
                }
                // Debug: trace all Branch26 relocations for StateObject
                if matches!(r.kind, RelocKind::Branch26) {
                    let name = interner.name(match r.target {
                        RelocTarget::Extern(id) => id,
                        _ => continue,
                    });
                    if name.contains("StateObject") && name.contains("projectedValue") {
                        eprintln!(
                            "[PGR_DEBUG_STUB] Found Branch26 for projectedValue: {} (file={}, si={}, offset={:#x})",
                            name, obj.name, si, r.offset
                        );
                    }
                }
                // Dead atoms contribute nothing (M5/D12): their references
                // synthesize no slots and reject nothing. O(log atoms).
                if live.is_active() {
                    let ranges = obj.atoms_of(si);
                    if !ranges.is_empty() {
                        let idx = ranges
                            .partition_point(|range| range.start <= u64::from(r.offset))
                            .saturating_sub(1);
                        let atom_start = ranges[idx].start;
                        let is_dead = live.is_atom_dead(obj.file.0, si, atom_start);
                        if is_dead {
                            let name = interner.name(match r.target {
                                RelocTarget::Extern(id) => id,
                                _ => continue,
                            });
                            if name.contains("StateObject") && name.contains("projectedValue") {
                                eprintln!(
                                    "[PGR_DEBUG_STUB] SKIPPING dead atom: {} (file={}, si={}, offset={:#x}, atom_start={:#x})",
                                    name, obj.name, si, r.offset, atom_start
                                );
                            }
                            continue;
                        }
                    }
                }
                // Typeref TypeMetadata symbolic references name the
                // metadata record directly (ld64's shape: every tag-01
                // typeref entry's displacement lands on the `Mn`
                // record itself, never on a GOT cell). The anchor is
                // the `_symbolic` stab label; skip the generic anchor
                // handling below — the pair resolves both members at
                // patch time.
                if in_sect.name == "__swift5_typeref"
                    && let RelocKind::Subtractor { .. } = r.kind
                {
                    let anchor_name = match r.target {
                        RelocTarget::Extern(aid) => interner.name(aid),
                        RelocTarget::Local(sym_idx) => obj
                            .symbols
                            .get(sym_idx)
                            .map_or_else(String::new, |s| interner.name(s.name)),
                        RelocTarget::Section(_) => String::new(),
                    };
                    if anchor_name.starts_with("_symbolic") {
                        continue;
                    }
                }
                let RelocTarget::Extern(id) = r.target else {
                    continue;
                };
                let name = interner.name(id);
                if name.contains("StateObject") && name.contains("projectedValue") {
                    eprintln!(
                        "[PGR_DEBUG_STUB] Checking def for: {} -> res.def={:?}",
                        name,
                        res.def(id).is_some()
                    );
                }
                // The availability helper: ld64 synthesizes its body
                // in-image and backs it with a GOT slot for
                // `__availability_version_check` (see
                // `SynthKind::AvailabilityFunc`). The arm64 lane only —
                // the x86_64 shape has no arm64 words to lend it.
                if name == "___isPlatformVersionAtLeast"
                    && cfg.cpu == crate::cpu::CpuFamily::Arm64
                    && let Some(avail) = interner.lookup(b"__availability_version_check")
                {
                    needs.push_got(avail);
                    needs.platform_version_func = true;
                }
                if res.def(id).is_some() {
                    // Locally defined: GOT-kind relocs still demand a slot
                    // (a rebase into the slot); page/branch relocs patch
                    // directly as at M1.
                    match r.kind {
                        RelocKind::GotLoadPage21 { .. }
                        | RelocKind::GotLoadPageOff12 { .. }
                        | RelocKind::GotRipRel32 { .. }
                        | RelocKind::PointerToGot
                        // The 4-byte PC-relative POINTER_TO_GOT (Swift
                        // indirect typeref) always indirects through its
                        // GOT cell — a rebase cell for in-image targets
                        // — never resolves directly at the record.
                        | RelocKind::Rel32 => needs.push_got(id),
                        // M10 rung 5 slice 3: the pairing names the
                        // subtrahend in `target` and the minuend inside the
                        // kind — an external minuend is the same
                        // relative-pointer-pair refusal the target side
                        // carries (the resolved state must vouch for both
                        // members).
                        RelocKind::Subtractor { minuend } => {
                            if let RelocTarget::Extern(m) = minuend
                                && res.def(m).is_none()
                            {
                                let sym_name = interner.name(m);
                                // M119: known Swift runtime symbols that are
                                // targets of subtractor relocations but absent
                                // from .tbd stubs. Synthesize a weak common
                                // definition so the relative pointer has an
                                // in-image target; the runtime initializes it.
                                let known_swift_runtime = matches!(
                                    sym_name.as_str(),
                                    "___swift_async_entry_functlets"
                                        | "___swift_async_entry_functlets_ptr"
                                        | "___swift_task_context"
                                        | "___swift_default_actor"
                                        | "l_entry_point"
                                );
                                if known_swift_runtime {
                                    res.add_synthetic_def(m);
                                } else {
                                    return Err(LinkError::Unsupported {
                                        file: obj.name.clone(),
                                        message: format!(
                                            "subtractor relocation against external symbol \"{}\" \
                                             (relative-pointer pairs must target in-image symbols)",
                                            interner.name(m)
                                        ),
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                // M6/D-R3: a `_objc_msgSend$<selector>` callsite is its
                // own synthesis lane — the `__objc_stubs` stub (one per
                // distinct selector) and the paired `__got` slot bound
                // to `_objc_msgSend`. The call site is a real `BL`
                // (`Branch26`) the synthesizer redirects through the
                // stub; a non-branch reloc to a callsite is the
                // producer's malformed callsite (clang emits `BL` only).
                if res.is_objc_msgsend_callsite(id) {
                    if !matches!(r.kind, RelocKind::Branch26) {
                        return Err(LinkError::Unsupported {
                            file: obj.name.clone(),
                            message: format!(
                                "a `_objc_msgSend$<selector>` callsite must be a branch \
                                 (BL) relocation, not {:?} (modern clang emits one BL per \
                                 callsite; ld64 synthesizes the stub the branch reaches)",
                                r.kind
                            ),
                        });
                    }
                    let name = interner.name(id);
                    let Some(sel) = crate::objc::objc_msgsend_selector(name.as_bytes()) else {
                        return Err(LinkError::Internal {
                            message: format!(
                                "callsite \"{name}\" classified as msgSend but the selector \
                                 split failed"
                            ),
                        });
                    };
                    let msgsend = interner
                        .lookup(pgr_format::consts::OBJC_MSGSEND_SYMBOL)
                        .ok_or_else(|| LinkError::Internal {
                            message:
                                "_objc_msgSend was not interned (the link.rs batch should have \
                                  added it when a callsite rode the corpus)"
                                    .into(),
                        })?;
                    let _ = sel; // the selector string dedups at methname placement
                    needs.push_objc_stub(id, msgsend);
                    continue;
                }
                let has_dylib_ordinal = res.dylib_ordinal(id).is_some();
                let is_dynamic_lookup = res.is_dynamic_lookup(id);
                let is_loader_export = res.is_loader_export(id);
                if !has_dylib_ordinal && !is_dynamic_lookup && !is_loader_export {
                    // Symbol not found in any dylib exports. For Branch26 (function
                    // calls), we still synthesize a stub and let dyld resolve it
                    // at runtime via flat namespace lookup. Other relocation kinds
                    // require a dylib ordinal for the bind opcode.
                    if !matches!(r.kind, RelocKind::Branch26) {
                        // Unresolvable at all: reported by require_all_resolved
                        // already; nothing to synthesize.
                        continue;
                    }
                    // Fall through to synthesize stub for Branch26.
                }
                match r.kind {
                    RelocKind::Branch26 => {
                        let name = interner.name(id);
                        if name.contains("SwiftUI") || name.contains("StateObject") {
                            eprintln!(
                                "[PGR_DEBUG_STUB] push_stub for Branch26: {} (file={}, si={}, offset={:#x})",
                                name, obj.name, si, r.offset
                            );
                        }
                        needs.push_stub(id);
                    }
                    RelocKind::GotLoadPage21 { .. }
                    | RelocKind::GotLoadPageOff12 { .. }
                    | RelocKind::GotRipRel32 { .. }
                    | RelocKind::PointerToGot
                    // An external relative-pointer target indirects
                    // through a GOT cell (ld64's `__constg_swiftt`
                    // entries); the field then stores cell − slot.
                    | RelocKind::Rel32 => {
                        needs.push_got(id);
                    }
                    RelocKind::Unsigned => {} // direct bind, no slot needed
                    RelocKind::Branch32 => {
                        // M10 rung 5 slice 3: the x86_64 shape carries no
                        // stub lane (the slice-2 record's refusal — the
                        // `__stubs`/`__objc_stubs` synthesis emits arm64
                        // machine code). The fix is the GOT-indirect call
                        // the family's clang emits natively.
                        return Err(LinkError::Unsupported {
                            file: obj.name.clone(),
                            message: format!(
                                "direct branch to external symbol \"{}\" — the x86_64 shape \
                                 carries no stub lane (ld64 synthesizes one; Peregrine's \
                                 lane emits arm64 words only): compile the call as the \
                                 GOT-indirect form `*_sym@GOTPCREL(%rip)` \
                                 (X86_64_RELOC_GOT_LOAD), which the synthesized __got slot \
                                 serves",
                                interner.name(id)
                            ),
                        });
                    }
                    RelocKind::RipRel32 { .. } => {
                        // A displacement cannot name a foreign vaddr (dyld
                        // binds whole slots, never instruction fields): the
                        // fix is the GOT-indirect form.
                        return Err(LinkError::Unsupported {
                            file: obj.name.clone(),
                            message: format!(
                                "rip-relative reference to external symbol \"{}\" — a \
                                 displacement cannot name a foreign vaddr (dyld binds whole \
                                 slots, never instruction fields): load through the GOT with \
                                 the `*_sym@GOTPCREL(%rip)` form the synthesized slot serves",
                                interner.name(id)
                            ),
                        });
                    }
                    RelocKind::Page21 { .. } | RelocKind::PageOff12 { .. } => {
                        return Err(LinkError::Unsupported {
                            file: obj.name.clone(),
                            message: format!(
                                "direct page relocation to external symbol \"{}\" — dynamic \
                                 references must go through the GOT (clang emits GOT-load \
                                 relocations for externals; ld64 rejects direct binds too)",
                                interner.name(id)
                            ),
                        });
                    }
                    RelocKind::Subtractor { .. } => {
                        return Err(LinkError::Unsupported {
                            file: obj.name.clone(),
                            message: format!(
                                "subtractor relocation against external symbol \"{}\" \
                                 (relative-pointer pairs must target in-image symbols)",
                                interner.name(id)
                            ),
                        });
                    }
                    RelocKind::TlvRipRel32 { .. }
                    | RelocKind::TlvpLoadPage21
                    | RelocKind::TlvpLoadPageOff12 => {
                        return Err(LinkError::Unsupported {
                            file: obj.name.clone(),
                            message: format!(
                                "TLV descriptor load for \"{}\" — a descriptor load must \
                                 target a `__thread_vars` descriptor defined in this image \
                                 (thread-local variables cannot bind across a dylib boundary); \
                                 define the variable locally or reach it through an accessor \
                                 the dylib exports",
                                interner.name(id)
                            ),
                        });
                    }
                }
            }
        }
    }
    // The entry seam: an executable whose entry symbol is defined by a
    // linked dylib (the appex `_NSExtensionMain` shape) enters through a
    // synthesized stub, exactly like an external call site — ld64
    // writes the same trampoline and points `LC_MAIN` at it. An entry
    // symbol defined nowhere still refuses at resolution below.
    if cfg.filetype.is_executable()
        && let Some(entry_id) = interner.lookup(cfg.entry_symbol.as_bytes())
        && res.def(entry_id).is_none()
        && (res.dylib_ordinal(entry_id).is_some()
            || res.is_dynamic_lookup(entry_id)
            || res.is_loader_export(entry_id))
    {
        needs.push_stub(entry_id);
    }
    Ok(needs)
}

/// Scans every placed `Branch26` patch for an out-of-range delta and plans
/// one veneer per new overflow site (M6). A site that already carries a
/// veneer and still overflows means its atom alone spans more than the
/// arm64 branch range — unrecoverable without splitting input atoms, so
/// the link fails with a diagnostic (ld64 reports the same condition).
/// M47: under `-no_branch_islands` the fixed point plans no veneer at
/// all — the first out-of-range branch is the typed refusal (ld64's
/// same condition when islands are disabled), the site named with the
/// fix.
fn scan_branch_overflow(
    objects: &[InputObject],
    state: &PlacedState,
    planned: &[crate::thunks::VeneerSpec],
    cfg: &LinkConfig,
) -> Result<Vec<crate::thunks::VeneerSpec>, LinkError> {
    let mut specs: Vec<crate::thunks::VeneerSpec> = Vec::new();
    for fp in &state.flat {
        for op in &fp.piece.patches {
            let PatchOp::Branch26 {
                in_offset, delta, ..
            } = op
            else {
                continue;
            };
            if delta.abs() <= crate::thunks::BRANCH26_RANGE {
                continue;
            }
            let sect_start = objects[fp.piece.file.0 as usize].sections[fp.piece.in_sect]
                .data
                .start;
            let sect_off = (fp.piece.in_range.start - sect_start) + u64::from(*in_offset);
            let site = (fp.piece.file.0, fp.piece.in_sect, sect_off as u32);
            if planned.iter().any(|v| v.site == site) || specs.iter().any(|v| v.site == site) {
                return Err(LinkError::Layout {
                    message: format!(
                        "branch site {site:?} is out of arm64 branch range even with a veneer \
                         — a single atom spans more than ±128 MiB"
                    ),
                });
            }
            // M47: the named suppression — no islands, no veneer. The
            // branch the `imm26` window cannot reach is the refusal,
            // with the fix (the flag or the layout) named.
            if !cfg.branch_islands {
                return Err(LinkError::Layout {
                    message: format!(
                        "branch site {site:?} is out of arm64 branch range (±128 MiB) and \
                         -no_branch_islands refuses the veneer that would fix it — \
                         drop the flag or move the branch target closer"
                    ),
                });
            }
            // The veneer targets what the original relocation named.
            let obj = objects
                .get(fp.piece.file.0 as usize)
                .ok_or(LinkError::Internal {
                    message: "overflow site file missing".into(),
                })?;
            let reloc = obj
                .sections
                .get(fp.piece.in_sect)
                .and_then(|s| s.relocs.iter().find(|r| u64::from(r.offset) == sect_off))
                .ok_or(LinkError::Internal {
                    message: "overflow site relocation missing".into(),
                })?;
            specs.push(crate::thunks::VeneerSpec {
                site,
                target: reloc.target,
            });
        }
    }
    Ok(specs)
}

/// The live unsigned-pointer count — the fixups gate's input. The
/// placement skips dead atoms, so their pointer slots never reach the
/// payload; counting the pre-strip section relocs would promise a
/// payload the link cannot build (the header-only `__chain_starts`
/// mirror the verifier refuses). The `__init_offsets` sections ride the
/// same skip as the bucketing (their pointers never count — the
/// synthetic piece speaks for them). Without dead-strip the `LiveSet` is
/// inactive and every reloc counts.
fn count_live_fixup_slots(
    objects: &[InputObject],
    live: &crate::deadstrip::LiveSet,
    init_skip: &std::collections::HashSet<(u32, usize)>,
) -> usize {
    let mut count = 0usize;
    for (fi, obj) in objects.iter().enumerate() {
        for (si, sect) in obj.sections.iter().enumerate() {
            if init_skip.contains(&(fi as u32, si)) {
                continue;
            }
            if !live.is_active() {
                count += sect
                    .relocs
                    .iter()
                    .filter(|r| r.kind == RelocKind::Unsigned)
                    .count();
                continue;
            }
            for r in &sect.relocs {
                if r.kind != RelocKind::Unsigned {
                    continue;
                }
                let atom_start = containing_atom_start(obj, si, u64::from(r.offset)).unwrap_or(0);
                if !live.is_atom_dead(fi as u32, si, atom_start) {
                    count += 1;
                }
            }
        }
    }
    count
}

/// Buckets input sections by `(segment, name)`; returns the bucket table,
/// the per-file section→bucket map (`usize::MAX` = skipped) and the
/// pre-strip pointer-slot count (diagnostics only — the fixups gate
/// reads [`count_live_fixup_slots`]).
fn bucket_inputs(
    objects: &[InputObject],
    res: &Resolution,
    interner: &Interner,
    init_skip: &std::collections::HashSet<(u32, usize)>,
    renames: &crate::rename::SectionRenames,
    strip_debug: bool,
    objc_category_merging: bool,
    dtrace: bool,
    defined_class_bases: &std::collections::HashSet<Vec<u8>>,
) -> Result<(BucketTable, Vec<Vec<usize>>, usize), LinkError> {
    let mut buckets: Vec<(String, String, u32, bool)> = Vec::new(); // (seg, name, flags, zerofill)
    let mut bucket_of: Vec<Vec<usize>> = Vec::with_capacity(objects.len());
    let mut fixup_slot_count = 0usize;
    for (fi, obj) in objects.iter().enumerate() {
        let mut per_sect = Vec::with_capacity(obj.sections.len());
        for (si, in_sect) in obj.sections.iter().enumerate() {
            // M16: the initializer sections the offsets form consumes never
            // bucket (and their pointers never count as fixup slots) — the
            // synthetic `__init_offsets` piece speaks for them.
            if init_skip.contains(&(fi as u32, si)) {
                per_sect.push(usize::MAX);
                continue;
            }
            let bucket = bucket_for(
                in_sect,
                obj,
                &mut buckets,
                &mut fixup_slot_count,
                renames,
                strip_debug,
                objc_category_merging,
                dtrace,
                defined_class_bases,
                interner,
            )?;
            per_sect.push(bucket);
        }
        bucket_of.push(per_sect);
    }
    if res.definitions().any(|(_, d)| d.rank == Rank::Common)
        && !buckets
            .iter()
            .any(|(seg, name, _, _)| seg == "__DATA" && name == "__common")
    {
        buckets.push(("__DATA".into(), "__common".into(), S_ZEROFILL, true));
    }
    Ok((buckets, bucket_of, fixup_slot_count))
}

/// M105: the debug-section classification — the shapes the `-S`
/// decision names and drops. The `__LLVM*`/`__LD`/`__DWARF` segments
/// the M1 sweep already kept out are debug metadata always; the
/// `__debug_*` section names and the `S_ATTR_DEBUG` attribute widen
/// the class to the shapes the segment-name rule misses, under the
/// named decision. The Pass-1 sweep consults this (no bucket, no
/// placed bytes) and the symtab builder consults the same rule for the
/// rows that point into the dropped shapes — one classification, both
/// passes.
pub(crate) fn is_debug_section(segment: &str, name: &str, flags: u32, strip_debug: bool) -> bool {
    if segment.starts_with("__LLVM") || matches!(segment, "__LD" | "__DWARF") {
        return true;
    }
    strip_debug && (name.starts_with("__debug_") || flags & pgr_format::consts::S_ATTR_DEBUG != 0)
}

/// M117: the init/term classification — the shapes the `-no_inits`
/// decision drops. The pointer-section types the M16 transform consumed
/// (`S_MOD_INIT_FUNC_POINTERS`), the M52 roots rooted
/// (`S_MOD_TERM_FUNC_POINTERS`) and the offsets form produced
/// (`S_INIT_FUNC_OFFSETS`) are the init/term machinery — one
/// classification, every consult (the skip set, the symtab builder)
/// reads it.
pub(crate) fn is_init_term_section(flags: u32) -> bool {
    matches!(
        flags & pgr_format::consts::SECTION_TYPE_MASK,
        pgr_format::consts::S_MOD_INIT_FUNC_POINTERS
            | pgr_format::consts::S_MOD_TERM_FUNC_POINTERS
            | pgr_format::consts::S_INIT_FUNC_OFFSETS
    )
}

/// Classifies one input section into its output bucket.
fn bucket_for(
    in_sect: &crate::object::InputSection,
    obj: &InputObject,
    buckets: &mut BucketTable,
    fixup_slot_count: &mut usize,
    renames: &crate::rename::SectionRenames,
    strip_debug: bool,
    objc_category_merging: bool,
    dtrace: bool,
    defined_class_bases: &std::collections::HashSet<Vec<u8>>,
    interner: &Interner,
) -> Result<usize, LinkError> {
    if in_sect.size == 0 {
        return Ok(usize::MAX);
    }
    // M37: a thread-local zero-fill keeps its own section — dyld's TLV
    // allocation walks `__thread_bss` by name-able type, so it never
    // merges into the `__common` bucket the plain `S_ZEROFILL` shares.
    let tlv_zerofill = in_sect.flags & SECTION_TYPE_MASK == S_THREAD_LOCAL_ZEROFILL;
    let zerofill =
        in_sect.zerofill || in_sect.flags & SECTION_TYPE_MASK == S_ZEROFILL || tlv_zerofill;
    // M53: the rename decision reads before the classification (ld64
    // applies the rename at reader level — the renamed pair is the pair
    // every later rule sees), but the zero-fill type rule outranks it:
    // the `__common` merge is by type (`S_ZEROFILL` bytes always bucket
    // `__common` in their input segment), a rename names regular
    // sections.
    let (seg, name) = if zerofill && !tlv_zerofill {
        // Zero-fill inputs and commons share the __common bucket
        // (S_ZEROFILL output; the kernel zero-fills the tail).
        (in_sect.segment.as_str(), "__common")
    } else {
        renames
            .apply(&in_sect.segment, &in_sect.name)
            .unwrap_or((in_sect.segment.as_str(), in_sect.name.as_str()))
    };
    // M105: the debug classification — the shapes the `-S` decision
    // drops. The `__LLVM*`/`__LD`/`__DWARF` segments the M1 sweep
    // already kept out are debug metadata always; the `__debug_*`
    // names and the `S_ATTR_DEBUG` attribute widen the class under the
    // named decision (the default buckets them as normal load-time
    // bytes, the pre-M105 shape).
    // M118: under `-dtrace`, an `S_DTRACE_DOF` section is recognized as a
    // dtrace payload — distinct from the generic `S_ATTR_DEBUG` debug
    // class the `-S` strip drops (the section rides its regular bucket as
    // load-time bytes and the emit validates its DOF header; the debug
    // classification never drops a payload the decision recognized, the
    // M105/M118 distinction). Without `-dtrace` the classification is
    // inert — the section rides its regular bucket verbatim (the pre-knob
    // shape; the read-side backstop still gates the header).
    let is_dtrace_payload = dtrace && pgr_format::is_dtrace_dof_section(in_sect.flags);
    if !is_dtrace_payload && is_debug_section(seg, name, in_sect.flags, strip_debug) {
        return Ok(usize::MAX); // the Debug class: no load-time bytes
    }
    if !matches!(seg, "__TEXT" | "__DATA_CONST" | "__DATA") {
        return Err(LinkError::Unsupported {
            file: obj.name.clone(),
            message: format!(
                "input section {name} in segment {seg} (M1 buckets __TEXT/__DATA_CONST/__DATA only)"
            ),
        });
    }
    // M115: the category-merge decision — a registration section whose
    // every entry names a base class riding this image folds away (the
    // merged category registers through its base class's registration,
    // ld64's optimization's linker-side shape); anything unparseable or
    // unmergeable rides verbatim. The drop precedes the fixup count —
    // the folded entries plan no slots (the M105 sentinel shape).
    if objc_category_merging
        && crate::objc::registration_merges(in_sect, interner, defined_class_bases)
    {
        return Ok(usize::MAX); // the MergedRegistration class: no load-time bytes
    }
    *fixup_slot_count += in_sect
        .relocs
        .iter()
        .filter(|r| r.kind == RelocKind::Unsigned)
        .count();
    Ok(
        if let Some(i) = buckets
            .iter()
            .position(|(bseg, bname, _, _)| bseg == seg && bname == name)
        {
            buckets[i].2 |= in_sect.flags;
            i
        } else {
            buckets.push((seg.to_owned(), name.to_owned(), in_sect.flags, zerofill));
            buckets.len() - 1
        },
    )
}

/// Appends the synthesized `__chain_starts` bucket (when chains are on) and
/// the M2 GOT/stub buckets (when synthesis is needed), then applies the
/// canonical ordering.
/// The synthetic-bucket decisions `prepare_buckets` reads (one struct,
/// not a bool ladder).
#[derive(Debug, Clone, Copy)]
struct SynthBuckets {
    chains: bool,
    got: bool,
    stubs: bool,
    unwind: bool,
    /// M6/D-R3: the `__objc_stubs` + `__objc_methname` buckets exist when
    /// the corpus carries any `_objc_msgSend$<selector>` callsite (the
    /// synthesizer plans one stub per distinct selector and dedups the
    /// selector strings into `__objc_methname`; the `__objc_selrefs`
    /// bucket rides along for the synthesized selector slots unless an
    /// input section already carries it).
    objc_stubs: bool,
}

fn prepare_buckets(
    buckets: &mut BucketTable,
    bucket_of: &mut [Vec<usize>],
    synth: SynthBuckets,
    init_specs: &[crate::init_offsets::InitSection],
) {
    if synth.got {
        buckets.push((
            "__DATA_CONST".into(),
            "__got".into(),
            S_NON_LAZY_SYMBOL_POINTERS,
            false,
        ));
    }
    if synth.stubs {
        buckets.push((
            "__TEXT".into(),
            "__stubs".into(),
            S_SYMBOL_STUBS | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
            false,
        ));
    }
    if synth.objc_stubs {
        // M6/D-R3: the objc-msgSend stub section rides beside `__stubs`
        // (same `S_SYMBOL_STUBS` type — the stride `reserved1` carries
        // `OBJC_STUB_SIZE_ARM64`; the name distinguishes the family the
        // verifier's `objcstubs` check reads).
        buckets.push((
            "__TEXT".into(),
            String::from_utf8(pgr_format::consts::SECT_OBJC_STUBS.to_vec())
                .expect("SECT_OBJC_STUBS is ASCII"),
            S_SYMBOL_STUBS | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
            false,
        ));
        // M6/D-R3: the deduped selector-string section rides beside the
        // stubs (the `S_CSTRING_LITERALS` type the cstring dedup path
        // reads — the synthesizer NUL-terminates each selector string).
        buckets.push((
            "__TEXT".into(),
            String::from_utf8(pgr_format::consts::SECT_OBJC_METHNAME.to_vec())
                .expect("SECT_OBJC_METHNAME is ASCII"),
            S_CSTRING_LITERALS,
            false,
        ));
        // The synthesized selector-reference slots ride the
        // `__DATA,__objc_selrefs` bucket (`S_LITERAL_POINTERS`); input
        // objects may already carry that bucket (explicit selrefs pass
        // through), so it is created only when missing — the
        // synthesized slots append after the input pieces.
        if !buckets
            .iter()
            .any(|(seg, name, _, _)| seg == "__DATA" && name == "__objc_selrefs")
        {
            buckets.push((
                "__DATA".into(),
                "__objc_selrefs".into(),
                S_LITERAL_POINTERS,
                false,
            ));
        }
    }
    if synth.chains {
        buckets.push(("__TEXT".into(), "__chain_starts".into(), S_REGULAR, false));
    }
    // M16: the initializer-offsets section rides beside the other
    // synthetic contract sections (the transform consumed the pointer
    // sections at bucketing time).
    if !init_specs.is_empty() {
        buckets.push((
            "__TEXT".into(),
            "__init_offsets".into(),
            pgr_format::consts::S_INIT_FUNC_OFFSETS,
            false,
        ));
    }
    // M34: the compact-unwind synthesis section rides beside them (the
    // bucket only exists when the corpus carries table rows — the
    // entry-free corpus plans the pre-M34 bytes).
    if synth.unwind {
        buckets.push(("__TEXT".into(), "__unwind_info".into(), S_REGULAR, false));
    }
    // Canonical ordering: stable sort keeps first-seen order for unknowns.
    let mut order: Vec<usize> = (0..buckets.len()).collect();
    order.sort_by_key(|&i| (canonical_rank(&buckets[i].0, &buckets[i].1), i));
    let mut rank_of = vec![0usize; buckets.len()];
    for (pos, &i) in order.iter().enumerate() {
        rank_of[i] = pos;
    }
    *buckets = order.iter().map(|&i| buckets[i].clone()).collect();
    for per_file in bucket_of.iter_mut() {
        for b in per_file.iter_mut() {
            if *b != usize::MAX {
                *b = rank_of[*b];
            }
        }
    }
}

/// Canonical rank: segments ordered TEXT < `DATA_CONST` < DATA; known section
/// names in the fixed canonical order; unknown names follow in first-seen
/// order (deterministic; TDD §8.4).
fn canonical_rank(segment: &str, name: &str) -> u64 {
    let seg: u64 = match segment {
        "__TEXT" => 0,
        "__DATA_CONST" => 1,
        "__DATA" => 2,
        _ => 3,
    };
    let name: u64 = match (segment, name) {
        ("__TEXT", "__text") | ("__DATA_CONST", "__const") | ("__DATA", "__data") => 0,
        ("__TEXT", "__stubs" | "__objc_stubs" | "__objc_methname")
        | ("__DATA_CONST", "__got")
        | ("__DATA", "__bss") => 1,
        ("__TEXT", "__const") | ("__DATA", "__common") => 2,
        ("__TEXT", "__cstring") => 3,
        ("__TEXT", "__chain_starts") => 4,
        ("__TEXT", "__init_offsets") => 5,
        ("__TEXT", "__unwind_info") => 6,
        _ => 100,
    };
    seg * 1000 + name
}

/// Placement intermediate: sections, segments, flat pieces, address tables.
struct PlacedState {
    sections: Vec<PlacedSection>,
    segments: Vec<SegmentPlan>,
    /// Flat piece list (section order, piece order within a section).
    flat: Vec<FlatPiece>,
    /// (file, input section) → output vaddr base.
    addr_of: std::collections::HashMap<(u32, usize), u64>,
    /// M5/D1: (file, input section) → sorted `(section-relative start,
    /// output vaddr)` per atom piece. Empty when no atomization happened;
    /// the resolution paths consult it for containment lookups.
    atom_addr: std::collections::HashMap<(u32, usize), Vec<(u64, u64)>>,
    /// Interned name id → output vaddr (all resolved definitions).
    def_addr: std::collections::BTreeMap<u32, u64>,
    /// Interned name id → GOT slot vaddr (M2, in `__got` order).
    got_slot_addr: std::collections::BTreeMap<u32, u64>,
    /// Interned name id → stub vaddr (M2, in `__stubs` order).
    stub_addr: std::collections::BTreeMap<u32, u64>,
    /// M6/D-R3: interned callsite name id → `__objc_stubs` vaddr. The
    /// Branch26 to an `_objc_msgSend$<selector>` undefined redirects
    /// through this table (mirrors `stub_addr`'s dylib-call redirect).
    objc_stub_addr: std::collections::BTreeMap<u32, u64>,
    /// M6/D-R3: interned callsite name id → `__objc_methname` vaddr.
    /// The callsite's selref slot rebases to this address (the selector
    /// string the runtime registers at image-init time).
    objc_methname_addr: std::collections::BTreeMap<u32, u64>,
    /// Interned callsite name id → synthesized `__objc_selrefs` slot
    /// vaddr. The stub's `adrp x1`/`ldr x1` patches against this
    /// address (the slot the stub reads the canonical SEL from).
    objc_selref_addr: std::collections::BTreeMap<u32, u64>,
    /// M6: branch site `(file, in_sect, reloc offset)` → veneer vaddr.
    /// The relocation scan redirects out-of-range branches through this
    /// table instead of erroring.
    veneer_addr_of: std::collections::HashMap<(u32, usize, u32), u64>,
    /// M11: the order-file entry indexes that matched at least one piece
    /// (the unmatched report's complement). Empty without an order file.
    order_matched: std::collections::BTreeSet<usize>,
    /// M91: the cstring rank indexes that matched at least one placed
    /// literal (the advisory's complement). Empty without a cstring rank
    /// table.
    cstring_matched: std::collections::BTreeSet<usize>,
}

/// One flat piece: output section, position within its piece list, absolute
/// vaddr, and the piece (patches resolved in place).
#[derive(Debug, Clone)]
struct FlatPiece {
    section: usize,
    piece_idx: usize,
    addr: u64,
    piece: Piece,
}

/// The chained-fixups *macOS* deployment floor (12.0.0) — the
/// unknown-platform default the canonical per-platform table
/// ([`pgr_format::consts::chained_fixups_floor`]) applies. Older
/// deployment targets and `-no_fixup_chains` fall back to the classic
/// `LC_DYLD_INFO_ONLY` streams (M6; TDD §3.6 invariant 3).
pub const CHAINED_FIXUPS_MIN_MINOS: u32 = 0x000C_0000;

/// The chained-fixups deployment floor per `LC_BUILD_VERSION` platform:
/// dyld learned chained fixups on macOS 12.0, iOS 15.0, tvOS 15.0,
/// watchOS 8.0 and visionOS 1.0. Below the floor the M6 legacy path
/// encodes the *same* fixups as `LC_DYLD_INFO_ONLY` opcode streams — the
/// fallback changes the encoding, never the fixups. The canonical table
/// lives beside the `PLATFORM_*` constants it reads
/// ([`pgr_format::consts::chained_fixups_floor`], M10 rung 3 slice 2 —
/// one table, four readers since M16: this layout gate, the consumer
/// seam [`crate::platform::FixupEncoding`], the verifier's
/// `fixups_floor` gate and the initializer-offsets decision
/// ([`crate::init_offsets`])); this reader delegates, so the documented
/// path stays stable.
#[must_use]
pub fn chained_fixups_min_minos(platform: u32) -> u32 {
    pgr_format::consts::chained_fixups_floor(platform)
}

/// The `__LINKEDIT` tail reservation (M9 tier-2a, slack-mode links only):
/// room between the last chunk and the code signature for the chunk stream
/// to grow into — symtab entries (16 B each), import-table entries (8 B),
/// longer strings, longer streams. One 4 KiB hash page of headroom absorbs
/// ~250 symbol-table edits before the boundary moves and the §7.3 ladder
/// re-runs the full link; the reservation costs 4 KiB of zeros per
/// `-incremental` image and nothing on clean links.
pub const LINKEDIT_SLACK: u64 = 4096;

/// Lays out the image (Pass 3). See the module docs for the fixed-point
/// structure.
///
/// # Errors
/// [`LinkError::Layout`] on contract violations (header page overflow,
/// branch range), [`LinkError::Symbol`] on unresolvable references,
/// [`LinkError::Unsupported`] on M1-rejected input shapes.
pub fn layout(
    objects: &[InputObject],
    res: &mut Resolution,
    interner: &Interner,
    cfg: &LinkConfig,
    live: &crate::deadstrip::LiveSet,
    fold: &crate::icf::FoldPlan,
) -> Result<Layout, LinkError> {
    // M10 rung 5, slice 2: the CPU family's page constant and word
    // family. The arm64 family rides the configured override (the
    // `-fixup_chains_format` seam); the x86_64 family derives the
    // format-2 words the slice-1 walk translates (TDD §15.8) — and the
    // arm64e override beside it refuses: the authenticated shapes are
    // the arm64 CPU's (TDD §15.4), one family over. The family shapes
    // the image contract (header words, page constant, word family),
    // never the fixup decisions — same slots, same import table.
    let family_page = cfg.cpu.page_size();
    let chain_format = match cfg.cpu {
        crate::cpu::CpuFamily::Arm64 => cfg.chain_word_format,
        crate::cpu::CpuFamily::X86_64 => match cfg.chain_word_format {
            crate::fixups::FixupPointerFormat::Arm64e => {
                return Err(LinkError::Layout {
                    message: "-fixup_chains_format arm64e encodes the arm64 CPU's \
                              authenticated word family, but the link plans an x86_64 \
                              image (CPU_TYPE_X86_64): drop -fixup_chains_format or \
                              link -arch arm64"
                        .into(),
                });
            }
            _ => crate::fixups::FixupPointerFormat::Format64,
        },
    };
    // M124: the first segment's base address is an executable/dylib
    // decision — the layout's re-check backs the driver surface's
    // earlier refusal, so no library caller can plan the shape either:
    // a bundle's preferred load address is its loader's job (the host
    // process `dlopen`s the bundle and maps it where it chooses), and
    // the relocatable output carries no segments (M3). One base knob
    // per output kind, never two: `-seg1addr` beside `-image_base` (a
    // dylib) names the same `__TEXT` floor twice and the re-check
    // refuses the pair (an executable beside `-image_base` is refused
    // by the M19 re-check just below — the kind guard keeps the
    // overlap check honest for the one kind both knobs admit).
    if cfg.seg1addr.is_some() {
        if !crate::seg1addr::Seg1Addr::admits(cfg.filetype) {
            let (verdict, fix) = match cfg.filetype {
                OutputType::Bundle => (
                    "-seg1addr names the first segment's base address, but a \
                     bundle's preferred load address is its loader's job",
                    "the host process dlopens the bundle and maps it where it \
                     chooses: link an executable or a dylib, or drop -seg1addr",
                ),
                _ => (
                    "-seg1addr names the first segment's base address, but the \
                     relocatable output carries no segments",
                    "drop -seg1addr or link an executable or a dylib",
                ),
            };
            return Err(LinkError::Layout {
                message: format!("{verdict} — {fix}"),
            });
        }
        if cfg.image_base.is_some() {
            return Err(LinkError::Layout {
                message: "-seg1addr and -image_base both name the dylib's __TEXT \
                          base address — one base knob per output kind, never two \
                          (drop one and relink)"
                    .into(),
            });
        }
    }
    // M19: the image base is a dylib/bundle decision — the layout's
    // re-check backs the driver surface's earlier refusal, so no library
    // caller can plan the shape either: an executable's base is
    // `__PAGEZERO`'s job (M15 named `-pagezero_size` for it) and the
    // relocatable output carries no segments (M3).
    if cfg.image_base.is_some() && !matches!(cfg.filetype, OutputType::Dylib | OutputType::Bundle) {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Execute => (
                "-image_base moves a dylib or bundle's preferred load address, \
                 but this output is an executable",
                "the executable's base is __PAGEZERO's job: name it with \
                 -pagezero_size (M15) or drop -image_base",
            ),
            _ => (
                "-image_base moves a mapped image's preferred load address, but \
                 the relocatable output carries no segments",
                "drop -image_base or link a dylib/bundle",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M20: the umbrella region is a dylib's identity block — the same
    // re-check shape as the M19 base above, so no library caller can
    // plan the shape either: an executable's identity is `LC_MAIN` +
    // `LC_LOAD_DYLINKER`, a bundle dlopens without an umbrella region,
    // and the relocatable output carries no identity commands at all.
    if !cfg.umbrella.is_empty() && cfg.filetype != OutputType::Dylib {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Execute => (
                "-sub_umbrella/-sub_library name an umbrella dylib's region, \
                 but this output is an executable",
                "the region rides LC_ID_DYLIB's identity block: link a dylib \
                 (-dylib) or drop the flags",
            ),
            OutputType::Bundle => (
                "-sub_umbrella/-sub_library name an umbrella dylib's region, \
                 but this output is a bundle",
                "bundles dlopen without an umbrella region: link a dylib \
                 (-dylib) or drop the flags",
            ),
            _ => (
                "-sub_umbrella/-sub_library name an umbrella dylib's region, but \
                 the relocatable output carries no identity commands",
                "drop the flags or link a dylib",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M21: the client list is a dylib's identity block — the same
    // re-check shape as the M20 region above, so no library caller can
    // plan the shape either: an executable's identity is `LC_MAIN` +
    // `LC_LOAD_DYLINKER`, a bundle dlopens without sub commands, and
    // the relocatable output carries no identity commands at all.
    if !cfg.sub_clients.is_empty() && cfg.filetype != OutputType::Dylib {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Execute => (
                "-sub_client names an identity-block dylib's allowed clients, \
                 but this output is an executable",
                "the clients ride LC_ID_DYLIB's identity block: link a dylib \
                 (-dylib) or drop the flag",
            ),
            OutputType::Bundle => (
                "-sub_client names an identity-block dylib's allowed clients, \
                 but this output is a bundle",
                "bundles dlopen without sub commands: link a dylib \
                 (-dylib) or drop the flag",
            ),
            _ => (
                "-sub_client names an identity-block dylib's allowed clients, but \
                 the relocatable output carries no identity commands",
                "drop the flag or link a dylib",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // Constant-delta base: the `__PAGEZERO` vmsize for executables (M15),
    // the named `-image_base` for dylibs/bundles (M19; the default is the
    // M3 zero). Every address math derives from this — one resolver, one
    // kind-table reader.
    let image_base = crate::image_base::ImageBase::constant_delta(cfg);
    // M16: the initializer form. The refusals ride here (not only on the
    // driver surface) so every caller pays them: the relocatable output
    // preserves input sections verbatim (the M10 rung-1 contract — nothing
    // for the transform to own), and a below-floor target's dyld cannot
    // consume `S_INIT_FUNC_OFFSETS` at all. The named form collects the
    // pointer sections it replaces; the default collects none and the
    // pre-M16 bytes stay bit-identical. M117: the `-no_inits` suppression
    // overrides the transform — no init machinery survives (no synthetic
    // offsets piece plans, the pointer sections drop with the
    // classification), so the decision collects nothing before the form
    // is even consulted.
    let init_specs = if cfg.no_inits {
        Vec::new()
    } else {
        match cfg.init_offsets {
            crate::init_offsets::InitOffsets::Classic => Vec::new(),
            crate::init_offsets::InitOffsets::Offsets => {
                if cfg.filetype == OutputType::Relocatable {
                    return Err(LinkError::Layout {
                        message:
                            "-init_offsets transforms initializer pointers into __init_offsets \
                                  entries, but the -r output preserves input sections verbatim \
                                  (the M10 relocatable contract); drop -init_offsets or link a \
                                  final image"
                                .into(),
                    });
                }
                let floor = chained_fixups_min_minos(cfg.platform);
                if cfg.minos < floor {
                    return Err(LinkError::Layout {
                        message: format!(
                            "-init_offsets needs a target at or above the platform's chained-fixups \
                             floor {floor_version} (the target's dyld cannot consume \
                             __init_offsets below it); raise the deployment target or use \
                             -no_init_offsets",
                            floor_version = version_string(floor),
                        ),
                    });
                }
                crate::init_offsets::collect_sections(objects)?
            }
        }
    };
    // M18: the stack reserve is an executable decision — `LC_MAIN`
    // exists there only (the M3 contract: dylibs, bundles and
    // relocatable outputs carry none), so a named reserve has no field
    // to land on. The refusal rides here (not only on the driver
    // surface) so every caller pays it: a silently dropped knob would
    // shrink the stack the caller asked for.
    if cfg.stack_size.is_some() && cfg.filetype != OutputType::Execute {
        return Err(LinkError::Layout {
            message: "-stack_size reserves the LC_MAIN stack, but this output carries no \
                      LC_MAIN (the M3 contract: only executables have one); drop \
                      -stack_size or link an executable"
                .into(),
        });
    }
    // M22: the dyld environment is an executable decision — dyld reads
    // `LC_DYLD_ENVIRONMENT` from the main executable only, so a named
    // pair has no loader to reach on a dylib, a bundle or the
    // relocatable output. The refusal rides here (not only on the
    // driver surface) so every caller pays it: a silently dropped
    // variable would change the runtime the caller asked for.
    if !cfg.dyld_envs.is_empty() && cfg.filetype != OutputType::Execute {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Dylib => (
                "-dyld_env exports DYLD_* variables through the loader, but this \
                 output is a dylib",
                "dyld reads LC_DYLD_ENVIRONMENT from the main executable only: link an \
                 executable or drop the flag",
            ),
            OutputType::Bundle => (
                "-dyld_env exports DYLD_* variables through the loader, but this \
                 output is a bundle",
                "dyld reads LC_DYLD_ENVIRONMENT from the main executable only: link an \
                 executable or drop the flag",
            ),
            _ => (
                "-dyld_env exports DYLD_* variables through the loader, but the \
                 relocatable output carries no loader commands",
                "drop the flag or link an executable",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M46: the export-dynamic roots are an executable decision — a
    // dylib's and a bundle's strip already roots every definition (the
    // export surface is the contract the strip serves) and the
    // relocatable output strips nothing (its symbol table is the
    // input's, verbatim), so a named knob has nothing to widen there.
    // The refusal rides here (not only on the driver surface and
    // `link_reloc`) so every caller pays it: a silently dropped knob
    // would claim a `dlsym` surface the output never carries.
    if cfg.export_dynamic && cfg.filetype != OutputType::Execute {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Dylib => (
                "-export_dynamic preserves global symbols during dead stripping, but \
                 this output is a dylib",
                "every definition already roots a dylib's strip (the export surface is \
                 the contract): link an executable or drop the flag",
            ),
            OutputType::Bundle => (
                "-export_dynamic preserves global symbols during dead stripping, but \
                 this output is a bundle",
                "every definition already roots a bundle's strip (the dlopen surface is \
                 the contract): link an executable or drop the flag",
            ),
            _ => (
                "-export_dynamic preserves global symbols during dead stripping, but \
                 the relocatable output strips nothing",
                "the object's symbol table is the input's, verbatim: drop the flag or \
                 link an executable",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M48: the dylib initializer is a dylib decision — `LC_ROUTINES_64`
    // is the dylib command dyld's `hasInitializer` walk reads (an
    // executable's initializer surface is `LC_MAIN`, its entry; a bundle
    // dlopens without a dylib initializer; the relocatable output
    // carries no load commands at all). The refusal rides here (not
    // only on the driver surface and `link_reloc`) so every caller pays
    // it: a silently dropped knob would claim a load-time initializer
    // the output never carries.
    if cfg.init_symbol.is_some() && cfg.filetype != OutputType::Dylib {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Execute => (
                "-init names a load-time initializer dyld calls when the image loads, but \
                 this output is an executable",
                "the executable's initializer surface is LC_MAIN (its entry): link a dylib \
                 (-dylib) or drop the flag",
            ),
            OutputType::Bundle => (
                "-init names a load-time initializer dyld calls when the image loads, but \
                 this output is a bundle",
                "bundles dlopen without a dylib initializer: link a dylib (-dylib) or drop \
                 the flag",
            ),
            _ => (
                "-init names a load-time initializer dyld calls when the image loads, but \
                 the relocatable output carries no load commands",
                "drop the flag or link a dylib",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M98: the dylib terminator is a dylib decision — the sibling of the
    // M48 initializer, riding the SAME `LC_ROUTINES_64` (an executable
    // terminates through its runtime, a bundle dlopens without a dylib
    // terminator, the relocatable output carries no load commands at
    // all). The refusal rides here (not only on the driver surface and
    // `link_reloc`) so every caller pays it: a silently dropped knob
    // would claim an unload-time terminator the output never carries.
    if cfg.term_symbol.is_some() && cfg.filetype != OutputType::Dylib {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Execute => (
                "-term names a load-time terminator dyld calls when the image unloads, but \
                 this output is an executable",
                "an executable terminates through its runtime (no load command names the \
                 routine): link a dylib (-dylib) or drop the flag",
            ),
            OutputType::Bundle => (
                "-term names a load-time terminator dyld calls when the image unloads, but \
                 this output is a bundle",
                "bundles dlopen without a dylib terminator: link a dylib (-dylib) or drop \
                 the flag",
            ),
            _ => (
                "-term names a load-time terminator dyld calls when the image unloads, but \
                 the relocatable output carries no load commands",
                "drop the flag or link a dylib",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M99/M114: the named output UUID's conflicts. A named value and
    // the M32 suppression are two answers to one question — a link
    // asking both refuses (order-independent: the pair is the shape,
    // not the argv order). The relocatable output carries no `LC_UUID`
    // command at all (the M32 shape), so a named value has no field to
    // land on. Both refusals ride here (not only on the driver surface
    // and `link_reloc`) so every caller pays them: a silently dropped
    // knob would claim an identity the output never carries.
    if cfg.named_uuid.is_some() && cfg.uuid_source == UuidSource::None {
        return Err(LinkError::Layout {
            message: "-no_uuid suppresses the output's LC_UUID command, but -uuid names \
                     one — a suppression and a named value are two answers to one \
                     question: keep the name and drop -no_uuid, or keep the suppression \
                     and drop -uuid"
                .into(),
        });
    }
    if cfg.named_uuid.is_some() && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-uuid names the output's LC_UUID identity, but the relocatable \
                     output carries no LC_UUID command at all — drop -uuid or link an \
                     executable/dylib/bundle"
                .into(),
        });
    }
    // M114: the random source's conflicts. A random draw and a named
    // value are two answers to the identity question (the M99 pair
    // shape one face over), and the relocatable output carries no
    // `LC_UUID` command at all — a draw has no field to land on. The
    // refusals ride here (not only on the driver surface and
    // `link_reloc`) so every caller pays them.
    if cfg.uuid_source == UuidSource::Random && cfg.named_uuid.is_some() {
        return Err(LinkError::Layout {
            message: "-random_uuid draws the output's LC_UUID identity at emit time, but \
                     -uuid names one — a draw and a named value are two answers to one \
                     question: keep the name and drop -random_uuid, or keep the draw \
                     and drop -uuid"
                .into(),
        });
    }
    if cfg.uuid_source == UuidSource::Random && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-random_uuid generates the output's LC_UUID identity, but the \
                     relocatable output carries no LC_UUID command at all — drop \
                     -random_uuid or link an executable/dylib/bundle"
                .into(),
        });
    }
    // M26: the loader path is an executable decision —
    // `LC_LOAD_DYLINKER` is the main-executable command (the §8.2
    // loader-configuration adjacency, the contract M22's environment
    // commands ride), so a named loader has no command to land on for
    // a dylib, a bundle or the relocatable output. The refusal rides
    // here (not only on the driver surface) so every caller pays it: a
    // silently dropped path would exec the loader the caller did not
    // ask for.
    if cfg.dylinker.is_some() && cfg.filetype != OutputType::Execute {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Dylib => (
                "-dylinker names the loader LC_LOAD_DYLINKER execs, but this \
                 output is a dylib",
                "the kernel loads a dylib itself — only the main executable carries \
                 LC_LOAD_DYLINKER: link an executable or drop the flag",
            ),
            OutputType::Bundle => (
                "-dylinker names the loader LC_LOAD_DYLINKER execs, but this \
                 output is a bundle",
                "the kernel loads a bundle itself — only the main executable carries \
                 LC_LOAD_DYLINKER: link an executable or drop the flag",
            ),
            _ => (
                "-dylinker names the loader LC_LOAD_DYLINKER execs, but the \
                 relocatable output carries no loader commands",
                "drop the flag or link an executable",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M29: the header-region floor is a packing decision — the
    // relocatable output plans no segments and carries its input
    // sections verbatim, so a named floor has nothing to land on. The
    // refusal rides here (not only on the driver surface and
    // `link_reloc`) so every caller pays it: a silently dropped knob
    // would claim a reserved region the output never carries.
    if (cfg.header_pad.is_some() || cfg.header_pad_max_install_names)
        && cfg.filetype == OutputType::Relocatable
    {
        return Err(LinkError::Layout {
            message: "-headerpad reserves the header region the load commands occupy, \
                      but the relocatable output plans no segments and carries its \
                      input sections verbatim — drop -headerpad or link a segmented \
                      output"
                .into(),
        });
    }
    // M28: the section-alignment floors are a packing-engine decision —
    // the relocatable output plans no segments and carries its input
    // sections verbatim, so a named floor has nothing to land on. The
    // refusal rides here (not only on the driver surface and
    // `link_reloc`) so every caller pays it: a silently dropped knob
    // would claim an alignment the output never carries.
    if !cfg.sect_aligns.is_empty() && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-sectalign names a packing-engine alignment floor, but the \
                      relocatable output plans no segments and carries its input \
                      sections verbatim — drop -sectalign or link a segmented output"
                .into(),
        });
    }
    // M27: the PIE decision is an executable decision — `MH_PIE` is
    // the executable-only bit (a dylib or a bundle is loaded by the
    // kernel itself, the relocatable output carries no loader
    // semantics), so a named `-no_pie` has no flag to clear elsewhere.
    // The refusal rides here (not only on the driver surface) so every
    // caller pays it: a silently dropped knob would claim a fixed
    // address space the caller did not ask for.
    if cfg.no_pie && cfg.filetype != OutputType::Execute {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Dylib => (
                "-no_pie clears the executable's MH_PIE flag, but this output \
                 is a dylib",
                "the kernel loads a dylib itself — MH_PIE is an executable-only \
                 bit: link an executable or drop the flag",
            ),
            OutputType::Bundle => (
                "-no_pie clears the executable's MH_PIE flag, but this output \
                 is a bundle",
                "the kernel loads a bundle itself — MH_PIE is an executable-only \
                 bit: link an executable or drop the flag",
            ),
            _ => (
                "-no_pie clears the executable's MH_PIE flag, but the relocatable \
                 output carries no loader semantics",
                "drop the flag or link an executable",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M122: the PIE positive-form twin — the `-pie` knob is the
    // explicit-decision mirror of the M27 `-no_pie` pair, and the same
    // executable-only contract holds (the kernel loads a dylib or a
    // bundle itself, the relocatable output carries no loader
    // semantics), so a named `-pie` has no bit to set elsewhere. The
    // refusal rides here (not only on the driver surface) so every
    // caller pays it: a silently dropped knob would claim a slid base
    // the caller did not ask for (the M27 refusal shape, mirrored
    // exactly).
    if cfg.pie && cfg.filetype != OutputType::Execute {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Dylib => (
                "-pie sets the executable's MH_PIE flag, but this output \
                 is a dylib",
                "the kernel loads a dylib itself — MH_PIE is an executable-only \
                 bit: link an executable or drop the flag",
            ),
            OutputType::Bundle => (
                "-pie sets the executable's MH_PIE flag, but this output \
                 is a bundle",
                "the kernel loads a bundle itself — MH_PIE is an executable-only \
                 bit: link an executable or drop the flag",
            ),
            _ => (
                "-pie sets the executable's MH_PIE flag, but the relocatable \
                 output carries no loader semantics",
                "drop the flag or link an executable",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M125: the CPU subtype override is a segmented-output decision —
    // the `mach_header_64.cpusubtype` word is the producer's to name
    // (an executable, a dylib or a bundle all carry the header the
    // layout emits), but the relocatable output's header is the input's,
    // verbatim (the M10 rung-1 contract — the object is itself a link
    // input, its header word rides untouched). The refusal rides here
    // (not only on the driver surface) so every caller pays it: a
    // silently dropped knob would claim an ALL subtype the object does
    // not carry (the M104/M105/M117 refusal shape, one header word
    // over). The knob is byte-identity on the segmented path (the
    // default already writes CPU_SUBTYPE_ARM64_ALL), so the refusal is
    // the only shape the knob can break.
    if cfg.force_cpusubtype_all && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-force_cpusubtype_ALL forces the output's cpusubtype to \
                      CPU_SUBTYPE_ARM64_ALL, but the relocatable output's header is \
                      the input's, verbatim — drop -force_cpusubtype_ALL or link a \
                      final image (an executable, a dylib or a bundle)"
                .into(),
        });
    }
    // M126: the output image's atomization decision — the relocatable
    // output's header is the input's, verbatim (the M10 rung-1 contract
    // — the object is itself a link input, its flags word rides
    // untouched), so a named `-allow_subsections_via_symbols` has no
    // header word to patch. The default (`false`) never refused before
    // (the pre-M126 shape), so the refusal fires only on the named
    // `true` face — the M104/M105/M117 refusal shape, one header word
    // over, mirrored here so no library caller can plan the shape
    // either.
    if cfg.subsections_via_symbols && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-allow_subsections_via_symbols sets the output's \
                      MH_SUBSECTIONS_VIA_SYMBOLS bit, but the relocatable output's \
                      header is the input's, verbatim — drop \
                      -allow_subsections_via_symbols or link a final image (an \
                      executable, a dylib or a bundle)"
                .into(),
        });
    }
    // M127: the dylib's export-interposability decision — the knob is a
    // dylib's decision (an executable's identity is `LC_MAIN` — the
    // kernel loads it; a bundle dlopens without an export table to
    // interpose; the relocatable output's header is the input's,
    // verbatim). The M104/M105/M117 refusal shape, mirrored here so no
    // library caller can plan the shape either. The default (`false`)
    // never refused before (the pre-M127 shape), so the refusal fires
    // only on the named `true` face.
    if cfg.interposable && cfg.filetype != OutputType::Dylib {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Execute => (
                "-interposable marks a dylib's exports as interposable, but \
                 this output is an executable",
                "an executable's identity is LC_MAIN (the kernel loads it), \
                 not an export table to interpose: link a dylib (-dylib) or \
                 drop -interposable",
            ),
            OutputType::Bundle => (
                "-interposable marks a dylib's exports as interposable, but \
                 this output is a bundle",
                "a bundle dlopens without an export table to interpose: link \
                 a dylib (-dylib) or drop -interposable",
            ),
            _ => (
                "-interposable marks a dylib's exports as interposable, but \
                 the relocatable output's header is the input's, verbatim",
                "drop -interposable or link a dylib",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M128: the app-extension-safe decision — the relocatable output's
    // header is the input's, verbatim (the M10 rung-1 contract — the
    // object is itself a link input, its flags word rides untouched),
    // so a named `-application_extension` has no header word to patch.
    // The default (`false`) never refused before (the pre-M128 shape),
    // so the refusal fires only on the named `true` face — the
    // M104/M105/M117 refusal shape, one header word over, mirrored here
    // so no library caller can plan the shape either.
    if cfg.application_extension && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-application_extension sets the output's \
                      MH_APP_EXTENSION_SAFE bit, but the relocatable output's \
                      header is the input's, verbatim — drop \
                      -application_extension or link a final image (an \
                      executable, a dylib or a bundle)"
                .into(),
        });
    }
    // M51: the stack-execution decision is an executable decision —
    // `MH_ALLOW_STACK_EXECUTION` is the executable-only bit (a dylib or
    // a bundle is loaded by the kernel itself, the relocatable output
    // carries no loader semantics), so a named
    // `-allow_stack_execute` has no stack to privilege elsewhere. The
    // refusal rides here (not only on the driver surface) so every
    // caller pays it: a silently dropped knob would claim an
    // executable stack the caller did not ask for (the same shape the
    // M27 PIE decision rides, one flag word over).
    if cfg.allow_stack_execute && cfg.filetype != OutputType::Execute {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Dylib => (
                "-allow_stack_execute sets the executable's MH_ALLOW_STACK_EXECUTION \
                 flag, but this output is a dylib",
                "the kernel loads a dylib itself — MH_ALLOW_STACK_EXECUTION is an \
                 executable-only bit: link an executable or drop the flag",
            ),
            OutputType::Bundle => (
                "-allow_stack_execute sets the executable's MH_ALLOW_STACK_EXECUTION \
                 flag, but this output is a bundle",
                "the kernel loads a bundle itself — MH_ALLOW_STACK_EXECUTION is an \
                 executable-only bit: link an executable or drop the flag",
            ),
            _ => (
                "-allow_stack_execute sets the executable's MH_ALLOW_STACK_EXECUTION \
                 flag, but the relocatable output carries no loader semantics",
                "drop the flag or link an executable",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M102: the bind-at-load decision is an executable decision —
    // `MH_BINDATLOAD` is the executable-only bit (dyld binds the exec'd
    // main executable's undefineds before `main` runs; a dylib's and a
    // bundle's binds ride their own loads and the relocatable output
    // carries no loader semantics), so a named `-bind_at_load` has no
    // load-time contract to promise elsewhere. The refusal rides here
    // (not only on the driver surface) so every caller pays it: a
    // silently dropped knob would claim a load-time bind the caller did
    // not ask for (the same shape the M27 PIE and M51 stack-execution
    // decisions ride, one flag word over).
    if cfg.bind_at_load && cfg.filetype != OutputType::Execute {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Dylib => (
                "-bind_at_load sets the executable's MH_BINDATLOAD flag, but this \
                 output is a dylib",
                "dyld binds a dylib's undefineds against its own load contract — \
                 MH_BINDATLOAD is an executable-only bit: link an executable or drop \
                 the flag",
            ),
            OutputType::Bundle => (
                "-bind_at_load sets the executable's MH_BINDATLOAD flag, but this \
                 output is a bundle",
                "dyld binds a bundle's undefineds against its own load contract — \
                 MH_BINDATLOAD is an executable-only bit: link an executable or drop \
                 the flag",
            ),
            _ => (
                "-bind_at_load sets the executable's MH_BINDATLOAD flag, but the \
                 relocatable output carries no loader semantics",
                "drop the flag or link an executable",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M110: the hidden mark composes with the weak/lazy kinds (their
    // command would drop either way — the hidden dylib rides no load
    // command), but the re-export obligation outranks it: a
    // `LC_REEXPORT_DYLIB` command is an identity obligation and its
    // REEXPORT nodes join the image's export trie naming a provider
    // dyld must load — a hidden re-export would publish trie nodes for
    // an image no load command ever loads (two-level clients bind into
    // a provider that cannot exist). The refusal rides here (not only
    // on the driver surface) so every caller pays it (the same shape
    // the M45 kind-obligation rule rides).
    if let Some(d) = cfg.dylibs.iter().find(|d| d.hidden && d.reexport) {
        return Err(LinkError::Layout {
            message: format!(
                "-hidden_library marks {} hidden (no load command), but the same dylib \
                 carries the re-export obligation: its REEXPORT nodes name a provider \
                 dyld must load through the command the hidden mark drops — the two \
                 marks contradict; keep the re-export (drop -hidden_library) or drop \
                 -reexport_library",
                d.install_name
            ),
        });
    }
    // M104: the symtab-shaping decision's drop face (`-x`) is a final
    // image decision — the relocatable output's symtab is the input's,
    // verbatim (an object carries its inputs' tables untouched; there
    // is no locals subrange to shape). The keep face is the default's
    // mirror and never refuses. The refusal rides here (not only on
    // the driver surface) so every caller pays it: a silently inert
    // drop would claim a shaped symtab the object cannot carry (the
    // same shape the M39 make-undefined and M40 export-trie refusals
    // ride on the relocatable path).
    // M111: the read-only-relocations policy is a final-image decision
    // — the relocatable output's sections are the input's, verbatim
    // (an object carries its inputs' relocation sites untouched; there
    // is no segment mapping for the policy to price). The non-default
    // faces refuse here (not only on the driver surface) so every
    // caller pays it: a silently inert policy would claim a protected
    // shape the object cannot carry (the M104/M105 refusal shape).
    if cfg.read_only_relocs != crate::resolve::ReadOnlyRelocsPolicy::Error
        && cfg.filetype == OutputType::Relocatable
    {
        return Err(LinkError::Layout {
            message: format!(
                "-read_only_relocs {} decides what a write into a read-only segment \
                 becomes, but the relocatable output's sections are the input's, \
                 verbatim — nothing to decide: drop -read_only_relocs or link an image \
                 (an executable, dylib or bundle)",
                cfg.read_only_relocs.flag_word()
            ),
        });
    }
    // M123: the weak-reference-mismatches policy is a final-image
    // decision — the relocatable output's references ride untouched (no
    // resolve walk prices them), so the advisory faces have no record to
    // derive and the default `error` is a no-op there (the M103/M111
    // pattern — the non-default faces are the refused ones). The
    // non-default faces refuse here (not only on the driver surface) so
    // every caller pays it: a silently inert policy would claim a record
    // the object cannot carry.
    if cfg.weak_reference_mismatches != crate::resolve::WeakReferenceMismatchesPolicy::Error
        && cfg.filetype == OutputType::Relocatable
    {
        return Err(LinkError::Layout {
            message: format!(
                "-weak_reference_mismatches {} records the weak/strong reference \
                 mismatch, but the relocatable output's references ride untouched — \
                 nothing to record: drop -weak_reference_mismatches or link an image \
                 (an executable, dylib or bundle)",
                cfg.weak_reference_mismatches.flag_word()
            ),
        });
    }
    if !cfg.keep_local_symbols && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-x drops the output's plain local symbols (the symtab's \
                      N_SECT & ~N_EXT rows), but the relocatable output's symtab is \
                      the input's, verbatim — nothing to shape: drop -x or link an \
                      image (an executable, dylib or bundle)"
                .into(),
        });
    }
    // M105: the debug-section suppression's `-S` face is a final image
    // decision — the relocatable output's sections are the input's,
    // verbatim (an object carries its inputs' sections untouched; there
    // is no debug classification to apply). The refusal rides here
    // (not only on the driver surface) so every caller pays it: a
    // silently inert strip would claim debug-free bytes the object
    // cannot carry (the same shape the M39 make-undefined and M40
    // export-trie refusals ride on the relocatable path).
    if cfg.strip_debug && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-S drops the output's debug sections (the __DWARF segments, the \
                      __debug_* and S_ATTR_DEBUG shapes), but the relocatable output's \
                      sections are the input's, verbatim — nothing to strip: drop -S or \
                      link an image (an executable, dylib or bundle)"
                .into(),
        });
    }
    // M115: the category-merging disable is a final-image decision —
    // the relocatable output's sections are the input's, verbatim (an
    // object carries its inputs' sections untouched; there is no
    // registration to fold). The refusal rides here (not only on the
    // driver surface and `link_reloc`) so every caller pays it: a
    // silently inert knob would claim a shape the object cannot carry
    // (the M104/M105 refusal shape).
    if !cfg.objc_category_merging && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-no_objc_category_merging keeps every category's registration \
                      verbatim, but the relocatable output's sections are the input's, \
                      verbatim already — nothing to disable: drop \
                      -no_objc_category_merging or link an image (an executable, dylib \
                      or bundle)"
                .into(),
        });
    }
    // M116: the common-symbol advisory is a resolve-record decision —
    // the relocatable output's symtab is the input's, verbatim (an
    // object carries its inputs' tables untouched; there is no
    // resolution landing to advise about — the M104/M105/M112 pattern).
    // The refusal rides here (not only on the driver surface and
    // `link_reloc`) so every caller pays it: a silently inert knob
    // would claim an advisory the object cannot carry.
    if cfg.warn_commons && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-warn_commons advises where every tentative definition resolved, \
                      but the relocatable output's symtab is the input's, verbatim — \
                      nothing to advise about: drop -warn_commons or link an image (an \
                      executable, dylib or bundle)"
                .into(),
        });
    }
    // M117: the init/term suppression is a final-image decision — the
    // relocatable output's sections are the input's, verbatim (an
    // object carries its inputs' sections untouched; there is no init
    // classification to apply). The refusal rides here (not only on the
    // driver surface and `link_reloc`) so every caller pays it: a
    // silently inert knob would claim an init-free shape the object
    // cannot carry (the M104/M105/M115 pattern).
    if cfg.no_inits && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-no_inits drops the output's init/term sections (the \
                      __mod_init_func, __mod_term_func and __init_offsets shapes), but \
                      the relocatable output's sections are the input's, verbatim — \
                      nothing to drop: drop -no_inits or link an image (an executable, \
                      dylib or bundle)"
                .into(),
        });
    }
    // M118: the dtrace DOF processing is a final-image decision — the
    // relocatable output's sections are the input's, verbatim (an object
    // carries its inputs' sections untouched; there is no DOF header to
    // validate at emit — the bytes ride as-is). The refusal rides here
    // (not only on the driver surface and `link_reloc`) so every caller
    // pays it: a silently inert knob would claim a DOF-validated shape
    // the object cannot carry (the M104/M105/M117 pattern).
    if cfg.dtrace && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-dtrace validates the output's __dtrace_dof (DOF) section \
                      headers and links them into the image, but the relocatable \
                      output's sections are the input's, verbatim — nothing to validate \
                      or assemble: drop -dtrace or link an image (an executable, dylib \
                      or bundle)"
                .into(),
        });
    }
    // M119: the dylib module contract is a final-image decision — the
    // relocatable output's symtab is the input's, verbatim (an object
    // carries its inputs' tables untouched; there is no LC_DYSYMTAB
    // module table to shape, no single-module escalation to apply — the
    // resolver's undefined walk rides the input's references verbatim).
    // The refusal rides here (not only on the driver surface and
    // `link_reloc`) so every caller pays it: a silently inert knob would
    // claim a single-module shape the object cannot carry (the
    // M104/M105/M117 pattern).
    if cfg.module_policy.is_single() && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-single_module shapes the output's LC_DYSYMTAB module table \
                      and escalates unresolved strong references, but the relocatable \
                      output's symtab is the input's, verbatim — nothing to shape or \
                      escalate: drop -single_module or link an image (an executable, \
                      dylib or bundle)"
                .into(),
        });
    }
    // M120: the explicit executable override is a final-image decision —
    // `-r`'s `MH_OBJECT` is the input's filetype verbatim (the object
    // preserves the input's shape; the driver's `-executable` arm leaves
    // `Relocatable` in place for this re-check to refuse). The refusal
    // rides here (not only on the driver surface and `link_reloc`) so every
    // caller pays it: a silently inert knob would claim an `MH_EXECUTE`
    // shape the object cannot carry (the M104/M105/M117 pattern).
    if cfg.executable && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-executable forces an MH_EXECUTE output, but the relocatable \
                      output's filetype is the input's, verbatim — the object preserves \
                      the input's shape: drop -executable or drop -r (link an image)"
                .into(),
        });
    }
    // M120: an executable's identity is `LC_MAIN`, never `LC_ID_DYLIB` —
    // the emit never writes the command for a non-dylib, so the contract
    // holds in the output either way; the re-check refuses an explicit
    // `-install_name` beside the override so the conflict names itself
    // rather than silently dropping the install name (the M48 dylib-only
    // re-check shape, one filetype over — the verifier's read-side
    // executable gate mirrors the contract on every `MH_EXECUTE`).
    if cfg.executable && cfg.install_name.is_some() {
        return Err(LinkError::Layout {
            message: "-executable forces an MH_EXECUTE output, but -install_name is a \
                      dylib contract (an executable's identity is LC_MAIN, never \
                      LC_ID_DYLIB) — drop -install_name or drop -executable (link a \
                      dylib for an install name)"
                .into(),
        });
    }
    // M121: the duplicate-symbol advisory is a final-image decision — the
    // relocatable output's symtab is the input's, verbatim (an object
    // carries its inputs' tables untouched; there is no resolution landing
    // to tally — the duplicate walk the advisory reads never runs on the
    // object path). The refusal rides here (not only on the driver surface
    // and `link_reloc`) so every caller pays it: a silently inert knob
    // would claim an advisory the object cannot carry (the M104/M105/M116
    // pattern).
    if cfg.warn_duplicate && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-warn_duplicate tallies the duplicate strong definitions found \
                      during resolve, but the relocatable output's symtab is the \
                      input's, verbatim — nothing to tally: drop -warn_duplicate or \
                      link an image (an executable, dylib or bundle)"
                .into(),
        });
    }
    // M136: the unused-dylib advisory names load-command riders — the
    // relocatable output carries no dylib load commands (an object's
    // undefineds stay open by design), so a named advisory would claim a
    // measurement the object cannot carry (the M104/M105/M116/M121
    // pattern).
    if cfg.warn_unused_dylibs && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-warn_unused_dylibs advises which input dylibs ride unbound, but \
                      the relocatable output carries no dylib load commands — nothing \
                      to advise about: drop -warn_unused_dylibs or link an image (an \
                      executable, dylib or bundle)"
                .into(),
        });
    }
    // M107: the non-default commons policies are final-image decisions —
    // the relocatable output's symtab is the input's, verbatim (an
    // object carries its inputs' tables untouched; there is no tentative
    // fate to decide). The default never refuses. The refusal rides
    // here (not only on the driver surface) so every caller pays it: a
    // silently inert policy would claim a resolved shape the object
    // cannot carry (the same shape the M104 symtab-shaping and M105
    // debug-suppression refusals ride on the relocatable path).
    if cfg.commons != crate::resolve::CommonsPolicy::UseDylibs
        && cfg.filetype == OutputType::Relocatable
    {
        return Err(LinkError::Layout {
            message: format!(
                "-commons {} decides a tentative definition's fate against the linked \
                 dylibs, but the relocatable output's symtab is the input's, verbatim — \
                 nothing to decide: drop -commons or link an image (an executable, dylib \
                 or bundle)",
                cfg.commons.flag_word()
            ),
        });
    }
    // M108: the non-default multiply-defined policies are final-image
    // decisions — the relocatable output's symtab is the input's,
    // verbatim (an object carries its inputs' symbol tables untouched;
    // there is no winner to decide about). The default never refuses
    // (the install site's escalation is the pre-M108 shape). The
    // refusal rides here (not only on the driver surface) so every
    // caller pays it: a silently inert policy would claim a decided
    // shape the object cannot carry (the M104/M105/M107 pattern).
    if cfg.multiply_defined != crate::resolve::MultiplyDefinedPolicy::Error
        && cfg.filetype == OutputType::Relocatable
    {
        return Err(LinkError::Layout {
            message: format!(
                "-multiply_defined {} decides which definition wins a duplicated name, but \
                 the relocatable output's symtab is the input's, verbatim — nothing to \
                 decide: drop -multiply_defined or link an image (an executable, dylib or \
                 bundle)",
                cfg.multiply_defined.flag_word()
            ),
        });
    }
    // M109: the warnings-as-errors exit decision is a final-image
    // decision — the relocatable output's shape is the input's,
    // verbatim, and every advisory face that would warn beside `-r` is
    // already refused there (the M103/M108 `-r` refusals), so there is
    // nothing left to elevate. The default never refuses (the
    // pre-M109 shape). The refusal rides here (not only on the driver
    // surface) so every caller pays it (the M104/M105/M107/M108
    // pattern).
    if cfg.fatal_warnings && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-fatal_warnings elevates the advisory faces' warnings to a failed \
                      link, but the relocatable output's shape is the input's, verbatim \
                      and every advisory face is already refused beside -r — nothing to \
                      elevate: drop -fatal_warnings or link an image (an executable, \
                      dylib or bundle)"
                .into(),
        });
    }
    // M133: the advisory faces' print-suppression decision is a
    // final-image decision — the relocatable output's shape is the
    // input's, verbatim, and every advisory face that would warn beside
    // `-r` is already refused there (the M103/M108 `-r` refusals), so
    // there is nothing left to suppress. The default never refuses (the
    // pre-M133 shape). The refusal rides here (not only on the driver
    // surface) so every caller pays it (the M109 pattern).
    if cfg.suppress_warnings && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-w suppresses the advisory faces' warnings, but the relocatable \
                      output's shape is the input's, verbatim and every advisory face \
                      is already refused beside -r — nothing to suppress: drop -w or \
                      link an image (an executable, dylib or bundle)"
                .into(),
        });
    }
    // M40: the export-trie suppression is an executable decision — a
    // main executable's trie is the `dlsym`/debugger surface (its dylib
    // partners bind into their own tries, never the exe's), while a
    // dylib's trie *is* the two-level contract its clients bind
    // through and a bundle's is the dlopen surface. The refusal rides
    // here (not only on the driver surface) so every caller pays it: a
    // silently dropped trie would hide the exports the caller's
    // clients resolve against.
    if !cfg.exported_symbols && cfg.filetype != OutputType::Execute {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Dylib => (
                "-no_exported_symbols drops the export trie, but this output is a dylib",
                "a dylib's trie IS the two-level contract its clients bind through: \
                 link an executable or drop the flag",
            ),
            OutputType::Bundle => (
                "-no_exported_symbols drops the export trie, but this output is a bundle",
                "a bundle's trie is the dlopen/dlsym surface its host resolves \
                 against: link an executable or drop the flag",
            ),
            _ => (
                "-no_exported_symbols drops the export trie, but the relocatable \
                 output carries no __LINKEDIT commands",
                "drop the flag or link an executable",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    // M40: the re-export conflict — the REEXPORT trie nodes ride the
    // export trie, so suppressing the trie silently breaks the
    // re-export contract (a client walking the image's exports would
    // miss every re-exported name). An explicitly named combination
    // that cannot apply is a refusal, never a silently dropped one.
    if !cfg.exported_symbols && cfg.dylibs.iter().any(|d| d.reexport) {
        return Err(LinkError::Layout {
            message: "-no_exported_symbols drops the export trie, but the link carries \
                      re-export dylibs whose REEXPORT nodes ride that trie — drop the \
                      re-export dylibs or drop -no_exported_symbols"
                .into(),
        });
    }
    // M24: an alias is an image-surface decision — the relocatable
    // output carries the input symtab verbatim, so a named pair has no
    // symtab row to grow. The refusal rides here (not only on the
    // driver surface) so every caller pays it: a silently dropped
    // alias would hide the name the caller asked to export.
    if !cfg.aliases.is_empty() && cfg.filetype == OutputType::Relocatable {
        return Err(LinkError::Layout {
            message: "-alias exports additional names through the image symtab, but the \
                      relocatable output carries the input symtab verbatim — drop -alias \
                      or link an image (executable, dylib, bundle)"
                .into(),
        });
    }
    // M25: only a bundle binds against a host — an executable is the
    // host of its own bundles, a dylib binds its own dylibs, and the
    // relocatable output opens its undefineds by design. The refusal
    // rides here (not only on the driver surface) so every caller pays
    // it: a silently dropped loader would turn the named binds into
    // link errors or flat lookups.
    if cfg.bundle_loader.is_some() && cfg.filetype != OutputType::Bundle {
        let (verdict, fix) = match cfg.filetype {
            OutputType::Execute => (
                "-bundle_loader binds a bundle against its host process, but this \
                 output is an executable",
                "drop -bundle_loader (an executable is the host) or link a bundle",
            ),
            OutputType::Dylib => (
                "-bundle_loader binds a bundle against its host process, but this \
                 output is a dylib",
                "drop -bundle_loader or link a bundle",
            ),
            _ => (
                "-bundle_loader binds a bundle against its host process, but the \
                 relocatable output opens its undefineds by design",
                "drop -bundle_loader or link a bundle",
            ),
        };
        return Err(LinkError::Layout {
            message: format!("{verdict} — {fix}"),
        });
    }
    let init_skip: std::collections::HashSet<(u32, usize)> =
        init_specs.iter().map(|s| (s.file, s.in_sect)).collect();
    // M117: the `-no_inits` suppression drops the init/term sections
    // entirely — they join the skip set (the M16 sentinel shape: no
    // bucket, no placed bytes, no fixup slots — the bucketing loop and
    // the live-slot counter read one set).
    let init_skip: std::collections::HashSet<(u32, usize)> = if cfg.no_inits {
        objects
            .iter()
            .enumerate()
            .flat_map(|(fi, obj)| {
                obj.sections
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| is_init_term_section(s.flags))
                    .map(move |(si, _)| (fi as u32, si))
            })
            .chain(init_skip)
            .collect()
    } else {
        init_skip
    };
    let init_entries: usize = init_specs
        .iter()
        .map(|s| (objects[s.file as usize].sections[s.in_sect].size / 8) as usize)
        .sum();
    // M115: the merge's class set — the base names the image's own
    // winners ride (the `_OBJC_CLASS_$_`/`_OBJC_METACLASS_$_` families
    // among the resolution's definitions). One collection, consumed by
    // the bucketing classification and the live-slot counter.
    let defined_class_bases: std::collections::HashSet<Vec<u8>> = res
        .definitions()
        .filter_map(|(id, _)| {
            crate::objc::class_family_base(interner.name(id).as_bytes()).map(<[u8]>::to_vec)
        })
        .collect();
    // ---- bucketing ---------------------------------------------------------
    let (mut buckets, mut bucket_of, _pre_strip_slots) = bucket_inputs(
        objects,
        res,
        interner,
        &init_skip,
        &cfg.renames,
        cfg.strip_debug,
        cfg.objc_category_merging,
        cfg.dtrace,
        &defined_class_bases,
    )?;
    // M2: GOT/stub synthesis needs (first-use scan over every relocation).
    let needs = scan_needs(objects, res, interner, live, cfg)?;
    // M10 rung 5, slice 2: the arm64 machine-code lanes cannot ride the
    // x86_64 family this rung — `__stubs`/`__objc_stubs` entries are
    // arm64 words (TDD §3.4), and the Branch26 callsites that plan them
    // have the GOT-indirect shape x86_64 clang emits instead
    // (`call *_sym@GOTPCREL(%rip)`). The lane refuses with the fix named
    // (the rung-4 conflict shape), never a silently arm64 stub in an
    // x86_64 header.
    if cfg.cpu == crate::cpu::CpuFamily::X86_64
        && (!needs.stubs.is_empty() || !needs.objc_stubs.is_empty())
    {
        return Err(LinkError::Layout {
            message: format!(
                "{} Branch26/objc callsite(s) plan __stubs/__objc_stubs entries, \
                 but the stub lanes emit arm64 machine code the x86_64 image \
                 cannot carry — call through the GOT (the *_sym@GOTPCREL(%rip) \
                 shape x86_64 clang emits) or link -arch arm64",
                needs.stubs.len() + needs.objc_stubs.len()
            ),
        });
    }
    // The fixups payload exists when *any* slot is planned: input pointer
    // slots (M1 rebases), synthesized GOT binds and POINTER_TO_GOT rebases.
    // The gate counts LIVE slots — the placement skips dead atoms, so
    // their pointer slots never reach the payload, and counting them
    // (the pre-fix gate read the section relocs pre-strip) would promise
    // a payload the link cannot build: a header-only `__chain_starts`
    // mirror beside no `LC_DYLD_CHAINED_FIXUPS` — exactly the shape the
    // verifier's own contract refuses. Without dead-strip the LiveSet is
    // inactive and every slot counts, byte-identical to the pre-fix gate.
    let fixup_slot_count = count_live_fixup_slots(objects, live, &init_skip);
    let has_fixups = fixup_slot_count > 0 || !needs.got.is_empty();
    let chains_floor = chained_fixups_min_minos(cfg.platform);
    let use_chains = cfg.fixup_chains && has_fixups && cfg.minos >= chains_floor;
    let chains_enabled = use_chains;
    // The layout debug gate: spans, not stderr (inert until a subscriber
    // installs — `pgr` does under PGR_INCREMENTAL_DEBUG/PGR_RESIDENT_DEBUG;
    // formerly a PGR_DEBUG_LAYOUT eprintln block, two env reads per link).
    // M10 rung 2 rides the same span: the platform and its per-platform
    // chained-fixups floor are on every fixup-shape event.
    tracing::debug!(
        fixup_chains = cfg.fixup_chains,
        has_fixups,
        slot_count = fixup_slot_count,
        got = needs.got.len(),
        platform = cfg.platform,
        chains_floor,
        minos = format!("{:#x}", cfg.minos),
        use_chains,
        "the layout's fixup shape"
    );
    for (i, o) in objects.iter().enumerate() {
        tracing::trace!(
            object = i,
            name = %o.name,
            relocs = ?o.sections.iter().map(|s| s.relocs.len()).collect::<Vec<_>>(),
            "the object's relocation spread"
        );
    }
    let fixup_lc_kind = if use_chains {
        FixupLc::Chained
    } else if has_fixups {
        FixupLc::DyldInfo
    } else {
        FixupLc::None
    };
    // M34: the compact-unwind carriage rides when any input carries
    // the `__LD,__compact_unwind` table (an entry-free corpus plans the
    // pre-M34 bytes). The section's exact size converges in the
    // placement fixed point — the same loop the `__chain_starts` size
    // rides — because the surviving-row set and the personality dedup
    // are a function of the strip and the fold the placements already
    // speak. M36: the suppression drops the section on the named
    // decision (the parse still validates the table — the knob is a
    // Pass-3 decision, never a parse blindfold).
    let emit_unwind = cfg.compact_unwind && objects.iter().any(|o| !o.compact_unwind.is_empty());
    let mut unwind_size = 0usize;
    prepare_buckets(
        &mut buckets,
        &mut bucket_of,
        SynthBuckets {
            chains: chains_enabled,
            got: !needs.got.is_empty(),
            stubs: !needs.stubs.is_empty(),
            unwind: emit_unwind,
            objc_stubs: !needs.objc_stubs.is_empty(),
        },
        &init_specs,
    );

    // ---- commons (name-sorted for deterministic allocation) ----------------
    let mut commons: Vec<(StringId, &Def)> = res
        .definitions()
        .filter(|(_, d)| d.rank == Rank::Common)
        .collect();
    commons.sort_by(|a, b| interner.bytes(a.0).cmp(interner.bytes(b.0)));

    // ---- placement fixed-point loop -----------------------------------------
    // Two convergence conditions: the `__chain_starts` size assumption (M2)
    // and the M6 veneer set — an out-of-range `Branch26` patch adds a veneer
    // spec, the next iteration places it, and the loop re-resolves. Both
    // converge fast (chain size twice; veneers typically one extra round).
    let mut chain_starts_size = 8usize;
    let mut veneers: Vec<crate::thunks::VeneerSpec> = Vec::new();
    let mut converged: Option<PlacedState> = None;
    let mut final_plan: Option<FixupPlan> = None;
    let mut final_dyld_info: Option<crate::dyld_info::DyldInfoPlan> = None;
    // M30: the data-in-code command's presence is a function of the
    // decision and the inputs alone (the stream itself translates
    // after placement) — computed once, shared by `place`'s sizing and
    // `build_header`'s assembly so the two never disagree.
    let emit_dice =
        cfg.data_in_code && !cfg.strip_debug && objects.iter().any(|o| !o.data_in_code.is_empty());
    for _ in 0..16 {
        let mut state = place(
            cfg,
            objects,
            &buckets,
            &bucket_of,
            &commons,
            chain_starts_size,
            &needs,
            fixup_lc_kind,
            live,
            fold,
            &veneers,
            interner,
            init_entries,
            emit_dice,
            unwind_size,
        )?;
        resolve_all(
            objects,
            &mut state,
            res,
            interner,
            cfg,
            fold,
            live,
            &init_specs,
        )?;
        // M6 veneer scan: every out-of-range branch site plans one veneer
        // (M47: the -no_branch_islands suppression refuses the site
        // instead).
        let new_specs = scan_branch_overflow(objects, &state, &veneers, cfg)?;
        let mut slots: Vec<FixupSlot> = Vec::new();
        for fp in &state.flat {
            for (off, kind) in &fp.piece.fixup_slots {
                let vaddr = fp.addr + u64::from(*off);
                if vaddr % 8 != 0 {
                    eprintln!(
                        "[PGR_DEBUG_FIXUP2] Unaligned fixup in piece: piece.file={:?}, piece.in_sect={}, piece.in_range={:?}, fp.addr={:#x}, off={}, vaddr={:#x}, kind={:?}",
                        fp.piece.file,
                        fp.piece.in_sect,
                        fp.piece.in_range,
                        fp.addr,
                        off,
                        vaddr,
                        kind
                    );
                }
                slots.push(FixupSlot { vaddr, kind: *kind });
            }
        }
        let segs: Vec<(u64, u64, u64)> = state
            .segments
            .iter()
            .map(|s| (s.vmaddr, s.vmsize, s.fileoff))
            .collect();
        let plan = if !has_fixups {
            // No pointer slots at all: no fixup metadata of either kind.
            // The plan still names the family the config asked for (M82:
            // the record's single source for the word family) — the CPU
            // family's derivation included (M10 rung 5, slice 2).
            FixupPlan {
                payload: Vec::new(),
                chain_word_format: chain_format,
                slot_words: Vec::new(),
                chain_starts: Vec::new(),
                slot_count: 0,
                imports: Vec::new(),
                import_names: Vec::new(),
                has_weak_binds: false,
                stable_keys: Vec::new(),
            }
        } else if chains_enabled {
            crate::fixups::plan_fixups_with_format(
                slots,
                &segs,
                image_base,
                family_page,
                interner,
                cfg.stable_imports.as_deref(),
                chain_format,
            )?
        } else {
            // M6 legacy: the classic opcode streams replace the chained
            // payload (no `__chain_starts`; slot bytes stay zero). The
            // import metadata (symtab/indirect construction reads it) is
            // built identically to the chained path.
            slots.sort_by_key(|s| s.vaddr);
            let (imports, import_names, has_weak, keys) =
                crate::fixups::build_import_table(&slots, interner);
            let stable_keys = keys
                .iter()
                .map(crate::fixups::import_key_identity)
                .collect();
            let info = crate::dyld_info::plan_dyld_info(slots, &segs, interner)?;
            if info.is_present() {
                final_dyld_info = Some(info.clone());
            }
            FixupPlan {
                payload: Vec::new(),
                chain_word_format: cfg.chain_word_format,
                slot_words: Vec::new(),
                chain_starts: Vec::new(),
                slot_count: 0,
                imports,
                import_names,
                has_weak_binds: has_weak || info.has_weak_binds,
                stable_keys,
            }
        };
        let actual = if chains_enabled {
            plan.chain_starts.len()
        } else {
            0
        };
        // M34: the unwind section's actual size — the synthesis `Pass 3`
        // just filled the piece with — against the reserved assumption.
        let actual_unwind = unwind_piece_len(&state);
        if actual == chain_starts_size && actual_unwind == unwind_size && new_specs.is_empty() {
            // Converged: patch the section sizes (they equal the
            // assumptions).
            if let Some(cs) = state
                .sections
                .iter_mut()
                .find(|s| s.name == "__chain_starts")
            {
                cs.size = actual as u64;
            }
            if let Some(cs) = state
                .sections
                .iter_mut()
                .find(|s| s.name == "__unwind_info")
            {
                cs.size = actual_unwind as u64;
                if let Some(p) = cs.pieces.first_mut() {
                    p.size = actual_unwind as u64;
                }
            }
            final_plan = Some(plan);
            converged = Some(state);
            break;
        }
        chain_starts_size = actual;
        unwind_size = actual_unwind;
        veneers.extend(new_specs);
    }
    let mut state = converged.ok_or(LinkError::Internal {
        message: "layout fixed point did not converge in 16 iterations".into(),
    })?;
    let fixups = final_plan.ok_or(LinkError::Internal {
        message: "fixup plan missing after convergence".into(),
    })?;
    // `None` for the chained path *and* for slot-less links; `Some` only
    // when classic streams carry bytes.
    let dyld_info = final_dyld_info;

    // ---- M111: the read-only-relocations policy ------------------------------
    // The target segment's `initprot` (from `-segprot` or the house
    // defaults) decides: a chained fixup or classic opcode whose slot
    // lands in a segment the initial mapping does not make writable is
    // the write dyld cannot perform at load time — the policy's
    // decision (the W^X contract's other half). The walk rides the
    // converged plan's own slot list, so the chained and the classic
    // shape price the same targets.
    let read_only_relocs = read_only_reloc_entries(cfg, &state, interner);
    if cfg.read_only_relocs == crate::resolve::ReadOnlyRelocsPolicy::Error {
        if let Some(first) = read_only_relocs.first() {
            return Err(LinkError::Layout {
                message: format!(
                    "-read_only_relocs error: a chained fixup or classic opcode targets a \
                     read-only segment and dyld cannot write the bind at load time (the \
                     M17 W^X contract) — {first}; move the slot to a writable segment, \
                     mark the reference weak, or relax the policy with -read_only_relocs \
                     warning|suppress"
                ),
            });
        }
    }
    let read_only_relocs = match cfg.read_only_relocs {
        crate::resolve::ReadOnlyRelocsPolicy::Error
        | crate::resolve::ReadOnlyRelocsPolicy::Suppress => Vec::new(),
        crate::resolve::ReadOnlyRelocsPolicy::Warning => read_only_relocs,
    };

    // ---- export visibility (M3, M14) -------------------------------------------
    // `-exported_symbols_list` restricts the surface to the names its
    // patterns select; `-unexported_symbols_list` removes names. Hidden
    // externals stay in the symtab as private externals (`N_PEXT`) —
    // ld64's behavior — and never reach the trie. M14 widens the lists
    // from exact names to `SymbolPattern`s (exact or `*` glob); the
    // M3 semantics are the all-exact form of the same contract.
    if !cfg.unexported.is_empty() || cfg.exported_only.is_some() {
        // The house observability convention: the contract line is
        // inert until a subscriber installs (the binaries do under
        // their debug envs).
        tracing::debug!(
            only = cfg.exported_only.as_ref().map_or(0, std::vec::Vec::len),
            hidden = cfg.unexported.len(),
            "export filter active; matching may be glob-widened, the M3 contract holds"
        );
    }
    let visible = |name: &[u8]| -> bool {
        crate::export_filter::is_export_visible(cfg.exported_only.as_deref(), &cfg.unexported, name)
    };

    // ---- symbol table ---------------------------------------------------------
    let symtab_ctx = SymtabContext {
        sections: &state.sections,
        addr_of: &state.addr_of,
        atom_addr: &state.atom_addr,
        live,
        fold,
        keep_private_externs: cfg.keep_private_externs,
        keep_local_symbols: cfg.keep_local_symbols,
        strip_debug: cfg.strip_debug,
        no_inits: cfg.no_inits,
    };
    let (mut symbols, dropped_locals) =
        build_symtab(objects, res, interner, &commons, &visible, &symtab_ctx);
    // `__mh_execute_header`: the image's own exported header symbol (ld64
    // and lld both emit it; the M2 trie lists it).
    // `link()` always interns the name; direct `layout()` callers without
    // it simply skip the entry.
    let text_vmaddr = state
        .segments
        .iter()
        .find(|s| s.name == "__TEXT")
        .map_or(image_base, |s| s.vmaddr);
    let mh_header_sect = state
        .sections
        .iter()
        .position(|s| s.seg_name == "__TEXT" && s.size > 0)
        .map_or(1, |i| (i + 1) as u8);
    if let Some(id) = interner.lookup(b"__mh_execute_header") {
        if visible(b"__mh_execute_header") {
            symbols.push(OutputSymbol {
                name: id,
                n_type: N_EXT | N_SECT,
                n_sect: mh_header_sect,
                n_desc: REFERENCED_DYNAMICALLY,
                value: text_vmaddr,
                external: true,
            });
        }
    }

    // M24 symbol aliases: one defined-external row per `-alias` pair at
    // the definition's section/value/n_desc (the trie walk below picks
    // them up like any other definition — both names resolve to one
    // body). The refusals ride here so every caller pays them: an alias
    // of a name no input defines would silently drop the export, and an
    // alias name already carried by the symtab or the import table
    // would break the one-row-per-external-name contract (dyld and the
    // debuggers read the first row — the second is a different symbol
    // wearing the same name). An earlier alias is itself a definition —
    // ld64's alias-of-alias shape — so the target map grows with every
    // named alias.
    if !cfg.aliases.is_empty() {
        let mut defined: std::collections::HashMap<u32, (u8, u16, u64)> = symbols
            .iter()
            .filter(|s| s.external && s.n_type & pgr_format::consts::N_TYPE == N_SECT)
            .map(|s| (s.name.0, (s.n_sect, s.n_desc, s.value)))
            .collect();
        let imported: std::collections::HashSet<u32> = fixups
            .import_names
            .split(|&b| b == 0)
            .filter(|n| !n.is_empty())
            .filter_map(|n| interner.lookup(n).map(|id| id.0))
            .collect();
        let mut alias_rows: Vec<OutputSymbol> = Vec::with_capacity(cfg.aliases.count());
        for alias in &cfg.aliases {
            let alias_name = alias.alias().as_bytes();
            // The export filter owns the surface (M3/M14): a name the
            // filter hides rides the symtab as `N_PEXT` for a real
            // definition — an alias row has no definition to hide, so
            // the filter-hidden alias simply does not land (the same
            // convention the `__mh_execute_header` row rides).
            if !visible(alias_name) {
                continue;
            }
            let Some(alias_id) = interner.lookup(alias_name) else {
                return Err(LinkError::Internal {
                    message: format!(
                        "alias name {} missing from the interner batch",
                        alias.alias()
                    ),
                });
            };
            let Some(target) = interner
                .lookup(alias.definition().as_bytes())
                .and_then(|id| defined.get(&id.0).copied())
            else {
                return Err(LinkError::Layout {
                    message: format!(
                        "-alias {}: the definition {} is not defined by any input — \
                         check the spelling (the alias must name an in-image definition, \
                         not a dylib export)",
                        alias.alias(),
                        alias.definition()
                    ),
                });
            };
            if defined.contains_key(&alias_id.0) || imported.contains(&alias_id.0) {
                return Err(LinkError::Layout {
                    message: format!(
                        "-alias {}: the name is already carried by the image's symbol \
                         surface — one symtab row per external name; pick a name no \
                         input defines or references",
                        alias.alias()
                    ),
                });
            }
            let (n_sect, n_desc, value) = target;
            defined.insert(alias_id.0, (n_sect, n_desc, value));
            alias_rows.push(OutputSymbol {
                name: alias_id,
                n_type: N_EXT | N_SECT,
                n_sect,
                n_desc,
                value,
                external: true,
            });
        }
        symbols.extend(alias_rows);
    }

    // Undefined externals (dylib exports + dynamic lookups), in import
    // order — the two-level ordinals live in `n_desc` (TDD §3.3).
    let mut undef_syms: Vec<OutputSymbol> = Vec::new();
    for imp in &fixups.imports {
        // The import table's name pool order matches `imports`; recover the
        // name from the pool to re-intern.
        let name = fixups
            .import_names
            .get(imp.name_offset as usize..)
            .and_then(|rest| {
                let end = rest.iter().position(|&b| b == 0)?;
                Some(&rest[..end])
            })
            .unwrap_or(b"");
        let Some(id) = interner.lookup(name) else {
            return Err(LinkError::Internal {
                message: format!(
                    "import name {} missing from the interner",
                    String::from_utf8_lossy(name)
                ),
            });
        };
        // M110: the ordinals name the *emitted* command list — the
        // non-hidden dylibs (a hidden dylib rides no command and was
        // never in the ordinal space; the check's bound is the list
        // dyld walks).
        let visible_dylibs = res.dylibs().iter().filter(|d| !d.hidden).count();
        let desc = if imp.lib_ordinal > visible_dylibs as u16
            && imp.lib_ordinal < BIND_SPECIAL_DYLIB_FLAT_LOOKUP
        {
            return Err(LinkError::Internal {
                message: "import ordinal outside the LC_LOAD_DYLIB list".into(),
            });
        } else {
            (imp.lib_ordinal << 8) | (u16::from(imp.weak_import) * N_WEAK_REF)
        };
        undef_syms.push(OutputSymbol {
            name: id,
            n_type: N_EXT | N_UNDF,
            n_sect: 0,
            n_desc: desc,
            value: 0,
            external: true,
        });
    }
    // One symtab entry per undefined name (multiple addends of one name
    // share the entry; the first import's ordinal wins).
    let mut undef_seen: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    for u in &undef_syms {
        if undef_seen.insert(u.name.0) {
            symbols.push(u.clone());
        }
    }

    let n_locals = symbols.iter().filter(|s| !s.external).count();
    let n_defs = symbols
        .iter()
        .filter(|s| s.external && s.n_type & pgr_format::consts::N_TYPE != N_UNDF)
        .count();
    let n_undef = symbols
        .iter()
        .filter(|s| s.external && s.n_type & pgr_format::consts::N_TYPE == N_UNDF)
        .count();

    // ---- string table (dedup by interned name, emission order) ----------------
    let mut strtab: Vec<u8> = vec![0];
    let mut str_by_id: std::collections::BTreeMap<u32, u32> = std::collections::BTreeMap::new();
    for sym in &symbols {
        str_by_id.entry(sym.name.0).or_insert_with(|| {
            let o = strtab.len() as u32;
            strtab.extend_from_slice(interner.bytes(sym.name));
            strtab.push(0);
            o
        });
    }

    // Per-symbol string-table offsets (emit writes n_strx from these).
    let str_offsets: Vec<u32> = symbols.iter().map(|sym| str_by_id[&sym.name.0]).collect();

    // ---- function starts ---------------------------------------------------------
    // M104: the stream still covers the local functions — the source
    // chains the plain-local rows the `-x` face dropped from the symtab
    // (ld64 strips the symtab rows, never the start addresses).
    let func_starts = build_func_starts(cfg, &state.sections, &symbols, &dropped_locals);

    // ---- data-in-code carriage (M30) --------------------------------------------
    // The inputs' `LC_DATA_IN_CODE` streams translated onto the output
    // `__TEXT`-relative offsets — the same atom map the symbols ride —
    // and encoded for the `__LINKEDIT` slot that follows function
    // starts (the TDD §8.2 order).
    let data_in_code = build_data_in_code(cfg, objects, &state);

    // ---- indirect symbol table (M2): __got slots then __stubs slots ------
    // Entries name the symtab entry each pointer slot stands for (TDD
    // §3.3); `INDIRECT_SYMBOL_LOCAL` covers slots that only rebase.
    // (Hash map: O(1) lookups keep the pass linear in the M4 shapes.)
    let mut sym_index: std::collections::HashMap<u32, u32> =
        std::collections::HashMap::with_capacity(symbols.len());
    for (i, s) in symbols.iter().enumerate() {
        sym_index.entry(s.name.0).or_insert(i as u32);
    }
    let mut indirect_syms: Vec<u32> = Vec::new();
    for id in &needs.got {
        match sym_index.get(&id.0) {
            Some(i) => indirect_syms.push(*i),
            None => indirect_syms.push(INDIRECT_SYMBOL_LOCAL),
        }
    }
    for id in &needs.stubs {
        match sym_index.get(&id.0) {
            Some(i) => indirect_syms.push(*i),
            None => indirect_syms.push(INDIRECT_SYMBOL_LOCAL),
        }
    }
    // M6/D-R3: `__objc_stubs` indirect entries — one per stub, naming
    // the `_objc_msgSend$<selector>` callsite's symtab row (the
    // undefined the stub resolves). A callsite no symtab row carries
    // (stripped under `-x`) rides `INDIRECT_SYMBOL_LOCAL`, the same
    // convention `__stubs` uses for its locals.
    for id in &needs.objc_stubs {
        match sym_index.get(&id.0) {
            Some(i) => indirect_syms.push(*i),
            None => indirect_syms.push(INDIRECT_SYMBOL_LOCAL),
        }
    }

    // ---- export trie (M3 full trie) -----------------------------------------
    // Defined externs (visible ones) + `__mh_execute_header` carry regular
    // addresses; `-reexport_library` exports become REEXPORT nodes with the
    // dylib's 1-based ordinal. Local definitions shadow re-exports of the
    // same name (the trie builder keeps the first of each equal name).
    // M40: the `-no_exported_symbols` suppression never runs the walk —
    // the bytes ride empty (the plan's `trie_off` takes the absent
    // sentinel, the command drops in the header assembly).
    let mut exports: Vec<crate::trie::Export> = Vec::new();
    if cfg.exported_symbols {
        for sym in &symbols {
            if !sym.external || sym.n_type & N_SECT == 0 {
                continue;
            }
            let name = interner.bytes(sym.name);
            if !visible(name) {
                continue;
            }
            let flags = u32::from(sym.n_desc & N_WEAK_DEF != 0)
                * crate::trie::EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION;
            exports.push(crate::trie::Export {
                name,
                info: crate::trie::ExportInfo::Regular {
                    flags,
                    address: sym.value,
                },
            });
        }
        for (ord, d) in cfg.dylibs.iter().enumerate() {
            if !d.reexport {
                continue;
            }
            for name in &d.exports {
                if !visible(name) {
                    continue;
                }
                exports.push(crate::trie::Export {
                    name,
                    info: crate::trie::ExportInfo::Reexport {
                        ordinal: u64::try_from(ord + 1).unwrap_or(1),
                        imported_name: b"",
                    },
                });
            }
        }
    }
    let trie = if cfg.exported_symbols {
        crate::trie::build(&mut exports, image_base)?
    } else {
        Vec::new()
    };
    let has_reexports = cfg.dylibs.iter().any(|d| d.reexport);

    // ---- entry (executables only; dylibs/bundles have no LC_MAIN) --------------
    let entryoff = if cfg.filetype.is_executable() {
        let entry_id = interner
            .lookup(cfg.entry_symbol.as_bytes())
            .ok_or(LinkError::Symbol {
                name: cfg.entry_symbol.clone(),
                message: format!(
                    "entry symbol \"{}\" is not defined by any input",
                    cfg.entry_symbol
                ),
            })?;
        let entry_vaddr = state
            .def_addr
            .get(&entry_id.0)
            .copied()
            // The dylib-defined entry rides its synthesized stub (the
            // scan planned it above); `LC_MAIN` points at the stub.
            .or_else(|| state.stub_addr.get(&entry_id.0).copied())
            .ok_or(LinkError::Symbol {
                name: cfg.entry_symbol.clone(),
                message: format!(
                    "entry symbol \"{}\" is not defined by any input",
                    cfg.entry_symbol
                ),
            })?;
        entry_vaddr - image_base
    } else {
        0
    };

    // ---- M48/M98: the dylib initializer and terminator (dylibs only;
    // the re-checks above refused every other kind) — each name resolves
    // like the entry seam's, and the addresses ride the SAME
    // `LC_ROUTINES_64` (M48's `init_address` at byte 8, M98's
    // `term_address` at byte 16 — the legacy `init_module` slot, a
    // fixed-point layout having no module table; dyld's "address of
    // initialization routine" and the unload-time terminator beside it,
    // the image-space vaddrs, not `__TEXT` offsets like `LC_MAIN`'s
    // `entryoff`).
    let resolve_dylib_addr = |name: Option<&str>, role: &str| -> Result<Option<u64>, LinkError> {
        match name {
            Some(name) => {
                let id = interner.lookup(name.as_bytes()).ok_or(LinkError::Symbol {
                    name: name.to_string(),
                    message: format!("{role} symbol \"{name}\" is not defined by any input"),
                })?;
                let vaddr = state
                    .def_addr
                    .get(&id.0)
                    .copied()
                    .ok_or(LinkError::Symbol {
                        name: name.to_string(),
                        message: format!("{role} symbol \"{name}\" is not defined by any input"),
                    })?;
                Ok(Some(vaddr))
            }
            None => Ok(None),
        }
    };
    // M117: the suppression drops the command beside `-no_inits` — no
    // init/term machinery remains for `LC_ROUTINES_64` to name (the
    // resolution never runs, so an unresolvable `-init`/`-term` name is
    // not a refusal: the command it would ride does not exist).
    let init_addr = if cfg.no_inits {
        None
    } else {
        resolve_dylib_addr(cfg.init_symbol.as_deref(), "init")?
    };
    let term_addr = if cfg.no_inits {
        None
    } else {
        resolve_dylib_addr(cfg.term_symbol.as_deref(), "term")?
    };

    // ---- __LINKEDIT chunks + signature sizing --------------------------------------
    let fixup_payload_size = if fixups.slot_count > 0 && chains_enabled {
        fixups.payload.len()
    } else {
        0
    };
    let dyld_rebase_size = dyld_info.as_ref().map_or(0, |d| {
        if d.rebase.is_empty() {
            0
        } else {
            d.rebase.len()
        }
    });
    let dyld_bind_size = dyld_info
        .as_ref()
        .map_or(0, |d| if d.bind.is_empty() { 0 } else { d.bind.len() });
    let le_idx = state
        .segments
        .iter()
        .position(|s| s.name == "__LINKEDIT")
        .ok_or(LinkError::Internal {
            message: "no __LINKEDIT segment".into(),
        })?;
    let mut cur = state.segments[le_idx].fileoff;
    let take = |size: usize, align: u64, cur: &mut u64| {
        *cur = cur.div_ceil(align) * align;
        let at = *cur;
        *cur += size as u64;
        at
    };
    let fixup_payload_off = if fixup_payload_size > 0 {
        take(fixup_payload_size, 8, &mut cur)
    } else {
        0
    };
    // M6 classic streams occupy the fixup payload's LINKEDIT slot.
    let dyld_rebase_off = if dyld_rebase_size > 0 {
        take(dyld_rebase_size, 8, &mut cur)
    } else {
        0
    };
    let dyld_bind_off = if dyld_bind_size > 0 {
        take(dyld_bind_size, 8, &mut cur)
    } else {
        0
    };
    // M40: the suppression takes no LINKEDIT slot at all — `trie_off`
    // rides the absent sentinel (`0`, the convention every `__LINKEDIT`
    // offset field shares) instead of aligning the cursor past an
    // empty chunk.
    let trie_off = if trie.is_empty() {
        0
    } else {
        take(trie.len(), 4, &mut cur)
    };
    let func_off = if func_starts.is_empty() {
        0
    } else {
        take(func_starts.len(), 4, &mut cur)
    };
    let dice_off = if data_in_code.is_empty() {
        0
    } else {
        take(data_in_code.len(), 4, &mut cur)
    };
    let sym_off = take(symbols.len() * 16, 8, &mut cur);
    let str_off = take(strtab.len(), 8, &mut cur);
    let indirect_off = take(indirect_syms.len() * 4, 4, &mut cur);
    // M119: under -single_module the dylib carries one LC_DYSYMTAB module
    // table entry (the whole image as one module — the 56-byte
    // `DylibModule64` whose `ilocalsym`/`nlocalsym`/`iextdefsym`/
    // `nextdefsym` subranges mirror the LC_DYSYMTAB's locals/extdefs).
    // The module table is dylib-only (executables and bundles keep the
    // legacy `nmodtab = 0` shape — ld64's module table is a dylib
    // contract); the default -multi_module plans no table (the pre-M119
    // bytes, `modtab_off = 0`). The absent sentinel rides the `0`
    // convention every __LINKEDIT offset field shares — no `take` call,
    // no cursor advance on the empty face.
    let (modtab_off, module_table, nmodtab) =
        if cfg.module_policy.is_single() && cfg.filetype == OutputType::Dylib {
            // 8-aligned: `DylibModule64` carries a trailing `u64`
            // (`objc_module_info_addr`), so the verifier's `bytemuck`
            // cast requires 8-byte alignment — the producer's own gate.
            let off = take(
                core::mem::size_of::<pgr_format::DylibModule64>(),
                8,
                &mut cur,
            );
            (off, module_table_entry(n_locals, n_defs), 1)
        } else {
            (0, Vec::new(), 0)
        };
    let (sig_off, sig_size, file_size) = if cfg.adhoc {
        // M9 tier-2a (§7.3 "Rebuild LINKEDIT pieces that changed — each is
        // a local edit when slack exists"): with slack active, the chunk
        // stream gets a tail reservation before the signature — the first
        // slack link reserves [`LINKEDIT_SLACK`] bytes, and an anchored
        // relink keeps the boundary while the chunks grow into the gap
        // (symtab entries, import-table growth, longer strings). Chunks
        // beyond the reservation move the boundary and the ladder observes
        // it. Without slack the boundary hugs the chunks exactly (the v1.0
        // bytes, bit-for-bit).
        let raw = match (cfg.layout_slack.is_some(), cfg.sig_anchor) {
            (true, Some(anchor)) if cur <= anchor => anchor,
            (true, None) => cur + LINKEDIT_SLACK,
            (_, _) => cur,
        };
        let aligned = raw.div_ceil(16) * 16;
        let nblocks = aligned.div_ceil(4096);
        let ident_padded = align_up_usize(cfg.ident.len() + 1, 4);
        let dir_len = 88 + ident_padded + (nblocks as usize) * 32;
        let blob = align_up_usize(12 + 8 + dir_len, 8) as u64;
        (aligned, blob, aligned + blob)
    } else {
        (0, 0, cur)
    };

    // __LINKEDIT covers through EOF (§8: verifier asserts this).
    let le_size = file_size - state.segments[le_idx].fileoff;
    state.segments[le_idx].filesize = le_size;
    state.segments[le_idx].vmsize = le_size.max(family_page).div_ceil(family_page) * family_page;
    let text_vmsize = state
        .segments
        .iter()
        .find(|s| s.name == "__TEXT")
        .map_or(0, |s| s.vmsize);

    // ---- header + load commands -----------------------------------------------------
    let header_inputs = HeaderInputs {
        filetype: cfg.filetype,
        sym_off,
        nsyms: symbols.len(),
        str_off,
        strsize: strtab.len(),
        n_locals,
        n_defs,
        n_undef,
        indirect_off,
        indirect_count: indirect_syms.len(),
        modtab_off,
        nmodtab,
        fixup_off: fixup_payload_off,
        fixup_size: fixup_payload_size,
        dyld_rebase_off,
        dyld_rebase_size,
        dyld_bind_off,
        dyld_bind_size,
        trie_off,
        trie_len: trie.len(),
        func_off,
        func_len: func_starts.len(),
        emit_dice,
        dice_off,
        dice_len: data_in_code.len(),
        sig_off,
        sig_size,
        entryoff,
        install_name: cfg.install_name.clone(),
        current_version: cfg.current_version,
        compatibility_version: cfg.compatibility_version,
        dylibs: cfg.dylibs.clone(),
        rpaths: cfg.rpaths.clone(),
        source_version: cfg.source_version,
        flat_namespace: cfg.flat_namespace,
        binds_to_weak: fixups.has_weak_binds || res.any_weak_bind(objects),
        weak_defines: res.definitions().any(|(_, d)| d.weak) || cfg.dylibs.iter().any(|d| d.weak),
        has_reexports,
        dead_strippable: cfg.dead_strippable,
        init_addr,
        term_addr,
    };
    let (header_bytes, uuid_at, entryoff_at) =
        build_header(cfg, &state.segments, &state.sections, &header_inputs)?;

    // The coalescing + D8 tables read the placed state before it moves into
    // the Layout.
    let runs = coalesce_runs(&state.sections);
    let resolved = build_resolved_tables(
        objects,
        &state.addr_of,
        &state.def_addr,
        res,
        &state.atom_addr,
        fold,
    );

    // M11: the advisory's data — entries whose rank landed on no piece.
    let order_unmatched = match &cfg.symbol_order {
        Some(order) => order
            .entries()
            .iter()
            .enumerate()
            .filter(|(idx, _)| !state.order_matched.contains(idx))
            .map(|(_, e)| e.symbol.clone().into_bytes())
            .collect(),
        None => Vec::new(),
    };

    // M91: the cstring advisory's data — rank entries whose content
    // matched no placed literal (the same face, the literal's wording).
    let cstring_order_unmatched = match &cfg.cstring_order {
        Some(ranks) => ranks
            .entries()
            .iter()
            .enumerate()
            .filter(|(idx, _)| !state.cstring_matched.contains(idx))
            .map(|(_, e)| e.clone())
            .collect(),
        None => Vec::new(),
    };

    Ok(Layout {
        ident: cfg.ident.clone(),
        uuid_source: cfg.uuid_source,
        named_uuid: cfg.named_uuid,
        dtrace: cfg.dtrace,
        module_policy: cfg.module_policy,
        module_table,
        filetype: cfg.filetype.filetype(),
        image_base,
        order_unmatched,
        cstring_order_unmatched,
        read_only_relocs,
        segments: state.segments,
        sections: state.sections,
        linkedit: LinkeditPlan {
            fixup_payload_off,
            fixup_payload_size,
            trie_off,
            trie_size: trie.len(),
            func_starts_off: func_off,
            func_starts_size: func_starts.len(),
            data_in_code_off: dice_off,
            data_in_code_size: data_in_code.len(),
            sym_off,
            sym_size: symbols.len() * 16,
            str_off,
            str_size: strtab.len(),
            indirect_off,
            indirect_size: indirect_syms.len() * 4,
            modtab_off,
            uuid_at,
            sig_off,
            sig_size,
            dyld_rebase_off,
            dyld_rebase_size,
            dyld_bind_off,
            dyld_bind_size,
        },
        dyld_info,
        header_bytes,
        entryoff_at,
        file_size,
        entryoff,
        text_vmsize,
        symbols,
        trie,
        func_starts,
        data_in_code,
        strtab,
        str_offsets,
        indirect_syms,
        fixups,
        runs,
        resolved,
    })
}

/// Copy-run coalescing (M4, perf doc §4.3): merge consecutive byte-carrying
/// pieces that are adjacent in *both* the input object and the output image
/// into one [`CopyRun`]. Without dead-strip or ordering (M5) a whole input
/// section is already one piece, so runs stay section-granular; the merge
/// pays off as soon as pieces multiply (commons adjacency, M5 splits).
fn coalesce_runs(sections: &[PlacedSection]) -> Vec<CopyRun> {
    let mut runs: Vec<CopyRun> = Vec::new();
    for s in sections {
        if s.zerofill {
            continue;
        }
        for p in &s.pieces {
            if p.zerofill || p.synth.is_some() || p.in_range.is_empty() {
                continue;
            }
            let dst = s.file_off + p.offset;
            match runs.last_mut() {
                Some(last)
                    if last.file == p.file
                        && last.src.end == p.in_range.start
                        && last.dst + (last.src.end - last.src.start) == dst =>
                {
                    last.src.end = p.in_range.end;
                }
                _ => runs.push(CopyRun {
                    file: p.file,
                    src: p.in_range.clone(),
                    dst,
                }),
            }
        }
    }
    // Sections arrive in file order, so `runs` is already dst-sorted; sort
    // anyway to keep the invariant local to this function.
    runs.sort_by_key(|r| r.dst);
    runs
}

/// Materializes the per-file D8 resolution tables (perf doc §3 D8): a
/// sequential, prefetch-friendly parallel pass over the objects writing the
/// final vaddr of every input symbol and section. The relocation scan then
/// reads one file-local array instead of walking global maps. Commons
/// (which carry no input section) resolve through the placed `__common`
/// piece addresses in `def_addr`.
fn build_resolved_tables(
    objects: &[InputObject],
    addr_of: &std::collections::HashMap<(u32, usize), u64>,
    def_addr: &std::collections::BTreeMap<u32, u64>,
    res: &Resolution,
    atom_addr: &std::collections::HashMap<(u32, usize), Vec<(u64, u64)>>,
    fold: &crate::icf::FoldPlan,
) -> Vec<ResolvedFile> {
    // Commons resolve through the `__common` pieces; carry their final
    // addresses per (file, sym) so the flat tables cover every definition.
    let mut common_addr: Vec<Vec<(usize, u64)>> = vec![Vec::new(); objects.len()];
    for (id, def) in res.definitions() {
        if def.rank == Rank::Common
            && def.section.is_none()
            && let Some(&addr) = def_addr.get(&id.0)
            && let Some(slot) = common_addr.get_mut(def.file.0 as usize)
        {
            slot.push((def.sym, addr));
        }
    }
    objects
        .par_iter()
        .zip(common_addr)
        .map(|(obj, commons)| {
            let mut syms: Vec<u64> = vec![0; obj.symbols.len()];
            for (i, sym) in obj.symbols.iter().enumerate() {
                if let Some(sect) = sym.section {
                    // M5/D1: atom-aware when the section split into pieces;
                    // M6 ICF: folded atoms redirect to the canonical copy.
                    if let Some(vaddr) = fold_aware_addr(
                        fold, objects, atom_addr, addr_of, obj.file.0, sect, sym.value,
                    ) {
                        syms[i] = vaddr;
                    }
                }
            }
            for (sym_idx, addr) in commons {
                syms[sym_idx] = addr;
            }
            let sects: Vec<u64> = (0..obj.sections.len())
                .map(|idx| addr_of.get(&(obj.file.0, idx)).copied().unwrap_or(0))
                .collect();
            ResolvedFile {
                syms: syms.into_boxed_slice(),
                sects: sects.into_boxed_slice(),
            }
        })
        .collect()
}

/// The containing atom's start of `off` (None for un-atomized lookups).
fn containing_atom_start(obj: &InputObject, sect: usize, off: u64) -> Option<u64> {
    let ranges = obj.atoms_of(sect);
    if ranges.is_empty() {
        return None;
    }
    let idx = ranges.partition_point(|r| r.start <= off).saturating_sub(1);
    ranges.get(idx).map(|r| r.start)
}

/// M6 ICF: the address of `(file, sect, value)`. Symbols inside folded
/// atoms resolve to the canonical copy's address with the in-atom offset
/// preserved; everything else takes the plain atom/section path.
fn fold_aware_addr(
    fold: &crate::icf::FoldPlan,
    objects: &[InputObject],
    atom_addr: &std::collections::HashMap<(u32, usize), Vec<(u64, u64)>>,
    addr_of: &std::collections::HashMap<(u32, usize), u64>,
    file: u32,
    sect: usize,
    value: u64,
) -> Option<u64> {
    if !fold.is_empty()
        && let Some(obj) = objects.get(file as usize)
        && let Some(atom_start) = containing_atom_start(obj, sect, value)
        && let Some((cf, cs, cstart)) = fold.canonical_of(file, sect, atom_start)
    {
        if let Some(atoms) = atom_addr.get(&(cf, cs)) {
            let idx = atoms
                .partition_point(|(start, _)| *start <= cstart)
                .saturating_sub(1);
            if let Some(&(start, out)) = atoms.get(idx)
                && start == cstart
            {
                return Some(out + (value - atom_start));
            }
        }
        // The canonical atom is missing from placement: a folded atom whose
        // canonical copy was not placed — a resolution bug upstream.
        return None;
    }
    atom_or_section_addr(atom_addr, addr_of, file, sect, value)
}

/// One D4 mergeable literal instance — a `__cstring` string atom or a
/// 4/8/16-byte literal atom of one input section, with the canonical
/// instance it resolves to (itself when no earlier live copy exists). The
/// piece list carries only canonical instances; every instance gets an
/// `atom_addr` remap entry so references into duplicates land on the
/// single output copy. M131 widens the M5 cstring-only record to the full
/// D4 literal set (`S_CSTRING_LITERALS`, `S_4BYTE_LITERALS`,
/// `S_8BYTE_LITERALS`, `S_16BYTE_LITERALS`) — the struct is content-blind,
/// so the fixed-width literals ride the same machinery unchanged.
#[derive(Debug, Clone)]
pub struct CStringInstance {
    /// Owning input file.
    pub file: u32,
    /// Input section index.
    pub sect: usize,
    /// Section-relative start of the string (the atom start).
    pub start: u64,
    /// Section-relative end (past the NUL).
    pub end: u64,
    /// Index of the canonical instance in the same vector.
    pub canonical: usize,
}

/// Builds the per-bucket piece lists (offsets assigned later by `place`).
/// With dead-strip active (M5/D12), every live atom becomes one piece and
/// dead atoms are dropped; without it the M1–M4 shape (one piece per input
/// section) is preserved byte-for-byte. The D4 mergeable literal buckets
/// (`S_CSTRING_LITERALS`, `S_4BYTE_LITERALS`, `S_8BYTE_LITERALS`,
/// `S_16BYTE_LITERALS`) take the dedup path while `dedup` holds: one piece
/// per unique content (first live instance canonical), every instance
/// recorded for the remap table — M131 widens the M5 cstring-only path to
/// the fixed-width literals (the cstring machinery is content-keyed and
/// width-agnostic once the parser splits the section into width atoms).
/// The M41 `-no_deduplicate` decision falls them through the plain paths
/// instead — one whole-section piece per input (or atom-granular under
/// strip/order/fold, the dead literals still dropping) and no remap.
fn build_bucket_pieces(
    objects: &[InputObject],
    buckets: &BucketTable,
    bucket_of: &[Vec<usize>],
    commons: &[(StringId, &Def)],
    live: &crate::deadstrip::LiveSet,
    fold: &crate::icf::FoldPlan,
    order_active: bool,
    dedup: bool,
    cstring_rank: Option<&crate::order::CstringOrder>,
) -> Result<
    (
        Vec<Vec<Piece>>,
        Vec<(usize, Vec<CStringInstance>)>,
        std::collections::BTreeSet<usize>,
    ),
    LinkError,
> {
    let mut pieces_of_bucket: Vec<Vec<Piece>> = vec![Vec::new(); buckets.len()];
    let mut cstring_instances: Vec<(usize, Vec<CStringInstance>)> = Vec::new();
    // M91: the cstring ranks force atom granularity for the
    // `S_CSTRING_LITERALS` sections (the whole-section piece cannot
    // rank) — the D4 dedup path already splits per literal, and the
    // `-no_deduplicate` fall-through splits when the ranks ride.
    let cstring_rank_active = cstring_rank.is_some();
    // D4 dedup: per cstring bucket, content → canonical instance index.
    // Hash-map lookup keeps the pass linear (the M4 discipline: no O(n²)
    // scans).
    let mut cstring_dedup: std::collections::HashMap<
        usize,
        std::collections::HashMap<Vec<u8>, usize>,
    > = std::collections::HashMap::new();
    for obj in objects {
        for (si, in_sect) in obj.sections.iter().enumerate() {
            let bi = bucket_of
                .get(obj.file.0 as usize)
                .and_then(|v| v.get(si))
                .copied();
            let Some(bi) = bi else { continue };
            if bi == usize::MAX {
                continue;
            }
            // Chained fixups require 8-byte slot alignment. If this section has
            // any chained-fixup relocations (PointerToGot or 64-bit UNSIGNED),
            // ensure pieces get at least 8-byte alignment.
            let has_chained_fixup_relocs = in_sect.relocs.iter().any(|r| {
                matches!(r.kind, RelocKind::PointerToGot)
                    || (r.kind == RelocKind::Unsigned && r.length_log2 == 3)
            });
            let piece_align_log2 = if has_chained_fixup_relocs {
                in_sect.align_log2.max(3)
            } else {
                in_sect.align_log2
            };
            // D4 while the M41 decision holds: the mergeable literal
            // sections (cstring + 4/8/16-byte literals, M131) collect one
            // instance per atom; the bucket's pieces are the canonical
            // (first live) copy of each unique content. With the dedup off
            // (`-no_deduplicate`) the section falls through to the plain
            // paths below — the verbatim pass-through. Literal sections with
            // chained-fixup relocations must not take the literal path
            // because chained fixups require 8-byte slot alignment which the
            // literal path cannot guarantee (per-atom pieces may place fixups
            // at unaligned offsets within the atom).
            let is_literal = dedup
                && !in_sect.zerofill
                && is_literal_section(in_sect.flags)
                && !has_chained_fixup_relocs;
            if is_literal {
                // D4: collect this section's literal instances; the bucket's
                // pieces are the canonical (first live) copy of each unique
                // content (a string for cstrings, a fixed-width value for
                // 4/8/16-byte literals). Deterministic: files in FileId
                // order, atoms in offset order.
                let bucket = &mut pieces_of_bucket[bi];
                // D4's find-or-insert: the match form used to hold the
                // mutable borrow across the insert arm (clippy
                // single_match_else); the `if let` shape drops the
                // scrutinee borrow before the `else` (edition 2024), so
                // the insert is a plain arm, not a dance — and a panic,
                // not a typed refusal (TDD §2), stays out of the path.
                let list =
                    if let Some((_, list)) = cstring_instances.iter_mut().find(|(b, _)| *b == bi) {
                        list
                    } else {
                        cstring_instances.push((bi, Vec::new()));
                        let Some((_, list)) = cstring_instances.last_mut() else {
                            return Err(LinkError::Internal {
                                message: "cstring instance list refused its own insert".into(),
                            });
                        };
                        list
                    };
                for range in obj.atoms_of(si) {
                    if live.is_active() && live.is_atom_dead(obj.file.0, si, range.start) {
                        list.push(CStringInstance {
                            file: obj.file.0,
                            sect: si,
                            start: range.start,
                            end: range.end,
                            canonical: usize::MAX, // dead: no canonical
                        });
                        continue;
                    }
                    let content = obj.bytes[in_sect.data.start as usize + range.start as usize
                        ..in_sect.data.start as usize + range.end as usize]
                        .to_vec();
                    let per_bucket = cstring_dedup.entry(bi).or_default();
                    if let Some(ci) = per_bucket.get(&content).copied() {
                        list.push(CStringInstance {
                            file: obj.file.0,
                            sect: si,
                            start: range.start,
                            end: range.end,
                            canonical: ci,
                        });
                    } else {
                        // New unique string: emit the canonical piece.
                        per_bucket.insert(content, list.len());
                        list.push(CStringInstance {
                            file: obj.file.0,
                            sect: si,
                            start: range.start,
                            end: range.end,
                            canonical: list.len(),
                        });
                        bucket.push(Piece {
                            file: obj.file,
                            in_sect: si,
                            in_range: in_sect.data.start + range.start
                                ..in_sect.data.start + range.end,
                            offset: 0,
                            size: range.end - range.start,
                            align_log2: piece_align_log2,
                            zerofill: false,
                            common_name: None,
                            patches: Vec::new(),
                            fixup_slots: Vec::new(),
                            synth: None,
                        });
                    }
                }
                continue;
            }
            // Zero-fill inputs keep the M1–M4 whole-section piece (their
            // bucket is S_ZEROFILL; nothing is copied — only the size
            // matters). Atomization is a content-section concern.
            // M6 ICF: text sections go piece-granular when folding may
            // remove atoms (dead-strip already implies the atom path).
            // M11: an order file ranks symbols — the ordered link goes
            // atom-granular so a named symbol's piece can receive its
            // rank (objects without the subsections flag keep their
            // whole-section atom and rank through its offset-0 symbol).
            let atom_granular = live.is_active()
                || order_active
                || cstring_rank_active && in_sect.flags & SECTION_TYPE_MASK == S_CSTRING_LITERALS
                || (!fold.is_empty() && in_sect.flags & S_ATTR_PURE_INSTRUCTIONS != 0);
            if in_sect.zerofill || !atom_granular {
                if has_chained_fixup_relocs {
                    let fixup_offsets: Vec<u64> = in_sect
                        .relocs
                        .iter()
                        .filter(|r| {
                            matches!(r.kind, RelocKind::PointerToGot)
                                || (r.kind == RelocKind::Unsigned && r.length_log2 == 3)
                        })
                        .map(|r| u64::from(r.offset))
                        .collect();
                    // Build 8-byte-aligned windows for each chained fixup.
                    let mut windows: Vec<(u64, u64)> = Vec::new();
                    for &fo in &fixup_offsets {
                        if fo < in_sect.size {
                            let aligned_start = fo & !7u64;
                            let window_end = (fo + 8).min(in_sect.size);
                            if let Some(last) = windows.last_mut() {
                                if aligned_start <= last.1 {
                                    last.1 = last.1.max(window_end);
                                } else {
                                    windows.push((aligned_start, window_end));
                                }
                            } else {
                                windows.push((aligned_start, window_end));
                            }
                        }
                    }
                    let mut prev_end = 0u64;
                    // Contiguity: only the run's first piece carries the
                    // section alignment — later pieces ride flush so
                    // intra-section offsets (runtime struct fields) keep
                    // their input displacements.
                    let mut first_piece = true;
                    for (win_start, win_end) in windows {
                        if win_start > prev_end {
                            pieces_of_bucket[bi].push(Piece {
                                file: obj.file,
                                in_sect: si,
                                in_range: in_sect.data.start + prev_end
                                    ..in_sect.data.start + win_start,
                                offset: 0,
                                size: win_start - prev_end,
                                align_log2: if first_piece { piece_align_log2 } else { 0 },
                                zerofill: false,
                                common_name: None,
                                patches: Vec::new(),
                                fixup_slots: Vec::new(),
                                synth: None,
                            });
                            first_piece = false;
                        }
                        let piece_size = win_end - win_start;
                        pieces_of_bucket[bi].push(Piece {
                            file: obj.file,
                            in_sect: si,
                            in_range: in_sect.data.start + win_start..in_sect.data.start + win_end,
                            offset: 0,
                            size: piece_size,
                            align_log2: if first_piece { piece_align_log2 } else { 0 },
                            zerofill: false,
                            common_name: None,
                            patches: Vec::new(),
                            fixup_slots: Vec::new(),
                            synth: None,
                        });
                        first_piece = false;
                        prev_end = win_end;
                    }
                    if prev_end < in_sect.size {
                        pieces_of_bucket[bi].push(Piece {
                            file: obj.file,
                            in_sect: si,
                            in_range: in_sect.data.start + prev_end
                                ..in_sect.data.start + in_sect.size,
                            offset: 0,
                            size: in_sect.size - prev_end,
                            align_log2: if first_piece { piece_align_log2 } else { 0 },
                            zerofill: false,
                            common_name: None,
                            patches: Vec::new(),
                            fixup_slots: Vec::new(),
                            synth: None,
                        });
                    }
                } else {
                    pieces_of_bucket[bi].push(Piece {
                        file: obj.file,
                        in_sect: si,
                        in_range: in_sect.data.clone(),
                        offset: 0,
                        size: in_sect.size,
                        align_log2: piece_align_log2,
                        zerofill: false,
                        common_name: None,
                        patches: Vec::new(),
                        fixup_slots: Vec::new(),
                        synth: None,
                    });
                }
                continue;
            }
            // Atom granularity: one piece per live atom (D1 splits at
            // symbol boundaries; other objects stay whole-section). M6 ICF:
            // folded atoms leave the layout; their symbols resolve to the
            // canonical copy through the fold map.
            // For sections with chained-fixup relocations (Unsigned 64-bit or
            // PointerToGot), further split atoms at fixup slot offsets so each
            // slot lands at piece start (8-byte aligned).
            let fixup_offsets: Vec<u64> = if has_chained_fixup_relocs {
                let fos: Vec<u64> = in_sect
                    .relocs
                    .iter()
                    .filter(|r| {
                        matches!(r.kind, RelocKind::PointerToGot)
                            || (r.kind == RelocKind::Unsigned && r.length_log2 == 3)
                    })
                    .map(|r| u64::from(r.offset))
                    .collect();
                fos
            } else {
                Vec::new()
            };
            for range in obj.atoms_of(si) {
                if live.is_atom_dead(obj.file.0, si, range.start)
                    || fold.is_folded(obj.file.0, si, range.start)
                {
                    continue;
                }
                let atom_start = range.start;
                let atom_end = range.end;
                if fixup_offsets.is_empty() {
                    pieces_of_bucket[bi].push(Piece {
                        file: obj.file,
                        in_sect: si,
                        in_range: in_sect.data.start + range.start..in_sect.data.start + range.end,
                        offset: 0,
                        size: range.end - range.start,
                        align_log2: piece_align_log2,
                        zerofill: false,
                        common_name: None,
                        patches: Vec::new(),
                        fixup_slots: Vec::new(),
                        synth: None,
                    });
                } else {
                    // Build 8-byte-aligned windows for each chained fixup.
                    // Round each fixup offset down to 8-byte boundary, then
                    // merge overlapping/adjacent windows so each fixup gets
                    // an 8-byte-aligned piece start.
                    let mut windows: Vec<(u64, u64)> = Vec::new();
                    for &fo in &fixup_offsets {
                        if fo >= atom_start && fo < atom_end {
                            let aligned_start = fo & !7u64;
                            let window_end = (fo + 8).min(atom_end);
                            if let Some(last) = windows.last_mut() {
                                if aligned_start <= last.1 {
                                    last.1 = last.1.max(window_end);
                                } else {
                                    windows.push((aligned_start, window_end));
                                }
                            } else {
                                windows.push((aligned_start, window_end));
                            }
                        }
                    }
                    let mut prev = atom_start;
                    // Contiguity within the atom (see the whole-section
                    // window run above): first piece aligns, the rest
                    // ride flush so in-atom offsets stay true.
                    let mut first_piece = true;
                    for (win_start, win_end) in windows {
                        if win_start > prev {
                            pieces_of_bucket[bi].push(Piece {
                                file: obj.file,
                                in_sect: si,
                                in_range: in_sect.data.start + prev..in_sect.data.start + win_start,
                                offset: 0,
                                size: win_start - prev,
                                align_log2: if first_piece { piece_align_log2 } else { 0 },
                                zerofill: false,
                                common_name: None,
                                patches: Vec::new(),
                                fixup_slots: Vec::new(),
                                synth: None,
                            });
                            first_piece = false;
                        }
                        let piece_size = win_end - win_start;
                        pieces_of_bucket[bi].push(Piece {
                            file: obj.file,
                            in_sect: si,
                            in_range: in_sect.data.start + win_start..in_sect.data.start + win_end,
                            offset: 0,
                            size: piece_size,
                            align_log2: if first_piece { piece_align_log2 } else { 0 },
                            zerofill: false,
                            common_name: None,
                            patches: Vec::new(),
                            fixup_slots: Vec::new(),
                            synth: None,
                        });
                        first_piece = false;
                        prev = win_end;
                    }
                    if prev < atom_end {
                        pieces_of_bucket[bi].push(Piece {
                            file: obj.file,
                            in_sect: si,
                            in_range: in_sect.data.start + prev..in_sect.data.start + atom_end,
                            offset: 0,
                            size: atom_end - prev,
                            align_log2: if first_piece { piece_align_log2 } else { 0 },
                            zerofill: false,
                            common_name: None,
                            patches: Vec::new(),
                            fixup_slots: Vec::new(),
                            synth: None,
                        });
                    }
                }
            }
            // Fallback: if atom granularity was enabled but no pieces were
            // created (no live atoms in this section), emit whole-section
            // pieces with fixup splitting so the section gets placed and
            // its relocations are handled.
            // Only create fallback pieces if the section has NO non-dead atoms
            // (i.e., all atoms were dead-stripped). If the section has atoms
            // but they're all folded (ICF), we intentionally omit them - the
            // canonical copy in another file will be used.
            let has_non_dead_atoms = obj
                .atoms_of(si)
                .iter()
                .any(|r| !live.is_atom_dead(obj.file.0, si, r.start));
            let section_piece_count = pieces_of_bucket[bi]
                .iter()
                .filter(|p| p.file == obj.file && p.in_sect == si)
                .count();
            if section_piece_count == 0 && has_chained_fixup_relocs {
                let fixup_offsets: Vec<u64> = in_sect
                    .relocs
                    .iter()
                    .filter(|r| {
                        matches!(r.kind, RelocKind::PointerToGot)
                            || (r.kind == RelocKind::Unsigned && r.length_log2 == 3)
                    })
                    .map(|r| u64::from(r.offset))
                    .collect();
                // Build 8-byte-aligned windows for each chained fixup.
                let mut windows: Vec<(u64, u64)> = Vec::new();
                for &fo in &fixup_offsets {
                    if fo < in_sect.size {
                        let aligned_start = fo & !7u64;
                        let window_end = (fo + 8).min(in_sect.size);
                        if let Some(last) = windows.last_mut() {
                            if aligned_start <= last.1 {
                                last.1 = last.1.max(window_end);
                            } else {
                                windows.push((aligned_start, window_end));
                            }
                        } else {
                            windows.push((aligned_start, window_end));
                        }
                    }
                }
                let mut prev_end = 0u64;
                // Contiguity (see the whole-section window run above).
                let mut first_piece = true;
                for (win_start, win_end) in windows {
                    if win_start > prev_end {
                        pieces_of_bucket[bi].push(Piece {
                            file: obj.file,
                            in_sect: si,
                            in_range: in_sect.data.start + prev_end..in_sect.data.start + win_start,
                            offset: 0,
                            size: win_start - prev_end,
                            align_log2: if first_piece { piece_align_log2 } else { 0 },
                            zerofill: false,
                            common_name: None,
                            patches: Vec::new(),
                            fixup_slots: Vec::new(),
                            synth: None,
                        });
                        first_piece = false;
                    }
                    let piece_size = win_end - win_start;
                    pieces_of_bucket[bi].push(Piece {
                        file: obj.file,
                        in_sect: si,
                        in_range: in_sect.data.start + win_start..in_sect.data.start + win_end,
                        offset: 0,
                        size: piece_size,
                        align_log2: if first_piece { piece_align_log2 } else { 0 },
                        zerofill: false,
                        common_name: None,
                        patches: Vec::new(),
                        fixup_slots: Vec::new(),
                        synth: None,
                    });
                    first_piece = false;
                    prev_end = win_end;
                }
                if prev_end < in_sect.size {
                    pieces_of_bucket[bi].push(Piece {
                        file: obj.file,
                        in_sect: si,
                        in_range: in_sect.data.start + prev_end..in_sect.data.start + in_sect.size,
                        offset: 0,
                        size: in_sect.size - prev_end,
                        align_log2: if first_piece { piece_align_log2 } else { 0 },
                        zerofill: false,
                        common_name: None,
                        patches: Vec::new(),
                        fixup_slots: Vec::new(),
                        synth: None,
                    });
                }
            } else if section_piece_count == 0
                && !has_non_dead_atoms
                && !in_sect.relocs.is_empty()
            {
                // Section has no non-dead atoms at all (empty or fully dead-stripped)
                // but carries relocations: emit a whole-section piece so those
                // relocations can be handled. A fully dead section with no
                // relocations contributes nothing and stays omitted — emitting
                // it would resurrect stripped bytes.
                pieces_of_bucket[bi].push(Piece {
                    file: obj.file,
                    in_sect: si,
                    in_range: in_sect.data.clone(),
                    offset: 0,
                    size: in_sect.size,
                    align_log2: piece_align_log2,
                    zerofill: false,
                    common_name: None,
                    patches: Vec::new(),
                    fixup_slots: Vec::new(),
                    synth: None,
                });
            }
        }
    }
    // Commons as zero-fill pieces (caller passes name-sorted order); dead
    // commons (M5) are dropped.
    for (id, def) in commons {
        if live.is_common_dead(*id) {
            continue;
        }
        let Some(bi) = buckets
            .iter()
            .position(|(seg, name, _, _)| seg == "__DATA" && name == "__common")
        else {
            return Err(LinkError::Internal {
                message: "__common bucket missing although commons exist".into(),
            });
        };
        pieces_of_bucket[bi].push(Piece {
            file: def.file,
            in_sect: usize::MAX,
            in_range: 0..0,
            offset: 0,
            size: def.common_size,
            align_log2: def.common_align,
            zerofill: true,
            common_name: Some(*id),
            patches: Vec::new(),
            fixup_slots: Vec::new(),
            synth: None,
        });
    }
    // ---- M91: the cstring literal ranks ---------------------------------
    // Applied to the `S_CSTRING_LITERALS` buckets' final piece lists —
    // the D4 canonical instances (dedup on) and the atom-granular
    // verbatim pieces (the M41 toggle off) alike, both carrying their
    // content in the input bytes. The sort is stable and keyed on the
    // entry index, so the unranked literals keep their first-use order
    // behind the ranked ones and nothing reads a hash iteration order.
    // The remap is untouched: the instances' canonical indexes point
    // into their own vector, and the placed addresses follow the new
    // piece order (the resolve reads the remap, never the piece list).
    let mut cstring_matched: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    if let Some(ranks) = cstring_rank {
        for (bi, (_, name, flags, zerofill)) in buckets.iter().enumerate() {
            if *zerofill || flags & SECTION_TYPE_MASK != S_CSTRING_LITERALS {
                continue;
            }
            let _ = name;
            let pieces = &mut pieces_of_bucket[bi];
            if pieces.len() < 2 {
                if let Some(piece) = pieces.first() {
                    let content = &objects[piece.file.0 as usize].bytes
                        [piece.in_range.start as usize..piece.in_range.end as usize];
                    if let Some(rank) = ranks.rank_of(content) {
                        cstring_matched.insert(rank);
                    }
                }
                continue;
            }
            let mut keyed: Vec<(Option<usize>, Piece)> = Vec::with_capacity(pieces.len());
            for p in pieces.drain(..) {
                let content = &objects[p.file.0 as usize].bytes
                    [p.in_range.start as usize..p.in_range.end as usize];
                let rank = ranks.rank_of(content);
                if let Some(r) = rank {
                    cstring_matched.insert(r);
                }
                keyed.push((rank, p));
            }
            // Ascending entry index, unranked last (the sentinel); the
            // sort is stable, so the first-use order survives every tie
            // (the M11 shape).
            keyed.sort_by_key(|(rank, _)| rank.unwrap_or(usize::MAX));
            pieces.extend(keyed.into_iter().map(|(_, p)| p));
        }
    }
    Ok((pieces_of_bucket, cstring_instances, cstring_matched))
}

/// The arm64 stub prologue before patching: `adrp x16, <page>;
/// ldr x16, [x16, #<pageoff>]; br x16` (TDD §3.4; matches ld64's output).
fn stub_template() -> Vec<u8> {
    let mut b = Vec::with_capacity(STUB_SIZE_ARM64 as usize);
    b.extend_from_slice(&0x9000_0010u32.to_le_bytes()); // adrp x16, ADRP
    b.extend_from_slice(&0xF940_0210u32.to_le_bytes()); // ldr x16, [x16, #imm12]
    b.extend_from_slice(&0xD61F_0200u32.to_le_bytes()); // br x16
    b
}

/// M6/D-R3: the arm64 `__objc_stubs` prologue before patching — five
/// words (20 bytes, `OBJC_STUB_SIZE_ARM64`), the ld64/Mach-O ABI the
/// verifier crosschecks against a golden:
/// `adrp x1, <selref@page>`        — load the callsite's selref slot page
/// `ldr x1, [x1, #<selref@pageoff>]`— the canonical SEL (x1 is
///   `objc_msgSend`'s selector register; the runtime rewrites the
///   slot at image-init time)
/// `adrp x16, <got@page>`          — load the `_objc_msgSend` GOT slot's page
/// `ldr x16, [x16, #<got@pageoff>]`— the IMP (the `_objc_msgSend` GOT
///   slot the chained-fixup bind resolves)
/// `br x16`                        — tail-call the dispatcher
/// The immediates are zero placeholders the stub pass patches against
/// the resolved selref-slot and got-slot addresses.
fn objc_stub_template() -> Vec<u8> {
    let mut b = Vec::with_capacity(pgr_format::consts::OBJC_STUB_SIZE_ARM64 as usize);
    b.extend_from_slice(&0x9000_0001u32.to_le_bytes()); // adrp x1, <selref@page>
    b.extend_from_slice(&0xF940_0021u32.to_le_bytes()); // ldr x1, [x1, #<selref@pageoff>]
    b.extend_from_slice(&0x9000_0010u32.to_le_bytes()); // adrp x16, <got@page>
    b.extend_from_slice(&0xF940_0210u32.to_le_bytes()); // ldr x16, [x16, #<got@pageoff>]
    b.extend_from_slice(&0xD61F_0200u32.to_le_bytes()); // br x16
    b
}

/// The `adrp` word offset inside [`availability_template`] (the GOT
/// slot page load); Pass B patches it against the slot address.
const AVAIL_ADRP_OFFSET: u32 = 32;
/// The `ldr x16` word offset inside [`availability_template`]; Pass B
/// patches its scaled imm12 against the slot address.
const AVAIL_LDR_OFFSET: u32 = 36;

/// The synthesized `___isPlatformVersionAtLeast(platform, major,
/// minor, patch)` body (124 bytes, arm64), the ld64 helper shape:
/// pack `{platform, major<<16 | minor<<8 | patch}` on the stack and
/// call `__availability_version_check(1, sp)` through its GOT slot;
/// a null slot (the weak bind missed on a pre-check OS) falls back to
/// comparing the request against the embedded deployment target
/// packed in `minos` — true exactly when the request does not exceed
/// it, which the running OS (≥ the deployment target) must satisfy.
/// The `blr x16` overwrites the link register, so LR is spilled to the
/// free upper half of the 16-byte stack slot before the call and
/// restored after; without the spill the helper returns into its own
/// tail and spins. Every word except the two GOT words at
/// [`AVAIL_ADRP_OFFSET`] / [`AVAIL_LDR_OFFSET`] is position-independent
/// (intra-piece branches carry their final immediates); Pass B patches
/// the GOT pair.
fn availability_template(minos: u32) -> Vec<u8> {
    // AArch64 condition codes (the `b.lt`/`b.gt` arms).
    const COND_LT: u32 = 0xB;
    const COND_GT: u32 = 0xC;
    // Word-indexed branch encoders (the piece is the branch universe).
    let b = |from: u32, to: u32| 0x1400_0000u32 | (to.wrapping_sub(from) & 0x03FF_FFFF);
    let bcond = |from: u32, to: u32, cond: u32| {
        0x5400_0000u32 | (((to.wrapping_sub(from) & 0x7_FFFF) << 5) | cond)
    };
    let movz_w8 = |imm: u32| 0x5280_0000u32 | ((imm & 0xFFFF) << 5) | 8;
    let cmp_w = |rn: u32| 0x6B00_001Fu32 | (8 << 16) | (rn << 5);
    // Word layout (byte offsets in parentheses): the branch targets
    // true=104, false=112, done=116 — the encoders above take word
    // indexes (26, 28, 29).
    let words: [u32; 31] = [
        0xD100_43FF,                  // 0  sub sp, sp, #16
        0x5310_3C28,                  // 4  lsl w8, w1, #16
        0x3318_1C48,                  // 8  bfi w8, w2, #8, #8
        0x3300_1C68,                  // 12 bfxil w8, w3, #0, #8
        0x2900_23E0,                  // 16 stp w0, w8, [sp]
        0xF900_07FE,                  // 20 str x30, [sp, #8] (spill LR: blr clobbers it)
        0x9100_03E1,                  // 24 mov x1, sp
        0x5280_0020,                  // 28 mov w0, #1
        0x9000_0010,                  // 32 adrp x16, <got@page> (Pass B)
        0xF940_0210,                  // 36 ldr x16, [x16, #<got@pageoff>] (Pass B)
        0xB400_0090,                  // 40 cbz x16, fallback (word 14)
        0xD63F_0200,                  // 44 blr x16
        0xF940_07FE,                  // 48 ldr x30, [sp, #8] (restore LR)
        b(13, 29),                    // 52 b done
        movz_w8(minos >> 16),         // 56 fallback: mov w8, #major
        cmp_w(1),                     // 60 cmp w1, w8
        bcond(16, 26, COND_LT),       // 64 b.lt true
        bcond(17, 28, COND_GT),       // 68 b.gt false
        movz_w8((minos >> 8) & 0xFF), // 72 mov w8, #minor
        cmp_w(2),                     // 76 cmp w2, w8
        bcond(20, 26, COND_LT),       // 80 b.lt true
        bcond(21, 28, COND_GT),       // 84 b.gt false
        movz_w8(minos & 0xFF),        // 88 mov w8, #patch
        cmp_w(3),                     // 92 cmp w3, w8
        0x1A9F_C7E0,                  // 96 cset w0, le
        b(25, 29),                    // 100 b done
        0x5280_0020,                  // 104 true: mov w0, #1
        b(27, 29),                    // 108 b done
        0x5280_0000,                  // 112 false: mov w0, #0
        0x9100_43FF,                  // 116 done: add sp, sp, #16
        0xD65F_03C0,                  // 120 ret
    ];
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    bytes
}

/// M119: builds the one `LC_DYSYMTAB` module-table entry a `-single_module`
/// dylib carries — a 56-byte `dylib_module_64` whose `ilocalsym`/
/// `nlocalsym`/`iextdefsym`/`nextdefsym` subranges mirror the
/// `LC_DYSYMTAB`'s (the whole image is one module), every legacy field
/// zero (the references, ext relocs, init/term and ObjC-info slots the
/// modern chained-fixups pipeline never carries). Apple `<mach-o/loader.h>`'s
/// field order — the 64-bit form widens the trailing
/// `objc_module_info_addr` to `u64` and swaps it after
/// `objc_module_info_size` (the one order change the 64-bit split carries).
fn module_table_entry(n_locals: usize, n_defs: usize) -> Vec<u8> {
    let mut buf = vec![0u8; core::mem::size_of::<pgr_format::DylibModule64>()];
    let w32 = |buf: &mut [u8], at: usize, v: u32| {
        buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    };
    // iextdefsym (offset 4) and nextdefsym (offset 8) mirror the
    // LC_DYSYMTAB's extdef subrange; nlocalsym (offset 24) mirrors its
    // local count (ilocalsym stays 0, the LC_DYSYMTAB's own ilocalsym).
    w32(&mut buf, 4, n_locals as u32);
    w32(&mut buf, 8, n_defs as u32);
    w32(&mut buf, 24, n_locals as u32);
    // module_name, irefsym, nrefsym, ilocalsym, iextrel, nextrel,
    // iinit_iterm, ninit_nterm, objc_module_info_size and the trailing
    // objc_module_info_addr all stay zero (the legacy fields the modern
    // pipeline never carries).
    buf
}

/// Places every output section and packs segments (§8).
fn place(
    cfg: &LinkConfig,
    objects: &[InputObject],
    buckets: &BucketTable,
    bucket_of: &[Vec<usize>],
    commons: &[(StringId, &Def)],
    chain_starts_size: usize,
    needs: &SynthNeeds,
    fixup_lc: FixupLc,
    live: &crate::deadstrip::LiveSet,
    fold: &crate::icf::FoldPlan,
    veneers: &[crate::thunks::VeneerSpec],
    interner: &Interner,
    init_entries: usize,
    emit_dice: bool,
    unwind_size: usize,
) -> Result<PlacedState, LinkError> {
    // M10 rung 5, slice 2: the packing's page constant is the family's
    // (TDD §15.8 item 3 — the fixture builder's page constant, one
    // producer over): 4 KiB under x86_64, the 16 KiB arm64 page on
    // every pre-slice link.
    let page = cfg.cpu.page_size();
    let (mut pieces_of_bucket, cstring_instances, cstring_matched) = build_bucket_pieces(
        objects,
        buckets,
        bucket_of,
        commons,
        live,
        fold,
        cfg.symbol_order.is_some(),
        cfg.deduplicate,
        cfg.cstring_order.as_ref(),
    )?;
    // ---- M11: the order file's ranks (TDD §8.4) -----------------------------
    // Applied *before* the synthetic pieces (whose buckets keep their
    // first-use contract order) and the veneers (which insert right after
    // their site piece). The sort is stable and keyed on the entry index,
    // so ties keep the canonical input order and nothing reads a hash
    // iteration order.
    let mut order_matched: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    if let Some(order) = &cfg.symbol_order {
        let matched = apply_symbol_order(objects, buckets, &mut pieces_of_bucket, order, interner);
        order_matched.extend(matched);
    }

    // ---- M2 synthetic pieces: __got slots + __stubs entries ------------------
    // First-use order (scan_needs) determines slot order, matching the
    // import table's first-use ordinals and the indirect symbol table.
    if let Some(bi) = buckets
        .iter()
        .position(|(seg, name, _, _)| seg == "__DATA_CONST" && name == "__got")
    {
        for id in &needs.got {
            pieces_of_bucket[bi].push(Piece {
                file: FileId(u32::MAX),
                in_sect: usize::MAX,
                in_range: 0..0,
                offset: 0,
                size: 8,
                align_log2: 3,
                zerofill: false,
                common_name: None,
                patches: Vec::new(),
                fixup_slots: Vec::new(),
                synth: Some(SynthPiece {
                    kind: SynthKind::GotSlot { name: *id },
                    bytes: vec![0u8; 8],
                }),
            });
        }
    }
    if let Some(bi) = buckets
        .iter()
        .position(|(seg, name, _, _)| seg == "__TEXT" && name == "__stubs")
    {
        eprintln!(
            "[PGR_DEBUG_STUB] Creating __stubs pieces: {} stubs needed",
            needs.stubs.len()
        );
        for id in &needs.stubs {
            let name = interner.name(*id);
            if name.contains("SwiftUI") || name.contains("StateObject") {
                eprintln!("[PGR_DEBUG_STUB] Creating stub piece for: {name}");
            }
            pieces_of_bucket[bi].push(Piece {
                file: FileId(u32::MAX),
                in_sect: usize::MAX,
                in_range: 0..0,
                offset: 0,
                size: u64::from(STUB_SIZE_ARM64),
                align_log2: 2,
                zerofill: false,
                common_name: None,
                patches: Vec::new(),
                fixup_slots: Vec::new(),
                synth: Some(SynthPiece {
                    kind: SynthKind::StubSlot { name: *id },
                    bytes: stub_template(),
                }),
            });
        }
    }
    // ---- M6/D-R3: __objc_stubs entries + __objc_methname strings --------
    // One stub per distinct selector (first-use order from scan_needs),
    // each `OBJC_STUB_SIZE_ARM64` bytes of the ld64 arm64 shape
    // (`adrp x1/ldr x1` → selref slot; `adrp x16/ldr x16` → got;
    // `br x16`). The selector strings dedup into `__objc_methname` (one
    // NUL-terminated cstring per distinct selector — dedup keyed by the
    // callsite id, whose suffix is the selector). The stub bytes are the
    // zero placeholder the stub pass patches against the selref-slot
    // and got addrs.
    if let Some(bi) = buckets
        .iter()
        .position(|(seg, name, _, _)| seg == "__TEXT" && name == "__objc_stubs")
    {
        for id in &needs.objc_stubs {
            pieces_of_bucket[bi].push(Piece {
                file: FileId(u32::MAX),
                in_sect: usize::MAX,
                in_range: 0..0,
                offset: 0,
                size: u64::from(pgr_format::consts::OBJC_STUB_SIZE_ARM64),
                align_log2: 2,
                zerofill: false,
                common_name: None,
                patches: Vec::new(),
                fixup_slots: Vec::new(),
                synth: Some(SynthPiece {
                    kind: SynthKind::ObjcStubSlot { callsite: *id },
                    bytes: objc_stub_template(),
                }),
            });
        }
    }
    if let Some(bi) = buckets
        .iter()
        .position(|(seg, name, _, _)| seg == "__TEXT" && name == "__objc_methname")
    {
        for id in &needs.objc_stubs {
            // The selector string is the callsite name's suffix past
            // `_objc_msgSend$`; the NUL terminator is the cstring
            // convention `__objc_methname` rides (the verifier's
            // `objcstubs` check reads it).
            let selector =
                crate::objc::objc_msgsend_selector(interner.bytes(*id)).ok_or_else(|| {
                    LinkError::Internal {
                        message: format!(
                            "objc-stub callsite \"{}\" has no selector suffix",
                            interner.name(*id)
                        ),
                    }
                })?;
            let mut bytes = selector.to_vec();
            bytes.push(0);
            pieces_of_bucket[bi].push(Piece {
                file: FileId(u32::MAX),
                in_sect: usize::MAX,
                in_range: 0..0,
                offset: 0,
                size: bytes.len() as u64,
                align_log2: 0,
                zerofill: false,
                common_name: None,
                patches: Vec::new(),
                fixup_slots: Vec::new(),
                synth: Some(SynthPiece {
                    kind: SynthKind::ObjcMethname { callsite: *id },
                    bytes,
                }),
            });
        }
    }
    // One synthesized selref slot per callsite, appended after any
    // input `__objc_selrefs` pieces (first-use callsite order — the
    // same order the stubs and methnames ride).
    if let Some(bi) = buckets
        .iter()
        .position(|(seg, name, _, _)| seg == "__DATA" && name == "__objc_selrefs")
    {
        for id in &needs.objc_stubs {
            pieces_of_bucket[bi].push(Piece {
                file: FileId(u32::MAX),
                in_sect: usize::MAX,
                in_range: 0..0,
                offset: 0,
                size: 8,
                align_log2: 3,
                zerofill: false,
                common_name: None,
                patches: Vec::new(),
                fixup_slots: Vec::new(),
                synth: Some(SynthPiece {
                    kind: SynthKind::SelrefSlot { callsite: *id },
                    bytes: vec![0u8; 8],
                }),
            });
        }
    }

    // ---- availability helper body -------------------------------------------
    // One synthesized `__TEXT,__text` piece when a live relocation
    // named the helper (the scan recorded the need, and the paired
    // GOT slot for the runtime check rides with the other slots);
    // its placement address is the synthetic definition's address,
    // recorded in the flat walk below. Pass B patches the GOT pair.
    if needs.platform_version_func {
        let Some(bi) = buckets
            .iter()
            .position(|(seg, name, _, _)| seg == "__TEXT" && name == "__text")
        else {
            return Err(LinkError::Internal {
                message: "the availability helper needs a __TEXT,__text bucket \
                          (a referencing input always carries one)"
                    .into(),
            });
        };
        let bytes = availability_template(cfg.minos);
        pieces_of_bucket[bi].push(Piece {
            file: FileId(u32::MAX),
            in_sect: usize::MAX,
            in_range: 0..0,
            offset: 0,
            size: bytes.len() as u64,
            align_log2: 2,
            zerofill: false,
            common_name: None,
            patches: Vec::new(),
            fixup_slots: Vec::new(),
            synth: Some(SynthPiece {
                kind: SynthKind::AvailabilityFunc,
                bytes,
            }),
        });
    }

    // ---- M16: the initializer-offsets section ------------------------------
    // One synthetic piece; Pass 3 fills the u32 entries with the resolved
    // initializers' offsets from the image's load address. Empty when the
    // corpus carries no initializer pointers (the bucket only exists when
    // the transform collected sections).
    if let Some(bi) = buckets
        .iter()
        .position(|(seg, name, _, _)| seg == "__TEXT" && name == "__init_offsets")
    {
        pieces_of_bucket[bi].push(Piece {
            file: FileId(u32::MAX),
            in_sect: usize::MAX,
            in_range: 0..0,
            offset: 0,
            size: (4 * init_entries) as u64,
            align_log2: 2,
            zerofill: false,
            common_name: None,
            patches: Vec::new(),
            fixup_slots: Vec::new(),
            synth: Some(SynthPiece {
                kind: SynthKind::InitOffsets,
                bytes: vec![0u8; 4 * init_entries],
            }),
        });
    }

    // ---- M34: the compact-unwind synthesis section --------------------------
    // One synthetic piece; Pass 3 fills the `__unwind_info` bytes with
    // the translated rows (the live functions' placements). Empty when
    // the corpus carries no table rows (the bucket only exists then —
    // the entry-free corpus plans the pre-M34 bytes).
    if let Some(bi) = buckets
        .iter()
        .position(|(seg, name, _, _)| seg == "__TEXT" && name == "__unwind_info")
    {
        pieces_of_bucket[bi].push(Piece {
            file: FileId(u32::MAX),
            in_sect: usize::MAX,
            in_range: 0..0,
            offset: 0,
            size: unwind_size as u64,
            align_log2: 2,
            zerofill: false,
            common_name: None,
            patches: Vec::new(),
            fixup_slots: Vec::new(),
            synth: Some(SynthPiece {
                kind: SynthKind::UnwindInfo,
                bytes: vec![0u8; unwind_size],
            }),
        });
    }

    // ---- M6 veneer pieces: one per planned out-of-range branch site -------
    // Inserted into the site's own bucket right after its piece, so the
    // site's redirected `B`/`BL` is always within the ±128 MiB reach.
    if !veneers.is_empty() {
        crate::thunks::insert_veneer_pieces(objects, &mut pieces_of_bucket, veneers);
    }

    // ---- piece offsets within each output section --------------------------
    // Chained-fixup slot offsets per input section (sorted): placement
    // derives each piece's alignment residue from its first slot so the
    // slot lands 8-aligned in the output even when it sits at a section
    // offset ≡4 (mod 8) — the `{u32, ptr}` atoms Swift lays out in
    // `__const`, whose pointer ld64 places at piece+4 with the piece
    // itself at ≡4 (mod 8).
    let mut chained_offsets: std::collections::HashMap<(u32, usize), Vec<u64>> =
        std::collections::HashMap::new();
    for obj in objects {
        for (si, sect) in obj.sections.iter().enumerate() {
            let mut fos: Vec<u64> = sect
                .relocs
                .iter()
                .filter(|r| {
                    matches!(r.kind, RelocKind::PointerToGot)
                        || (r.kind == RelocKind::Unsigned && r.length_log2 == 3)
                })
                .map(|r| u64::from(r.offset))
                .collect();
            if !fos.is_empty() {
                fos.sort_unstable();
                chained_offsets.insert((obj.file.0, si), fos);
            }
        }
    }
    // Section-relative atom starts defined by a true global symbol
    // (external, not private-extern, not stab/alt-entry): ld64
    // 4-aligns every global atom — Swift records' low-bit indirect
    // protocol assumes even field addresses — while local/private
    // labels ride flush inside their records.
    let mut global_starts: std::collections::HashMap<(u32, usize), Vec<u64>> =
        std::collections::HashMap::new();
    for obj in objects {
        for (si, _) in obj.sections.iter().enumerate() {
            let mut starts: Vec<u64> = obj
                .symbols
                .iter()
                .filter(|s| {
                    s.external && !s.pext && !s.stab && !s.alt_entry && s.section == Some(si)
                })
                .map(|s| s.value)
                .collect();
            if !starts.is_empty() {
                starts.sort_unstable();
                starts.dedup();
                global_starts.insert((obj.file.0, si), starts);
            }
        }
    }
    let mut sections: Vec<PlacedSection> = Vec::with_capacity(buckets.len());
    for (bi, (seg_name, name, flags, zerofill)) in buckets.iter().enumerate() {
        let mut cursor = 0u64;
        let mut max_align = 0u32;
        let mut pieces = core::mem::take(&mut pieces_of_bucket[bi]);
        // Pieces contiguous in their input section ride flush: ld64
        // preserves in-section relative offsets, so alignment padding
        // lands only at discontinuities (section/atom starts after a
        // gap, a dead or folded atom, or another file's content) —
        // never inside contiguous content such as a reflection entry
        // split across stab atoms. The exception is a piece starting
        // an atom the linker must align: a global atom (ld64 4-aligns
        // every global) or an address-taken atom (an absolute
        // relocation materializes its address, and Swift records'
        // low-bit indirect protocol assumes even field addresses).
        // The pad lands before a record start, never inside one.
        let contiguous_with_prev = |idx: usize, pieces: &[Piece]| -> bool {
            idx > 0 && {
                let prev = &pieces[idx - 1];
                let cur = &pieces[idx];
                prev.file == cur.file
                    && prev.in_sect == cur.in_sect
                    && prev.in_range.end == cur.in_range.start
            }
        };
        let starts_aligned_atom = |p: &Piece| -> bool {
            if p.synth.is_some() || p.common_name.is_some() || p.zerofill || p.in_sect == usize::MAX
            {
                return false;
            }
            let Some(obj) = objects.get(p.file.0 as usize) else {
                return false;
            };
            let Some(sect) = obj.sections.get(p.in_sect) else {
                return false;
            };
            let rel = p.in_range.start.saturating_sub(sect.data.start);
            global_starts
                .get(&(p.file.0, p.in_sect))
                .is_some_and(|starts| starts.binary_search(&rel).is_ok())
                || needs.taken.contains(&(p.file.0, p.in_sect, rel))
        };
        for idx in 0..pieces.len() {
            max_align = max_align.max(pieces[idx].align_log2);
            // Discontinuities align to the piece's full alignment (with
            // the chained-slot residue); mid-run aligned-atom starts
            // align to 4 only — dead-strip removals shift run parity,
            // and the trigger compensates minimally, so an already
            // 4-aligned interior (a record split across atoms) pads
            // zero and stays intact.
            let triggered = !contiguous_with_prev(idx, &pieces);
            let mid_run = !triggered && starts_aligned_atom(&pieces[idx]);
            if triggered || mid_run {
                let modulus = if triggered {
                    1u64 << pieces[idx].align_log2
                } else {
                    4
                };
                // The contiguous run starting here bounds the residue
                // lookahead: slots past the run belong to later runs.
                let run_end = {
                    let mut end = pieces[idx].in_range.end;
                    let mut j = idx + 1;
                    while j < pieces.len()
                        && pieces[j].file == pieces[idx].file
                        && pieces[j].in_sect == pieces[idx].in_sect
                        && pieces[j].in_range.start == end
                    {
                        end = pieces[j].in_range.end;
                        j += 1;
                    }
                    let sect_start = objects
                        .get(pieces[idx].file.0 as usize)
                        .and_then(|o| o.sections.get(pieces[idx].in_sect))
                        .map_or(0, |s| s.data.start);
                    end.saturating_sub(sect_start)
                };
                let residue =
                    piece_align_residue(&chained_offsets, objects, &pieces[idx], modulus, run_end);
                let rem = cursor % modulus;
                cursor += (residue + modulus - rem) % modulus;
            }
            pieces[idx].offset = cursor;
            cursor += pieces[idx].size;
        }
        let (align, size) = if name == "__chain_starts" {
            (2u32, chain_starts_size as u64)
        } else {
            (max_align, cursor)
        };
        // M8-c slack: user-content sections reserve growth room. Synthetic
        // sections (`__got`/`__stubs`/`__chain_starts`) are contract-coupled
        // to the fixup plan and stay exact; zero-fill tails are virtual and
        // need no reservation. M9: anchors from the previous link keep a
        // section's reserved size while its content still fits (§7.3
        // "layout stability" — the in-place patch tier's precondition).
        let size = match (&cfg.layout_slack, name.as_str()) {
            (
                Some(_),
                "__got" | "__stubs" | "__chain_starts" | "__init_offsets" | "__unwind_info",
            ) => size,
            (Some(policy), _) if size > 0 && !zerofill => {
                let anchor = cfg
                    .slack_anchor
                    .iter()
                    .find(|a| a.seg == *seg_name && a.name == *name)
                    .map(|a| a.padded);
                policy.pad_section_anchored(seg_name, name, size, align, anchor)
            }
            _ => size,
        };
        sections.push(PlacedSection {
            name: name.clone(),
            seg_name: seg_name.clone(),
            flags: if name == "__chain_starts" {
                S_REGULAR
            } else {
                *flags
            },
            align_log2: align,
            vm_addr: 0,
            size,
            file_off: 0,
            zerofill: *zerofill && name != "__chain_starts",
            pieces,
        });
    }

    // ---- sizeofcmds (computed before placement so __TEXT starts right) -----
    // Shared with `build_header` (one formula, one source of truth).
    let nsections = sections.iter().filter(|s| s.size > 0).count();
    // The fixups LC follows the payload presence (not the mirror section).
    let sizeofcmds = command_size(cfg, nsections, fixup_lc, emit_dice);
    let header_len = 32 + sizeofcmds;
    if header_len as u64 > page {
        return Err(LinkError::Layout {
            message: format!(
                "header and load commands ({header_len} bytes) exceed the {page}-byte \
                 first page (TDD §8.1 rule 7)"
            ),
        });
    }

    // ---- segment packing (§8) ----------------------------------------------
    // Constant-delta base: the configured `__PAGEZERO` vmsize for
    // executables (M15; the default is the 4 GiB constant), the named
    // `-image_base` for dylibs/bundles (M19; the default is the M3 zero:
    // `__TEXT.vmaddr == fileoff`).
    let base = crate::image_base::ImageBase::constant_delta(cfg);
    let mut segments: Vec<SegmentPlan> = Vec::new();
    // `__PAGEZERO` is an executable's unmapped prefix (M3) — a named
    // dylib base never grows one.
    if cfg.filetype.is_executable() {
        segments.push(SegmentPlan {
            name: "__PAGEZERO".into(),
            vmaddr: 0,
            vmsize: base,
            fileoff: 0,
            filesize: 0,
            maxprot: 0,
            initprot: 0,
            sections: Vec::new(),
        });
    }

    for seg_name in ["__TEXT", "__DATA_CONST", "__DATA"] {
        // M17: the named decision rides the planned segment, the house
        // table falling out of `None` (the default — every pre-M17 link
        // plans the pairs it always planned).
        let (maxprot, initprot) = match cfg.seg_prots.prot_for(seg_name) {
            Some(p) => (p.maxprot(), p.initprot()),
            None => match seg_name {
                "__TEXT" => (
                    VM_PROT_READ | VM_PROT_EXECUTE,
                    VM_PROT_READ | VM_PROT_EXECUTE,
                ),
                _ => (VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE),
            },
        };
        let prev_end = segments.last().map_or(page, |s| s.fileoff + s.vmsize);
        let seg_fileoff = if seg_name == "__TEXT" {
            0
        } else {
            align_up_u64(prev_end, page)
        };
        // VM and file cursors move in lockstep under the constant-delta
        // contract (`vmaddr = fileoff + base`); zero-fill sections advance
        // VM only (§8.1 rule 5).
        let mut cursor = if seg_name == "__TEXT" {
            // M29: the named header-region floor (`-headerpad`) grows
            // the reserved region to at least the named space — the
            // region `install_name_tool` grows install names in. The
            // max is the floor semantics, so a floor at or below the
            // natural size plans the pre-M29 bytes.
            let natural = header_len as u64;
            let mut floor = cfg
                .header_pad
                .as_ref()
                .map_or(natural, |p| p.floor_bytes().max(natural));
            // M38: the install-name auto-floor — the natural region plus
            // every load-dylib command's room to grow its install name
            // to the longest install name in the image. Both floors are
            // minimums, so the effective region is the max.
            if cfg.header_pad_max_install_names {
                let growth = crate::header_pad::install_names_growth(
                    &cfg.dylibs
                        .iter()
                        .map(|d| d.install_name.as_str())
                        .collect::<Vec<&str>>(),
                );
                floor = floor.max(natural + growth);
            }
            align_up_u64(floor, 8)
        } else {
            seg_fileoff
        };
        let mut file_end = cursor;
        let mut sects: Vec<usize> = Vec::new();
        for (i, s) in sections.iter_mut().enumerate() {
            if s.seg_name != seg_name || s.size == 0 {
                continue;
            }
            // M28: the named alignment floor (`-sectalign`) raises the
            // section's alignment when it exceeds the input's — the max
            // is the floor semantics, so a floor at or below the
            // planned alignment plans the pre-M28 bytes. The raised
            // exponent rides the placed section, so the header's
            // `section_64.align` mirrors the decision.
            let floor = cfg.sect_aligns.floor_for(seg_name, &s.name).unwrap_or(0);
            s.align_log2 = s.align_log2.max(floor);
            cursor = align_up_u64(cursor, 1u64 << s.align_log2);
            s.vm_addr = cursor + base;
            if s.zerofill {
                s.file_off = 0;
            } else {
                s.file_off = cursor;
            }
            cursor += s.size;
            if !s.zerofill {
                file_end = cursor;
            }
            sects.push(i);
        }
        let vmsize = align_up_u64(cursor - seg_fileoff, page).max(page);
        segments.push(SegmentPlan {
            name: seg_name.into(),
            vmaddr: seg_fileoff + base,
            vmsize,
            fileoff: seg_fileoff,
            filesize: file_end - seg_fileoff,
            maxprot,
            initprot,
            sections: sects,
        });
    }
    let prev_end = segments.last().map_or(0, |s| s.fileoff + s.vmsize);
    let le_fileoff = align_up_u64(prev_end.max(page), page);
    segments.push(SegmentPlan {
        name: "__LINKEDIT".into(),
        vmaddr: le_fileoff + base,
        vmsize: 0,
        fileoff: le_fileoff,
        filesize: 0,
        maxprot: VM_PROT_READ,
        initprot: VM_PROT_READ,
        sections: Vec::new(),
    });

    // ---- flat pieces + address tables ---------------------------------------
    let mut flat: Vec<FlatPiece> = Vec::new();
    let mut addr_of: std::collections::HashMap<(u32, usize), u64> =
        std::collections::HashMap::new();
    let mut atom_addr: std::collections::HashMap<(u32, usize), Vec<(u64, u64)>> =
        std::collections::HashMap::new();
    // D4: canonical cstring piece addresses, keyed (file, sect, start).
    let mut cstring_out: std::collections::HashMap<(u32, usize, u64), u64> =
        std::collections::HashMap::new();
    let mut def_addr: std::collections::BTreeMap<u32, u64> = std::collections::BTreeMap::new();
    let mut got_slot_addr: std::collections::BTreeMap<u32, u64> = std::collections::BTreeMap::new();
    let mut stub_addr: std::collections::BTreeMap<u32, u64> = std::collections::BTreeMap::new();
    let mut objc_stub_addr: std::collections::BTreeMap<u32, u64> =
        std::collections::BTreeMap::new();
    let mut objc_methname_addr: std::collections::BTreeMap<u32, u64> =
        std::collections::BTreeMap::new();
    let mut objc_selref_addr: std::collections::BTreeMap<u32, u64> =
        std::collections::BTreeMap::new();
    let mut veneer_addr_of: std::collections::HashMap<(u32, usize, u32), u64> =
        std::collections::HashMap::new();
    for (si, s) in sections.iter().enumerate() {
        // D4 while the M41 decision holds: the mergeable literal pieces
        // (cstring + 4/8/16-byte literals, M131) feed the canonical-address
        // table the remap loop reads. With the dedup off
        // (`-no_deduplicate`) the pieces are ordinary ones — the
        // atom-identity table below must see them (a dead-stripped or
        // ordered link moves literals; the containment lookups read the
        // moved addresses, not the section base).
        let is_literal = cfg.deduplicate && is_literal_section(s.flags);
        for (pi, p) in s.pieces.iter().enumerate() {
            let addr = s.vm_addr + p.offset;
            flat.push(FlatPiece {
                section: si,
                piece_idx: pi,
                addr,
                piece: p.clone(),
            });
            if !p.zerofill && p.synth.is_none() && p.in_sect != usize::MAX {
                // First piece wins: `addr_of` stays the section base even
                // when the section split into atom pieces (M5/D1).
                addr_of.entry((p.file.0, p.in_sect)).or_insert(addr);
                let data_start = objects
                    .get(p.file.0 as usize)
                    .and_then(|o| o.sections.get(p.in_sect))
                    .map_or(0, |sect| sect.data.start);
                if is_literal {
                    // D4: the canonical instance's output address (a string
                    // for cstrings, a fixed-width value for 4/8/16-byte
                    // literals — M131 widens the M5 cstring-only table).
                    cstring_out.insert(
                        (
                            p.file.0,
                            p.in_sect,
                            p.in_range.start.saturating_sub(data_start),
                        ),
                        addr,
                    );
                } else if live.is_active() || !fold.is_empty() || cfg.symbol_order.is_some() {
                    // Atom identity: section-relative input start → output
                    // vaddr. The containment lookups (defs, section-target
                    // relocs) read this table. M11: an order file moves
                    // atoms, so the identity table must exist even without
                    // strip/fold — the section-base fallback would place
                    // every symbol at its *input* offset (wrong under
                    // reordering).
                    atom_addr
                        .entry((p.file.0, p.in_sect))
                        .or_default()
                        .push((p.in_range.start.saturating_sub(data_start), addr));
                }
            }
            if let Some(id) = p.common_name {
                def_addr.insert(id.0, addr);
            }
            if let Some(synth) = &p.synth {
                match synth.kind {
                    SynthKind::GotSlot { name } => {
                        got_slot_addr.insert(name.0, addr);
                    }
                    SynthKind::StubSlot { name } => {
                        let sym_name = interner.name(name);
                        if sym_name.contains("SwiftUI") || sym_name.contains("StateObject") {
                            eprintln!("[PGR_DEBUG_STUB] stub_addr insert: {sym_name} -> {addr:#x}");
                        }
                        stub_addr.insert(name.0, addr);
                    }
                    // M6/D-R3: record the objc-stub and methname piece
                    // addresses so the Branch26 redirect (callsite →
                    // stub), the selref slot's rebase (slot → methname)
                    // and the stub's `adrp x1`/`ldr x1` patch (stub →
                    // selref slot) resolve in the later passes.
                    SynthKind::ObjcStubSlot { callsite } => {
                        objc_stub_addr.insert(callsite.0, addr);
                    }
                    SynthKind::ObjcMethname { callsite } => {
                        objc_methname_addr.insert(callsite.0, addr);
                    }
                    SynthKind::SelrefSlot { callsite } => {
                        objc_selref_addr.insert(callsite.0, addr);
                    }
                    SynthKind::Veneer { site, .. } => {
                        veneer_addr_of.insert(site, addr);
                    }
                    // The availability helper's placement is its
                    // synthetic definition's address (the resolution
                    // recorded the section-less definition; this walk
                    // is where the address lands).
                    SynthKind::AvailabilityFunc => {
                        if let Some(id) = interner.lookup(b"___isPlatformVersionAtLeast") {
                            def_addr.insert(id.0, addr);
                        }
                    }
                    // The `__init_offsets` and `__unwind_info` bytes
                    // fill in `Pass 3` (the placements they read are
                    // final here).
                    SynthKind::InitOffsets | SynthKind::UnwindInfo => {}
                }
            }
        }
    }
    // D4 remap entries: every live literal instance (a cstring string or a
    // 4/8/16-byte literal value, M131) resolves to its canonical copy's
    // address plus the in-literal offset.
    for (_bi, instances) in &cstring_instances {
        for inst in instances {
            if inst.canonical == usize::MAX {
                continue; // dead under dead-strip: nothing references it
            }
            let canon = &instances[inst.canonical];
            let Some(&canon_addr) = cstring_out.get(&(canon.file, canon.sect, canon.start)) else {
                return Err(LinkError::Internal {
                    message: "literal canonical piece missing from placement".into(),
                });
            };
            atom_addr
                .entry((inst.file, inst.sect))
                .or_default()
                .push((inst.start, canon_addr + (inst.start - canon.start)));
        }
    }
    for entries in atom_addr.values_mut() {
        entries.sort_unstable_by_key(|(start, _)| *start);
    }
    Ok(PlacedState {
        sections,
        segments,
        flat,
        addr_of,
        atom_addr,
        def_addr,
        got_slot_addr,
        stub_addr,
        objc_stub_addr,
        objc_methname_addr,
        objc_selref_addr,
        veneer_addr_of,
        order_matched,
        cstring_matched,
    })
}

/// Applies the order file's ranks to every user-content bucket (M11 rung
/// 1, TDD §8.4): a stable sort on the matched entry index — ranked
/// pieces first in rank order, unranked pieces keeping the canonical
/// input order behind them. Contract-coupled buckets keep their own
/// order: `__got`/`__stubs`/`__chain_starts` mirror the fixup plan's
/// first-use ordinals, `__common` is name-sorted for deterministic
/// allocation, `__cstring` buckets are the D4 dedup surface (the
/// instance remap references the canonical piece stream). Returns the
/// entry indexes that matched at least one piece.
fn apply_symbol_order(
    objects: &[InputObject],
    buckets: &BucketTable,
    pieces_of_bucket: &mut [Vec<Piece>],
    order: &crate::order::SymbolOrder,
    interner: &Interner,
) -> std::collections::BTreeSet<usize> {
    let contract_bucket = |name: &str| {
        matches!(
            name,
            "__got" | "__stubs" | "__chain_starts" | "__common" | "__cstring"
        )
    };
    // Per object: (input section, atom start) → best (lowest) entry index
    // across the symbols defined exactly there. Built once per placement
    // round; the lookup never enumerates a hash map (TDD §8.4).
    let mut rank_of_atom: Vec<std::collections::HashMap<(usize, u64), usize>> =
        Vec::with_capacity(objects.len());
    for obj in objects {
        let mut map = std::collections::HashMap::new();
        let base = std::path::Path::new(&obj.name)
            .file_name()
            .map_or_else(|| obj.name.clone(), |f| f.to_string_lossy().into_owned());
        for sym in &obj.symbols {
            if sym.stab || sym.alt_entry {
                continue;
            }
            let Some(sect) = sym.section else { continue };
            let name = interner.bytes(sym.name);
            let Some(rank) = order.rank_of(&base, name) else {
                continue;
            };
            // The key mirrors the piece identity: build_bucket_pieces
            // keys atoms on the *absolute* input offset
            // (`section.data.start + atom start`), the symbol's `value`
            // is section-relative.
            let Some(in_sect) = obj.sections.get(sect) else {
                continue;
            };
            let key = (sect, in_sect.data.start + sym.value);
            match map.get(&key) {
                Some(&best) if best <= rank => {}
                _ => {
                    map.insert(key, rank);
                }
            }
        }
        rank_of_atom.push(map);
    }
    let mut matched = std::collections::BTreeSet::new();
    for (bi, (_, name, flags, zerofill)) in buckets.iter().enumerate() {
        if *zerofill || contract_bucket(name) {
            continue;
        }
        // D4: the mergeable literal buckets (cstring + 4/8/16-byte literals,
        // M131) are the dedup surface — the instance remap references the
        // canonical piece stream, so the rank sort never touches them.
        if is_literal_section(*flags) {
            continue;
        }
        let pieces = &mut pieces_of_bucket[bi];
        if pieces.is_empty() {
            continue;
        }
        // Piece rank: the lowest entry index among the piece's defining
        // symbols (`None` = unranked, sorts last via the sentinel).
        let rank_of_piece = |p: &Piece| -> Option<usize> {
            let map = rank_of_atom.get(p.file.0 as usize)?;
            map.get(&(p.in_sect, p.in_range.start)).copied()
        };
        let mut keyed: Vec<(Option<usize>, Piece)> = Vec::with_capacity(pieces.len());
        for p in pieces.drain(..) {
            let rank = rank_of_piece(&p);
            if let Some(r) = rank {
                matched.insert(r);
            }
            keyed.push((rank, p));
        }
        // Ascending entry index, unranked last (the sentinel); the sort
        // is stable, so the canonical input order survives every tie
        // (TDD §8.4). `Option`'s own order would put `None` first — the
        // exact inverse of the rank semantics.
        keyed.sort_by_key(|(rank, _)| rank.unwrap_or(usize::MAX));
        pieces.extend(keyed.into_iter().map(|(_, p)| p));
    }
    matched
}

/// Resolves every piece's patches and fixup slots against placed addresses.
fn resolve_all(
    objects: &[InputObject],
    state: &mut PlacedState,
    res: &Resolution,
    interner: &Interner,
    cfg: &LinkConfig,
    fold: &crate::icf::FoldPlan,
    live: &crate::deadstrip::LiveSet,
    init_specs: &[crate::init_offsets::InitSection],
) -> Result<(), LinkError> {
    // Definition addresses: commons already resolved; add section defs.
    // M5/D1: when the defining section split into atom pieces, the def's
    // address is its containing atom's output address plus the inner offset
    // (dead atoms carry no entry — nothing live references them).
    let mut def_addr: std::collections::BTreeMap<u32, u64> = state.def_addr.clone();
    for (id, def) in res.definitions() {
        if let Some(sect) = def.section
            && let Some(vaddr) = fold_aware_addr(
                fold,
                objects,
                &state.atom_addr,
                &state.addr_of,
                def.file.0,
                sect,
                def.value,
            )
        {
            def_addr.insert(id.0, vaddr);
        }
    }

    // Weak-reference flag per name (bind import weak bit; any weak-referencing
    // site makes the import weak — dyld coalesces at runtime).
    let mut weak_ref: std::collections::BTreeMap<u32, bool> = std::collections::BTreeMap::new();
    for obj in objects {
        for sym in &obj.symbols {
            if sym.external && sym.is_undefined() {
                let v = weak_ref.entry(sym.name.0).or_insert(false);
                *v |= sym.weak_ref;
            }
        }
    }
    // The synthesized availability helper's GOT slot binds weakly —
    // ld64's weak external `__availability_version_check` — so a
    // pre-check OS misses to the helper's embedded-target fallback
    // instead of aborting the load. Scoped to images carrying the
    // helper piece (a direct strong reference keeps its strength).
    if state.flat.iter().any(|fp| {
        matches!(
            fp.piece.synth.as_ref().map(|s| s.kind),
            Some(SynthKind::AvailabilityFunc)
        )
    }) && let Some(avail) = interner.lookup(b"__availability_version_check")
    {
        weak_ref.insert(avail.0, true);
    }

    // ---- D8: materialize the per-file resolved[] tables (M4, perf doc
    // §3 D8). The relocation scan below reads these flat arrays instead of
    // walking `addr_of`/`def_addr` maps per relocation — one file-local
    // load replaces the three dependent map hops.
    let resolved = build_resolved_tables(
        objects,
        &state.addr_of,
        &def_addr,
        res,
        &state.atom_addr,
        fold,
    );

    // Pass A: every piece except stubs (stubs need the GOT slot addresses
    // that this pass computes).
    for fp_idx in 0..state.flat.len() {
        let synth_kind = state.flat[fp_idx].piece.synth.as_ref().map(|s| s.kind);
        if matches!(
            synth_kind,
            Some(SynthKind::StubSlot { .. } | SynthKind::AvailabilityFunc)
        ) {
            continue;
        }
        let (file, in_sect_idx, addr, zerofill) = {
            let fp = &state.flat[fp_idx];
            (fp.piece.file, fp.piece.in_sect, fp.addr, fp.piece.zerofill)
        };
        let mut patches: Vec<PatchOp> = Vec::new();
        let mut slots: Vec<(u32, FixupKind)> = Vec::new();
        match synth_kind {
            Some(SynthKind::GotSlot { name }) => {
                // The GOT slot: rebase when the symbol resolves in-image,
                // bind when it comes from a dylib / dyld lookup.
                let kind = if let Some(v) = def_addr.get(&name.0).copied() {
                    FixupKind::Rebase { target_vaddr: v }
                } else {
                    let lib = if cfg.flat_namespace {
                        BIND_SPECIAL_DYLIB_FLAT_LOOKUP as u8
                    } else if let Some(ord) = res.dylib_ordinal(name) {
                        u8::try_from(ord).map_err(|_| LinkError::Internal {
                            message: "dylib ordinal beyond 255".into(),
                        })?
                    } else if res.is_loader_export(name) {
                        BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE as u8
                    } else {
                        BIND_SPECIAL_DYLIB_FLAT_LOOKUP as u8
                    };
                    FixupKind::Bind {
                        lib_ordinal: lib,
                        name,
                        addend: 0,
                        weak: weak_ref.get(&name.0).copied().unwrap_or(false),
                    }
                };
                slots.push((0, kind));
            }
            Some(SynthKind::StubSlot { .. }) => {
                return Err(LinkError::Internal {
                    message: "a stub slot reached pass-C synthesis (stubs resolve in pass B)"
                        .into(),
                });
            }
            Some(SynthKind::SelrefSlot { callsite }) => {
                // The synthesized selref slot: a rebase to the callsite's
                // methname string (the ObjC runtime registers the slot at
                // image-init time and rewrites it to the canonical SEL).
                let target_vaddr = state
                    .objc_methname_addr
                    .get(&callsite.0)
                    .copied()
                    .ok_or_else(|| LinkError::Internal {
                        message: format!(
                            "objc selref slot for \"{}\" has no methname string \
                             (synthesis mismatch)",
                            interner.name(callsite)
                        ),
                    })?;
                slots.push((0, FixupKind::Rebase { target_vaddr }));
            }
            // M6/D-R3: objc stubs resolve in Pass C (the selref-slot +
            // got addresses Pass A computes first); methname pieces carry
            // their own bytes (the selector string) and no patches/slots.
            // The availability helper resolves in Pass B beside the
            // stubs (its GOT pair patches there).
            Some(
                SynthKind::ObjcStubSlot { .. }
                | SynthKind::ObjcMethname { .. }
                | SynthKind::AvailabilityFunc,
            ) => {}
            Some(SynthKind::Veneer { target, .. }) => {
                // M6: `adrp x16, target@page` + `add x16, x16,
                // target@pageoff` — the `br x16` needs no patch. The target
                // resolves exactly like the original branch did (in-image
                // def, or the dylib call's synthesized stub).
                let obj = objects.get(file.0 as usize).ok_or(LinkError::Internal {
                    message: "veneer owner file missing".into(),
                })?;
                let space = AddrSpace {
                    got_slot_addr: &state.got_slot_addr,
                    stub_addr: &state.stub_addr,
                    objc_stub_addr: &state.objc_stub_addr,
                    interner,
                    res,
                    cfg,
                    resolved: &resolved,
                    atom_addr: &state.atom_addr,
                    veneer_of: &state.veneer_addr_of,
                    def_addr: &def_addr,
                };
                let target_addr = if let Some(t) = lookup_opt(obj, target, 0, &space)? {
                    t
                } else {
                    let RelocTarget::Extern(id) = target else {
                        return Err(LinkError::Internal {
                            message: "veneer without an external target".into(),
                        });
                    };
                    space
                        .stub_addr
                        .get(&id.0)
                        .copied()
                        .ok_or(LinkError::Internal {
                            message: format!(
                                "branch veneer to \"{}\" without a synthesized stub",
                                space.interner.name(id)
                            ),
                        })?
                };
                let page_delta = ((target_addr as i64) >> 12) - ((addr as i64) >> 12);
                if page_delta.unsigned_abs() > 0xF_FFFF {
                    return Err(LinkError::Layout {
                        message: format!(
                            "veneer at {addr:#x} to {target_addr:#x} exceeds the \n                            ±4 GiB ADRP range (image larger than 4 GiB of text)"
                        ),
                    });
                }
                patches.push(PatchOp::Adrp {
                    in_offset: 0,
                    page_delta,
                });
                patches.push(PatchOp::PageOff12 {
                    in_offset: 4,
                    imm12: (target_addr & 0xFFF) as u32,
                });
            }
            Some(SynthKind::UnwindInfo) => {
                // M34: the rows translate through the placements (the
                // strip and the fold already spoke) and synthesize into
                // the section bytes the piece carries. The reserved
                // slot converges onto this size in the placement fixed
                // point — the loop breaks only when the two agree.
                let entries = build_unwind_entries(objects, state)?;
                let info = crate::unwind::synthesize(&entries).map_err(|e| LinkError::Layout {
                    message: format!("the compact-unwind table cannot synthesize: {e}"),
                })?;
                let synth = state.flat[fp_idx]
                    .piece
                    .synth
                    .as_mut()
                    .expect("the __unwind_info piece carries synthetic content");
                synth.bytes = info.bytes;
            }
            Some(SynthKind::InitOffsets) => {
                // M16: fill the u32 entries — each the resolved
                // initializer's offset from the image's load address (the
                // `__TEXT` vmaddr), in input order (objects in command-line
                // order, sections in order, entries in slot order). A
                // pointer that cannot become an offset refuses here with
                // the fix named: a bind (dyld cannot call into another
                // image) and a target outside an executable segment are
                // dyld's own load-time check, front-loaded into the link.
                let space = AddrSpace {
                    got_slot_addr: &state.got_slot_addr,
                    stub_addr: &state.stub_addr,
                    objc_stub_addr: &state.objc_stub_addr,
                    interner,
                    res,
                    cfg,
                    resolved: &resolved,
                    atom_addr: &state.atom_addr,
                    veneer_of: &state.veneer_addr_of,
                    def_addr: &def_addr,
                };
                let image_base = crate::image_base::ImageBase::constant_delta(cfg);
                let mut bases = Vec::with_capacity(init_specs.len());
                let mut acc = 0usize;
                for spec in init_specs {
                    bases.push(acc);
                    acc += (objects[spec.file as usize].sections[spec.in_sect].size / 8) as usize;
                }
                let mut entries = vec![0u32; acc];
                for (bi, spec) in init_specs.iter().enumerate() {
                    let obj = &objects[spec.file as usize];
                    let in_sect = &obj.sections[spec.in_sect];
                    let mut relocs: Vec<_> = in_sect.relocs.iter().collect();
                    relocs.sort_by_key(|r| r.offset);
                    for r in relocs {
                        let name = match r.target {
                            RelocTarget::Extern(id) => interner.name(id),
                            RelocTarget::Section(_) => {
                                format!("{}:{}", obj.name, in_sect.name)
                            }
                            RelocTarget::Local(sym_idx) => {
                                // Local (private extern) symbol - use the symbol name from
                                // the object's symbol table
                                if sym_idx < obj.symbols.len() {
                                    format!(
                                        "{}:{} (local)",
                                        obj.name,
                                        interner.name(obj.symbols[sym_idx].name)
                                    )
                                } else {
                                    format!("{}:local[{sym_idx}]", obj.name)
                                }
                            }
                        };
                        let Some(target_addr) = lookup_opt(obj, r.target, 0, &space)? else {
                            return Err(LinkError::Layout {
                                message: format!(
                                    "-init_offsets cannot encode \"{name}\" as a u32 offset: \
                                     the initializer resolves as a bind, and dyld cannot \
                                     call into another image; define it locally or use \
                                     -no_init_offsets"
                                ),
                            });
                        };
                        let in_text = state.sections.iter().any(|s| {
                            s.seg_name == "__TEXT"
                                && s.vm_addr <= target_addr
                                && target_addr < s.vm_addr + s.size
                        });
                        if !in_text {
                            return Err(LinkError::Layout {
                                message: format!(
                                    "-init_offsets cannot encode \"{name}\" as a u32 offset: \
                                     the initializer at {target_addr:#x} does not land in an \
                                     executable segment (dyld refuses __init_offsets entries \
                                     outside __TEXT); point the pointer at a function or use \
                                     -no_init_offsets"
                                ),
                            });
                        }
                        let off = u32::try_from(target_addr - image_base).map_err(|_| {
                            LinkError::Layout {
                                message: format!(
                                    "-init_offsets cannot encode \"{name}\" as a u32 offset: \
                                     the initializer sits {:#x} below the image's load address",
                                    image_base - target_addr
                                ),
                            }
                        })?;
                        entries[bi + r.offset as usize / 8] = off;
                    }
                }
                let synth = state.flat[fp_idx]
                    .piece
                    .synth
                    .as_mut()
                    .expect("the __init_offsets piece carries synthetic content");
                debug_assert_eq!(synth.bytes.len(), 4 * entries.len());
                synth.bytes.clear();
                for off in &entries {
                    synth.bytes.extend_from_slice(&off.to_le_bytes());
                }
            }
            None => {
                if zerofill {
                    continue;
                }
                let obj = objects.get(file.0 as usize).ok_or(LinkError::Internal {
                    message: "piece file missing".into(),
                })?;
                let in_sect = &obj.sections[in_sect_idx];
                let piece_start = {
                    let p = &state.flat[fp_idx].piece;
                    p.in_range.start - in_sect.data.start
                };
                let piece_end = piece_start + state.flat[fp_idx].piece.size;
                let space = AddrSpace {
                    got_slot_addr: &state.got_slot_addr,
                    stub_addr: &state.stub_addr,
                    objc_stub_addr: &state.objc_stub_addr,
                    interner,
                    res,
                    cfg,
                    resolved: &resolved,
                    atom_addr: &state.atom_addr,
                    veneer_of: &state.veneer_addr_of,
                    def_addr: &def_addr,
                };
                for r in &in_sect.relocs {
                    let off = u64::from(r.offset);
                    if off < piece_start || off >= piece_end {
                        continue;
                    }
                    // Dead atoms contribute nothing (M5/D12), exactly as
                    // `scan_needs` ruled when it declined to synthesize
                    // their slots/stubs: a fallback whole-section piece
                    // (placed so Local/Section references resolve) still
                    // carries dead atoms' bytes, and their relocations
                    // must not demand the stubs the scan never planned.
                    if live.is_active() {
                        let ranges = obj.atoms_of(in_sect_idx);
                        if !ranges.is_empty() {
                            let idx = ranges
                                .partition_point(|range| range.start <= off)
                                .saturating_sub(1);
                            if live.is_atom_dead(obj.file.0, in_sect_idx, ranges[idx].start) {
                                continue;
                            }
                        }
                    }
                    resolve_reloc(
                        obj,
                        in_sect_idx,
                        in_sect,
                        r,
                        addr - piece_start,
                        &space,
                        &mut patches,
                        &mut slots,
                    )?;
                }
                let delta = u32::try_from(piece_start).map_err(|_| LinkError::Internal {
                    message: "piece start beyond u32".into(),
                })?;
                for op in &mut patches {
                    *op.offset_mut() -= delta;
                }
                for (off, _) in &mut slots {
                    *off -= delta;
                }
            }
        }
        state.flat[fp_idx].piece.patches = patches;
        state.flat[fp_idx].piece.fixup_slots = slots;
    }

    // Pass B: stub pieces (adrp/ldr through their GOT slot).
    for fp_idx in 0..state.flat.len() {
        let Some(SynthPiece {
            kind: SynthKind::StubSlot { name },
            ..
        }) = state.flat[fp_idx].piece.synth.as_ref()
        else {
            continue;
        };
        let slot_vaddr = state
            .got_slot_addr
            .get(&name.0)
            .copied()
            .ok_or(LinkError::Internal {
                message: format!(
                    "stub for \"{}\" has no GOT slot (scan/synthesis mismatch)",
                    interner.name(*name)
                ),
            })?;
        let stub_vaddr = state.flat[fp_idx].addr;
        let page_delta = ((slot_vaddr as i64) >> 12) - ((stub_vaddr as i64) >> 12);
        let imm12 = ((slot_vaddr & 0xFFF) >> 3) as u32; // ldr x16: /8 scale
        state.flat[fp_idx].piece.patches = vec![
            PatchOp::Adrp {
                in_offset: 0,
                page_delta,
            },
            PatchOp::PageOff12 {
                in_offset: 4,
                imm12,
            },
        ];
    }

    // Pass B2: the availability helper piece (adrp/ldr x16 through the
    // `__availability_version_check` GOT slot at the template's fixed
    // word offsets; the adrp delta reads the instruction's own page).
    for fp_idx in 0..state.flat.len() {
        let is_avail = matches!(
            state.flat[fp_idx].piece.synth.as_ref().map(|s| s.kind),
            Some(SynthKind::AvailabilityFunc)
        );
        if !is_avail {
            continue;
        }
        let avail_id = interner
            .lookup(b"__availability_version_check")
            .ok_or_else(|| LinkError::Internal {
                message: "the availability helper exists without an interned \
                          __availability_version_check name"
                    .into(),
            })?;
        let slot_vaddr = state
            .got_slot_addr
            .get(&avail_id.0)
            .copied()
            .ok_or_else(|| LinkError::Internal {
                message: "the availability helper has no \
                              __availability_version_check GOT slot (scan/synthesis mismatch)"
                    .into(),
            })?;
        let adrp_vaddr = state.flat[fp_idx].addr + u64::from(AVAIL_ADRP_OFFSET);
        let page_delta = ((slot_vaddr as i64) >> 12) - ((adrp_vaddr as i64) >> 12);
        let imm12 = ((slot_vaddr & 0xFFF) >> 3) as u32; // ldr x16: /8 scale
        state.flat[fp_idx].piece.patches = vec![
            PatchOp::Adrp {
                in_offset: AVAIL_ADRP_OFFSET,
                page_delta,
            },
            PatchOp::PageOff12 {
                in_offset: AVAIL_LDR_OFFSET,
                imm12,
            },
        ];
    }

    // Pass C: __objc_stubs pieces (adrp/ldr x1 → selref slot;
    // adrp/ldr x16 → got; br x16). The methname bytes carry no patches
    // (the selector string is content); the selref slot's rebase and
    // the got slot's chained-fixup bind landed in Pass A (the
    // `SelrefSlot` and `_objc_msgSend` `GotSlot` arms).
    for fp_idx in 0..state.flat.len() {
        let Some(SynthPiece {
            kind: SynthKind::ObjcStubSlot { callsite },
            ..
        }) = state.flat[fp_idx].piece.synth.as_ref()
        else {
            continue;
        };
        let stub_vaddr = state.flat[fp_idx].addr;
        // The selref slot address this stub's `adrp x1`/`ldr x1`
        // reaches (the slot the runtime rewrites to the canonical
        // SEL — the stub never names the methname string directly).
        let selref_vaddr = state
            .objc_selref_addr
            .get(&callsite.0)
            .copied()
            .ok_or_else(|| LinkError::Internal {
                message: format!(
                    "objc stub for \"{}\" has no selref slot (synthesis mismatch)",
                    interner.name(*callsite)
                ),
            })?;
        // The `_objc_msgSend` GOT slot this stub's `adrp x16`/`ldr x16`
        // reaches — the bind dyld resolves against libobjc at load time.
        let msgsend_id = interner
            .lookup(pgr_format::consts::OBJC_MSGSEND_SYMBOL)
            .ok_or_else(|| LinkError::Internal {
                message: "an objc stub exists without an interned _objc_msgSend name".into(),
            })?;
        let got_vaddr = state
            .got_slot_addr
            .get(&msgsend_id.0)
            .copied()
            .ok_or_else(|| LinkError::Internal {
                message: format!(
                    "objc stub for \"{}\" has no _objc_msgSend GOT slot (synthesis mismatch)",
                    interner.name(*callsite)
                ),
            })?;
        let selref_page = ((selref_vaddr as i64) >> 12) - ((stub_vaddr as i64) >> 12);
        let selref_imm12 = ((selref_vaddr & 0xFFF) >> 3) as u32; // ldr x1: /8 scale
        let got_page = ((got_vaddr as i64) >> 12) - ((stub_vaddr as i64) >> 12);
        let got_imm12 = ((got_vaddr & 0xFFF) >> 3) as u32; // ldr x16: /8 scale
        state.flat[fp_idx].piece.patches = vec![
            // adrp x1, <selref@page>
            PatchOp::Adrp {
                in_offset: 0,
                page_delta: selref_page,
            },
            // ldr x1, [x1, #<selref@pageoff>] (/8 scale)
            PatchOp::PageOff12 {
                in_offset: 4,
                imm12: selref_imm12,
            },
            // adrp x16, <got@page>
            PatchOp::Adrp {
                in_offset: 8,
                page_delta: got_page,
            },
            // ldr x16, [x16, #<got@pageoff>] (/8 scale)
            PatchOp::PageOff12 {
                in_offset: 12,
                imm12: got_imm12,
            },
            // br x16 (word 16) carries no immediate to patch.
        ];
    }

    // Sync the resolved state back into the section view (Pass 4 reads
    // `sections[*].pieces`).
    for fp in &state.flat {
        let s = &mut state.sections[fp.section];
        let piece = &mut s.pieces[fp.piece_idx];
        piece.patches.clone_from(&fp.piece.patches);
        piece.fixup_slots.clone_from(&fp.piece.fixup_slots);
        piece.synth.clone_from(&fp.piece.synth);
    }
    state.def_addr = def_addr;
    Ok(())
}

/// Borrowed view of the address space resolution reads (Pass 3 scratch).
struct AddrSpace<'a> {
    /// Interned name id → GOT slot vaddr (M2).
    got_slot_addr: &'a std::collections::BTreeMap<u32, u64>,
    /// Interned name id → stub vaddr (M2).
    stub_addr: &'a std::collections::BTreeMap<u32, u64>,
    /// M6/D-R3: interned callsite name id → `__objc_stubs` vaddr. The
    /// Branch26 to an `_objc_msgSend$<selector>` undefined redirects
    /// through this table (mirrors `stub_addr`'s dylib-call redirect).
    objc_stub_addr: &'a std::collections::BTreeMap<u32, u64>,
    /// Name bytes for diagnostics.
    interner: &'a Interner,
    /// Resolution (dylib ordinals, dynamic lookups).
    res: &'a Resolution,
    /// Link config (flat namespace).
    cfg: &'a LinkConfig,
    /// Per-file D8 resolution tables (M4): the flat arrays the relocation
    /// scan reads for every symbol/section target — the M1–M3 map walks
    /// (`addr_of`/`def_addr`) are gone from this hot path.
    resolved: &'a [ResolvedFile],
    /// M5/D1: per-(file, section) atom `((section-relative start, vaddr)`
    /// tables. Empty when no atomization happened — the hot path stays
    /// map-free for the M1–M4 shapes.
    atom_addr: &'a std::collections::HashMap<(u32, usize), Vec<(u64, u64)>>,
    /// M6: branch site `(file, in_sect, reloc offset)` → veneer vaddr.
    /// Non-empty only while the veneer fixed point runs.
    veneer_of: &'a std::collections::HashMap<(u32, usize, u32), u64>,
    /// Interned name id → output vaddr for definitions the per-file
    /// tables cannot carry (section-less synthetic definitions: the
    /// availability helper, `___dso_handle`).
    def_addr: &'a std::collections::BTreeMap<u32, u64>,
}

/// The bind library ordinal for an external reference (M2): the two-level
/// ordinal, or a `BIND_SPECIAL_DYLIB_*` special under `-flat_namespace` /
/// dynamic lookup.
fn bind_lib_ordinal(id: StringId, space: &AddrSpace<'_>) -> Result<u8, LinkError> {
    if space.cfg.flat_namespace {
        return Ok(BIND_SPECIAL_DYLIB_FLAT_LOOKUP as u8);
    }
    if let Some(ord) = space.res.dylib_ordinal(id) {
        return u8::try_from(ord).map_err(|_| LinkError::Internal {
            message: "dylib ordinal beyond 255".into(),
        });
    }
    // M25: the bundle's host — the bind rides the main-executable
    // ordinal dyld resolves against the process at load time.
    if space.res.is_loader_export(id) {
        return Ok(BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE as u8);
    }
    Ok(BIND_SPECIAL_DYLIB_FLAT_LOOKUP as u8)
}

/// The output vaddr of `value` inside `(file, sect)`: atom containment when
/// the section split into atom pieces (M5/D1), the section base plus value
/// otherwise. `None` when the section was not placed or (under atomization)
/// the containing atom is dead.
fn atom_or_section_addr(
    atom_addr: &std::collections::HashMap<(u32, usize), Vec<(u64, u64)>>,
    addr_of: &std::collections::HashMap<(u32, usize), u64>,
    file: u32,
    sect: usize,
    value: u64,
) -> Option<u64> {
    if let Some(atoms) = atom_addr.get(&(file, sect)) {
        // Containment with clamping (references into padding keep the tail
        // atom alive — the same rule the mark phase applies).
        let idx = atoms.partition_point(|(start, _)| *start <= value);
        if idx == 0 {
            // The value sits before every live atom's start: a definition
            // the mark dropped (the head atom's bytes left — "dead atoms
            // carry no entry — nothing live references them"). No live
            // placement vouches for the delta, so the def carries no
            // address (the caller's None contract) — the wrapped
            // subtraction the old fallthrough computed never existed.
            return None;
        }
        let (start, out) = atoms.get(idx - 1).copied()?;
        return Some(out + (value - start));
    }
    addr_of.get(&(file, sect)).map(|base| base + value)
}

/// Resolves one relocation into a static patch or a fixup slot.
/// Scale for a PAGEOFF12-family immediate, read from the instruction
/// at the reloc site: LDR/STR (immediate, unsigned offset) encodes
/// imm12 scaled by the access size in bits 31:30; ADD (immediate)
/// pageoff form is unscaled. The reloc length field does not carry
/// this — clang writes length 2 for GOT-load pageoff relocs next to
/// 64-bit LDR instructions, so scaling by it doubles the offset.
fn pageoff_scale(obj: &InputObject, in_sect: &crate::object::InputSection, offset: u32) -> u32 {
    let at = in_sect.data.start as usize + offset as usize;
    let Some(bytes) = obj.bytes.get(at..at + 4) else {
        return 0;
    };
    let word = u32::from_le_bytes(bytes.try_into().unwrap());
    if word & 0x3F00_0000 == 0x3900_0000 {
        (word >> 30) & 3
    } else {
        0
    }
}

fn resolve_reloc(
    obj: &InputObject,
    in_sect_idx: usize,
    in_sect: &crate::object::InputSection,
    r: &crate::object::DecodedReloc,
    piece_addr: u64,
    space: &AddrSpace<'_>,
    patches: &mut Vec<PatchOp>,
    slots: &mut Vec<(u32, FixupKind)>,
) -> Result<(), LinkError> {
    let slot_v = piece_addr + u64::from(r.offset);
    match r.kind {
        RelocKind::Unsigned => {
            let at = in_sect.data.start as usize + r.offset as usize;
            let addend = read_slot_i64(&obj.bytes, at)?;
            if let Some(target) = lookup_opt(obj, r.target, addend, space)? {
                let value = (target as i64)
                    .checked_add(addend)
                    .ok_or(LinkError::Layout {
                        message: "fixup target overflow".into(),
                    })?;
                if r.length_log2 == 3 {
                    // 64-bit absolute pointer → chained fixup (rebase).
                    slots.push((
                        r.offset,
                        FixupKind::Rebase {
                            target_vaddr: value as u64,
                        },
                    ));
                } else if r.length_log2 == 2 {
                    // 32-bit absolute pointer → in-place patch.
                    patches.push(PatchOp::Write32 {
                        in_offset: r.offset,
                        value: value as u32,
                    });
                } else {
                    return Err(LinkError::Layout {
                        message: format!(
                            "UNSIGNED relocation has unsupported length_log2={}",
                            r.length_log2
                        ),
                    });
                }
            } else {
                // External (dylib export or dynamic lookup): chained
                // bind. The full addend travels in the import entry /
                // inline word per plan_fixups' split.
                let RelocTarget::Extern(id) = r.target else {
                    return Err(LinkError::Internal {
                        message: "section target without an address".into(),
                    });
                };
                if r.length_log2 == 3 {
                    // 64-bit external pointer → chained bind.
                    slots.push((
                        r.offset,
                        FixupKind::Bind {
                            lib_ordinal: bind_lib_ordinal(id, space)?,
                            name: id,
                            addend,
                            weak: false,
                        },
                    ));
                } else if r.length_log2 == 2 {
                    // 32-bit external pointer → refuse (chained fixups are 64-bit
                    // only; GOT-indirect via load pair would be needed but is not
                    // implemented for 32-bit absolute).
                    return Err(LinkError::Layout {
                        message: format!(
                            "32-bit UNSIGNED relocation to external symbol {:?} not supported; \
                             chained fixups require 64-bit pointers",
                            space.interner.name(id)
                        ),
                    });
                } else {
                    return Err(LinkError::Layout {
                        message: format!(
                            "UNSIGNED relocation has unsupported length_log2={}",
                            r.length_log2
                        ),
                    });
                }
            }
        }
        RelocKind::Page21 { addend } => {
            let target = lookup(obj, r.target, addend, space)?
                .checked_add_signed(addend)
                .ok_or(LinkError::Internal {
                    message: "page21 target overflow".into(),
                })?;
            let page_delta = ((target as i64) >> 12) - ((slot_v as i64) >> 12);
            patches.push(PatchOp::Adrp {
                in_offset: r.offset,
                page_delta,
            });
        }
        RelocKind::PageOff12 { addend } => {
            let target = lookup(obj, r.target, addend, space)?
                .checked_add_signed(addend)
                .ok_or(LinkError::Internal {
                    message: "pageoff12 target overflow".into(),
                })?;
            patches.push(PatchOp::PageOff12 {
                in_offset: r.offset,
                imm12: ((target & 0xFFF) >> pageoff_scale(obj, in_sect, r.offset)) as u32,
            });
        }
        RelocKind::GotLoadPage21 { .. } => {
            let RelocTarget::Extern(id) = r.target else {
                return Err(LinkError::Internal {
                    message: "GOT-load relocation without an external target".into(),
                });
            };
            let slot = space
                .got_slot_addr
                .get(&id.0)
                .copied()
                .ok_or(LinkError::Internal {
                    message: format!(
                        "GOT-load for \"{}\" without a synthesized slot",
                        space.interner.name(id)
                    ),
                })?;
            let page_delta = ((slot as i64) >> 12) - ((slot_v as i64) >> 12);
            patches.push(PatchOp::Adrp {
                in_offset: r.offset,
                page_delta,
            });
        }
        RelocKind::GotLoadPageOff12 { .. } => {
            let RelocTarget::Extern(id) = r.target else {
                return Err(LinkError::Internal {
                    message: "GOT-load relocation without an external target".into(),
                });
            };
            let slot = space
                .got_slot_addr
                .get(&id.0)
                .copied()
                .ok_or(LinkError::Internal {
                    message: format!(
                        "GOT-load for \"{}\" without a synthesized slot",
                        space.interner.name(id)
                    ),
                })?;
            // LDR (immediate, unsigned offset): imm12 is scaled by the
            // access size read from the instruction (the reloc length
            // field is 2 next to 64-bit GOT loads in clang output).
            patches.push(PatchOp::PageOff12 {
                in_offset: r.offset,
                imm12: ((slot & 0xFFF) >> pageoff_scale(obj, in_sect, r.offset)) as u32,
            });
        }
        RelocKind::TlvpLoadPage21 => {
            // M37: the descriptor is a definition in this image (the
            // scan refused every cross-image shape) — the load patches
            // directly against its vaddr, no slot, no chain word.
            let target = lookup(obj, r.target, 0, space)?;
            let page_delta = ((target as i64) >> 12) - ((slot_v as i64) >> 12);
            patches.push(PatchOp::Adrp {
                in_offset: r.offset,
                page_delta,
            });
        }
        RelocKind::TlvpLoadPageOff12 => {
            let target = lookup(obj, r.target, 0, space)?;
            // LDR (immediate, unsigned offset): imm12 scaled by the
            // access size read from the instruction.
            patches.push(PatchOp::PageOff12 {
                in_offset: r.offset,
                imm12: ((target & 0xFFF) >> pageoff_scale(obj, in_sect, r.offset)) as u32,
            });
        }
        RelocKind::PointerToGot => {
            let RelocTarget::Extern(id) = r.target else {
                return Err(LinkError::Internal {
                    message: "POINTER_TO_GOT without an external target".into(),
                });
            };
            let slot = space
                .got_slot_addr
                .get(&id.0)
                .copied()
                .ok_or(LinkError::Internal {
                    message: format!(
                        "POINTER_TO_GOT for \"{}\" without a synthesized slot",
                        space.interner.name(id)
                    ),
                })?;
            // The pointer's value is the GOT slot's address: a chained
            // rebase (ASLR shifts it with the image).
            slots.push((r.offset, FixupKind::Rebase { target_vaddr: slot }));
        }
        RelocKind::Branch26 => {
            // M6: a planned veneer takes over the site's target — the branch
            // reaches the veneer (always within ±128 MiB: the veneer sits at
            // the site's piece end) and the veneer reaches the final target
            // through ADRP's ±4 GiB window.
            let target = if let Some(&veneer_vaddr) =
                space.veneer_of.get(&(obj.file.0, in_sect_idx, r.offset))
            {
                veneer_vaddr
            } else if let Some(t) = lookup_opt(obj, r.target, 0, space)? {
                t
            } else {
                // Dylib call: branch through the synthesized stub.
                let RelocTarget::Extern(id) = r.target else {
                    return Err(LinkError::Internal {
                        message: "external branch without a name".into(),
                    });
                };
                // M6/D-R3: a `_objc_msgSend$<selector>` callsite branches
                // through its synthesized `__objc_stubs` entry (not the
                // generic `__stubs` — the objc family carries its own
                // methname + got-pair stub). Check the objc table first.
                if let Some(&v) = space.objc_stub_addr.get(&id.0) {
                    v
                } else {
                    space
                        .stub_addr
                        .get(&id.0)
                        .copied()
                        .ok_or(LinkError::Internal {
                            message: format!(
                                "branch to \"{}\" without a synthesized stub",
                                space.interner.name(id)
                            ),
                        })?
                }
            };
            let delta = (target as i64) - (slot_v as i64);
            // Out-of-range deltas are legal *mid-fixpoint* only: the layout
            // loop scans them and inserts a veneer before anything emits.
            // The 4-alignment contract still holds unconditionally.
            if delta % 4 != 0 {
                return Err(LinkError::Internal {
                    message: "branch target not 4-aligned".into(),
                });
            }
            patches.push(PatchOp::Branch26 {
                in_offset: r.offset,
                pc: slot_v,
                delta,
            });
        }
        RelocKind::Branch32 => {
            // M10 rung 5 slice 3: the x86_64 direct call/jmp — the patch
            // writes `S + embedded − site` (the in-situ field
            // reconstructs the addend: clang wrote `a − 4`, the pcrel
            // base is the site + 4). External targets never reach this
            // arm (the scan refused them — no x86_64 stub lane).
            let Some(target) = lookup_opt(obj, r.target, 0, space)? else {
                return Err(LinkError::Internal {
                    message: "x86_64 branch without an in-image target".into(),
                });
            };
            let at = in_sect.data.start as usize + r.offset as usize;
            let embedded = i64::from(read_slot_i32(&obj.bytes, at)?);
            let value = (target as i64)
                .checked_add(embedded)
                .and_then(|v| v.checked_sub(slot_v as i64))
                .ok_or(LinkError::Layout {
                    message: "branch displacement overflow".into(),
                })?;
            if value < i64::from(i32::MIN) || value > i64::from(i32::MAX) {
                return Err(LinkError::Layout {
                    message: format!(
                        "branch displacement {value} exceeds the ±2 GiB x86_64 rel32 range"
                    ),
                });
            }
            patches.push(PatchOp::Disp32 {
                in_offset: r.offset,
                value,
            });
        }
        RelocKind::Rel32 => {
            // The 4-byte PC-relative POINTER_TO_GOT (Swift indirect
            // typeref): the field always names the GOT cell
            // `scan_needs` planned — a rebase cell for in-image
            // targets, a bind cell for externals — never the record
            // itself. The runtime dereferences the cell, so naming
            // the record loads the record header as a pointer and
            // faults. The field stores `cell - slot` and no dyld
            // fixup rides it (the cell carries the rebase/bind).
            let target = match r.target {
                RelocTarget::Extern(id) => {
                    space.got_slot_addr.get(&id.0).copied().ok_or_else(|| {
                        LinkError::Unsupported {
                            file: obj.name.clone(),
                            message: format!(
                                "relative pointer to symbol \"{}\" has no GOT cell \
                                 (scan/synthesis mismatch)",
                                space.interner.name(id)
                            ),
                        }
                    })?
                }
                _ => lookup_opt(obj, r.target, 0, space)?.ok_or_else(|| LinkError::Internal {
                    message: "relative pointer without a resolvable target".into(),
                })?,
            };
            let value = (target as i64)
                .checked_sub(slot_v as i64)
                .ok_or(LinkError::Layout {
                    message: "relative pointer displacement overflow".into(),
                })?;
            if value < i64::from(i32::MIN) || value > i64::from(i32::MAX) {
                return Err(LinkError::Layout {
                    message: format!(
                        "relative pointer displacement {value} exceeds the rel32 range"
                    ),
                });
            }
            patches.push(PatchOp::Disp32 {
                in_offset: r.offset,
                value,
            });
        }
        RelocKind::RipRel32 { embedded } => {
            // The SIGNED disp32 form: `final = S + embedded − site` (the
            // in-situ field carries `a − 4`).
            let Some(target) = lookup_opt(obj, r.target, 0, space)? else {
                return Err(LinkError::Unsupported {
                    file: obj.name.clone(),
                    message: "rip-relative reference to a non-resolvable symbol (the scan \
                              refuses dylib exports; a dynamic lookup cannot ride a \
                              displacement)"
                        .into(),
                });
            };
            let value = (target as i64)
                .checked_add(embedded)
                .and_then(|v| v.checked_sub(slot_v as i64))
                .ok_or(LinkError::Layout {
                    message: "rip-relative displacement overflow".into(),
                })?;
            if value < i64::from(i32::MIN) || value > i64::from(i32::MAX) {
                return Err(LinkError::Layout {
                    message: format!(
                        "rip-relative displacement {value} exceeds the ±2 GiB x86_64 rel32 range"
                    ),
                });
            }
            patches.push(PatchOp::Disp32 {
                in_offset: r.offset,
                value,
            });
        }
        RelocKind::GotRipRel32 { embedded } => {
            let RelocTarget::Extern(id) = r.target else {
                return Err(LinkError::Internal {
                    message: "GOT reference without an external target".into(),
                });
            };
            let slot = space
                .got_slot_addr
                .get(&id.0)
                .copied()
                .ok_or(LinkError::Internal {
                    message: format!(
                        "GOT reference for \"{}\" without a synthesized slot",
                        space.interner.name(id)
                    ),
                })?;
            let value = (slot as i64)
                .checked_add(embedded)
                .and_then(|v| v.checked_sub(slot_v as i64))
                .ok_or(LinkError::Layout {
                    message: "GOT displacement overflow".into(),
                })?;
            if value < i64::from(i32::MIN) || value > i64::from(i32::MAX) {
                return Err(LinkError::Layout {
                    message: format!(
                        "GOT displacement {value} exceeds the ±2 GiB x86_64 rel32 range"
                    ),
                });
            }
            patches.push(PatchOp::Disp32 {
                in_offset: r.offset,
                value,
            });
        }
        RelocKind::TlvRipRel32 { embedded } => {
            // M37 one family over: the descriptor is a definition in this
            // image — the load patches directly against its vaddr, no
            // slot, no chain word.
            let Some(target) = lookup_opt(obj, r.target, 0, space)? else {
                return Err(LinkError::Internal {
                    message: "TLV descriptor load without an in-image descriptor".into(),
                });
            };
            let value = (target as i64)
                .checked_add(embedded)
                .and_then(|v| v.checked_sub(slot_v as i64))
                .ok_or(LinkError::Layout {
                    message: "TLV displacement overflow".into(),
                })?;
            if value < i64::from(i32::MIN) || value > i64::from(i32::MAX) {
                return Err(LinkError::Layout {
                    message: format!(
                        "TLV displacement {value} exceeds the ±2 GiB x86_64 rel32 range"
                    ),
                });
            }
            patches.push(PatchOp::Disp32 {
                in_offset: r.offset,
                value,
            });
        }
        RelocKind::Subtractor { minuend } => {
            // Typeref TypeMetadata symbolic references (`_symbolic`
            // anchor) name the metadata record directly: in ld64
            // output every tag-01 typeref displacement lands on the
            // `Mn` record itself. Resolve the minuend directly, as
            // for every other subtractor pair.
            let minuend_v = lookup(obj, minuend, 0, space)?;
            let subtrahend_v = lookup_anchor(obj, r.target, space)?;
            let at = in_sect.data.start as usize + r.offset as usize;
            // The pair's width is the pair member's (the arm64 pairs are
            // 8-byte pointers; the x86_64 pairs ride 4- or 8-byte
            // differences — M10 rung 5 slice 3).
            match r.length_log2 {
                3 => {
                    let addend = read_slot_i64(&obj.bytes, at)?;
                    patches.push(PatchOp::Write64 {
                        in_offset: r.offset,
                        value: (minuend_v as i64)
                            .wrapping_sub(subtrahend_v as i64)
                            .wrapping_add(addend) as u64,
                    });
                }
                2 => {
                    let addend = i64::from(read_slot_i32(&obj.bytes, at)?);
                    let value = (minuend_v as i64)
                        .wrapping_sub(subtrahend_v as i64)
                        .wrapping_add(addend);
                    if value < i64::from(i32::MIN) || value > i64::from(i32::MAX) {
                        return Err(LinkError::Layout {
                            message: format!(
                                "4-byte subtractor result {value} exceeds the rel32 range"
                            ),
                        });
                    }
                    patches.push(PatchOp::Disp32 {
                        in_offset: r.offset,
                        value,
                    });
                }
                other => {
                    return Err(LinkError::Internal {
                        message: format!("subtractor pair width {other} is not carried"),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Reads the 8-byte slot addend at `at` (the classic Mach-O in-data addend).
fn read_slot_i64(bytes: &[u8], at: usize) -> Result<i64, LinkError> {
    bytes
        .get(at..at + 8)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(i64::from_le_bytes)
        .ok_or(LinkError::Internal {
            message: "pointer slot out of input bounds".into(),
        })
}

/// Reads the 4-byte slot addend at `at` (the `x86_64` in-situ field the
/// BRANCH patch reconstructs its addend from — M10 rung 5 slice 3).
fn read_slot_i32(bytes: &[u8], at: usize) -> Result<i32, LinkError> {
    bytes
        .get(at..at + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(i32::from_le_bytes)
        .ok_or(LinkError::Internal {
            message: "displacement slot out of input bounds".into(),
        })
}

/// Looks up a relocation target (extern or local section); externs that
/// resolve nowhere (dylib exports, dynamic lookups) yield `None` — the
/// caller decides between the bind path and an error.
///
/// `addend` is the relocation's in-section target offset: for section
/// targets under M5 atomization the containing atom of `addend` supplies
/// the base (its output address minus its input start), so the caller's
/// `+ addend` lands on the compacted address.
///
/// M4 (D8): reads the file-local `resolved[]` array — `res.def(id)` gives
/// the defining `(file, sym)` hop, then one indexed load — instead of a
/// global map walk per relocation.
fn lookup_opt(
    obj: &InputObject,
    target: RelocTarget,
    addend: i64,
    space: &AddrSpace<'_>,
) -> Result<Option<u64>, LinkError> {
    match target {
        RelocTarget::Extern(id) => match space.res.def(id) {
            Some(d) => {
                let resolved = space
                    .resolved
                    .get(d.file.0 as usize)
                    .and_then(|t| t.syms.get(d.sym))
                    .copied();
                match resolved {
                    Some(v) => Ok(Some(v)),
                    // A synthetic section-less definition (the
                    // availability helper, `___dso_handle`) has no
                    // per-file table row — its placement address
                    // rides `def_addr` instead.
                    None => space.def_addr.get(&id.0).copied().map(Some).ok_or_else(|| {
                        LinkError::Internal {
                            message: format!(
                                "definition of \"{}\" missing from the resolved[] table",
                                space.interner.name(id)
                            ),
                        }
                    }),
                }
            }
            None => Ok(None),
        },
        RelocTarget::Section(idx) => {
            if let Some(atoms) = space.atom_addr.get(&(obj.file.0, idx)) {
                // Atom containment (M5/D1): the base compensates for the
                // dead atoms stripped before this one.
                let off = u64::try_from(addend).map_err(|_| LinkError::Layout {
                    message: format!(
                        "negative addend ({addend}) into an atomized section of {}",
                        obj.name
                    ),
                })?;
                let at = atoms
                    .partition_point(|(start, _)| *start <= off)
                    .saturating_sub(1);
                if let Some((start, out)) = atoms.get(at) {
                    return Ok(Some(out.wrapping_sub(*start)));
                }
                return Err(LinkError::Internal {
                    message: format!(
                        "local reference into a dead-stripped region of {} (section {idx}, \n                         offset {off:#x})",
                        obj.name
                    ),
                });
            }
            match space
                .resolved
                .get(obj.file.0 as usize)
                .and_then(|t| t.sects.get(idx))
                .copied()
            {
                // Zero marks unplaced (zero-fill) sections — the M1–M3 map
                // lookup returned an error for those too.
                Some(v) if v != 0 => Ok(Some(v)),
                _ => Err(LinkError::Internal {
                    message: format!("local section {idx} of {} was not placed", obj.name),
                }),
            }
        }
        RelocTarget::Local(sym_idx) => {
            // Local (private extern) symbol - look up in the resolved table
            if sym_idx < obj.symbols.len() {
                let sym = &obj.symbols[sym_idx];
                if let Some(sect) = sym.section
                    && let Some(atoms) = space.atom_addr.get(&(obj.file.0, sect))
                {
                    let off = u64::try_from(addend + sym.value as i64).map_err(|_| {
                        LinkError::Layout {
                            message: format!(
                                "negative addend ({addend}) into local symbol of {}",
                                obj.name
                            ),
                        }
                    })?;
                    let at = atoms
                        .partition_point(|(start, _)| *start <= off)
                        .saturating_sub(1);
                    if let Some((start, out)) = atoms.get(at) {
                        // The caller's `+ addend` lands on the symbol's
                        // compacted address only when the returned base
                        // carries sym.value (off = addend + sym.value):
                        // out - start + sym.value + addend == the
                        // absolute target. (Omitting sym.value dropped
                        // mid-section local symbols by their own value.)
                        return Ok(Some(out.wrapping_sub(*start).wrapping_add(sym.value)));
                    }
                    return Err(LinkError::Internal {
                        message: format!(
                            "local reference into a dead-stripped region of {} (section {sect}, offset {off:#x})",
                            obj.name
                        ),
                    });
                }
                // Try the resolved table for section address
                match space
                    .resolved
                    .get(obj.file.0 as usize)
                    .and_then(|t| sym.section.and_then(|s| t.sects.get(s).copied()))
                {
                    Some(v) if v != 0 => Ok(Some(v.wrapping_add(sym.value))),
                    _ => Err(LinkError::Internal {
                        message: format!("local symbol section of {} was not placed", obj.name),
                    }),
                }
            } else {
                Err(LinkError::Internal {
                    message: format!("local symbol index {sym_idx} out of range for {}", obj.name),
                })
            }
        }
    }
}

/// Resolves a subtractor pair's anchor (subtrahend) target. Anchor
/// symbols (the typeref stab labels, descriptor anchors) carry
/// per-object weak copies ld64 never coalesces: the pair value is
/// field-relative, so the anchor must bind to this object's own copy
/// when the object defines the name. Falls back to the resolution
/// winner when this object carries no definition.
fn lookup_anchor(
    obj: &InputObject,
    target: RelocTarget,
    space: &AddrSpace<'_>,
) -> Result<u64, LinkError> {
    if let RelocTarget::Extern(id) = target
        && let Some(sym_idx) = obj
            .symbols
            .iter()
            .position(|s| s.name == id && s.is_defined())
        && let Some(v) = space
            .resolved
            .get(obj.file.0 as usize)
            .and_then(|t| t.syms.get(sym_idx))
            .copied()
        && v != 0
    {
        return Ok(v);
    }
    lookup(obj, target, 0, space)
}

/// Looks up a relocation target that *must* resolve in-image.
fn lookup(
    obj: &InputObject,
    target: RelocTarget,
    addend: i64,
    space: &AddrSpace<'_>,
) -> Result<u64, LinkError> {
    lookup_opt(obj, target, addend, space)?.ok_or(LinkError::Symbol {
        name: match target {
            RelocTarget::Extern(id) => space.interner.name(id),
            RelocTarget::Section(_) => String::new(),
            RelocTarget::Local(sym_idx) => {
                if sym_idx < obj.symbols.len() {
                    space.interner.name(obj.symbols[sym_idx].name)
                } else {
                    format!("local[{sym_idx}]")
                }
            }
        },
        message: match target {
            RelocTarget::Extern(id) => format!(
                "undefined symbol \"{}\" (referenced from {})",
                space.interner.name(id),
                obj.name
            ),
            RelocTarget::Section(_) => "local section was not placed".into(),
            RelocTarget::Local(sym_idx) => {
                if sym_idx < obj.symbols.len() {
                    format!(
                        "undefined local symbol \"{}\" (referenced from {})",
                        space.interner.name(obj.symbols[sym_idx].name),
                        obj.name
                    )
                } else {
                    format!(
                        "undefined local symbol index {sym_idx} (referenced from {})",
                        obj.name
                    )
                }
            }
        },
    })
}

/// The tables the symtab builder reads: the placed sections and the M5
/// address/liveness structures (D1/D4 containment, D12 filtering) plus the
/// M6 fold map.
struct SymtabContext<'a> {
    sections: &'a [PlacedSection],
    addr_of: &'a std::collections::HashMap<(u32, usize), u64>,
    atom_addr: &'a std::collections::HashMap<(u32, usize), Vec<(u64, u64)>>,
    live: &'a crate::deadstrip::LiveSet,
    fold: &'a crate::icf::FoldPlan,
    /// M33: the private-extern keep decision (the conversion is the
    /// default) — the input `N_PEXT` bit names it.
    keep_private_externs: bool,
    /// M104: the symtab-shaping decision (the keep is the default) —
    /// the plain local-symbol subrange drops or rides on it.
    keep_local_symbols: bool,
    /// M105: the debug-section suppression (the off state is the
    /// default) — the symtab's entries into the debug-classified
    /// sections drop with their bytes under the decision.
    strip_debug: bool,
    /// M117: the init/term section suppression (the off state is the
    /// default) — the symtab's entries into the dropped init/term
    /// sections drop with their bytes under the decision (a row whose
    /// section never ships must not dangle absolute, the M105 shape).
    no_inits: bool,
}

/// M129: the debug-map stabs the producer re-emits in the output
/// symtab's locals range — the `ld64`-shaped `n_type` rows `lldb`/
/// `dsymutil` walk to find the DWARF in the `.o` files. Emitted as the
/// **first** locals (clang's order — stabs precede the plain locals,
/// the extern defs and the undefineds), in file order (the symtab's
/// table order — the deterministic sequence `dsymutil` walks).
///
/// Re-addressing mirrors the symbol path: a section-bearing stab
/// (`N_FUN`, `N_STSYM`, `N_BNSYM`, `N_ENSYM`) re-addresses onto the
/// placed live atom via the same `sym_addr`/`osect_of`/`sym_live`
/// helpers the plain locals use. Dead-strip drops a `N_FUN` whose
/// function died; ICF folds a `N_FUN` whose atom folded (the canonical
/// copy carries its own row, the duplicate drops). The name-only stabs
/// (`N_SO`, `N_OSO`, `N_GSYM`, `N_LSYM`) ride whenever the object
/// contributed at least one live section-bearing stab (the object's
/// file anchor rides iff the object's bytes shipped).
///
/// `-S` (the existing `strip_debug` flag, no new flag) drops the whole
/// map — the producer emits zero stab rows, the pre-M129 shape (the
/// debug sections already dropped under `-S` at M105; the stabs ride
/// the same suppression).
///
/// Returns the stab rows in file order (the locals-range prefix). The
/// plain locals and the hidden defs merge after them; the dysymtab
/// `nlocalsym` count covers the whole locals range (the stab rows plus
/// the plain locals plus the hidden defs).
fn build_debug_map(objects: &[InputObject], ctx: &SymtabContext<'_>) -> Vec<OutputSymbol> {
    // -S drops the whole debug map (the existing flag, no new flag).
    if ctx.strip_debug {
        return Vec::new();
    }
    let fold = ctx.fold;
    let addr_of = ctx.addr_of;
    let atom_addr = ctx.atom_addr;
    let live = ctx.live;
    let sections = ctx.sections;
    // The same fold-aware address + liveness the plain locals use.
    let sym_addr = |obj: &InputObject, sect: usize, value: u64| -> Option<u64> {
        fold_aware_addr(fold, objects, atom_addr, addr_of, obj.file.0, sect, value)
    };
    let sym_live_atom = |obj: &InputObject, sect: usize, value: u64| -> bool {
        if !live.is_active() {
            return true;
        }
        let ranges = obj.atoms_of(sect);
        if ranges.is_empty() {
            return true;
        }
        let idx = ranges
            .partition_point(|r| r.start <= value)
            .saturating_sub(1);
        !live.is_atom_dead(obj.file.0, sect, ranges[idx].start)
    };
    let osect_of = |file: u32, sect: usize, value: u64| -> u8 {
        let key = if fold.is_empty() {
            (file, sect)
        } else {
            objects
                .get(file as usize)
                .and_then(|obj| containing_atom_start(obj, sect, value))
                .and_then(|start| fold.canonical_of(file, sect, start))
                .map_or((file, sect), |(cf, cs, _)| (cf, cs))
        };
        // The placed section index for a folded stab is the canonical
        // copy's section (the same fallback the plain locals use).
        let mut found = usize::MAX;
        for (si, s) in sections.iter().enumerate() {
            for p in &s.pieces {
                if !p.zerofill && p.file.0 == key.0 && p.in_sect == key.1 {
                    found = si;
                    break;
                }
            }
            if found != usize::MAX {
                break;
            }
        }
        if found == usize::MAX {
            // Fall back to the address-containing section (the M41/D4
            // shape: a stab whose atom merged away entirely resolves
            // through its remapped address).
            if let Some(obj) = objects.get(file as usize)
                && let Some(addr) = sym_addr(obj, sect, value)
            {
                for (si, s) in sections.iter().enumerate() {
                    if !s.zerofill && s.vm_addr <= addr && addr < s.vm_addr + s.size {
                        return (si + 1) as u8;
                    }
                }
            }
            return 0;
        }
        (found + 1) as u8
    };
    let mut rows = Vec::new();
    for obj in objects {
        if obj.stabs.is_empty() {
            continue;
        }
        // One pass over the object's stabs in file order. A
        // section-bearing stab (`N_FUN`/`N_STSYM`/`N_BNSYM`/`N_ENSYM`)
        // re-addresses onto the placed live atom: dead-strip drops a
        // stab whose atom died, ICF drops a stab whose atom folded to a
        // canonical copy (the canonical copy's own stab rides). A
        // name-only stab (`N_SO`/`N_OSO`/`N_GSYM`/`N_LSYM`) rides iff the
        // object contributed at least one live section stab — the file
        // anchor rides iff the object's bytes shipped. The two passes
        // (a liveness pre-pass, then the emit pass) keep the name-only
        // stabs in their file position while gating them on the
        // section-stab liveness.
        let any_live_section = obj.stabs.iter().any(|s| {
            let is_section = matches!(
                s.kind,
                pgr_format::consts::StabKind::Fun
                    | pgr_format::consts::StabKind::Stsym
                    | pgr_format::consts::StabKind::Bnsym
                    | pgr_format::consts::StabKind::Ensym
            );
            if !is_section || s.n_sect == 0 {
                return false;
            }
            let sect = (s.n_sect as usize) - 1;
            if !sym_live_atom(obj, sect, s.value) {
                return false;
            }
            // ICF: a folded-to-canonical stab drops (the canonical's
            // own stab rides instead).
            if !fold.is_empty()
                && let Some(start) = containing_atom_start(obj, sect, s.value)
                && let Some((cf, cs, _)) = fold.canonical_of(obj.file.0, sect, start)
                && (cf, cs) != (obj.file.0, sect)
            {
                return false;
            }
            sym_addr(obj, sect, s.value).is_some()
        });
        if !any_live_section {
            // The object contributed no live section stab — its file
            // anchor and name-only stabs drop with it (the object's
            // bytes did not ship).
            continue;
        }
        for s in &obj.stabs {
            let n_type = s.kind.n_type();
            // A section-bearing stab re-addresses onto a placed live atom;
            // a N_FUN end row (the closing row of the pair) carries
            // `n_sect == 0` and rides verbatim as a name-only stab (its
            // name is the function's size as a decimal string).
            let is_section = s.n_sect > 0
                && matches!(
                    s.kind,
                    pgr_format::consts::StabKind::Fun
                        | pgr_format::consts::StabKind::Stsym
                        | pgr_format::consts::StabKind::Bnsym
                        | pgr_format::consts::StabKind::Ensym
                );
            if is_section {
                let Some(sect) = (s.n_sect as usize).checked_sub(1) else {
                    continue;
                };
                // Dead-strip drops a section stab whose atom died.
                if !sym_live_atom(obj, sect, s.value) {
                    continue;
                }
                // ICF: a folded-to-canonical stab drops.
                if !fold.is_empty()
                    && let Some(start) = containing_atom_start(obj, sect, s.value)
                    && let Some((cf, cs, _)) = fold.canonical_of(obj.file.0, sect, start)
                    && (cf, cs) != (obj.file.0, sect)
                {
                    continue;
                }
                let Some(value) = sym_addr(obj, sect, s.value) else {
                    continue;
                };
                rows.push(OutputSymbol {
                    name: s.name,
                    n_type,
                    n_sect: osect_of(obj.file.0, sect, s.value),
                    n_desc: s.n_desc,
                    value,
                    external: false,
                });
            } else {
                // Name-only stab: rides verbatim (the mtime for N_OSO,
                // 0 for N_SO/N_GSYM, the DWARF location for N_LSYM).
                rows.push(OutputSymbol {
                    name: s.name,
                    n_type,
                    n_sect: 0,
                    n_desc: s.n_desc,
                    value: s.value,
                    external: false,
                });
            }
        }
    }
    rows
}

/// Builds the output symbol table: locals (file order), ext defs (file
/// order), commons (name order); `n_sect` remapped to output sections.
/// M3: hidden externals (export filters) become private externals
/// (`N_SECT | N_PEXT`, `external: false`) merged into the locals range in
/// (file, sym) order — ld64's `-exported_symbols_list` behavior. M33:
/// input private externs (`N_PEXT`) convert into the same locals shape
/// unless `-keep_private_externs` holds them external. M104: the plain
/// local-symbol subrange (the `N_SECT & ~N_EXT` rows) drops or rides on
/// the `-keep_local_symbols`/`-x` decision — the filter-hidden rows are
/// the export machinery's product and ride either way. The plain rows
/// return beside the table either way: the function-starts stream still
/// covers the local functions the `-x` face strips from the symtab
/// (ld64 strips the symtab rows, never the start addresses).
///
/// M129: the debug-map stabs emit as the **first** locals (clang's
/// order), re-addressed onto placed live atoms (dead-strip drops dead
/// rows, ICF folds to the canonical copy); `-S` drops the whole map
/// (the existing `strip_debug` flag, no new flag).
///
/// Returns `(symtab rows, plain-local rows dropped from the table —
/// empty under the keep face)`.
fn build_symtab(
    objects: &[InputObject],
    res: &Resolution,
    interner: &Interner,
    commons: &[(StringId, &Def)],
    visible: &dyn Fn(&[u8]) -> bool,
    ctx: &SymtabContext<'_>,
) -> (Vec<OutputSymbol>, Vec<OutputSymbol>) {
    let (
        sections,
        addr_of,
        atom_addr,
        live,
        fold,
        keep_private_externs,
        keep_local_symbols,
        strip_debug,
        no_inits,
    ) = (
        ctx.sections,
        ctx.addr_of,
        ctx.atom_addr,
        ctx.live,
        ctx.fold,
        ctx.keep_private_externs,
        ctx.keep_local_symbols,
        ctx.strip_debug,
        ctx.no_inits,
    );
    // Output section lookup by (file, input section): (index, base).
    let mut sect_of: std::collections::HashMap<(u32, usize), usize> =
        std::collections::HashMap::new();
    for (si, s) in sections.iter().enumerate() {
        for p in &s.pieces {
            if !p.zerofill {
                sect_of.insert((p.file.0, p.in_sect), si);
            }
        }
    }
    // M5/D1+D4: atom- and cstring-aware address of a symbol (containment in
    // the live/merged piece tables; the section base plus value otherwise).
    // M6 ICF: folded atoms redirect to the canonical copy.
    let sym_addr = |obj: &InputObject, sect: usize, value: u64| -> Option<u64> {
        fold_aware_addr(fold, objects, atom_addr, addr_of, obj.file.0, sect, value)
    };
    // Symbol-liveness (M5/D12): a section-defined symbol dies with its
    // containing atom (O(log atoms) containment).
    let sym_live = |obj: &InputObject, sym: &crate::object::InputSymbol| -> bool {
        !live.is_active()
            || sym.section.is_none_or(|sect| {
                let ranges = obj.atoms_of(sect);
                if ranges.is_empty() {
                    return true;
                }
                let idx = ranges
                    .partition_point(|r| r.start <= sym.value)
                    .saturating_sub(1);
                !live.is_atom_dead(obj.file.0, sect, ranges[idx].start)
            })
    };
    // Locals with their (file, sym) order key (hidden extdefs merge in).
    let mut locals: Vec<((u32, u32), OutputSymbol)> = Vec::new();
    let mut hidden: Vec<((u32, u32), OutputSymbol)> = Vec::new();
    let mut out: Vec<OutputSymbol> = Vec::new();

    // M129: the debug-map stabs emit as the first locals (clang's
    // order), re-addressed onto placed live atoms. `-S` drops the whole
    // map (the existing `strip_debug` flag, no new flag).
    let debug_map = build_debug_map(objects, ctx);
    let debug_map_len = debug_map.len();
    out.extend(debug_map);

    // M6 ICF: a symbol inside a folded atom reports the canonical copy's
    // output section (its own piece is not placed). M41/D4: a definition
    // whose input section merged away *entirely* (every atom a duplicate
    // of an earlier copy — no piece of its own remains in the output
    // stream) resolves through its remapped address: the section that
    // contains the address is the canonical copy's. Without the
    // fallback the row rides `n_sect 0` — the shape the symtab contract
    // refuses.
    let osect_of = |file: u32, sect: usize, value: u64| -> usize {
        let key = if fold.is_empty() {
            (file, sect)
        } else {
            objects
                .get(file as usize)
                .and_then(|obj| containing_atom_start(obj, sect, value))
                .and_then(|start| fold.canonical_of(file, sect, start))
                .map_or((file, sect), |(cf, cs, _)| (cf, cs))
        };
        if let Some(&i) = sect_of.get(&key) {
            return i;
        }
        objects
            .get(file as usize)
            .and_then(|obj| sym_addr(obj, sect, value))
            .and_then(|addr| {
                sections
                    .iter()
                    .position(|s| !s.zerofill && s.vm_addr <= addr && addr < s.vm_addr + s.size)
            })
            .unwrap_or(usize::MAX)
    };

    // Locals: file order, symbol order; stabs skipped; non-section locals
    // pass through as absolute.
    for obj in objects {
        for (sym_i, sym) in obj.symbols.iter().enumerate() {
            if sym.stab || sym.external {
                continue;
            }
            // M105: the symtab's debug entries drop under `-S` — a row
            // whose section the decision classifies Debug never ships
            // bytes; the row must not dangle absolute (the default
            // keeps every pre-M105 row, the byte-identical lock).
            if strip_debug
                && sym.section.is_some_and(|sect| {
                    let s = &obj.sections[sect];
                    is_debug_section(&s.segment, &s.name, s.flags, true)
                })
            {
                continue;
            }
            // M117: the symtab's entries into the dropped init/term
            // sections drop with their bytes — a row whose section the
            // suppression classified never ships; the row must not
            // dangle absolute (the M105 shape, one classification over).
            if no_inits
                && sym
                    .section
                    .is_some_and(|sect| is_init_term_section(obj.sections[sect].flags))
            {
                continue;
            }
            if !sym_live(obj, sym) {
                continue;
            }
            match sym.section.and_then(|sect| sym_addr(obj, sect, sym.value)) {
                Some(value) => {
                    let osect = sym
                        .section
                        .map(|sect| osect_of(obj.file.0, sect, sym.value));
                    locals.push((
                        (obj.file.0, sym_i as u32),
                        OutputSymbol {
                            name: sym.name,
                            n_type: N_SECT,
                            n_sect: osect.map_or(0, |i| (i + 1) as u8),
                            n_desc: 0,
                            value,
                            external: false,
                        },
                    ));
                }
                None => locals.push((
                    (obj.file.0, sym_i as u32),
                    OutputSymbol {
                        name: sym.name,
                        n_type: N_ABS,
                        n_sect: 0,
                        n_desc: 0,
                        value: sym.value,
                        external: false,
                    },
                )),
            }
        }
    }
    // Ext defs (section-defined) in (file, sym) order.
    let mut defs: Vec<(&Def, StringId)> = res
        .definitions()
        .filter(|(_, d)| d.section.is_some())
        .map(|(id, d)| (d, id))
        .collect();
    defs.sort_by_key(|(d, _)| (d.file, d.sym));
    for (def, id) in defs {
        let Some(sect) = def.section else { continue };
        let Some(obj) = objects.get(def.file.0 as usize) else {
            continue;
        };
        // Dead definitions (M5/D12) leave the symtab and the trie.
        let input_sym = obj.symbols.get(def.sym);
        if let Some(sym) = input_sym
            && !sym_live(obj, sym)
        {
            continue;
        }
        let Some(value) = sym_addr(obj, sect, def.value) else {
            continue;
        };
        let osect = osect_of(def.file.0, sect, def.value);
        // M33: the input `N_PEXT` bit names the private-extern
        // decision — the default converts the row into a local (the
        // filter-hidden shape, `N_SECT | N_PEXT`), `-keep_private_externs`
        // holds it external with the bit set (the pre-M33 tree dropped
        // the bit, exporting private externs publicly).
        let pext_input = input_sym.is_some_and(|s| s.pext);
        let mut n_type = N_EXT | N_SECT;
        if pext_input {
            n_type |= N_PEXT;
        }
        let entry = OutputSymbol {
            name: id,
            n_type,
            n_sect: if osect == usize::MAX {
                0
            } else {
                (osect + 1) as u8
            },
            n_desc: if def.weak { N_WEAK_DEF } else { 0 },
            value,
            external: true,
        };
        if (pext_input && !keep_private_externs) || !visible(interner.bytes(id)) {
            // Hidden: a private external local (`N_PEXT`) — the export
            // filter's hidden shape and the M33 converted private
            // extern share it — ordered by its defining (file, sym)
            // position within the locals range.
            hidden.push((
                (def.file.0, def.sym as u32),
                OutputSymbol {
                    n_type: N_SECT | N_PEXT,
                    external: false,
                    ..entry
                },
            ));
        } else {
            out.push(entry);
        }
    }
    // Commons: name-sorted (the allocation order); address from the
    // __common section layout via the piece's `common_name`.
    let common_sect = sections
        .iter()
        .position(|s| s.seg_name == "__DATA" && s.name == "__common");
    for (id, def) in commons {
        let Some(ci) = common_sect else { continue };
        let Some(piece) = sections[ci]
            .pieces
            .iter()
            .find(|p| p.common_name == Some(*id))
        else {
            continue;
        };
        // M33: the input `N_PEXT` bit names the same decision a
        // section-defined private extern does — the default converts
        // the row into a local, the keep holds it external.
        let pext_input = objects
            .get(def.file.0 as usize)
            .and_then(|obj| obj.symbols.get(def.sym))
            .is_some_and(|s| s.pext);
        let mut n_type = N_EXT | N_SECT;
        if pext_input {
            n_type |= N_PEXT;
        }
        let entry = OutputSymbol {
            name: *id,
            n_type,
            n_sect: (ci + 1) as u8,
            n_desc: 0,
            value: sections[ci].vm_addr + piece.offset,
            external: true,
        };
        if (pext_input && !keep_private_externs) || !visible(interner.bytes(*id)) {
            hidden.push((
                (def.file.0, def.sym as u32),
                OutputSymbol {
                    n_type: N_SECT | N_PEXT,
                    external: false,
                    ..entry
                },
            ));
        } else {
            out.push(entry);
        }
    }
    // M104: the symtab-shaping decision — the plain local-symbol
    // subrange drops or rides on it; the filter-hidden rows ride either
    // way. The plain rows ride back out beside the table either way:
    // the function-starts stream still covers the local functions (the
    // `-x` face strips the symtab rows, never the start addresses).
    let (merged_locals, stream_locals) = if keep_local_symbols {
        (locals, Vec::new())
    } else {
        (
            Vec::new(),
            locals.into_iter().map(|(_, s)| s).collect::<Vec<_>>(),
        )
    };
    // Merge hidden defs into the locals range (both sides already sorted by
    // (file, sym); a stable merge keeps the canonical order). The debug
    // map rides at the front of `out` (M129), so the plain locals and
    // hidden defs splice in *after* it — the order is debug map → plain
    // locals/hidden → extern defs (clang's locals order).
    if hidden.is_empty() {
        out.splice(
            debug_map_len..debug_map_len,
            merged_locals.into_iter().map(|(_, s)| s),
        );
    } else {
        let mut merged: Vec<OutputSymbol> = Vec::with_capacity(merged_locals.len() + hidden.len());
        let mut h = hidden.into_iter().peekable();
        for (key, sym) in merged_locals {
            while let Some((hk, _)) = h.peek() {
                if *hk <= key {
                    merged.push(h.next().expect("peeked").1);
                } else {
                    break;
                }
            }
            merged.push(sym);
        }
        merged.extend(h.map(|(_, s)| s));
        out.splice(debug_map_len..debug_map_len, merged);
    }
    (out, stream_locals)
}

/// M105: the composed function-starts carriage — the M31 decision
/// minus the `-S` debug suppression (the command is debug-adjacent
/// metadata the strip drops; the M31 suppression pattern composed).
/// `build_func_starts`'s stream, the header's command gate, the `ncmds`
/// count and `command_size` all read this one predicate — the
/// two-pass `sizeofcmds` contract holds by construction.
fn emit_func_starts(cfg: &LinkConfig) -> bool {
    cfg.function_starts && !cfg.strip_debug
}

/// Function-starts ULEB delta stream over `__TEXT,__text` symbols.
/// M31: the suppression decision skips the stream entirely — no
/// `__LINKEDIT` slot rides either. M104: the source carries the plain
/// local rows beside the shaped symtab (`locals`) — the `-x` face
/// strips the symtab rows, never the start addresses.
fn build_func_starts(
    cfg: &LinkConfig,
    sections: &[PlacedSection],
    symbols: &[OutputSymbol],
    locals: &[OutputSymbol],
) -> Vec<u8> {
    if !emit_func_starts(cfg) {
        return Vec::new();
    }
    let Some(t) = sections
        .iter()
        .position(|s| s.seg_name == "__TEXT" && s.name == "__text")
    else {
        return Vec::new();
    };
    let base = sections[t].vm_addr;
    let mut starts: Vec<u64> = symbols
        .iter()
        .chain(locals.iter())
        .filter(|s| s.n_sect == (t + 1) as u8 && s.value >= base)
        .map(|s| s.value - base)
        .collect();
    starts.sort_unstable();
    starts.dedup();
    // `LC_FUNCTION_STARTS` is a **delta** stream: each ULEB128 adds to the
    // previous start (the verifier decodes it that way, and so does dyld).
    // This used to emit absolute offsets — semantically wrong from M0 and
    // invisible until the audited fusion rung's symbol-heavy bench corpus
    // overflowed the decoder's accumulator past `__TEXT` (the strict
    // gate's `function start ... beyond __TEXT`); small corpora masked it
    // because the accumulated sum stayed under vmsize.
    let mut out = Vec::with_capacity(starts.len() * 2);
    let mut prev = 0u64;
    for v in starts {
        out.extend_from_slice(&uleb(v - prev));
        prev = v;
    }
    out
}

/// Data-in-code carriage (M30): the inputs' `LC_DATA_IN_CODE` streams
/// translated onto the output `__TEXT`-relative offset space and
/// encoded (8 bytes per entry). The containment surface is the *placed
/// piece list* — the strongest form of the same rule the symbols ride:
/// an entry survives iff the bytes it annotates actually shipped. A
/// dead-stripped function's entry has no placed span and drops; an
/// ICF-folded duplicate's bytes are gone (the canonical copy carries
/// its own entry) and drops; the surviving stream sorts by output
/// offset (the LINKEDIT order the verifier's contract reads). Empty
/// when the decision suppresses the carriage or no input names data.
fn build_data_in_code(cfg: &LinkConfig, objects: &[InputObject], state: &PlacedState) -> Vec<u8> {
    // M105: the `-S` face composes the M30 suppression — the command
    // drops and the stream drops with it (no slot, no entries).
    if !cfg.data_in_code || cfg.strip_debug {
        return Vec::new();
    }
    let text_vmaddr = state
        .segments
        .iter()
        .find(|s| s.name == "__TEXT")
        .map_or(0, |s| s.vmaddr);
    // The placed spans of every input `__text`: (file, section-relative
    // start, size, output vaddr), sorted per file so each entry's
    // containment is one binary search.
    let mut spans: Vec<(u32, u64, u64, u64)> = Vec::new();
    for fp in &state.flat {
        if fp.piece.in_range.is_empty() || fp.piece.size == 0 {
            continue;
        }
        let Some(obj) = objects.get(fp.piece.file.0 as usize) else {
            continue;
        };
        let Some(sect) = obj.sections.get(fp.piece.in_sect) else {
            continue;
        };
        if sect.segment != "__TEXT" || sect.name != "__text" {
            continue;
        }
        let start = fp.piece.in_range.start.saturating_sub(sect.data.start);
        spans.push((fp.piece.file.0, start, fp.piece.size, fp.addr));
    }
    spans.sort_unstable();
    let mut entries: Vec<(u32, u16, u16)> = Vec::new();
    for obj in objects {
        if obj.data_in_code.is_empty() {
            continue;
        }
        let spans_of_file = spans.partition_point(|s| s.0 < obj.file.0);
        let spans_end = spans.partition_point(|s| s.0 <= obj.file.0);
        let file_spans = &spans[spans_of_file..spans_end];
        for e in &obj.data_in_code {
            let value = u64::from(e.offset);
            let end = value + u64::from(e.length);
            // Strict containment in one placed span: the entry
            // annotates bytes the output carries, never padding or a
            // stripped neighbor's range.
            let idx = file_spans
                .partition_point(|s| s.1 <= value)
                .saturating_sub(1);
            let Some(&(f, start, size, vaddr)) = file_spans.get(idx) else {
                continue;
            };
            if f != obj.file.0 || value < start || end > start + size {
                continue;
            }
            let out = vaddr + (value - start);
            entries.push((
                u32::try_from(out.saturating_sub(text_vmaddr)).unwrap_or(u32::MAX),
                e.length,
                e.kind,
            ));
        }
    }
    entries.sort_unstable();
    entries.dedup();
    // The house observability convention: the contract line is inert
    // until a subscriber installs (the binaries do under their debug
    // envs).
    tracing::debug!(
        entries = entries.len(),
        "the data-in-code stream rides the placed pieces onto the output"
    );
    let mut out = Vec::with_capacity(entries.len() * 8);
    for (offset, length, kind) in entries {
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
    }
    out
}

/// The `__unwind_info` piece's filled length (the synthesis `Pass 3`
/// wrote; 0 when the section does not ride).
fn unwind_piece_len(state: &PlacedState) -> usize {
    state
        .flat
        .iter()
        .find(|fp| {
            fp.piece
                .synth
                .as_ref()
                .is_some_and(|s| matches!(s.kind, SynthKind::UnwindInfo))
        })
        .and_then(|fp| fp.piece.synth.as_ref())
        .map_or(0, |s| s.bytes.len())
}

/// Translates the input tables onto the output `__TEXT`-relative rows
/// through the placed piece list (the same oracle the M30 dice
/// carriage reads): a live function's `__text` piece carries its
/// output vaddr, a dead-stripped or ICF-folded-away function carries
/// no piece and its row drops with it, a rooted personality/LSDA
/// reference always finds its piece. A missing personality/LSDA span
/// is a resolution bug (the strip roots the referenced functions) — an
/// internal refusal, never a silently dropped row.
fn build_unwind_entries(
    objects: &[InputObject],
    state: &PlacedState,
) -> Result<Vec<crate::unwind::UnwindEntry>, LinkError> {
    let text_vmaddr = state
        .segments
        .iter()
        .find(|s| s.name == "__TEXT")
        .map_or(0, |s| s.vmaddr);
    // The placed spans of every `__TEXT`-segment piece: (file, input
    // section, section-relative start, size, output vaddr), sorted so
    // each lookup is one binary search.
    let mut spans: Vec<(u32, usize, u64, u64, u64)> = Vec::new();
    for fp in &state.flat {
        if fp.piece.in_range.is_empty() || fp.piece.size == 0 || fp.piece.synth.is_some() {
            continue;
        }
        let Some(obj) = objects.get(fp.piece.file.0 as usize) else {
            continue;
        };
        let Some(sect) = obj.sections.get(fp.piece.in_sect) else {
            continue;
        };
        if sect.segment != "__TEXT" {
            continue;
        }
        let start = fp.piece.in_range.start.saturating_sub(sect.data.start);
        spans.push((
            fp.piece.file.0,
            fp.piece.in_sect,
            start,
            fp.piece.size,
            fp.addr,
        ));
    }
    spans.sort_unstable();
    let span_of = |file: u32, sect: usize, offset: u64| -> Option<u64> {
        let idx = spans
            .partition_point(|s| (s.0, s.1, s.2) <= (file, sect, offset))
            .checked_sub(1)?;
        let (f, si, start, size, vaddr) = spans[idx];
        if f == file && si == sect && offset >= start && offset < start + size {
            Some(vaddr + (offset - start))
        } else {
            None
        }
    };
    let mut out = Vec::new();
    for obj in objects {
        if obj.compact_unwind.is_empty() {
            continue;
        }
        let Some((ti, _)) = obj
            .sections
            .iter()
            .enumerate()
            .find(|(_, s)| s.segment == "__TEXT" && s.name == "__text")
        else {
            continue; // the parse refuses rows without __text
        };
        for e in &obj.compact_unwind {
            // The rows' addresses normalize to their carrying section's
            // base at parse (the one subtraction the symbol values
            // take); the LSDA stays blob-relative and finds its
            // covering section here.
            let Some(function) = span_of(obj.file.0, ti, e.range_start) else {
                continue; // dead-stripped or folded-away: the row drops
            };
            let Some(personality) = (if e.personality == 0 {
                Some(0)
            } else {
                span_of(obj.file.0, ti, e.personality)
            }) else {
                return Err(LinkError::Internal {
                    message: "compact-unwind personality reference missing from placement".into(),
                });
            };
            let Some(lsda) = (if e.lsda == 0 {
                Some(0)
            } else {
                obj.sections
                    .iter()
                    .enumerate()
                    .find(|(_, s)| {
                        s.segment == "__TEXT"
                            && s.size > 0
                            && s.addr <= e.lsda
                            && e.lsda < s.addr + s.size
                    })
                    .and_then(|(si, s)| span_of(obj.file.0, si, e.lsda - s.addr))
            }) else {
                return Err(LinkError::Internal {
                    message: "compact-unwind LSDA reference missing from placement".into(),
                });
            };
            let to_off = |vaddr: u64| -> Result<u32, LinkError> {
                u32::try_from(vaddr.saturating_sub(text_vmaddr)).map_err(|_| LinkError::Internal {
                    message: "compact-unwind offset beyond the u32 __TEXT span".into(),
                })
            };
            out.push(crate::unwind::UnwindEntry {
                function_offset: to_off(function)?,
                range_length: e.range_length,
                encoding: e.encoding,
                personality_offset: to_off(personality)?,
                lsda_offset: to_off(lsda)?,
            });
        }
    }
    out.sort_by_key(|e| e.function_offset);
    out.dedup_by_key(|e| e.function_offset);
    Ok(out)
}

/// The `__unwind_info` piece's filled length (the synthesis `Pass 3`
/// wrote; 0 when the section does not ride).
/// Translates the input tables onto the output `__TEXT`-relative rows
/// (the placed-piece list speaks: dead functions dropped their atoms,
/// folded duplicates dropped their rows, and a live row resolves
/// through the fold-aware address lookup exactly like the symbols
/// do). A personality or LSDA reference that resolves to nothing is a
/// resolution bug (the strip roots the referenced functions) — an
/// ULEB128 encoding.
#[must_use]
pub fn uleb(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
    out
}

/// Which fixup load command the header carries (M6: the classic
/// `LC_DYLD_INFO_ONLY` joined the chained command as the legacy fallback).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixupLc {
    /// No fixup metadata (no pointer slots).
    None,
    /// `LC_DYLD_CHAINED_FIXUPS` (the per-platform floor's default: at
    /// or above the target's chained-fixups availability).
    Chained,
    /// `LC_DYLD_INFO_ONLY` classic opcode streams.
    DyldInfo,
}

impl FixupLc {
    /// The command's byte size (0 when absent).
    const fn size(self) -> usize {
        match self {
            Self::None => 0,
            Self::Chained => 16,
            Self::DyldInfo => 48,
        }
    }
}

/// Assembles header + load commands. Returns `(bytes, uuid_at, entryoff_at)`.
/// `__LINKEDIT` chunk positions the header references.
struct HeaderInputs {
    /// The output image kind (drives filetype, `LC_MAIN/LC_ID_DYLIB`).
    filetype: OutputType,
    /// `LC_SYMTAB`: file offset, entry count.
    sym_off: u64,
    nsyms: usize,
    /// `LC_SYMTAB` string table: file offset, byte size.
    str_off: u64,
    strsize: usize,
    /// `LC_DYLD_CHAINED_FIXUPS` payload (0 size = absent).
    fixup_off: u64,
    fixup_size: usize,
    /// M6 classic `LC_DYLD_INFO_ONLY` streams (0 size = absent).
    dyld_rebase_off: u64,
    dyld_rebase_size: usize,
    dyld_bind_off: u64,
    dyld_bind_size: usize,
    /// `LC_DYLD_EXPORTS_TRIE`.
    trie_off: u64,
    trie_len: usize,
    /// `LC_FUNCTION_STARTS`.
    func_off: u64,
    func_len: usize,
    /// `LC_DATA_IN_CODE` (M30): the presence decision (shared with
    /// `place`'s sizing — one predicate, two readers) and the slot the
    /// translated stream took (0/0 when the stream is empty — the
    /// command rides presence, like the always-carried
    /// `LC_FUNCTION_STARTS`).
    emit_dice: bool,
    dice_off: u64,
    dice_len: usize,
    /// `LC_CODE_SIGNATURE` (0 size = absent).
    sig_off: u64,
    sig_size: u64,
    /// `LC_DYSYMTAB` subranges.
    n_locals: usize,
    n_defs: usize,
    n_undef: usize,
    /// `LC_DYSYMTAB` indirect symbol table.
    indirect_off: u64,
    indirect_count: usize,
    /// M119: `LC_DYSYMTAB` module table — the `modtaboff`/`nmodtab` the
    /// command carries (one entry under `-single_module` dylib, zero
    /// otherwise; the legacy table peregrine never carried under the
    /// default).
    modtab_off: u64,
    nmodtab: u32,
    /// `LC_MAIN` entry offset within `__TEXT` (executables only).
    entryoff: u64,
    /// M3 `LC_ID_DYLIB` inputs (dylibs only).
    install_name: Option<String>,
    current_version: u32,
    compatibility_version: u32,
    /// M2 load-command inputs.
    dylibs: Vec<crate::resolve::Dylib>,
    rpaths: Vec<String>,
    source_version: Option<u64>,
    flat_namespace: bool,
    binds_to_weak: bool,
    weak_defines: bool,
    /// M3: at least one `-reexport_library` (suppresses
    /// `MH_NO_REEXPORTED_DYLIBS`).
    has_reexports: bool,
    /// M3 `-mark_dead_strippable_dylib`.
    dead_strippable: bool,
    /// M48 `-init <symbol>`: the resolved initializer's image-space
    /// vaddr (dylibs only; `None` keeps the pre-M48 command set).
    init_addr: Option<u64>,
    /// M98 `-term <symbol>`: the resolved terminator's image-space
    /// vaddr — the sibling field riding the SAME `LC_ROUTINES_64`
    /// (byte 16, the legacy `init_module` slot); the command rides
    /// when either half names a symbol.
    term_addr: Option<u64>,
}

/// The exact `LC_LOAD_DYLIB`/`LC_LOAD_WEAK_DYLIB`/`LC_REEXPORT_DYLIB`
/// command size for a name.
fn dylib_cmd_size(install_name: &str) -> usize {
    align8(24 + install_name.len() + 1)
}

/// The exact `LC_RPATH` command size for a path.
fn rpath_cmd_size(path: &str) -> usize {
    align8(12 + path.len() + 1)
}

/// M111: the read-only-relocation targets the converged plan carries —
/// one deterministic entry per fixup slot whose target segment's
/// `initprot` lacks `VM_PROT_WRITE`, sorted (the chained and the
/// classic path price the same slot list; the entry names the slot and
/// the segment the refusal/advisory speak).
fn read_only_reloc_entries(
    cfg: &LinkConfig,
    state: &PlacedState,
    interner: &Interner,
) -> Vec<String> {
    if cfg.read_only_relocs == crate::resolve::ReadOnlyRelocsPolicy::Suppress {
        return Vec::new();
    }
    let mut entries: Vec<String> = Vec::new();
    for fp in &state.flat {
        for (off, kind) in &fp.piece.fixup_slots {
            let vaddr = fp.addr + u64::from(*off);
            let Some(seg) = state
                .segments
                .iter()
                .find(|s| vaddr >= s.vmaddr && vaddr < s.vmaddr.saturating_add(s.vmsize))
            else {
                continue;
            };
            if seg.initprot & VM_PROT_WRITE != 0 {
                continue;
            }
            let what = match kind {
                FixupKind::Bind { name, .. } => {
                    format!("bind of {}", String::from_utf8_lossy(interner.bytes(*name)))
                }
                FixupKind::Rebase { .. } => "rebase".to_string(),
            };
            entries.push(format!(
                "{what} at {vaddr:#x} in segment {} (initprot {:#x} — the initial mapping \
                 is not writable)",
                seg.name, seg.initprot
            ));
        }
    }
    entries.sort();
    entries.dedup();
    entries
}

fn build_header(
    cfg: &LinkConfig,
    segments: &[SegmentPlan],
    sections: &[PlacedSection],
    hi: &HeaderInputs,
) -> Result<(Vec<u8>, u64, u64), LinkError> {
    let is_exec = hi.filetype.is_executable();
    // M26: the loader path the command names — the hard-coded default
    // when the knob is unset (byte-identical), the validated decision
    // when it names one.
    let loader_path = cfg.dylinker.as_ref().map_or("/usr/lib/dyld", |d| d.path());
    let dylinker_len = align8(12 + loader_path.len() + 1);
    let emit_dylinker = is_exec && cfg.dynamic_linker;
    let fixup_lc = if hi.fixup_size > 0 {
        FixupLc::Chained
    } else if hi.dyld_rebase_size > 0 || hi.dyld_bind_size > 0 {
        FixupLc::DyldInfo
    } else {
        FixupLc::None
    };
    let dylib_cmds: Vec<u32> = hi
        .dylibs
        .iter()
        .map(|d| {
            if d.lazy {
                // M14 `-lazy_library`/`-lazy_framework`: dyld's delay-load
                // command; the two-level ordinal space counts it like a
                // plain load.
                pgr_format::consts::LC_LAZY_LOAD_DYLIB
            } else if d.weak {
                pgr_format::consts::LC_LOAD_WEAK_DYLIB
            } else if d.reexport {
                pgr_format::consts::LC_REEXPORT_DYLIB
            } else if d.upward {
                // M45 `-upward_library`/`-upward_framework`: dyld's
                // umbrella-relationship command; the two-level ordinal
                // space counts it like a plain load (the format reader
                // has decoded the opcode since M0). The mark names the
                // family of a plain load only — a lazy, weak or re-export
                // load keeps its command, the obligations outrank the
                // mark, and the driver's flags name one kind per path.
                pgr_format::consts::LC_LOAD_UPWARD_DYLIB
            } else {
                pgr_format::consts::LC_LOAD_DYLIB
            }
        })
        .collect();
    let ncmds: u32 = u32::try_from(segments.len()).map_err(|_| LinkError::Internal {
        message: "segment count exceeds u32".into(),
    })? + 1 // LC_BUILD_VERSION
        + u32::from(emit_dylinker)
        + u32::from(is_exec) // LC_MAIN
        + u32::from(hi.filetype == OutputType::Dylib) // LC_ID_DYLIB
        + u32::from(hi.filetype == OutputType::Dylib && (hi.init_addr.is_some() || hi.term_addr.is_some())) // LC_ROUTINES_64 (M48/M98)
        + 1 // LC_SYMTAB
        + 1 // LC_DYSYMTAB
        + u32::from(!matches!(fixup_lc, FixupLc::None))
        + u32::from(cfg.exported_symbols) // LC_DYLD_EXPORTS_TRIE (M40)
        + u32::from(emit_func_starts(cfg)) // LC_FUNCTION_STARTS (M31; M105 composes -S)
        + u32::from(hi.emit_dice) // LC_DATA_IN_CODE (M30; M105 composes -S)
        + u32::from(cfg.uuid_source.carries_command()) // LC_UUID (M32/M114)
        + u32::from(cfg.adhoc)
        // M110: the hidden dylibs ride no load command (the mark's own
        // contract) — the command count names the non-hidden dylibs
        // only, the same list the two-level ordinals compact onto.
        + u32::try_from(hi.dylibs.iter().filter(|d| !d.hidden).count())
            .map_err(|_| LinkError::Internal {
                message: "dylib count exceeds u32".into(),
            })?
        + u32::try_from(cfg.umbrella.count()).map_err(|_| LinkError::Internal {
            message: "umbrella member count exceeds u32".into(),
        })?
        + u32::try_from(cfg.sub_clients.count()).map_err(|_| LinkError::Internal {
            message: "sub-client count exceeds u32".into(),
        })?
        + u32::try_from(cfg.dyld_envs.count()).map_err(|_| LinkError::Internal {
            message: "dyld-environment count exceeds u32".into(),
        })?
        + u32::try_from(hi.rpaths.len()).map_err(|_| LinkError::Internal {
            message: "rpath count exceeds u32".into(),
        })?
        + u32::from(hi.source_version.is_some());
    let nsections: usize = sections.iter().filter(|s| s.size > 0).count();
    let sizeofcmds = command_size(cfg, nsections, fixup_lc, hi.emit_dice);
    debug_assert_eq!(
        32 + sizeofcmds,
        32 + 72 * segments.len()
            + 80 * nsections
            + 32 // LC_BUILD_VERSION
            + if emit_dylinker { dylinker_len } else { 0 }
            + if is_exec { 24 } else { 0 } // LC_MAIN
            + if hi.filetype == OutputType::Dylib {
                dylib_cmd_size(hi.install_name.as_deref().unwrap_or(""))
            } else {
                0
            }
            + if hi.filetype == OutputType::Dylib && (hi.init_addr.is_some() || hi.term_addr.is_some())
            {
                72 // LC_ROUTINES_64 (M48/M98)
            } else {
                0
            }
            + 24 // LC_SYMTAB
            + 80 // LC_DYSYMTAB
            + fixup_lc.size()
            + usize::from(cfg.exported_symbols) * 16 // LC_DYLD_EXPORTS_TRIE (M40)
            + usize::from(emit_func_starts(cfg)) * 16 // LC_FUNCTION_STARTS (M31; M105 composes -S)
            + if hi.emit_dice { 16 } else { 0 } // LC_DATA_IN_CODE (M30)
            + usize::from(cfg.uuid_source.carries_command()) * 24 // LC_UUID (M32/M114)
            + if cfg.adhoc { 16 } else { 0 } // LC_CODE_SIGNATURE
            // M110: the hidden dylibs ride no load command — the sizing
            // formula names the emitted commands (the non-hidden list).
            + hi.dylibs
                .iter()
                .filter(|d| !d.hidden)
                .map(|d| dylib_cmd_size(&d.install_name))
                .sum::<usize>()
            + cfg.umbrella.region_size()
            + cfg.sub_clients.region_size()
            + cfg.dyld_envs.region_size()
            + hi.rpaths.iter().map(|p| rpath_cmd_size(p)).sum::<usize>()
            + if hi.source_version.is_some() { 16 } else { 0 },
        "sizing formula drift"
    );
    let mut buf = vec![0u8; 32 + sizeofcmds];
    let w32 = |buf: &mut [u8], at: usize, v: u32| buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    let w64 = |buf: &mut [u8], at: usize, v: u64| buf[at..at + 8].copy_from_slice(&v.to_le_bytes());

    w32(&mut buf, 0, pgr_format::consts::MH_MAGIC_64);
    // M10 rung 5, slice 2: the CPU family words — the default arm64
    // pair on every pre-slice link, the x86_64 pair under the named
    // family (TDD §15.8: the read side admits the family since slice 1).
    w32(&mut buf, 4, cfg.cpu.cputype());
    // M125: the cpusubtype word — `CPU_SUBTYPE_ARM64_ALL`. The default
    // and the named `-force_cpusubtype_ALL` both carry ALL (every
    // pre-M125 image carried it), so the knob is byte-identity (the
    // M122 `-pie` pattern over the cpusubtype word): the decision rides
    // `cfg.force_cpusubtype_all` (the driver surface refuses the knob
    // on `-r`, the wire v76 carries it), and the byte is ALL either way
    // — a future subtype-deriving default would read the same field.
    // M10 rung 5, slice 2: the family's own ALL word under x86_64
    // (`CPU_SUBTYPE_X86_64_ALL`).
    w32(&mut buf, 8, cfg.cpu.subtype_all());
    w32(&mut buf, 12, hi.filetype.filetype());
    w32(&mut buf, 16, ncmds);
    w32(&mut buf, 20, sizeofcmds as u32);
    // Header flags (M3 semantics): MH_NOUNDEFS only when the symtab carries
    // no undefined externals; MH_PIE only for executables; dylibs without
    // re-exports carry MH_NO_REEXPORTED_DYLIBS (ld64's convention).
    let mut flags = pgr_format::consts::MH_DYLDLINK;
    if hi.n_undef == 0 {
        flags |= pgr_format::consts::MH_NOUNDEFS;
    }
    if is_exec && (cfg.pie || !cfg.no_pie) {
        flags |= pgr_format::consts::MH_PIE;
    }
    // M51: the stack-execution decision — the named flag ORs
    // `MH_ALLOW_STACK_EXECUTION` into the executable's header word (the
    // kernel maps the main thread's and every pthread's stack
    // executable); the non-executable outputs refused the knob above,
    // so the bit rides an executable or no image.
    if is_exec && cfg.allow_stack_execute {
        flags |= pgr_format::consts::MH_ALLOW_STACK_EXECUTION;
    }
    // M102: the bind-at-load decision — the named flag ORs
    // `MH_BINDATLOAD` into the executable's header word (dyld binds
    // every undefined symbol at load time, before `main` runs — the
    // `dlopen(RTLD_NOW)` contract); the non-executable outputs refused
    // the knob above, so the bit rides an executable or no image. The
    // bit is header-level, not fixup-level: the classic opcode path
    // plans the same word.
    if is_exec && cfg.bind_at_load {
        flags |= pgr_format::consts::MH_BINDATLOAD;
    }
    // M126: the output image's atomization decision — the named
    // `-allow_subsections_via_symbols` ORs `MH_SUBSECTIONS_VIA_SYMBOLS`
    // into the flags word (the atomization the dead-strip and ICF
    // passes already read from *input* objects since M5; the output
    // decision names whether the *producer* marks its own image
    // atomizable). The default (`false`) keeps every pre-M126 link
    // byte-identical — the segmented path never set the bit; the bit is
    // header-level, not fixup-level, so the classic opcode path plans
    // the same word. The `-r` refusal fired above (the object's header
    // is the input's, verbatim), so the bit rides a segmented image or
    // no image at all.
    if cfg.subsections_via_symbols {
        flags |= pgr_format::consts::MH_SUBSECTIONS_VIA_SYMBOLS;
    }
    // M127: the dylib's export-interposability decision — the named
    // `-interposable` ORs `MH_WEAK_DEFINES | MH_BINDS_TO_WEAK` into the
    // flags word regardless of whether the dylib already carries weak
    // defines (the interpose-all contract the loader consults to treat
    // every export as overridable at runtime). The default (`false`)
    // keeps every pre-M127 link byte-identical — the bits ride the
    // weak-define presence the M2 trie already priced; a dylib with no
    // weak defines never carried the bits, so the named `false` face is
    // the pre-knob shape (byte-identity, the M122 `-pie` pattern over the
    // flags word). The output-kind refusals (executable, bundle, `-r`)
    // fire on the cold link before a request carries the byte; the bit
    // is header-level, so the classic opcode path plans the same word.
    if cfg.interposable {
        flags |= pgr_format::consts::MH_WEAK_DEFINES | pgr_format::consts::MH_BINDS_TO_WEAK;
    }
    // M128: the app-extension-safe decision — the named
    // `-application_extension` ORs `MH_APP_EXTENSION_SAFE` into the
    // flags word (the App Store's sandbox-compatibility contract —
    // dyld consults the bit to gate the loaded image's
    // app-extension-readiness). The default (`false`) keeps every
    // pre-M128 link byte-identical — the segmented path never set the
    // bit; the bit is header-level, so the classic opcode path plans
    // the same word. The `-r` refusal fired above (the object's header
    // is the input's, verbatim), so the bit rides a segmented image or
    // no image at all.
    if cfg.application_extension {
        flags |= pgr_format::consts::MH_APP_EXTENSION_SAFE;
    }
    if hi.filetype == OutputType::Dylib && !hi.has_reexports {
        flags |= pgr_format::consts::MH_NO_REEXPORTED_DYLIBS;
    }
    if hi.dead_strippable {
        flags |= pgr_format::consts::MH_DEAD_STRIPPABLE_DYLIB;
    }
    if !hi.flat_namespace {
        flags |= MH_TWOLEVEL;
    }
    if hi.weak_defines {
        flags |= MH_WEAK_DEFINES;
    }
    if hi.binds_to_weak {
        flags |= MH_BINDS_TO_WEAK;
    }
    // M37: the TLV marker dyld's load-time allocation keys on — the flag
    // rides the header exactly when the image carries a thread-local
    // section (data, zero-fill or descriptors).
    if sections.iter().any(|s| {
        let t = s.flags & SECTION_TYPE_MASK;
        t == S_THREAD_LOCAL_REGULAR || t == S_THREAD_LOCAL_ZEROFILL || t == S_THREAD_LOCAL_VARIABLES
    }) {
        flags |= pgr_format::consts::MH_HAS_TLV_DESCRIPTORS;
    }
    w32(&mut buf, 24, flags);

    let mut lc = 32usize;
    for seg in segments {
        let seg_sects: Vec<&PlacedSection> = seg
            .sections
            .iter()
            .filter_map(|&i| sections.get(i))
            .filter(|s| s.size > 0)
            .collect();
        w32(&mut buf, lc, pgr_format::consts::LC_SEGMENT_64);
        w32(&mut buf, lc + 4, (72 + 80 * seg_sects.len()) as u32);
        buf[lc + 8..lc + 24].copy_from_slice(&pad16(seg.name.as_bytes()));
        w64(&mut buf, lc + 24, seg.vmaddr);
        w64(&mut buf, lc + 32, seg.vmsize);
        w64(&mut buf, lc + 40, seg.fileoff);
        w64(&mut buf, lc + 48, seg.filesize);
        w32(&mut buf, lc + 56, seg.maxprot);
        w32(&mut buf, lc + 60, seg.initprot);
        w32(&mut buf, lc + 64, seg_sects.len() as u32);
        // ld64 marks `__DATA_CONST` read-only (SG_READ_ONLY); dyld
        // refuses the image without the flag.
        w32(
            &mut buf,
            lc + 68,
            if seg.name == "__DATA_CONST" {
                pgr_format::consts::SG_READ_ONLY
            } else {
                0
            },
        );
        lc += 72;
        for s in seg_sects {
            let mut sect = [0u8; 80];
            sect[0..16].copy_from_slice(&pad16(s.name.as_bytes()));
            sect[16..32].copy_from_slice(&pad16(seg.name.as_bytes()));
            w64(&mut sect, 32, s.vm_addr);
            w64(&mut sect, 40, s.size);
            w32(&mut sect, 48, s.file_off as u32);
            w32(&mut sect, 52, s.align_log2);
            w32(&mut sect, 56, 0); // no output relocations
            w32(&mut sect, 60, 0);
            w32(&mut sect, 64, s.flags);
            buf[lc..lc + 80].copy_from_slice(&sect);
            lc += 80;
        }
    }
    // LC_BUILD_VERSION (one ld tool entry).
    w32(&mut buf, lc, pgr_format::consts::LC_BUILD_VERSION);
    w32(&mut buf, lc + 4, 32);
    w32(&mut buf, lc + 8, cfg.platform);
    w32(&mut buf, lc + 12, cfg.minos);
    w32(&mut buf, lc + 16, cfg.sdk);
    w32(&mut buf, lc + 20, 1);
    w32(&mut buf, lc + 24, pgr_format::consts::TOOL_LD);
    w32(&mut buf, lc + 28, 0x000f_0200);
    lc += 32;
    if emit_dylinker {
        w32(&mut buf, lc, pgr_format::consts::LC_LOAD_DYLINKER);
        w32(&mut buf, lc + 4, dylinker_len as u32);
        w32(&mut buf, lc + 8, 12);
        buf[lc + 12..lc + 12 + loader_path.len()].copy_from_slice(loader_path.as_bytes());
        buf[lc + 12 + loader_path.len()] = 0;
        lc += dylinker_len;
    }
    // LC_ID_DYLIB (dylibs): the install name the two-level namespace keys on.
    if hi.filetype == OutputType::Dylib {
        let name = hi.install_name.as_deref().unwrap_or("");
        let cmdsize = dylib_cmd_size(name);
        w32(&mut buf, lc, pgr_format::consts::LC_ID_DYLIB);
        w32(&mut buf, lc + 4, cmdsize as u32);
        w32(&mut buf, lc + 8, 24); // name lc_str offset
        w32(&mut buf, lc + 12, 1); // timestamp (ld64 writes 1)
        w32(&mut buf, lc + 16, hi.current_version);
        w32(&mut buf, lc + 20, hi.compatibility_version);
        buf[lc + 24..lc + 24 + name.len()].copy_from_slice(name.as_bytes());
        buf[lc + 24 + name.len()] = 0;
        lc += cmdsize;
    }
    // LC_SUB_UMBRELLA / LC_SUB_LIBRARY per umbrella member (M20): the
    // identity block's region — dyld may load the umbrella when a member
    // is requested by name. The commands land right after the install
    // name (the ld64-canonical adjacency, before the load commands) in
    // flag order, the deterministic order the region's tests pin.
    if !cfg.umbrella.is_empty() {
        for member in &cfg.umbrella {
            let name = member.name().as_bytes();
            let cmdsize = member.cmd_size();
            w32(&mut buf, lc, member.kind().opcode());
            w32(&mut buf, lc + 4, cmdsize as u32);
            w32(&mut buf, lc + 8, 12); // name lc_str offset
            buf[lc + 12..lc + 12 + name.len()].copy_from_slice(name);
            buf[lc + 12 + name.len()] = 0;
            lc += cmdsize;
        }
        tracing::debug!(
            count = cfg.umbrella.count(),
            "the umbrella region rides the identity block"
        );
    }
    // LC_SUB_CLIENT per `-sub_client` entry (M21): the identity block's
    // client list — dyld lets a named requesting image link the dylib
    // when its linkage is restricted. The commands land right after the
    // umbrella members (the same ld64-canonical adjacency, before the
    // load commands) in flag order, the deterministic order the seam's
    // tests pin.
    if !cfg.sub_clients.is_empty() {
        for client in &cfg.sub_clients {
            let name = client.name().as_bytes();
            let cmdsize = client.cmd_size();
            w32(&mut buf, lc, pgr_format::consts::LC_SUB_CLIENT);
            w32(&mut buf, lc + 4, cmdsize as u32);
            w32(&mut buf, lc + 8, 12); // name lc_str offset
            buf[lc + 12..lc + 12 + name.len()].copy_from_slice(name);
            buf[lc + 12 + name.len()] = 0;
            lc += cmdsize;
        }
        tracing::debug!(
            count = cfg.sub_clients.count(),
            "the client list rides the identity block"
        );
    }
    // LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB / LC_REEXPORT_DYLIB per input
    // dylib, in ordinal order — the two-level namespace index base
    // (TDD §3.3); re-exports join the same ordinal space (M3).
    // M110: the hidden dylibs (`-hidden_library` family) ride no
    // command at all — the mark's contract drops the `LC_LOAD_DYLIB`
    // (or `LC_LOAD_WEAK_DYLIB`/`LC_LAZY_LOAD_DYLIB` for the composed
    // kinds) the dylib would otherwise carry; the two-level ordinal
    // space never named it and the emitted list stays contiguous onto
    // the ordinals.
    for (d, &cmd) in hi.dylibs.iter().zip(dylib_cmds.iter()) {
        if d.hidden {
            continue;
        }
        let name = d.install_name.as_bytes();
        let cmdsize = dylib_cmd_size(&d.install_name);
        w32(&mut buf, lc, cmd);
        w32(&mut buf, lc + 4, cmdsize as u32);
        w32(&mut buf, lc + 8, 24); // name lc_str offset
        w32(&mut buf, lc + 12, 1); // timestamp (ld64 writes 1)
        w32(&mut buf, lc + 16, d.current_version);
        w32(&mut buf, lc + 20, d.compatibility_version);
        buf[lc + 24..lc + 24 + name.len()].copy_from_slice(name);
        buf[lc + 24 + name.len()] = 0;
        lc += cmdsize;
    }
    // LC_RPATH per `-rpath` entry.
    for p in &hi.rpaths {
        let path = p.as_bytes();
        let cmdsize = rpath_cmd_size(p);
        w32(&mut buf, lc, pgr_format::consts::LC_RPATH);
        w32(&mut buf, lc + 4, cmdsize as u32);
        w32(&mut buf, lc + 8, 12); // path lc_str offset
        buf[lc + 12..lc + 12 + path.len()].copy_from_slice(path);
        buf[lc + 12 + path.len()] = 0;
        lc += cmdsize;
    }
    // LC_SOURCE_VERSION (when configured).
    if let Some(sv) = hi.source_version {
        w32(&mut buf, lc, pgr_format::consts::LC_SOURCE_VERSION);
        w32(&mut buf, lc + 4, 16);
        w64(&mut buf, lc + 8, sv);
        lc += 16;
    }
    // LC_MAIN: executables only (M3: dylibs and bundles carry none).
    // M18: the stack reserve rides the command's `stacksize` field (the
    // default `None` keeps the pre-M18 zero — the command is 24 bytes
    // either way, nothing else in the plan moves).
    let entryoff_at;
    if is_exec {
        w32(&mut buf, lc, pgr_format::consts::LC_MAIN);
        w32(&mut buf, lc + 4, 24);
        entryoff_at = lc + 8;
        w64(&mut buf, entryoff_at, hi.entryoff);
        w64(
            &mut buf,
            lc + 16,
            cfg.stack_size
                .map_or(0, crate::stack_size::StackSize::bytes),
        );
        lc += 24;
    } else {
        entryoff_at = 0;
    }
    // LC_DYLD_ENVIRONMENT per `-dyld_env` pair (M22): the
    // loader-configuration commands ride right after `LC_MAIN` — the
    // §8.2 adjacency pins what the loader is (LC_LOAD_DYLINKER), where
    // the entry and stack live (LC_MAIN), and what the loader exports
    // (the environment). Each command shares `LC_RPATH`'s
    // `dylinker_command` shape: one `lc_str` pair at the 12-byte offset,
    // flag order (the M22 seam's tests pin it).
    for env in &cfg.dyld_envs {
        w32(&mut buf, lc, pgr_format::consts::LC_DYLD_ENVIRONMENT);
        let n = env.pair();
        let cmdsize = align8(12 + n.len() + 1);
        w32(&mut buf, lc + 4, cmdsize as u32);
        w32(&mut buf, lc + 8, 12);
        buf[lc + 12..lc + 12 + n.len()].copy_from_slice(n.as_bytes());
        lc += cmdsize;
    }
    // LC_ROUTINES_64 (M48/M98): the dylib initializer and terminator
    // ride the identity block's tail, right before the symbol tables —
    // one command, two fields (`-init` + `-term` compose into it, never
    // a duplicate; the command rides when either half names a symbol).
    // The 72-byte `routines_command_64`: `init_address` at byte 8 (dyld
    // `hasInitializer`'s read — the image-space vaddr), `term_address`
    // at byte 16 — the legacy `init_module` slot, which a fixed-point
    // layout has no module table to fill (M48 wrote the slot zero; M98
    // gives it the unload-time terminator) — and the six reserved words
    // ride zero (written for the same reason the M6 streams write
    // theirs).
    if hi.init_addr.is_some() || hi.term_addr.is_some() {
        debug_assert_eq!(
            hi.filetype,
            OutputType::Dylib,
            "LC_ROUTINES_64 is a dylib command (the re-check refused the rest)"
        );
        w32(&mut buf, lc, pgr_format::consts::LC_ROUTINES_64);
        w32(&mut buf, lc + 4, 72);
        w64(&mut buf, lc + 8, hi.init_addr.unwrap_or(0));
        w64(&mut buf, lc + 16, hi.term_addr.unwrap_or(0)); // term_address (M98)
        w64(&mut buf, lc + 24, 0); // reserved1
        w64(&mut buf, lc + 32, 0); // reserved2
        w64(&mut buf, lc + 40, 0); // reserved3
        w64(&mut buf, lc + 48, 0); // reserved4
        w64(&mut buf, lc + 56, 0); // reserved5
        w64(&mut buf, lc + 64, 0); // reserved6
        lc += 72;
    }
    w32(&mut buf, lc, pgr_format::consts::LC_SYMTAB);
    w32(&mut buf, lc + 4, 24);
    w32(&mut buf, lc + 8, hi.sym_off as u32);
    w32(&mut buf, lc + 12, hi.nsyms as u32);
    w32(&mut buf, lc + 16, hi.str_off as u32);
    w32(&mut buf, lc + 20, hi.strsize as u32);
    lc += 24;
    w32(&mut buf, lc, pgr_format::consts::LC_DYSYMTAB);
    w32(&mut buf, lc + 4, 80);
    w32(&mut buf, lc + 8, 0); // ilocalsym
    w32(&mut buf, lc + 12, hi.n_locals as u32);
    w32(&mut buf, lc + 16, hi.n_locals as u32); // iextdefsym
    w32(&mut buf, lc + 20, hi.n_defs as u32);
    w32(&mut buf, lc + 24, (hi.n_locals + hi.n_defs) as u32); // iundefsym
    w32(&mut buf, lc + 28, hi.n_undef as u32);
    // M119: under -single_module the dylib carries one LC_DYSYMTAB module
    // table entry (modtaboff/nmodtab at off 40/44 — the 56-byte
    // `DylibModule64` whose subranges mirror the LC_DYSYMTAB's
    // locals/extdefs, the whole image as one module). The default
    // -multi_module and every non-dylib output keep the legacy zero face
    // (nmodtab = 0, the pre-M119 shape); toc/extref/extrel/locrel stay
    // zero either way (the modern chained-fixups pipeline carries none).
    w32(&mut buf, lc + 40, hi.modtab_off as u32);
    w32(&mut buf, lc + 44, hi.nmodtab);
    // The indirect symbol table lives in the tail fields (off 56:
    // indirectsymoff, off 60: nindirectsyms).
    w32(&mut buf, lc + 56, hi.indirect_off as u32);
    w32(&mut buf, lc + 60, hi.indirect_count as u32);
    lc += 80;
    if fixup_lc == FixupLc::Chained {
        w32(&mut buf, lc, pgr_format::consts::LC_DYLD_CHAINED_FIXUPS);
        w32(&mut buf, lc + 4, 16);
        w32(&mut buf, lc + 8, hi.fixup_off as u32);
        w32(&mut buf, lc + 12, hi.fixup_size as u32);
        lc += 16;
    } else if fixup_lc == FixupLc::DyldInfo {
        // M6 legacy fallback: the classic opcode streams (no lazy/weak
        // split — weak rides the bind stream's flags; exports live in
        // LC_DYLD_EXPORTS_TRIE).
        w32(&mut buf, lc, pgr_format::consts::LC_DYLD_INFO_ONLY);
        w32(&mut buf, lc + 4, 48);
        w32(&mut buf, lc + 8, hi.dyld_rebase_off as u32);
        w32(&mut buf, lc + 12, hi.dyld_rebase_size as u32);
        w32(&mut buf, lc + 16, hi.dyld_bind_off as u32);
        w32(&mut buf, lc + 20, hi.dyld_bind_size as u32);
        w32(&mut buf, lc + 24, 0); // weak_bind_off
        w32(&mut buf, lc + 28, 0); // weak_bind_size
        w32(&mut buf, lc + 32, 0); // lazy_bind_off
        w32(&mut buf, lc + 36, 0); // lazy_bind_size
        w32(&mut buf, lc + 40, 0); // export_off
        w32(&mut buf, lc + 44, 0); // export_size
        lc += 48;
    }
    if cfg.exported_symbols {
        // M40: the export-trie suppression names the command off — no
        // slot, no payload, the header omits it entirely (the M31/M32
        // always-carried-family shape).
        w32(&mut buf, lc, pgr_format::consts::LC_DYLD_EXPORTS_TRIE);
        w32(&mut buf, lc + 4, 16);
        w32(&mut buf, lc + 8, hi.trie_off as u32);
        w32(&mut buf, lc + 12, hi.trie_len as u32);
        lc += 16;
    }
    if emit_func_starts(cfg) {
        w32(&mut buf, lc, pgr_format::consts::LC_FUNCTION_STARTS);
        w32(&mut buf, lc + 4, 16);
        w32(&mut buf, lc + 8, hi.func_off as u32);
        w32(&mut buf, lc + 12, hi.func_len as u32);
        lc += 16;
    }
    if hi.emit_dice {
        // M30: the data-in-code command rides right after function
        // starts — the TDD §8.2 `__LINKEDIT` order.
        w32(&mut buf, lc, pgr_format::consts::LC_DATA_IN_CODE);
        w32(&mut buf, lc + 4, 16);
        w32(&mut buf, lc + 8, hi.dice_off as u32);
        w32(&mut buf, lc + 12, hi.dice_len as u32);
        lc += 16;
    }
    // M32: the UUID suppression — the command and the uuid field it
    // carries are the always-carried default; the named decision
    // drops both, and the plan offset names the absent sentinel (the
    // convention every `__LINKEDIT` offset field shares). The emit
    // patch paths consult the sentinel, never a second decision copy.
    let uuid_at;
    if cfg.uuid_source.carries_command() {
        w32(&mut buf, lc, pgr_format::consts::LC_UUID);
        w32(&mut buf, lc + 4, 24);
        uuid_at = lc + 8;
        lc += 24;
    } else {
        uuid_at = 0;
    }
    if cfg.adhoc {
        w32(&mut buf, lc, pgr_format::consts::LC_CODE_SIGNATURE);
        w32(&mut buf, lc + 4, 16);
        w32(&mut buf, lc + 8, hi.sig_off as u32);
        w32(&mut buf, lc + 12, hi.sig_size as u32);
        lc += 16;
    }
    debug_assert_eq!(lc, buf.len(), "load command assembly must match sizing");
    Ok((buf, uuid_at as u64, entryoff_at as u64))
}

/// 16-byte NUL-padded name.
fn pad16(name: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let n = name.len().min(16);
    out[..n].copy_from_slice(&name[..n]);
    out
}

/// The exact `sizeofcmds` — the single source of truth shared by `place`
/// (section start math) and `build_header`.
fn command_size(cfg: &LinkConfig, nsections: usize, fixup_lc: FixupLc, emit_dice: bool) -> usize {
    let is_exec = cfg.filetype.is_executable();
    let emit_dylinker = is_exec && cfg.dynamic_linker;
    let loader_path = cfg.dylinker.as_ref().map_or("/usr/lib/dyld", |d| d.path());
    let dylinker_len = if emit_dylinker {
        align8(12 + loader_path.len() + 1)
    } else {
        0
    };
    // Executables carry __PAGEZERO (5 segments); dylibs/bundles do not (4).
    let nsegments = if is_exec { 5 } else { 4 };
    nsegments * 72
        + 80 * nsections
        + 32 // LC_BUILD_VERSION
        + dylinker_len
        + if cfg.filetype == OutputType::Dylib {
            dylib_cmd_size(cfg.install_name.as_deref().unwrap_or(""))
        } else {
            0
        }
        + cfg
            .dylibs
            .iter()
            .filter(|d| !d.hidden) // M110: hidden dylibs ride no load command
            .map(|d| dylib_cmd_size(&d.install_name))
            .sum::<usize>()
        + cfg.umbrella.region_size()
        + cfg.sub_clients.region_size()
        + cfg.dyld_envs.region_size()
        + cfg.rpaths.iter().map(|p| rpath_cmd_size(p)).sum::<usize>()
        + usize::from(cfg.source_version.is_some()) * 16 // LC_SOURCE_VERSION
        + usize::from(is_exec) * 24 // LC_MAIN
        + usize::from(
            cfg.filetype == OutputType::Dylib
                // M117: the suppression drops the command — the
                // sizing predicate mirrors the assembly's (the
                // resolved addrs, not the config flags; the
                // `-no_inits` decision empties them).
                && !cfg.no_inits
                && (cfg.init_symbol.is_some() || cfg.term_symbol.is_some()),
        ) * 72 // LC_ROUTINES_64 (M48/M98)
        + 24 // LC_SYMTAB
        + 80 // LC_DYSYMTAB
        + usize::from(fixup_lc == FixupLc::Chained) * 16 // LC_DYLD_CHAINED_FIXUPS
        + usize::from(fixup_lc == FixupLc::DyldInfo) * 48 // LC_DYLD_INFO_ONLY
        + usize::from(cfg.exported_symbols) * 16 // LC_DYLD_EXPORTS_TRIE (M40)
        + usize::from(emit_func_starts(cfg)) * 16 // LC_FUNCTION_STARTS (M31; M105 composes -S)
        + usize::from(emit_dice) * 16 // LC_DATA_IN_CODE (M30)
        + usize::from(cfg.uuid_source.carries_command()) * 24 // LC_UUID (M32/M114)
        + usize::from(cfg.adhoc) * 16 // LC_CODE_SIGNATURE
}

fn align8(v: usize) -> usize {
    v.div_ceil(8) * 8
}

fn align_up_usize(v: usize, a: usize) -> usize {
    v.div_ceil(a) * a
}

fn align_up_u64(v: u64, a: u64) -> u64 {
    v.div_ceil(a) * a
}

/// The residue (mod `modulus`) a piece's section-relative offset must
/// carry so its first chained-fixup slot lands `modulus`-aligned: a
/// slot at in-piece offset `d` needs the piece at `(-d) mod modulus`.
/// Zero for pieces without a chained slot — the plain alignment rule.
fn piece_align_residue(
    chained_offsets: &std::collections::HashMap<(u32, usize), Vec<u64>>,
    objects: &[InputObject],
    piece: &Piece,
    modulus: u64,
    run_end: u64,
) -> u64 {
    if modulus <= 1 || piece.in_sect == usize::MAX {
        return 0;
    }
    let Some(obj) = objects.get(piece.file.0 as usize) else {
        return 0;
    };
    let Some(sect) = obj.sections.get(piece.in_sect) else {
        return 0;
    };
    let Some(fos) = chained_offsets.get(&(piece.file.0, piece.in_sect)) else {
        return 0;
    };
    let piece_start = piece.in_range.start.saturating_sub(sect.data.start);
    // The run's first slot may sit in a following contiguous piece (the
    // window runs place one aligned piece per atom/section run and ride
    // the rest flush): the first piece carries the run's residue from
    // the first slot at or after its start, bounded by the run's end —
    // a slot in a later run carries that run's own residue, and letting
    // it pull this piece's start would pad inside contiguous content.
    let Some(&fo) = fos.iter().find(|&&fo| fo >= piece_start && fo < run_end) else {
        return 0;
    };
    (modulus - ((fo - piece_start) % modulus)) % modulus
}

#[cfg(test)]
mod tests {
    use super::{availability_template, canonical_rank, uleb};

    #[test]
    fn canonical_order_is_fixed() {
        assert!(canonical_rank("__TEXT", "__text") < canonical_rank("__TEXT", "__cstring"));
        assert!(canonical_rank("__TEXT", "__cstring") < canonical_rank("__DATA", "__data"));
        assert_eq!(
            canonical_rank("__DATA", "__some_unknown"),
            canonical_rank("__DATA", "__another_unknown")
        );
    }

    #[test]
    fn uleb_encoding_matches_llvm() {
        assert_eq!(uleb(0), vec![0x00]);
        assert_eq!(uleb(127), vec![0x7f]);
        assert_eq!(uleb(128), vec![0x80, 0x01]);
        assert_eq!(uleb(0x1234), vec![0xb4, 0x24]);
    }

    #[test]
    fn availability_template_matches_the_assembled_helper() {
        // Golden words are the clang-assembled helper (minos 26.4.0):
        // packing, the GOT pair placeholders at 28/32, the intra-piece
        // branches, and the embedded-target fallback immediates.
        let words = |bytes: &[u8]| -> Vec<u32> {
            bytes
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect()
        };
        let got = words(&availability_template(0x001A_0400));
        assert_eq!(got.len(), 31);
        assert_eq!(got[0], 0xD100_43FF); // sub sp, sp, #16
        assert_eq!(got[1], 0x5310_3C28); // lsl w8, w1, #16
        assert_eq!(got[2], 0x3318_1C48); // bfi w8, w2, #8, #8
        assert_eq!(got[3], 0x3300_1C68); // bfxil w8, w3, #0, #8
        assert_eq!(got[4], 0x2900_23E0); // stp w0, w8, [sp]
        assert_eq!(got[5], 0xF900_07FE); // str x30, [sp, #8] (spill LR)
        assert_eq!(got[8], 0x9000_0010); // adrp x16 (Pass B patches)
        assert_eq!(got[9], 0xF940_0210); // ldr x16 (Pass B patches)
        assert_eq!(got[10], 0xB400_0090); // cbz x16, fallback
        assert_eq!(got[11], 0xD63F_0200); // blr x16
        assert_eq!(got[12], 0xF940_07FE); // ldr x30, [sp, #8] (restore LR)
        assert_eq!(got[14], 0x5280_0348); // mov w8, #26 (major)
        assert_eq!(got[18], 0x5280_0088); // mov w8, #4 (minor)
        assert_eq!(got[22], 0x5280_0008); // mov w8, #0 (patch)
        assert_eq!(got[24], 0x1A9F_C7E0); // cset w0, le
        assert_eq!(got[30], 0xD65F_03C0); // ret
        // A different embedding target moves only the three movz
        // immediates (major 12, minor 0, patch 0 for 12.0.0).
        let old = words(&availability_template(0x000C_0000));
        assert_eq!(old[14], 0x5280_0188);
        assert_eq!(old[18], 0x5280_0008);
        assert_eq!(old[4], got[4]);
    }
}
