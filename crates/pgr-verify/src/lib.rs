//! Peregrine read-side verifier (M0, "verifier first").
//!
//! The verifier is the executable specification of Peregrine's Mach-O output
//! contract (TDD §3, §11): structural well-formedness, the 16 KiB segment
//! congruence, a full dyld chain-walk simulation of `LC_DYLD_CHAINED_FIXUPS`,
//! and recomputation of the ad-hoc signature's SHA-256 page hashes. It never
//! panics on malformed input — every check returns issues, and the fuzz
//! targets plus property tests keep that guarantee under mutation.
//!
//! The build-version gate is platform-aware (M10 rung 2): the five linked
//! platforms (`macos`, `ios`, `tvos`, `watchos`, `visionos`) verify clean,
//! an unknown platform constant is an error, and an SDK older than the
//! deployment target is refused — the platform the linker declares is the
//! platform the verifier checks, not "macOS or warn". Rung 3 closes the
//! encoding half of the same gate: the verifier reads the per-platform
//! chained-fixups floor (`pgr_format::consts::chained_fixups_floor`, the
//! canonical table the layout and `pgr_core::platform::FixupEncoding`
//! encode — one table, four readers since M16), so chained words below the
//! declared platform's floor are a named `fixups_floor` error with the
//! fix in the message.
//!
//! Decomposition:
//!
//! * [`structural`] — header, load commands, segment contract, symbol tables
//!   and the misc `__LINKEDIT` payloads (function starts, data-in-code,
//!   build version, `LC_MAIN`, export trie bounds),
//! * [`dynamic`] — the chained-fixups payload and chain-walk simulation,
//! * [`signature`] — SuperBlob/CodeDirectory layout and page-hash recompute,
//! * [`pair`] — the M3 dylib + executable pair gate (two-level ordinals vs
//!   the dylib's export trie, replayed family-blind across both chain word
//!   families),
//! * [`branch_range`] — the M6 `B`/`BL` decode pass backing the veneer
//!   (thunk) placement gate,
//! * [`checks`] — the M12 selective surface: named check families, the
//!   [`CheckSet`] selector and the [`ImageCheck`] registry seam
//!   (`verify_with_checks` drives a subset; `verify` is the full set),
//!   plus the M67 consumer-side extension ([`CustomCheck`] — a project
//!   policy slots into the same run shape under its own
//!   `Code::Custom` token, driven by `verify_with_extra_checks`),
//! * [`report_json`] — the M13 report interchange shape (one writer,
//!   one reader, a round-trip gate; the CLI's `--json` output is the
//!   same form the library renders),
//! * [`sarif`] — the M69 SARIF 2.1.0 interchange (the one-way writer
//!   the ecosystem's triage reads; the M13 escape rules and the
//!   determinism gate ride), the M95 container face (one run per
//!   declared slice, container-absolute anchors) and the M97 baseline
//!   face (SARIF 2.1.0's own `baselineState` carrying the M13 delta).
//! * [`baseline`] — the M13 baseline gate: [`BaselineDelta::between`]
//!   classifies a fresh report against the last accepted image's
//!   (introduced / resolved / surviving) under an [`IssueIdentity`]
//!   matching policy — the relink loop's "no *new* findings" gate. The
//!   container rides it since M96: [`ContainerBaseline`] reads the
//!   container's own `--json` output (one report line per declared
//!   slice) and [`UniversalDelta::between_slices`] pairs the lines with
//!   the table rows (positional, window-checked), one delta per slice.

pub mod baseline;
pub mod branch_range;
pub mod chain_starts;
pub mod checks;
pub mod debugmap;
pub mod dtrace;
pub mod dyld_info;
pub mod dynamic;
pub mod export_trie;
pub mod init_offsets;
pub mod literal;
pub mod lto;
pub mod misc;
pub mod mod_term;
pub mod module_table;
pub mod objc;
pub mod objcstubs;
pub mod pair;
pub mod report_json;
pub mod sarif;
pub mod signature;
pub mod structural;
pub mod tlv;
pub mod universal;
pub mod unwind;

pub use baseline::{
    BaselineDelta, CodeIdentity, ContainerBaseline, ContainerBaselineEntry, ContainerBaselineError,
    IssueIdentity, IssueKey, OffsetIdentity, SliceDelta, UniversalDelta, parse_container_baseline,
};
pub use checks::{
    Check, CheckContext, CheckSet, CheckSetError, CustomCheck, ImageCheck, image_checks,
};
pub use report_json::{
    ReportJsonError, parse_labeled_report, parse_report_json, to_json, to_json_with_baseline,
    to_json_with_file,
};
pub use universal::{
    SliceLabel, SliceVerdict, SliceWindow, UniversalReport, slice_label, verify_universal,
    verify_universal_with_checks,
};

use pgr_format::FormatError;

/// Verification target knobs (M0: fixed to the arm64-apple-darwin contract).
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Treat warnings as failures (CLI `--strict`).
    pub strict_warnings: bool,
    /// Skip the (relatively expensive) signature hash recompute.
    pub skip_hash_recompute: bool,
}

/// Issue severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Contract violation: the image is invalid for the Peregrine pipeline.
    Error,
    /// Suspicious but not contract-breaking.
    Warning,
}

/// Machine-checkable issue identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    /// Header magic, cpu type, size or reserved field is wrong.
    HeaderInvalid,
    /// A load command's size/alignment/region is malformed.
    LoadCommandMalformed,
    /// Segment vmaddr/fileoff congruence or protection contract broken.
    SegmentContract,
    /// Segment ordering, coverage or overlap violates the canonical layout.
    SegmentLayout,
    /// `__PAGEZERO` / `__TEXT` base contract broken (executables).
    ImageBase,
    /// A section lies outside its segment or the file.
    SectionBounds,
    /// Symbol/indirect/string table bounds or entries are invalid.
    SymbolTable,
    /// Chained-fixups payload structure is malformed or unsupported.
    FixupsPayload,
    /// A chain walk violated stride/page/termination invariants.
    FixupsChain,
    /// A bind ordinal, import entry or name is out of range.
    FixupsImport,
    /// `segment_offset` does not match the file-offset contract.
    FixupsSegmentOffset,
    /// Signature blob layout is malformed.
    SignatureLayout,
    /// A recomputed page hash does not match the `CodeDirectory`.
    SignatureHashMismatch,
    /// Entry point, build version or function-start payload invalid.
    LinkeditPayload,
    /// The export trie is malformed, unsorted or unreadable by dyld.
    ExportTrie,
    /// A `B`/`BL` target leaves the executable span or is mis-aligned
    /// (M6 veneer-placement gate).
    BranchRange,
    /// The classic `LC_DYLD_INFO` opcode streams are malformed or name an
    /// import outside the load-dylib list (M6 legacy fallback).
    DyldInfoStreams,
    /// `LC_DYLD_CHAINED_FIXUPS` rides in an image whose declared
    /// deployment target sits below the platform's chained-fixups floor
    /// (M10 rung 3) — the target's dyld cannot walk the chains.
    FixupsFloor,
    /// The `__TEXT,__unwind_info` section is malformed or names offsets
    /// the image does not carry (M34) — the section dyld's unwinder
    /// walks must be internally consistent and annotate `__TEXT`.
    UnwindInfo,
    /// The image's thread-local surface is inconsistent (M37): the
    /// `MH_HAS_TLV_DESCRIPTORS` marker must ride the header exactly when
    /// the image carries `S_THREAD_LOCAL_*` sections, the `__thread_vars`
    /// descriptors must be whole 16-byte thunk/initializer pairs, and the
    /// descriptors must have thread-local data to point at — the contract
    /// dyld's load-time TLV allocation keys on.
    Tlv,
    /// The initializer surface is inconsistent (M94): the
    /// `S_INIT_FUNC_OFFSETS`/`S_MOD_INIT_FUNC_POINTERS` sections dyld's
    /// load-time initializer walk consumes must ride whole strides, the
    /// `__init_offsets` entries must name targets an executable segment
    /// maps (dyld's own "initializer does not point within executable
    /// segment" check, replayed read-side), and the offsets form must
    /// not ride below the platform's chained-fixups floor (that dyld
    /// cannot consume the section).
    InitOffsets,
    /// The `ObjC` registration shape is malformed (M115): the
    /// `__objc_catlist`/`__objc_nlcatlist` sections dyld's registration
    /// walk consumes ride broken pointer strides.
    ObjcRegistration,
    /// The `__objc_stubs` synthesis is malformed (M6/D-R3, M130): the
    /// `__TEXT,__objc_stubs` section the linker synthesizes for
    /// `_objc_msgSend$<selector>` callsites rides a broken stride (not a
    /// whole `OBJC_STUB_SIZE_ARM64`), the wrong section type (not
    /// `S_SYMBOL_STUBS`), or the paired `__objc_methname` selector
    /// strings are not NUL-terminated — the read-side backstop the
    /// producer's stub-synthesis emit-side gate mirrors.
    ObjcStubs,
    /// The `DTrace` `DOF` header is malformed (M118): a `__dtrace_dof`
    /// (`S_DTRACE_DOF`) section's leading bytes are not the `DOF`
    /// identification magic or the section is too small to carry the
    /// identification region — the `DTrace` consumer's first walk gates on
    /// both, mirrored read-side so a malformed section the producer never
    /// saw still reports (the M115 read-side-backstop shape, one section
    /// type over).
    DtraceDof,
    /// The `LC_DYSYMTAB` module table is malformed (M119): the
    /// `modtaboff`/`nmodtab` the command carries point outside the file,
    /// or a module entry's `ilocalsym`/`nlocalsym`/`iextdefsym`/
    /// `nextdefsym` subrange exceeds the symbol table — the read-side
    /// backstop the producer's `-single_module` emit-side gate mirrors,
    /// regardless of how the table was produced (a malformed table the
    /// producer never wrote still reports).
    ModuleTable,
    /// The debug-map stabs are malformed (M129): the `ld64`-shaped
    /// `n_type` rows the producer's debug-map plan re-addresses onto
    /// placed live atoms (so `lldb`/`dsymutil` find the DWARF in the
    /// `.o` files) ride a malformed shape — an `N_OSO` row whose path
    /// is empty or whose mtime is zero, a `N_FUN` begin row whose
    /// address leaves its defining section, an unbalanced `N_FUN`
    /// begin/end pair, or a stab row under `-S` (the existing
    /// strip-debug flag drops the whole map). The read-side backstop
    /// the producer's debug-map emit-side gate mirrors, regardless of
    /// how the stabs were produced.
    DebugMap,
    /// A mergeable literal section is malformed (M131, the D4 completion):
    /// an `S_4BYTE_LITERALS`/`S_8BYTE_LITERALS`/`S_16BYTE_LITERALS`
    /// section whose size is not a whole multiple of its atom width, or
    /// whose alignment sits below the width's own power of two (4→2,
    /// 8→3, 16→4) — the stride dyld's literal-pool consumer walks and
    /// the alignment the dedup's width atoms assume. The read-side
    /// backstop the producer's D4 dedup emit-side gate mirrors,
    /// regardless of how the section was produced (a malformed literal
    /// pool the producer never wrote still reports); the dedup
    /// correctness itself (one canonical copy per unique value) is
    /// pinned byte-identity by the `m131_literal_merge` gate, the M5
    /// cstring precedent (cstrings carry no verify family).
    Literal,
    /// The exit-time terminator surface is malformed (M132): the
    /// `S_MOD_TERM_FUNC_POINTERS` section dyld's exit walk consumes
    /// (`MachOAnalyzer::forEachTerminator`, the mirror of the initializer
    /// walk the `InitOffsets` family gates) carries a size that is not a
    /// whole multiple of the 8-byte pointer stride — the walk reads whole
    /// slots, so a section off its stride is the malformed shape dyld
    /// would misread. The slots are fixup words (chained rebase encodings
    /// under `LC_DYLD_CHAINED_FIXUPS`, opcode-driven rebases under the
    /// legacy streams), so the raw bytes stay unread and the stride is
    /// the shape the gate can honestly check (the M94 pointer-form
    /// precedent, one section type over). The read-side backstop the
    /// producer's `__mod_term_func` emit-side stride assumes, regardless
    /// of how the section was produced (the M115/M131 read-side-backstop
    /// shape).
    ModTerm,
    /// The LTO pass-through carrier is malformed (M5 row): a
    /// `__LLVM,__bitcode` section the relocatable output carries (the
    /// input bitcode's bytes, verbatim — the "LTO object pass-through"
    /// noun, the scope line "bitcode/LTO object lowering (pass-through
    /// only)") does not carry a LLVM bitcode container's magic — the
    /// prefix the carried bytes' consumers (`llvm-dis`, the LTO backend,
    /// the bundle reader) key on. The read-side backstop the producer's
    /// carrier builder admits, regardless of how the section was
    /// produced (the M115/M118/M119 read-side-backstop shape).
    LtoBitcode,
    /// Suspicious but non-fatal condition.
    Suspicious,
    /// A consumer-side check's own code (M67): the token a
    /// [`CustomCheck`] declared, carried verbatim (`"no_stack_execute"`
    ///…). Not canonical — [`Code::ALL`] and the CLI's `--list-checks`
    /// name only the built-in codes; the JSON reader restores the token
    /// from the report shape.
    Custom(&'static str),
}

impl Code {
    /// Every built-in issue code, in declaration order (the
    /// `report_json` reader matches canonical names against this table;
    /// tooling can enumerate the surface the way `Check::ALL` enumerates
    /// the families). A consumer-side check's own tokens ride
    /// [`Code::Custom`] outside this table.
    pub const ALL: [Code; 30] = [
        Code::HeaderInvalid,
        Code::LoadCommandMalformed,
        Code::SegmentContract,
        Code::SegmentLayout,
        Code::ImageBase,
        Code::SectionBounds,
        Code::SymbolTable,
        Code::FixupsPayload,
        Code::FixupsChain,
        Code::FixupsImport,
        Code::FixupsSegmentOffset,
        Code::SignatureLayout,
        Code::SignatureHashMismatch,
        Code::LinkeditPayload,
        Code::ExportTrie,
        Code::BranchRange,
        Code::DyldInfoStreams,
        Code::FixupsFloor,
        Code::UnwindInfo,
        Code::Tlv,
        Code::ObjcRegistration,
        Code::ObjcStubs,
        Code::InitOffsets,
        Code::DtraceDof,
        Code::ModuleTable,
        Code::DebugMap,
        Code::Literal,
        Code::ModTerm,
        Code::LtoBitcode,
        Code::Suspicious,
    ];

    /// Stable string identifier (also used by the JSON report).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Code::HeaderInvalid => "header_invalid",
            Code::LoadCommandMalformed => "load_command_malformed",
            Code::SegmentContract => "segment_contract",
            Code::SegmentLayout => "segment_layout",
            Code::ImageBase => "image_base",
            Code::SectionBounds => "section_bounds",
            Code::SymbolTable => "symbol_table",
            Code::FixupsPayload => "fixups_payload",
            Code::FixupsChain => "fixups_chain",
            Code::FixupsImport => "fixups_import",
            Code::FixupsSegmentOffset => "fixups_segment_offset",
            Code::SignatureLayout => "signature_layout",
            Code::SignatureHashMismatch => "signature_hash_mismatch",
            Code::LinkeditPayload => "linkedit_payload",
            Code::ExportTrie => "export_trie",
            Code::BranchRange => "branch_range",
            Code::DyldInfoStreams => "dyld_info_streams",
            Code::FixupsFloor => "fixups_floor",
            Code::UnwindInfo => "unwind_info",
            Code::Tlv => "tlv",
            Code::ObjcRegistration => "objc_registration",
            Code::ObjcStubs => "objc_stubs",
            Code::InitOffsets => "init_offsets",
            Code::DtraceDof => "dtrace_dof",
            Code::ModuleTable => "module_table",
            Code::DebugMap => "debug_map",
            Code::Literal => "literal",
            Code::ModTerm => "mod_term",
            Code::LtoBitcode => "lto_bitcode",
            Code::Suspicious => "suspicious",
            Code::Custom(token) => token,
        }
    }

    /// The report-sort rank: the built-ins keep their declaration order
    /// (what the `as`-cast tiebreaker keyed on before a custom code
    /// could ride the report), and a custom code sorts after every
    /// built-in at the same anchor — equal ranks keep their insertion
    /// order (the sort is stable).
    pub(crate) fn sort_rank(self) -> u8 {
        Code::ALL
            .iter()
            .position(|c| *c == self)
            .map_or(u8::MAX, |idx| idx as u8)
    }
}

/// One verification finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    /// Severity.
    pub severity: Severity,
    /// Machine-checkable code.
    pub code: Code,
    /// Human explanation.
    pub message: String,
    /// File offset the issue is anchored at, when meaningful.
    pub offset: Option<u64>,
}

impl Issue {
    /// Builds an error issue.
    pub fn error(code: Code, message: impl Into<String>, offset: Option<u64>) -> Self {
        Self {
            severity: Severity::Error,
            code,
            message: message.into(),
            offset,
        }
    }

    /// Builds a warning issue.
    pub fn warning(code: Code, message: impl Into<String>, offset: Option<u64>) -> Self {
        Self {
            severity: Severity::Warning,
            code,
            message: message.into(),
            offset,
        }
    }
}

/// Aggregate counts kept while checking.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Segments seen.
    pub segments: u32,
    /// Sections seen.
    pub sections: u32,
    /// Symbol-table entries seen.
    pub symbols: u32,
    /// Fixup slots visited by the chain-walk simulation.
    pub fixup_slots: u64,
    /// Code-signature page hashes recomputed.
    pub hash_pages: u64,
}

/// Result of verifying one image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// All findings, sorted by anchor offset.
    pub issues: Vec<Issue>,
    /// Aggregate counters.
    pub stats: Stats,
}

impl Report {
    /// True when no error-severity issues were found (and, under
    /// `Options::strict_warnings`, no warnings either).
    #[must_use]
    pub fn is_ok(&self, opts: &Options) -> bool {
        !self.issues.iter().any(|i| match i.severity {
            Severity::Error => true,
            Severity::Warning => opts.strict_warnings,
        })
    }

    /// Pushes an issue (the report is ordered by [`Report::sort`] before
    /// it is returned).
    fn push(&mut self, issue: Issue) {
        self.issues.push(issue);
    }

    fn sort(&mut self) {
        self.issues.sort_by_key(|i| {
            (
                i.offset.unwrap_or(u64::MAX),
                i.severity as u8,
                i.code.sort_rank(),
            )
        });
    }
}

/// Verifies a complete Mach-O image against the Peregrine arm64 contract.
///
/// The whole-image pass: every check family, in canonical order — the
/// same as [`verify_with_checks`] over [`CheckSet::all`]. The image type
/// shapes the checks: executables and dylibs get the full
/// segment/base/signature contract; bundles and other types get
/// structural checks only.
#[must_use]
pub fn verify(bytes: &[u8], opts: &Options) -> Report {
    verify_with_checks(bytes, opts, &CheckSet::all())
}

/// Verifies a selected subset of the check families ([`checks`], M12).
///
/// The parse pre-pass always runs (every family reads its product, and
/// a fatal parse short-circuits into the same single-issue report as
/// `verify`); selection then runs only the chosen [`ImageCheck`] units
/// from [`image_checks`], in canonical order — exactly
/// [`verify_with_extra_checks`] with an empty extension. The stats
/// contract is the whole-image one: parse-derived counters always land,
/// and the fixup-slot count zeroes whenever any error-severity issue
/// was reported by the selected families.
///
/// The selection also rides the tracing seam (inert until a subscriber
/// installs — the workspace convention): one `debug` event names the
/// selected set.
#[must_use]
pub fn verify_with_checks(bytes: &[u8], opts: &Options, checks: &CheckSet) -> Report {
    verify_with_extra_checks(bytes, opts, checks, &[])
}

/// Verifies a selected subset of the check families plus consumer-side
/// policy checks (`checks`, M67).
///
/// The parse pre-pass always runs (a fatal parse short-circuits into the
/// same single-issue report as `verify`); the selected [`ImageCheck`]
/// families then run in canonical order, and the [`CustomCheck`] units
/// run after them in caller order — one context each, issues landing in
/// the same sorted [`Report`]. The stats contract is the whole-report
/// one: parse-derived counters always land, and the fixup-slot count
/// zeroes whenever any error-severity issue was reported — a family's
/// or a custom check's alike (a refused image's fixup-slot count is
/// moot either way).
///
/// A custom check answers for its own name and codes: the metadata is
/// readable (the way `--list-checks` reads the registry), but names are
/// not selector keys and not deduplicated — two same-named checks both
/// run, in caller order. A custom check is total like every family: it
/// never panics on malformed input and self-gates on the image type it
/// applies to.
///
/// The extension rides the tracing seam (inert until a subscriber
/// installs — the workspace convention): one `debug` event names the
/// selected set and the extension count.
#[must_use]
pub fn verify_with_extra_checks(
    bytes: &[u8],
    opts: &Options,
    checks: &CheckSet,
    extra: &[&dyn CustomCheck],
) -> Report {
    let mut report = Report::default();
    let parsed = match structural::parse_image(bytes) {
        Ok(p) => p,
        Err(issue) => {
            report.push(issue);
            report.sort();
            return report;
        }
    };
    report.stats.segments = parsed.segments.len() as u32;
    report.stats.sections = parsed.nsections;
    report.stats.symbols = img_nsyms(&parsed);

    // The selection names itself on the tracing seam (inert until a
    // subscriber installs — the house convention).
    tracing::debug!(selected = %checks, extra = extra.len(), "verify-check selection");

    for unit in image_checks() {
        if checks.contains(unit.check()) {
            let mut ctx = CheckContext {
                bytes,
                parsed: &parsed,
                opts,
                report: &mut report,
            };
            unit.run(&mut ctx);
        }
    }
    for unit in extra {
        let mut ctx = CheckContext {
            bytes,
            parsed: &parsed,
            opts,
            report: &mut report,
        };
        unit.run(&mut ctx);
    }

    if report.issues.iter().any(|i| i.severity == Severity::Error) {
        report.stats.fixup_slots = 0;
    } else {
        report.stats.fixup_slots = parsed.fixup_slot_count;
    }
    report.sort();
    report
}

/// Symbol count from the parsed symtab (0 when stripped).
fn img_nsyms(img: &structural::ParsedImage<'_>) -> u32 {
    img.symtab.map_or(0, |st| st.nsyms)
}

/// Converts a parse error into an issue (used at every call boundary).
pub(crate) fn issue_from(err: &FormatError, code: Code) -> Issue {
    Issue::error(code, err.to_string(), Some(err.offset() as u64))
}

#[cfg(test)]
mod tests {
    use super::{Code, Issue, Options, Severity};
    use crate::Report;

    #[test]
    fn report_ok_respects_strict() {
        let mut r = Report::default();
        r.issues
            .push(Issue::warning(Code::Suspicious, "test warning", Some(0)));
        assert!(r.is_ok(&Options::default()));
        assert!(!r.is_ok(&Options {
            strict_warnings: true,
            skip_hash_recompute: false,
        }));
        r.issues
            .push(Issue::error(Code::HeaderInvalid, "bad", None));
        assert!(!r.is_ok(&Options::default()));
    }

    #[test]
    fn severity_ordering_is_defined() {
        assert_ne!(Severity::Error as u8, Severity::Warning as u8);
    }
}
