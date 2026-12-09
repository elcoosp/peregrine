//! Mach-O constants for arm64-apple-darwin (mirrored from LLVM `MachO.h` and
//! Apple's `fixup-chains.h`).
//!
//! TDD §2.4: constants are mirrored here (not imported at runtime) so the hot
//! path stays dependency-free, and every value that exists in the vendored
//! Apple headers inside the `object` crate is cross-checked against those
//! battle-tested values in `tests/constants_crosscheck.rs`. A mismatch there
//! is a test failure, not a silent wrong constant. Constants that postdate
//! the vendored header set (`N_COLD_FUNC`) or live outside it (chained
//! fixups, code signature) are marked and validated by bit-layout unit tests
//! derived from mold's Mach-O backend and LLVM `MachO.h`.

// ---------------------------------------------------------------------------
// Header magic and CPU types
// ---------------------------------------------------------------------------

/// 64-bit little-endian Mach-O magic (`0xFEEDFACF`).
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
/// Byte-swapped 64-bit magic (big-endian files; rejected by `pgr-format`).
pub const MH_CIGAM_64: u32 = 0xcffa_edfe;
/// Universal ("fat") container magic (`0xCAFEBABE`; big-endian on disk,
/// the M70 read seam decodes it).
pub const FAT_MAGIC: u32 = 0xcafe_babe;
/// Universal ("fat") 64-bit container magic (`0xCAFEBABF` — the
/// `fat_arch_64` width, big-endian on disk).
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
/// CPU type for Apple Silicon.
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
/// `arm64` subtype: all Apple Silicon CPUs.
pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
/// CPU type for Intel Mac (M10 rung 5, slice 1: the read side's second
/// family — the link surface stays arm64).
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// `x86_64` subtype: all Intel Mac CPUs (`CPU_SUBTYPE_X86_64_ALL`; the
/// high capability bits ride outside the low 24 the header gate reads).
pub const CPU_SUBTYPE_X86_64_ALL: u32 = 3;

// ---------------------------------------------------------------------------
// File types
// ---------------------------------------------------------------------------

/// Relocatable object file (`.o`).
pub const MH_OBJECT: u32 = 1;
/// Demand-paged executable image.
pub const MH_EXECUTE: u32 = 2;
/// Core dump.
pub const MH_CORE: u32 = 4;
/// Preloaded executable.
pub const MH_PRELOAD: u32 = 5;
/// Dynamically bound shared library (dylib).
pub const MH_DYLIB: u32 = 6;
/// Dynamic link editor (`/usr/lib/dyld`).
pub const MH_DYLINKER: u32 = 7;
/// Dynamically bound bundle (plug-in).
pub const MH_BUNDLE: u32 = 8;
/// Shared library stub for static linking only (deprecated).
pub const MH_DYLIB_STUB: u32 = 9;
/// Companion file with only debug sections (`dSYM`).
pub const MH_DSYM: u32 = 0xa;
/// Kernel extension.
pub const MH_KEXT_BUNDLE: u32 = 0xb;
/// Fileset (kernel collection / multi-file image).
pub const MH_FILESET: u32 = 0xc;

// ---------------------------------------------------------------------------
// Header flags Peregrine's verifier reasons about
// ---------------------------------------------------------------------------

/// No undefined references (safe for `-flat_namespace` reasoning).
pub const MH_NOUNDEFS: u32 = 0x1;
/// Symtab/`LC_DYLD_INFO` disagreed at dyld load time (diagnostic flag).
pub const MH_NLIST_OUTOFSYNC_WITH_DYLDINFO: u32 = 0x0400_0000;
/// Set when the object was linked with `-dyld`.
pub const MH_DYLDLINK: u32 = 0x4;
/// Dyld binds all undefined symbols at load time, before `main` runs
/// (the `dlopen(RTLD_NOW)` contract the executable promises its host).
pub const MH_BINDATLOAD: u32 = 0x8;
/// Two-level namespace image.
pub const MH_TWOLEVEL: u32 = 0x80;
/// Image is position independent (mandatory for arm64 executables).
pub const MH_PIE: u32 = 0x0020_0000;
/// Input sections were split at symbol boundaries
/// (drives atomization, perf doc D1).
pub const MH_SUBSECTIONS_VIA_SYMBOLS: u32 = 0x2000;
/// Dylibs re-exported by this image are dead-strippable.
pub const MH_NO_REEXPORTED_DYLIBS: u32 = 0x0010_0000;
/// Dead-strippable dylib.
pub const MH_DEAD_STRIPPABLE_DYLIB: u32 = 0x0040_0000;
/// Image has thread-local variable descriptors.
pub const MH_HAS_TLV_DESCRIPTORS: u32 = 0x0080_0000;
/// Heap is not executable.
pub const MH_NO_HEAP_EXECUTION: u32 = 0x0100_0000;
/// Safe for application extensions.
pub const MH_APP_EXTENSION_SAFE: u32 = 0x0200_0000;
/// Image exposing weak definitions.
pub const MH_WEAK_DEFINES: u32 = 0x8000;
/// Image binds to weak symbols.
pub const MH_BINDS_TO_WEAK: u32 = 0x1_0000;
/// Stack is executable (note: arm64 requires `MAP_JIT` instead).
pub const MH_ALLOW_STACK_EXECUTION: u32 = 0x2_0000;

// ---------------------------------------------------------------------------
// Load command opcodes
// ---------------------------------------------------------------------------

/// `LC_REQ_DYLD` flag: when set, dyld rejects unknown commands.
pub const LC_REQ_DYLD: u32 = 0x8000_0000;
/// Segment, 32-bit.
pub const LC_SEGMENT: u32 = 0x1;
/// Symbol table.
pub const LC_SYMTAB: u32 = 0x2;
/// Dynamic symbol table.
pub const LC_DYSYMTAB: u32 = 0xb;
/// Link against a dylib (two-level ordinal base).
pub const LC_LOAD_DYLIB: u32 = 0xc;
/// This image's dylib identity (`-dylib` install name).
pub const LC_ID_DYLIB: u32 = 0xd;
/// Dynamic linker path (`/usr/lib/dyld`).
pub const LC_LOAD_DYLINKER: u32 = 0xe;
/// A dylib's load-time initializer, the 32-bit family (`LC_ROUTINES`,
/// `routines_command`, 40 bytes): dyld's `hasInitializer` walk reads it
/// beside the 64-bit opcode. A 64-bit image carries the
/// [`LC_ROUTINES_64`] shape instead.
pub const LC_ROUTINES: u32 = 0x11;
/// A dylib's load-time initializer (`-init`, M48): the resolved
/// initializer's address rides the 72-byte `routines_command_64` —
/// dyld's `hasInitializer` walk reads the command before the
/// `__mod_init_func` sections. One `init_address` u64 at byte 8.
pub const LC_ROUTINES_64: u32 = 0x1a;
/// The umbrella dylib names a sub-umbrella member (`-sub_umbrella`,
/// M20): dyld may load the umbrella when asked for the member by name.
pub const LC_SUB_UMBRELLA: u32 = 0x13;
/// The umbrella dylib names a sub-library member (`-sub_library`,
/// M20) — the same region shape, the framework-umbrella's non-framework
/// half.
pub const LC_SUB_LIBRARY: u32 = 0x15;
/// An identity-block dylib names an allowed client (`-sub_client`,
/// M21): dyld lets the named requesting image link the dylib when its
/// linkage is restricted. The sub-command block runs
/// `LC_SUB_FRAMEWORK` (0x12), `LC_SUB_UMBRELLA` (0x13), `LC_SUB_CLIENT`
/// (0x14), `LC_SUB_LIBRARY` (0x15) — plain opcodes, no `LC_REQ_DYLD`
/// bit (the object-crate crosscheck pins it).
pub const LC_SUB_CLIENT: u32 = 0x14;
/// Link against a weak dylib (`-weak_library`).
pub const LC_LOAD_WEAK_DYLIB: u32 = 0x18 | LC_REQ_DYLD;
/// Segment, 64-bit.
pub const LC_SEGMENT_64: u32 = 0x19;
/// `LC_UUID` — content-derived for Peregrine (TDD §9).
pub const LC_UUID: u32 = 0x1b;
/// Runtime search path (`-rpath`).
pub const LC_RPATH: u32 = 0x1c | LC_REQ_DYLD;
/// Code signature (`SuperBlob`), always the last bytes of the file.
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
/// Segment split info (used by caches).
pub const LC_SEGMENT_SPLIT_INFO: u32 = 0x1e;
/// Re-export another dylib's symbols.
pub const LC_REEXPORT_DYLIB: u32 = 0x1f | LC_REQ_DYLD;
/// Lazy-load a dylib (`-lazy_library`/`-lazy_framework`). Deliberately
/// *without* the `LC_REQ_DYLD` bit — `loader.h` keeps this one of the
/// few dylib commands the REQ bit never rides (unlike
/// `LC_LOAD_WEAK_DYLIB`/`LC_REEXPORT_DYLIB`/`LC_LOAD_UPWARD_DYLIB`);
/// the object-crate crosscheck pins it.
pub const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
/// Classic `dyld_info` rebase/bind opcode streams (pre-macOS 12 fallback).
pub const LC_DYLD_INFO: u32 = 0x22;
/// Classic `dyld_info`, dyld-required form.
pub const LC_DYLD_INFO_ONLY: u32 = 0x22 | LC_REQ_DYLD;
/// Link against an upward dylib.
pub const LC_LOAD_UPWARD_DYLIB: u32 = 0x23 | LC_REQ_DYLD;
/// Minimum macOS deployment target (legacy form).
pub const LC_VERSION_MIN_MACOSX: u32 = 0x24;
/// Function start table (`LC_FUNCTION_STARTS`).
pub const LC_FUNCTION_STARTS: u32 = 0x26;
/// Dyld environment variables (`-dyld_env DYLD_<var>=<value>`, M22):
/// the loader-configuration command an executable carries so dyld
/// starts the image with the named variables set — dyld reads it from
/// the main executable only and honors `DYLD_`-prefixed variables.
/// Shares the `dylinker_command` struct (`LC_ID_DYLINKER`/
/// `LC_LOAD_DYLINKER`): one `lc_str` pair at the 12-byte offset, the
/// `LC_RPATH` shape. Plain opcode, no `LC_REQ_DYLD` bit (the
/// object-crate crosscheck pins it).
pub const LC_DYLD_ENVIRONMENT: u32 = 0x27;
/// `LC_MAIN`: entry point offset into `__TEXT`.
pub const LC_MAIN: u32 = 0x28 | LC_REQ_DYLD;
/// Data-in-code entries (`LC_DATA_IN_CODE`).
pub const LC_DATA_IN_CODE: u32 = 0x29;
/// Source version (`LC_SOURCE_VERSION`).
pub const LC_SOURCE_VERSION: u32 = 0x2a;
/// `LC_LINKER_OPTION`: linker options embedded in object files (Swift
/// emits `-framework`, `-lswiftCore`, etc.).
pub const LC_LINKER_OPTION: u32 = 0x2d;
/// 64-bit encryption info (App Store images).
pub const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
/// Minimum tvOS target (legacy form).
pub const LC_VERSION_MIN_TVOS: u32 = 0x2f;
/// Minimum watchOS target (legacy form).
pub const LC_VERSION_MIN_WATCHOS: u32 = 0x30;
/// Arbitrary metadata notes.
pub const LC_NOTE: u32 = 0x31;
/// `LC_BUILD_VERSION`: platform + minos/sdk + tool entries.
pub const LC_BUILD_VERSION: u32 = 0x32;
/// Export trie (`LC_DYLD_EXPORTS_TRIE`).
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x33 | LC_REQ_DYLD;
/// Chained fixups payload (`LC_DYLD_CHAINED_FIXUPS`).
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x34 | LC_REQ_DYLD;
/// Fileset entry.
pub const LC_FILESET_ENTRY: u32 = 0x35 | LC_REQ_DYLD;

// ---------------------------------------------------------------------------
// Segment / section definitions
// ---------------------------------------------------------------------------

/// Segment with no file bytes and no protection (`__PAGEZERO`).
pub const VM_PROT_NONE: u32 = 0;
/// Read protection bit.
pub const VM_PROT_READ: u32 = 0x1;
/// Write protection bit.
pub const VM_PROT_WRITE: u32 = 0x2;
/// Execute protection bit.
pub const VM_PROT_EXECUTE: u32 = 0x4;
/// Segment flag: the segment is read-only after dyld fixups (ld64 sets
/// it on `__DATA_CONST`; dyld refuses the image without it).
pub const SG_READ_ONLY: u32 = 0x10;

/// `__PAGEZERO` segment name.
pub const SEG_PAGEZERO: &[u8] = b"__PAGEZERO";
/// `__TEXT` segment name.
pub const SEG_TEXT: &[u8] = b"__TEXT";
/// `__DATA_CONST` segment name (GOT; dyld re-protects after fixups).
pub const SEG_DATA_CONST: &[u8] = b"__DATA_CONST";
/// `__DATA` segment name.
pub const SEG_DATA: &[u8] = b"__DATA";
/// `__LINKEDIT` segment name (link-edit metadata: symtab, trie, signature).
pub const SEG_LINKEDIT: &[u8] = b"__LINKEDIT";

/// Section type mask within `flags`.
pub const SECTION_TYPE_MASK: u32 = 0x0000_00ff;
/// Section attributes mask (high bits of `flags`).
pub const SECTION_ATTR_MASK: u32 = 0xffff_ff00;

/// Regular section.
pub const S_REGULAR: u32 = 0x0;
/// Zero-fill on demand (`__bss`).
pub const S_ZEROFILL: u32 = 0x1;
/// Literals: C strings, deduped by the linker (perf doc D4).
pub const S_CSTRING_LITERALS: u32 = 0x2;
/// 4-byte literals.
pub const S_4BYTE_LITERALS: u32 = 0x3;
/// 8-byte literals.
pub const S_8BYTE_LITERALS: u32 = 0x4;
/// Literal pointers.
pub const S_LITERAL_POINTERS: u32 = 0x5;
/// Non-lazy symbol pointers (`__DATA_CONST,__got`).
pub const S_NON_LAZY_SYMBOL_POINTERS: u32 = 0x6;
/// Lazy symbol pointers (legacy dyld-info mode only).
pub const S_LAZY_SYMBOL_POINTERS: u32 = 0x7;
/// Symbol stubs (`__TEXT,__stubs`, 12 bytes per slot on arm64).
pub const S_SYMBOL_STUBS: u32 = 0x8;
/// Module init function pointers (`__mod_init_func`).
pub const S_MOD_INIT_FUNC_POINTERS: u32 = 0x9;
/// Module term function pointers.
pub const S_MOD_TERM_FUNC_POINTERS: u32 = 0xa;
/// Coalesced symbols.
pub const S_COALESCED: u32 = 0xb;
/// GNU-style zero-fill (obsolete).
pub const S_GB_ZEROFILL: u32 = 0xc;
/// Interposing tuples.
pub const S_INTERPOSING: u32 = 0xd;
/// 16-byte literals.
pub const S_16BYTE_LITERALS: u32 = 0xe;
/// True for the four D4 mergeable literal section types —
/// `S_CSTRING_LITERALS`, `S_4BYTE_LITERALS`, `S_8BYTE_LITERALS`,
/// `S_16BYTE_LITERALS`. `ld64` dedups these by default (the perf doc's
/// D4 row); the layout's hash-bin dedup and the verifier's literal
/// backstop both key on this predicate so the cstring path and the
/// fixed-width literal paths share one gate.
#[must_use]
pub const fn is_literal_section(flags: u32) -> bool {
    matches!(
        flags & SECTION_TYPE_MASK,
        S_CSTRING_LITERALS | S_4BYTE_LITERALS | S_8BYTE_LITERALS | S_16BYTE_LITERALS
    )
}
/// The fixed atom width (bytes) `ld64` splits a literal section at for the
/// D4 dedup and dead-strip passes — `4` for `S_4BYTE_LITERALS`, `8` for
/// `S_8BYTE_LITERALS`, `16` for `S_16BYTE_LITERALS`. `None` for
/// `S_CSTRING_LITERALS` (variable-width, split at the NUL terminator by
/// the parser) and every non-literal type. The perf doc's D4 row names
/// the three fixed widths; a trailing partial atom (malformed input)
/// keeps its own range so the section stays linkable.
#[must_use]
pub const fn literal_atom_width(flags: u32) -> Option<u32> {
    match flags & SECTION_TYPE_MASK {
        S_4BYTE_LITERALS => Some(4),
        S_8BYTE_LITERALS => Some(8),
        S_16BYTE_LITERALS => Some(16),
        _ => None,
    }
}
/// `DTrace` `DOF` section.
pub const S_DTRACE_DOF: u32 = 0xf;
/// M118: the `DTrace` `DOF` identification magic — the four leading bytes
/// of every `__dtrace_dof` section's DOF header (`dofh_id[0..4]`), the
/// `DTrace` consumer's first validity gate. The bytes spell `DoFD`
/// (`0x44_6f_46_44`), illumos `<sys/dof.h>`'s `DOF_ID_MAGIC` (the value
/// the macOS `dtrace` consumer's `dof_hdr` identification region carries);
/// the byte-array form keeps the check endianness-agnostic (the magic
/// rides the file as ASCII bytes at the head of the section, never as a
/// sized integer the host would re-interpret).
pub const DOF_MAGIC: [u8; 4] = *b"DoFD";
/// M118: the `DTrace` `DOF` identification region's byte width — illumos
/// `<sys/dof.h>`'s `DOF_ID_SIZE`: the `dofh_id[16]` array the magic
/// heads (the trailing 12 bytes carry the version and flags the consumer
/// reads after the magic). The bounds gate prices against this floor: a
/// `__dtrace_dof` section smaller than the identification region cannot
/// carry the magic the consumer gates on (the producer refuses at emit
/// under `-dtrace`, the verifier reports the truncated section read-side).
pub const DOF_ID_SIZE: usize = 16;
/// Lazy dylib symbol pointers.
pub const S_LAZY_DYLIB_SYMBOL_POINTERS: u32 = 0x10;
/// Thread-local regular data.
pub const S_THREAD_LOCAL_REGULAR: u32 = 0x11;
/// Thread-local zero-fill.
pub const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
/// Thread-local variable descriptors.
pub const S_THREAD_LOCAL_VARIABLES: u32 = 0x13;
/// Thread-local variable pointers.
pub const S_THREAD_LOCAL_VARIABLE_POINTERS: u32 = 0x14;
/// Thread-local init function pointers.
pub const S_THREAD_LOCAL_INIT_FUNCTION_POINTERS: u32 = 0x15;
/// Init function offsets (newer deployment targets, perf doc D13).
pub const S_INIT_FUNC_OFFSETS: u32 = 0x16;

/// Section contains code (attribute).
pub const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
/// Section has no TOC entries (attribute).
pub const S_ATTR_NO_TOC: u32 = 0x4000_0000;
/// Strip static symbols (attribute).
pub const S_ATTR_STRIP_STATIC_SYMS: u32 = 0x2000_0000;
/// Never dead-strip contents (attribute).
pub const S_ATTR_NO_DEAD_STRIP: u32 = 0x1000_0000;
/// Live support for block pointers (attribute).
pub const S_ATTR_LIVE_SUPPORT: u32 = 0x0800_0000;
/// Self-modifying code (attribute).
pub const S_ATTR_SELF_MODIFYING_CODE: u32 = 0x0400_0000;
/// Debug section (attribute).
pub const S_ATTR_DEBUG: u32 = 0x0200_0000;
/// Section has some machine instructions (attribute).
pub const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
/// Section has external relocations (attribute).
pub const S_ATTR_EXT_RELOC: u32 = 0x0000_0200;
/// Section has local relocations (attribute).
pub const S_ATTR_LOC_RELOC: u32 = 0x0000_0100;

/// `reserved1` of a `S_SYMBOL_STUBS` section: bytes per stub entry on arm64.
pub const STUB_SIZE_ARM64: u32 = 12;

/// M6/D-R3: the `__objc_stubs` section name — modern clang emits one
/// per-callsite `_objc_msgSend$<selector>` undefined symbol; ld64 resolves
/// each by synthesizing a fixed-stride stub in this `__TEXT` section that
/// loads the selector string (from `__objc_methname`) into `x1`, the IMP
/// (from a `__got` slot bound to `_objc_msgSend`) into `x16`, and branches.
/// The section reuses `S_SYMBOL_STUBS` (0x8) — the type is the same shape
/// as `__stubs`; the name distinguishes the objc family so the verifier's
/// `objcstubs` check and the layout's selector-dedup planner can name it.
pub const SECT_OBJC_STUBS: &[u8] = b"__objc_stubs";
/// M6/D-R3: the `__objc_methname` section name — the NUL-terminated
/// selector strings the synthesized stubs load into `x1`. ld64 dedups
/// the strings like `S_CSTRING_LITERALS` (one byte per distinct
/// selector); the section reuses type `S_CSTRING_LITERALS` (0x2).
pub const SECT_OBJC_METHNAME: &[u8] = b"__objc_methname";
/// M6/D-R3: `reserved1`/stride of a `S_SYMBOL_STUBS` `__objc_stubs`
/// section: bytes per synthesized objc-msgSend stub on arm64. The stub
/// is five 4-byte instructions (the ld64/Mach-O ABI the verifier
/// crosschecks against a golden):
/// `adrp x1, <methname@page>; add x1, x1, <methname@pageoff>;
///  adrp x16, <got@page>; ldr x16, [x16, #<got@pageoff>]; br x16`.
/// Five words × 4 bytes = 20 bytes per distinct selector.
pub const OBJC_STUB_SIZE_ARM64: u32 = 20;
/// M6/D-R3: the undefined-symbol prefix modern clang emits per
/// `objc_msgSend` callsite — `_objc_msgSend$<selector>`. The Pass-2
/// detector splits the suffix off the prefix to recover the selector
/// string the stub loads into `x1`.
pub const OBJC_MSGSEND_PREFIX: &[u8] = b"_objc_msgSend$";
/// M6/D-R3: the runtime symbol every objc stub branches through —
/// `libobjc`'s message dispatcher, the bind target of the paired
/// `__got` slot.
pub const OBJC_MSGSEND_SYMBOL: &[u8] = b"_objc_msgSend";

// ---------------------------------------------------------------------------
// Symbol table (`nlist_64`)
// ---------------------------------------------------------------------------

/// External bit in `n_type`.
pub const N_EXT: u8 = 0x01;
/// Symbol-type mask in `n_type`.
pub const N_TYPE: u8 = 0x0e;
/// Stable (debugger) bit in `n_type`.
pub const N_PEXT: u8 = 0x10;
/// Stabs-entry mask in `n_type`.
pub const N_STAB: u8 = 0xe0;
/// Undefined (`N_TYPE` value).
pub const N_UNDF: u8 = 0x0;
/// Absolute (`N_TYPE` value).
pub const N_ABS: u8 = 0x2;
/// Defined in a section (`N_TYPE` value).
pub const N_SECT: u8 = 0xe;
/// Prebound undefined (`N_TYPE` value).
pub const N_PBUD: u8 = 0xc;
/// Indirect (`N_TYPE` value).
pub const N_INDR: u8 = 0xa;

// ---------------------------------------------------------------------------
// Stab debug-map entries (the ld64-shaped `n_type` values the M129
// debug-map milestone emits so `lldb`/`dsymutil` find DWARF in the `.o`
// files). These are the eight the producer's debug-map plan re-addresses
// onto the placed live atoms: the source-file anchor (`N_SO`), the
// object-file anchor (`N_OSO`, the row `dsymutil` walks to open the
// `.o`'s DWARF), the per-function begin/end pair (`N_FUN`), the global
// symbol anchor (`N_GSYM`), the static-data anchor (`N_STSYM`), the
// local-symbol record (`N_LSYM`) and the bracketing pair (`N_BNSYM`/
// `N_ENSYM`). Each value carries the `N_STAB` bit (≥ 0x20 under the
// mask) and is cross-checked against the vendored Apple headers in
// `tests/constants_crosscheck.rs`.
// ---------------------------------------------------------------------------

/// Stab: source file name (`N_SO`) — the per-translation-unit anchor
/// `lldb`/`dsymutil` reads first (the `n_value` is 0 for the closing
/// row, the directory then the basename ride two consecutive rows).
pub const N_SO: u8 = 0x64;
/// Stab: object file name (`N_OSO`) — the `.o` path `dsymutil` opens;
/// `n_value` carries the file's mtime, the string the path.
pub const N_OSO: u8 = 0x66;
/// Stab: function name (`N_FUN`) — the begin row carries the function's
/// name and its output address; the closing row carries a zero
/// `n_value` and the function's size as a null-terminated decimal string.
pub const N_FUN: u8 = 0x24;
/// Stab: global symbol (`N_GSYM`) — a global's name; the debugger
/// resolves the address through the export table at display time.
pub const N_GSYM: u8 = 0x20;
/// Stab: static symbol (`N_STSYM`) — a file-static's name and output
/// address (the data-side analog of `N_FUN`).
pub const N_STSYM: u8 = 0x26;
/// Stab: local symbol (`N_LSYM`) — a stack-local or scalar local's
/// type record (the DWARF `.debug_info` row the debugger unwinds).
pub const N_LSYM: u8 = 0x80;
/// Stab: begin-scope bracket (`N_BNSYM`) — opens a `N_FUN` block the
/// bracketing pair closes (the `n_value` is the function address).
pub const N_BNSYM: u8 = 0x2e;
/// Stab: end-scope bracket (`N_ENSYM`) — closes the `N_BNSYM`/`N_FUN`
/// block (the `n_value` is the function address).
pub const N_ENSYM: u8 = 0x4e;

/// The stab kinds the M129 debug-map plan emits, in the order the
/// producer re-addresses them. The variants cover the eight
/// `n_type` values above (the producer never emits the other stabs the
/// `N_STAB` mask allows — `N_BINCL`/`N_SOL`/`N_RSYM`/`N_SLINE`/… ride
/// DWARF's own section, not the symtab's debug map); classifying the
/// raw `n_type` into the named kind keeps the debug-map plan and the
/// verifier's `debugmap` family on one enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StabKind {
    /// Source file (`N_SO`).
    So,
    /// Object file (`N_OSO`) — the `.o` path + mtime.
    Oso,
    /// Function (`N_FUN`) — the begin row (the closing row pairs it).
    Fun,
    /// Global symbol (`N_GSYM`).
    Gsym,
    /// Static symbol (`N_STSYM`).
    Stsym,
    /// Local symbol (`N_LSYM`).
    Lsym,
    /// Begin-scope bracket (`N_BNSYM`).
    Bnsym,
    /// End-scope bracket (`N_ENSYM`).
    Ensym,
}

impl StabKind {
    /// The `n_type` byte this kind emits (the inverse of
    /// [`stab_kind`]).
    #[must_use]
    pub const fn n_type(self) -> u8 {
        match self {
            StabKind::So => N_SO,
            StabKind::Oso => N_OSO,
            StabKind::Fun => N_FUN,
            StabKind::Gsym => N_GSYM,
            StabKind::Stsym => N_STSYM,
            StabKind::Lsym => N_LSYM,
            StabKind::Bnsym => N_BNSYM,
            StabKind::Ensym => N_ENSYM,
        }
    }
}

/// Classifies an `n_type` byte as one of the eight debug-map stab
/// kinds, or `None` when the byte is not a stab (`N_STAB` bit clear) or
/// is a stab the producer does not emit (`N_BINCL`, `N_SOL`, …). The
/// producer's debug-map plan and the verifier's `debugmap` family both
/// route on this one enumeration so a byte that classifies as a stab
/// in exactly one place re-addresses and validates in exactly one
/// place.
///
/// # Examples
///
/// ```
/// use pgr_format::consts::{N_FUN, N_OSO, stab_kind, StabKind};
/// assert_eq!(stab_kind(N_OSO), Some(StabKind::Oso));
/// assert_eq!(stab_kind(N_FUN), Some(StabKind::Fun));
/// assert_eq!(stab_kind(0x00), None); // not a stab
/// ```
#[must_use]
pub const fn stab_kind(n_type: u8) -> Option<StabKind> {
    if n_type & N_STAB == 0 {
        return None;
    }
    Some(match n_type {
        N_SO => StabKind::So,
        N_OSO => StabKind::Oso,
        N_FUN => StabKind::Fun,
        N_GSYM => StabKind::Gsym,
        N_STSYM => StabKind::Stsym,
        N_LSYM => StabKind::Lsym,
        N_BNSYM => StabKind::Bnsym,
        N_ENSYM => StabKind::Ensym,
        _ => return None,
    })
}

/// `n_desc` reference-flag mask (bits 0-2).
pub const REFERENCE_TYPE: u16 = 0x7;
/// Undefined, non-lazy reference.
pub const REFERENCE_FLAG_UNDEFINED_NON_LAZY: u16 = 0x0;
/// Undefined, lazy reference.
pub const REFERENCE_FLAG_UNDEFINED_LAZY: u16 = 0x1;
/// Defined reference.
pub const REFERENCE_FLAG_DEFINED: u16 = 0x2;
/// Private defined reference.
pub const REFERENCE_FLAG_PRIVATE_DEFINED: u16 = 0x3;
/// Private undefined, non-lazy reference.
pub const REFERENCE_FLAG_PRIVATE_UNDEFINED_NON_LAZY: u16 = 0x4;
/// Private undefined, lazy reference.
pub const REFERENCE_FLAG_PRIVATE_UNDEFINED_LAZY: u16 = 0x5;

/// `n_desc`: never dead-strip this symbol.
pub const N_NO_DEAD_STRIP: u16 = 0x0020;
/// `n_desc`: symbol is weakly referenced.
/// `n_desc` bit: symbol is referenced dynamically (ld64 sets it on
/// `__mh_execute_header`).
pub const REFERENCED_DYNAMICALLY: u16 = 0x0010;
/// `n_desc` bit: undefined symbol is weakly referenced.
pub const N_WEAK_REF: u16 = 0x0040;
/// `n_desc`: symbol has a weak definition.
pub const N_WEAK_DEF: u16 = 0x0080;
/// `n_desc`: symbol resolves through a symbol resolver.
pub const N_SYMBOL_RESOLVER: u16 = 0x0100;
/// `n_desc`: alternate entry point.
pub const N_ALT_ENTRY: u16 = 0x0200;
/// `n_desc`: cold function (layout hint; postdates the vendored header set
/// that `object` cross-checks against — kept from Apple's current loader.h).
pub const N_COLD_FUNC: u16 = 0x0400;

/// Library ordinal: this image (bind target is the image itself).
pub const BIND_SPECIAL_DYLIB_SELF: u16 = 0x0;
/// Library ordinal: main executable (-1, only valid in dylib contexts).
pub const BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE: u16 = 0xff;
/// Library ordinal: flat lookup (-2).
pub const BIND_SPECIAL_DYLIB_FLAT_LOOKUP: u16 = 0xfe;
/// Library ordinal: weak lookup (-3).
pub const BIND_SPECIAL_DYLIB_WEAK_LOOKUP: u16 = 0xfd;

/// Extracts the 8-bit library ordinal from `n_desc` (two-level namespace).
#[must_use]
pub const fn get_library_ordinal(n_desc: u16) -> u16 {
    (n_desc >> 8) & 0xff
}

/// Extracts the common-symbol alignment exponent from `n_desc`.
#[must_use]
pub const fn get_comm_align(n_desc: u16) -> u32 {
    ((n_desc >> 8) & 0x0f) as u32
}

// ---------------------------------------------------------------------------
// Indirect symbol table sentinels
// ---------------------------------------------------------------------------

/// `LC_DYSYMTAB` indirect entry: slot has a local definition.
pub const INDIRECT_SYMBOL_LOCAL: u32 = 0x8000_0000;
/// `LC_DYSYMTAB` indirect entry: slot holds an absolute value.
pub const INDIRECT_SYMBOL_ABS: u32 = 0x4000_0000;

// ---------------------------------------------------------------------------
// Relocation types (arm64 and generic)
// ---------------------------------------------------------------------------

/// 64-bit absolute pointer in data (becomes a chained fixup, TDD §3.5).
pub const ARM64_RELOC_UNSIGNED: u32 = 0;
/// Paired subtraction relocation: `A - B + addend`.
pub const ARM64_RELOC_SUBTRACTOR: u32 = 1;
/// `B`/`BL` 26-bit branch immediate.
pub const ARM64_RELOC_BRANCH26: u32 = 2;
/// ADRP page immediate.
pub const ARM64_RELOC_PAGE21: u32 = 3;
/// ADD/LDR/STR 12-bit page-offset immediate.
pub const ARM64_RELOC_PAGEOFF12: u32 = 4;
/// ADRP to a GOT slot.
pub const ARM64_RELOC_GOT_LOAD_PAGE21: u32 = 5;
/// LDR through a GOT slot.
pub const ARM64_RELOC_GOT_LOAD_PAGEOFF12: u32 = 6;
/// Pointer whose value is a GOT address.
pub const ARM64_RELOC_POINTER_TO_GOT: u32 = 7;
/// ADRP for a TLV descriptor access.
pub const ARM64_RELOC_TLVP_LOAD_PAGE21: u32 = 8;
/// LDR for a TLV descriptor access.
pub const ARM64_RELOC_TLVP_LOAD_PAGEOFF12: u32 = 9;
/// Paired relocation carrying the addend (arm64 page relocs).
pub const ARM64_RELOC_ADDEND: u32 = 10;
/// arm64e authenticated pointer relocation (defined and cross-checked;
/// the pipeline accepts the type but never emits one — schema only).
pub const ARM64_RELOC_AUTHENTICATED_POINTER: u32 = 11;

/// Generic 32-bit absolute.
pub const GENERIC_RELOC_VANILLA: u32 = 0;

// ---------------------------------------------------------------------------
// Relocation types (x86_64 — the second CPU family's alphabet, M10 rung 5
// slice 3; the values and the pairing order follow Apple's
// `<mach-o/x86_64/reloc.h>` and LLVM's Mach-O writer)
// ---------------------------------------------------------------------------

/// 64-bit absolute pointer in data (becomes a chained fixup, the arm64
/// `UNSIGNED` shape one family over).
pub const X86_64_RELOC_UNSIGNED: u32 = 0;
/// Signed 32-bit rip-relative displacement (`lea _sym(%rip)`, `movq
/// _sym(%rip)`); the addend rides the field bytes in situ.
pub const X86_64_RELOC_SIGNED: u32 = 1;
/// Direct `call`/`jmp` 32-bit displacement.
pub const X86_64_RELOC_BRANCH: u32 = 2;
/// A GOT load with a 32-bit rip-relative displacement (`movq
/// _sym@GOTPCREL(%rip)` — the GOT-indirect call shape the slice-2
/// record named).
pub const X86_64_RELOC_GOT_LOAD: u32 = 3;
/// Other GOT references (32-bit rip-relative displacement to the slot).
pub const X86_64_RELOC_GOT: u32 = 4;
/// Paired subtraction relocation — names the **subtrahend**; the paired
/// `X86_64_RELOC_UNSIGNED` that follows names the **minuend** (LLVM's
/// Mach-O writer order; the arm64 `SUBTRACTOR` decode names the minuend
/// first — the two families' pairing orders differ by convention).
pub const X86_64_RELOC_SUBTRACTOR: u32 = 5;
/// Signed 32-bit displacement with the addend corrected by 1.
pub const X86_64_RELOC_SIGNED_1: u32 = 6;
/// Signed 32-bit displacement with the addend corrected by 2.
pub const X86_64_RELOC_SIGNED_2: u32 = 7;
/// Signed 32-bit displacement with the addend corrected by 4.
pub const X86_64_RELOC_SIGNED_4: u32 = 8;
/// TLV descriptor access with a 32-bit rip-relative displacement.
pub const X86_64_RELOC_TLV: u32 = 9;

/// `r_length` encoding: 1 byte.
pub const RELOC_LENGTH_1: u32 = 0;
/// `r_length` encoding: 2 bytes.
pub const RELOC_LENGTH_2: u32 = 1;
/// `r_length` encoding: 4 bytes.
pub const RELOC_LENGTH_4: u32 = 2;
/// `r_length` encoding: 8 bytes.
pub const RELOC_LENGTH_8: u32 = 3;
/// Bit 31 of `r_address`: relocation is a `scattered_relocation_info`.
pub const R_SCATTERED: u32 = 0x8000_0000;

// ---------------------------------------------------------------------------
// Chained fixups (`fixup-chains.h`; validated against mold's Mach-O backend
// and LLVM `MachO.h` — not present in the vendored headers `object` exposes)
// ---------------------------------------------------------------------------

/// Pointer format: rebase targets are offsets from the image base
/// (`DYLD_CHAINED_PTR_64_OFFSET`, Peregrine's default, TDD §3.6).
pub const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
/// Pointer format: rebase targets are VM addresses (`DYLD_CHAINED_PTR_64`).
pub const DYLD_CHAINED_PTR_64: u16 = 2;
/// Pointer format: arm64e authenticated pointers (`DYLD_CHAINED_PTR_ARM64E`,
/// decoded and encoded since M10 rung 4 — no longer schema-only).
pub const DYLD_CHAINED_PTR_ARM64E: u16 = 1;

/// Import table format: `dyld_chained_import` (no addend).
pub const DYLD_CHAINED_IMPORT: u32 = 1;
/// Import table format: `dyld_chained_import_addend` (32-bit addend).
pub const DYLD_CHAINED_IMPORT_ADDEND: u32 = 2;
/// Import table format: `dyld_chained_import_addend64` (64-bit addend).
pub const DYLD_CHAINED_IMPORT_ADDEND64: u32 = 3;

/// `page_start[]` entry: no chain starts on this page.
pub const DYLD_CHAINED_PTR_START_NONE: u16 = 0xffff;
/// `page_start[]` entry high bit: value is an offset to a
/// `dyld_chained_starts_offsets` multi-start table.
pub const DYLD_CHAINED_PTR_START_MULTI: u16 = 0x8000;
/// Mask applied to a `page_start[]` entry to recover the multi-start offset.
pub const DYLD_CHAINED_PTR_START_MULTI_MASK: u16 = 0x7fff;

// ---------------------------------------------------------------------------
// Code signature (TDD §9; all signature structures are big-endian)
// ---------------------------------------------------------------------------

/// `SuperBlob` magic (`CSMAGIC_EMBEDDED_SIGNATURE`).
pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
/// `CodeDirectory` blob magic (`CSMAGIC_CODEDIRECTORY`).
pub const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
/// Requirements blob magic (`CSMAGIC_REQUIREMENTS`).
pub const CSMAGIC_REQUIREMENTS: u32 = 0xfade_0c01;
/// Entitlements blob magic (`CSMAGIC_ENTITLEMENTS`).
pub const CSMAGIC_ENTITLEMENTS: u32 = 0xfade_0c07;
/// Blob wrapper (CMS data) magic.
pub const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;

/// `BlobIndex` slot: the code directory.
pub const CSSLOT_CODEDIRECTORY: u32 = 0;
/// `BlobIndex` slot: the `Info.plist` hash slot.
pub const CSSLOT_INFO: u32 = 1;
/// `BlobIndex` slot: requirements set.
pub const CSSLOT_REQUIREMENTS: u32 = 2;
/// `BlobIndex` slot: resource directory hash.
pub const CSSLOT_RESOURCEDIR: u32 = 3;
/// `BlobIndex` slot: application-specific hash.
pub const CSSLOT_APPLICATION: u32 = 4;
/// `BlobIndex` slot: entitlements `CMS` blob.
pub const CSSLOT_ENTITLEMENTS: u32 = 5;
/// `BlobIndex` slot: alternate code directories start here.
pub const CSSLOT_ALTERNATE_CODEDIRECTORIES: u32 = 0x1000;
/// Number of alternate code directory slots.
pub const CSSLOT_ALTERNATE_CODEDIRECTORY_LIMIT: u32 = 5;
/// `BlobIndex` slot: `CMS` signature wrapper.
pub const CSSLOT_SIGNATURESLOT: u32 = 0x1_0000;

/// `CodeDirectory` flags: ad-hoc signature (`CS_ADHOC`).
pub const CS_ADHOC: u32 = 0x2;
/// `CodeDirectory` flags: linker-signed image.
pub const CS_LINKER_SIGNED: u32 = 0x0002_0000;
/// `CodeDirectory` `execSegFlags`: main binary (`CS_EXECSEG_MAIN_BINARY`).
pub const CS_EXECSEG_MAIN_BINARY: u64 = 0x1;

/// `CodeDirectory` hash type: SHA-256 (the type Peregrine emits).
pub const CS_HASHTYPE_SHA256: u8 = 2;
/// `CodeDirectory` hash type: SHA-1.
pub const CS_HASHTYPE_SHA1: u8 = 1;
/// `CodeDirectory` hash type: truncated SHA-256.
pub const CS_HASHTYPE_SHA256_TRUNCATED: u8 = 3;

/// `CodeDirectory` version introducing scatter support.
pub const CS_CODEDIRECTORY_VERSION_SCATTER: u32 = 0x20100;
/// `CodeDirectory` version introducing team IDs.
pub const CS_CODEDIRECTORY_VERSION_TEAMID: u32 = 0x20200;
/// `CodeDirectory` version introducing `codeLimit64`.
pub const CS_CODEDIRECTORY_VERSION_REST: u32 = 0x20300;
/// `CodeDirectory` version introducing exec-segment fields.
pub const CS_CODEDIRECTORY_VERSION_EXECSEG: u32 = 0x20400;

/// Code signature page size: log2 of 4096 (`pageSize` field), independent of
/// the 16 KiB VM page size (TDD §3.6 invariant 5).
pub const CS_PAGE_SIZE_LOG2: u8 = 12;
/// Code signature page size in bytes.
pub const CS_PAGE_SIZE: u64 = 1 << CS_PAGE_SIZE_LOG2 as u64;
/// Size of one SHA-256 hash in bytes.
pub const CS_SHA256_LEN: u32 = 32;

// ---------------------------------------------------------------------------
// Platform / build version
// ---------------------------------------------------------------------------

/// `LC_BUILD_VERSION` platform: macOS.
pub const PLATFORM_MACOS: u32 = 1;
/// `LC_BUILD_VERSION` platform: iOS.
pub const PLATFORM_IOS: u32 = 2;
/// `LC_BUILD_VERSION` platform: tvOS.
pub const PLATFORM_TVOS: u32 = 3;
/// `LC_BUILD_VERSION` platform: watchOS.
pub const PLATFORM_WATCHOS: u32 = 4;
/// `LC_BUILD_VERSION` platform: iOS Simulator.
pub const PLATFORM_IOSSIMULATOR: u32 = 7;
/// `LC_BUILD_VERSION` platform: visionOS (M10 rung 2). The vendored
/// Apple headers inside the `object` crate still carry the pre-rename
/// name (`PLATFORM_XROS`); the constants crosscheck pins the equality.
pub const PLATFORM_VISIONOS: u32 = 11;
/// Build tool: clang.
pub const TOOL_CLANG: u32 = 1;
/// Build tool: swift.
pub const TOOL_SWIFT: u32 = 2;
/// Build tool: ld.
pub const TOOL_LD: u32 = 3;

/// The chained-fixups availability floor per `LC_BUILD_VERSION` platform,
/// as a packed `X.Y.Z` version word (`(X << 16) | (Y << 8) | Z`) — the
/// canonical table (M10 rung 3, slice 2). dyld learned chained fixups with
/// macOS 12.0, iOS 15.0, tvOS 15.0, watchOS 8.0 and visionOS 1.0; below
/// the floor the classic `LC_DYLD_INFO_ONLY` opcode streams encode the
/// *same* fixups (the encoding flips, never the fixups — TDD §3.6
/// invariant 3). This lives beside the `PLATFORM_*` constants it reads
/// so every reader shares one table with no re-derivation drift: the
/// layout's fixup-encoding gate, the consumer seam
/// (`pgr_core::platform::FixupEncoding`) and the verifier's
/// `fixups_floor` gate.
///
/// An unknown platform conservatively keeps the macOS floor (12.0.0) —
/// the value the verifier's unknown-platform error makes moot.
#[must_use]
pub fn chained_fixups_floor(platform: u32) -> u32 {
    match platform {
        PLATFORM_IOS | PLATFORM_TVOS => 0x000F_0000,
        PLATFORM_WATCHOS => 0x0008_0000,
        PLATFORM_VISIONOS => 0x0001_0000,
        _ => 0x000C_0000,
    }
}

// ---------------------------------------------------------------------------
// Platform contract constants (TDD §3.6)
// ---------------------------------------------------------------------------

/// arm64 segment page size (16 KiB; 4 KiB on `x86_64` macOS).
pub const PAGE_SIZE_16K: u64 = 0x4000;
/// `x86_64` segment page size (4 KiB — the M10 row's "4 KiB constants";
/// M10 rung 5, slice 1 names the constant the gates read).
pub const PAGE_SIZE_4K: u64 = 0x1000;
/// 64-bit `__PAGEZERO` size (4 GiB, unmapped).
pub const PAGEZERO_SIZE_64: u64 = 0x1_0000_0000;
/// Code-signature hashing page size in bytes (4 KiB, see `CS_PAGE_SIZE`).
pub const SIGNATURE_HASH_PAGE: u64 = 4096;

/// The segment page size a CPU family's page-contract gates read:
/// 16 KiB for `arm64`, 4 KiB for `x86_64` (M10 rung 5, slice 1). One
/// decision, four readers — the header-fit, `__PAGEZERO`, base,
/// congruence and stack-size gates plus the fixtures' segment packing
/// — so the "4 KiB constants" of the M10 row live in one table instead
/// of re-derived constants per gate.
#[must_use]
pub const fn page_size(cputype: u32) -> u64 {
    if cputype == CPU_TYPE_X86_64 {
        PAGE_SIZE_4K
    } else {
        PAGE_SIZE_16K
    }
}

// ---------------------------------------------------------------------------
// Compact-unwind constants (M34; Apple `mach-o/compact_unwind_encoding.h`,
// the header libunwind and dyld share — the constant names mirror it so a
// reader can check the bit layout against the original)
// ---------------------------------------------------------------------------

/// The `__LD` segment the object-side compact-unwind table rides
/// (`S_ATTR_DEBUG`; older linkers ignore the section, the carrying
/// linker removes it — it never reaches a final image as a section).
pub const SEG_COMPACT_UNWIND: &[u8] = b"__LD";
/// The object-side compact-unwind table's section name: one 32-byte
/// entry per function (pointer-sized range start, 32-bit length and
/// encoding, pointer-sized personality and LSDA — arm64 pointers are
/// 8 bytes).
pub const SECT_COMPACT_UNWIND: &[u8] = b"__compact_unwind";
/// The output `__unwind_info` section name (the `__TEXT` section dyld's
/// unwinder and every backtrace reader walks).
pub const SECT_UNWIND_INFO: &[u8] = b"__unwind_info";
/// `unwind_info_section_header.version` (`UNWIND_SECTION_VERSION`).
pub const UNWIND_SECTION_VERSION: u32 = 1;
/// `unwind_info_regular_second_level_page_header.kind`
/// (`UNWIND_SECOND_LEVEL_REGULAR`).
pub const UNWIND_SECOND_LEVEL_REGULAR: u32 = 2;
/// `unwind_info_compressed_second_level_page_header.kind`
/// (`UNWIND_SECOND_LEVEL_COMPRESSED`) — the M35 page shape, refused by
/// the M34 verifier until it walks.
pub const UNWIND_SECOND_LEVEL_COMPRESSED: u32 = 3;
/// arm64 encoding mode mask (`UNWIND_ARM64_MODE_MASK`).
pub const UNWIND_ARM64_MODE_MASK: u32 = 0x0F00_0000;
/// arm64 frameless mode (`UNWIND_ARM64_MODE_FRAMELESS`); the frame size
/// rides `UNWIND_ARM64_FRAMELESS_STACK_SIZE_MASK` (0x00FFF000, /16).
pub const UNWIND_ARM64_MODE_FRAMELESS: u32 = 0x0200_0000;
/// arm64 DWARF mode (`UNWIND_ARM64_MODE_DWARF`); the eh-frame offset
/// rides `UNWIND_ARM64_DWARF_SECTION_OFFSET` (0x00FFFFFF).
pub const UNWIND_ARM64_MODE_DWARF: u32 = 0x0300_0000;
/// arm64 frame mode (`UNWIND_ARM64_MODE_FRAME`); the saved-register
/// pairs ride the low bits (`UNWIND_ARM64_FRAME_X19_X20_PAIR` 0x1 …).
pub const UNWIND_ARM64_MODE_FRAME: u32 = 0x0400_0000;
/// arm64 frame mode with authenticated LR (ptrauth; newer headers).
pub const UNWIND_ARM64_MODE_FRAME_PAUTH_LR: u32 = 0x0500_0000;
/// Personality-function index field (`UNWIND_PERSONALITY_MASK`): bits
/// 28–29, one-based (0 = none), indexing the output personality array.
pub const UNWIND_PERSONALITY_MASK: u32 = 0x3000_0000;
/// Compressed-page entry function-offset field
/// (`UNWIND_INFO_COMPRESSED_ENTRY_FUNC_OFFSET`).
pub const UNWIND_INFO_COMPRESSED_ENTRY_FUNC_OFFSET_MASK: u32 = 0x00FF_FFFF;
/// The compressed-page entry's encoding-index field: the top 8 bits
/// (`(entry >> UNWIND_INFO_COMPRESSED_ENTRY_ENCODING_INDEX_SHIFT) &
/// 0xFF`), indexing the section-level common encodings array first
/// and the page-local array second (libunwind's two-tier decode) —
/// the M35 rung rides tier one.
pub const UNWIND_INFO_COMPRESSED_ENTRY_ENCODING_INDEX_SHIFT: u32 = 24;

#[cfg(test)]
mod tests {
    use super::{
        N_BNSYM, N_ENSYM, N_FUN, N_GSYM, N_LSYM, N_OSO, N_SO, N_STSYM, StabKind, stab_kind,
    };
    use crate::consts::N_EXT;

    #[test]
    fn stab_kind_round_trips_the_eight_emitted_rows() {
        for kind in [
            StabKind::So,
            StabKind::Oso,
            StabKind::Fun,
            StabKind::Gsym,
            StabKind::Stsym,
            StabKind::Lsym,
            StabKind::Bnsym,
            StabKind::Ensym,
        ] {
            assert_eq!(stab_kind(kind.n_type()), Some(kind));
        }
    }

    #[test]
    fn stab_kind_rejects_non_stab_types() {
        // A non-stab `n_type` (any value under the N_STAB mask) classifies
        // as no stab — the helper is the single classifier the debug-map
        // plan and the verifier's debugmap family both route on.
        assert_eq!(stab_kind(N_EXT), None);
        assert_eq!(stab_kind(0x00), None);
        assert_eq!(stab_kind(0x0e), None);
    }

    #[test]
    fn stab_kind_rejects_stabs_the_producer_does_not_emit() {
        // N_BINCL (0x82) and N_SOL (0x84) carry the N_STAB bit but ride
        // DWARF's own section, never the symtab's debug map — the helper
        // returns None for them so a stray row never re-addresses.
        assert_eq!(stab_kind(0x82), None);
        assert_eq!(stab_kind(0x84), None);
        assert_eq!(stab_kind(0xc0), None); // N_LBRAC
    }

    #[test]
    fn stab_named_constants_carry_the_stab_bit() {
        for n in [
            N_SO, N_OSO, N_FUN, N_GSYM, N_STSYM, N_LSYM, N_BNSYM, N_ENSYM,
        ] {
            assert!(n & crate::consts::N_STAB != 0, "0x{n:02x} is not a stab");
        }
    }
}
