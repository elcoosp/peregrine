//! Peregrine format layer: zero-copy Mach-O primitives for arm64-apple-darwin.
//!
//! Scope (TDD §12's M0 seed, grown with the milestones): raw `#[repr(C)]`
//! structures, the constant set, a bounds-checked cursor, and codecs for
//! everything the pipeline and the verifier reason about — load commands,
//! symbol tables, relocations, chained fixups (both the 64 and arm64e
//! word families), classic dyld-info opcode streams, export tries, `.tbd`
//! v3/v4 stubs, `!<arch>` archives, universal (`FAT_MAGIC`) containers
//! and code-signature blobs. Everything parses with typed errors and
//! never panics on malformed input.
//!
//! Design invariants carried from the TDD / perf doc:
//!
//! * little-endian only (arm64 Mach-O); big-endian slices are rejected
//!   explicitly ([`MachHeader64::parse`]),
//! * no allocation in the hot path beyond counting structures
//!   ([`summarize`] walks with a cursor and per-file spans),
//! * constants are mirrored (not imported) and cross-checked against
//!   `object::macho` in `tests/constants_crosscheck.rs`.

pub mod archive;
pub mod bitcode;
pub mod commands;
pub mod consts;
pub mod cursor;
pub mod dof;
pub mod dyld_info;
pub mod error;
pub mod fixups;
pub mod header;
pub mod load_command;
pub mod reloc;
pub mod segment;
pub mod signature;
pub mod symtab;
pub mod tbd;
pub mod trie;
pub mod universal;
pub mod unwind;

pub use dyld_info::{BindEntry, BindOrdinal, DyldInfoCommand, RebaseEntry};

pub use archive::{Archive, ArchiveIndexEntry, ArchiveMember, is_archive, parse_archive};
pub use bitcode::{BITCODE_MAGIC, BITCODE_WRAPPER_MAGIC, is_llvm_bitcode};
pub use commands::{
    BuildToolVersion, BuildVersionCommand, DataInCodeEntry, DylibCommand, DylinkerCommand,
    EntryPointCommand, LinkeditDataCommand, SourceVersionCommand, UuidCommand, read_data_in_code,
};
pub use dof::{DofError, is_dtrace_dof_section, validate_dof_header};
pub use error::FormatError;
pub use header::MachHeader64;
pub use load_command::{LoadCommandIter, LoadCommandKind, ParsedCommand};
pub use reloc::RelocationInfo;
pub use segment::{Section64, SegmentCommand64};
pub use signature::{CodeDirectory, SuperBlob};
pub use symtab::{DylibModule64, DysymtabCommand, Nlist64, SymtabCommand};
pub use unwind::{CompactUnwindEntry, read_compact_unwind, write_compact_unwind};

/// The export surface a `-bundle_loader` host presents (M25): the
/// names the bundle's undefined references may bind against. The host
/// is an `MH_EXECUTE` image — its trie carries the names dyld resolves
/// without the symbol table, and a minimal trie (an executable ships
/// only what it must export) can understate the surface a bundle's
/// loader binds may reach; the symtab's defined externals complete it
/// (dyld resolves a main-executable bind through the host process's
/// own symbol surface). Deduplicated in trie-walk order, then symtab
/// order — both deterministic (§4.3).
///
/// # Errors
/// [`FormatError`] on any malformed host (a broken load-command walk,
/// symtab or trie).
pub fn loader_export_surface(bytes: &[u8]) -> Result<Vec<Vec<u8>>, FormatError> {
    let header = MachHeader64::parse(bytes)?;
    let mut it = LoadCommandIter::new(bytes, MachHeader64::SIZE, header.ncmds, header.sizeofcmds)?;
    let mut out: Vec<Vec<u8>> = Vec::new();
    let push = |name: &[u8], out: &mut Vec<Vec<u8>>| {
        if !name.is_empty() && !out.iter().any(|e| e == name) {
            out.push(name.to_vec());
        }
    };
    let mut symtab: Option<SymtabCommand> = None;
    while let Some(cmd) = it.next_command()? {
        if let LoadCommandKind::LinkeditData(crate::consts::LC_DYLD_EXPORTS_TRIE) = cmd.kind {
            let lc = crate::LinkeditDataCommand::parse(cmd.bytes)?;
            for e in trie::exports(lc.data(bytes)?)? {
                push(&e.name, &mut out);
            }
        } else if cmd.kind == LoadCommandKind::Symtab {
            symtab = SymtabCommand::parse(cmd.bytes, 0).ok();
        }
    }
    if let Some(st) = symtab {
        for i in 0..st.nsyms {
            let off = st.symoff as usize + i as usize * 16;
            let sym: Nlist64 = crate::cursor::pod_read_unaligned_at(bytes, off)?;
            // Defined externals only: undefineds name imports, stabs
            // are debug rows, locals stay private.
            if sym.is_stab() || !sym.is_external() || !sym.is_section_defined() {
                continue;
            }
            let str_at = st.stroff as usize + sym.n_strx as usize;
            let str_end = st.stroff as usize + st.strsize as usize;
            if let Some(tail) = bytes.get(str_at..str_end)
                && let Some(end) = tail.iter().position(|&b| b == 0)
            {
                push(&tail[..end], &mut out);
            }
        }
    }
    Ok(out)
}
pub use tbd::{Tbd, TbdSymbol, parse_tbd};
pub use trie::{TrieExport, exports as exports_trie};
pub use universal::{FatArch, Universal, is_universal, parse_universal};

use consts::{DYLD_CHAINED_PTR_ARM64E, LC_DYLD_CHAINED_FIXUPS};
use cursor::Cursor;

/// Summary produced by the structural parser: counts of every table Pass 1
/// will materialize. This is the M0 benchmark unit — GB/s over
/// [`summarize`] is the recorded baseline for the parse pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObjectSummary {
    /// Total input size in bytes.
    pub file_size: u64,
    /// Number of load commands walked.
    pub load_commands: u32,
    /// Number of `LC_SEGMENT_64` commands.
    pub segments: u32,
    /// Number of sections across all segments.
    pub sections: u32,
    /// Number of `nlist_64` entries.
    pub symbols: u32,
    /// Number of external (non-stab) symbols.
    pub external_symbols: u32,
    /// Number of relocation entries.
    pub relocations: u32,
    /// Number of indirect-symbol-table entries declared.
    pub indirect_symbols: u32,
    /// True when an `LC_DYLD_CHAINED_FIXUPS` payload is present.
    pub has_chained_fixups: bool,
    /// Number of fixup slots visited while walking the chains.
    pub fixup_slots: u64,
}

/// One segment's span, kept while summarizing so the fixup chain walk can
/// translate payload-relative pages to file offsets.
#[derive(Debug, Clone, Copy)]
struct SegmentSpan {
    fileoff: u64,
}

/// Walks one chain page of the family the segment declares, counting
/// slots and validating the stride invariants (8-byte slot alignment, no
/// page crossing, termination). Returns slots visited.
///
/// The walk reads each segment's declared `pointer_format` — the M10
/// rung-4 seam this file named before it closed: the 64 families
/// (`DYLD_CHAINED_PTR_64_OFFSET`, `DYLD_CHAINED_PTR_64`) decode
/// [`fixups::ChainWord64`] words and count 4-byte strides, arm64e decodes
/// [`fixups::ChainWordArm64e`] (the auth flag's bit 62 stays out of the
/// 11-bit `next` field) and counts 8-byte strides —
/// [`fixups::chain_stride`] is the one stride table both sides read. A
/// format no reader walks refuses with the format named (the verifier's
/// dynamic-walk convention), never a silent mis-decode.
fn walk_chain_page(
    bytes: &[u8],
    page_base: u64,
    page_size: u64,
    pointer_format: u16,
    start_off: u16,
) -> Result<u64, FormatError> {
    let Some(stride_bytes) = fixups::chain_stride(pointer_format) else {
        return Err(FormatError::Invalid {
            offset: usize::try_from(page_base).unwrap_or(usize::MAX),
            what: "chain pointer format unsupported (the summary walk reads DYLD_CHAINED_PTR_64_OFFSET, _64 and ARM64E)",
            value: u64::from(pointer_format),
        });
    };
    if start_off % 8 != 0 {
        return Err(FormatError::Invalid {
            offset: usize::try_from(page_base).unwrap_or(usize::MAX),
            what: "chain start offset not 8-byte aligned",
            value: u64::from(start_off),
        });
    }
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let mut slot_off = u64::from(start_off);
    let mut visited = 0u64;
    loop {
        let slot_file = page_base + slot_off;
        let slot_end = slot_file.saturating_add(8);
        if slot_end > len {
            return Err(FormatError::Overrun {
                offset: usize::try_from(slot_file).unwrap_or(usize::MAX),
                overrun: usize::try_from(slot_end - len).unwrap_or(usize::MAX),
            });
        }
        let mut c = Cursor::new(bytes);
        c.seek(usize::try_from(slot_file).unwrap_or(usize::MAX))?;
        let raw = c.read_u64()?;
        // The segment's declared family picks the word reader: under
        // arm64e the 11-bit `next` field ends below the auth flag, and
        // its strides count 8-byte units.
        let strides = if pointer_format == DYLD_CHAINED_PTR_ARM64E {
            u64::from(fixups::ChainWordArm64e::new(raw).next())
        } else {
            u64::from(fixups::ChainWord64::new(raw).next())
        };
        visited += 1;
        if strides == 0 {
            return Ok(visited);
        }
        let advance = strides * stride_bytes;
        if slot_off % 8 != 0 || slot_off + advance + 8 > page_size {
            return Err(FormatError::Invalid {
                offset: usize::try_from(slot_file).unwrap_or(usize::MAX),
                what: "chain stride leaves the page or misaligns the next slot",
                value: strides,
            });
        }
        slot_off += advance;
    }
}

/// Walks an `LC_DYLD_CHAINED_FIXUPS` payload, counting fixup slots.
fn walk_fixup_payload(
    bytes: &[u8],
    segments: &[SegmentSpan],
    payload: &[u8],
) -> Result<u64, FormatError> {
    let hdr = fixups::parse_header(payload)?;
    let starts = fixups::parse_starts_in_image(payload, hdr.starts_offset as usize)?;
    let mut total = 0u64;
    for (seg_index, &off) in starts.seg_info_offset.iter().enumerate() {
        if off == 0 {
            continue;
        }
        let record_offset = hdr.starts_offset as usize + off as usize;
        let seg = fixups::parse_starts_in_segment(payload, record_offset)?;
        let Some(&span) = segments.get(seg_index) else {
            return Err(FormatError::Invalid {
                offset: record_offset,
                what: "fixup starts reference a segment index beyond the header's segments",
                value: seg_index as u64,
            });
        };
        for page in 0..seg.page_count {
            for start_off in fixups::page_chain_starts(payload, record_offset, &seg, page)? {
                let page_base = span
                    .fileoff
                    .checked_add(u64::from(page) * u64::from(seg.page_size))
                    .ok_or(FormatError::Invalid {
                        offset: record_offset,
                        what: "fixup page base overflow",
                        value: u64::from(page),
                    })?;
                total += walk_chain_page(
                    bytes,
                    page_base,
                    u64::from(seg.page_size),
                    seg.pointer_format,
                    start_off,
                )?;
            }
        }
    }
    Ok(total)
}

/// Parses an image structurally, counting every table the linking pipeline
/// will later materialize.
///
/// # Errors
/// [`FormatError`] when the input structure is malformed or truncated.
///
/// This is the M0 parser-throughput benchmark unit: it walks the header,
/// every load command, all sections, the full symbol table, all relocation
/// entries and — when present — the complete chained-fixup chain structure.
/// Malformed input yields [`FormatError`], never a panic.
pub fn summarize(bytes: &[u8]) -> Result<ObjectSummary, FormatError> {
    let header = MachHeader64::parse(bytes)?;
    let mut s = ObjectSummary {
        file_size: bytes.len() as u64,
        load_commands: header.ncmds,
        ..ObjectSummary::default()
    };
    let mut segments: Vec<SegmentSpan> = Vec::new();
    let mut fixups_lc: Option<LinkeditDataCommand> = None;

    let mut it = LoadCommandIter::new(bytes, MachHeader64::SIZE, header.ncmds, header.sizeofcmds)?;
    while let Some(cmd) = it.next_command()? {
        match cmd.kind {
            LoadCommandKind::Segment64 => {
                let seg = SegmentCommand64::parse(cmd.bytes, 0)?;
                let sects = seg.sections(cmd.bytes, SegmentCommand64::SIZE)?;
                s.segments += 1;
                s.sections += seg.nsects;
                segments.push(SegmentSpan {
                    fileoff: seg.fileoff,
                });
                for sect in sects {
                    s.relocations =
                        s.relocations
                            .checked_add(sect.nreloc)
                            .ok_or(FormatError::Invalid {
                                offset: cmd.offset,
                                what: "relocation count overflows the summary total",
                                value: u64::from(sect.nreloc),
                            })?;
                    for i in 0..sect.nreloc {
                        let off = sect.reloff as usize + i as usize * 8;
                        let r = RelocationInfo::parse(bytes, off)?;
                        if r.is_scattered() {
                            return Err(FormatError::Invalid {
                                offset: off,
                                what: "scattered relocation (not generated on arm64)",
                                value: u64::from(r.r_address),
                            });
                        }
                        // Touch the decoded fields: this is the per-reloc work
                        // Pass 4's apply loop does when scanning relocations.
                        let _ = (r.rtype(), r.symbolnum(), r.length_log2());
                    }
                }
            }
            LoadCommandKind::Symtab => {
                let st = SymtabCommand::parse(cmd.bytes, 0)?;
                s.symbols = st.nsyms;
                for i in 0..st.nsyms {
                    let off = st.symoff as usize + i as usize * 16;
                    let sym = pod_read_nlist(bytes, off)?;
                    if sym.is_external() && !sym.is_stab() {
                        s.external_symbols += 1;
                    }
                    // Touch value + desc: the two fields resolution reads.
                    let _ = (sym.n_value, sym.library_ordinal());
                }
            }
            LoadCommandKind::Dysymtab => {
                let dys = DysymtabCommand::parse(cmd.bytes, 0)?;
                s.indirect_symbols = dys.nindirectsyms;
                let _ = dys.indirect_symbols(bytes)?.len();
            }
            LoadCommandKind::LinkeditData(LC_DYLD_CHAINED_FIXUPS) => {
                fixups_lc = Some(LinkeditDataCommand::parse(cmd.bytes)?);
            }
            _ => {}
        }
    }

    if let Some(lc) = fixups_lc {
        s.has_chained_fixups = true;
        let payload = lc.data(bytes)?;
        s.fixup_slots = walk_fixup_payload(bytes, &segments, payload)?;
    }
    Ok(s)
}

/// Reads one `nlist_64` at `offset` (thin wrapper so the hot loop stays
/// allocation-free and branch-free beyond the bounds check).
#[inline]
fn pod_read_nlist(bytes: &[u8], offset: usize) -> Result<Nlist64, FormatError> {
    cursor::pod_read_unaligned_at::<Nlist64>(bytes, offset)
}

#[cfg(test)]
mod tests {
    use super::summarize;

    #[test]
    fn empty_and_tiny_inputs_error_not_panic() {
        assert!(summarize(&[]).is_err());
        assert!(summarize(&[0u8; 8]).is_err());
        assert!(summarize(&[0xffu8; 32]).is_err());
    }

    #[test]
    fn relocation_count_overflow_errors_not_panics() {
        // One LC_SEGMENT_64 carrying two sections: the first claims one
        // relocation (parseable in-file), the second claims u32::MAX, so
        // the running u32 total would overflow — the fuzz-found shape
        // (parse_any, `s.relocations += sect.nreloc`).
        let mut buf = vec![0u8; 32 + 72 + 2 * 80 + 8];
        let put = |buf: &mut [u8], off: usize, v: u32| {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        put(&mut buf, 0, 0xfeed_facf); // MH_MAGIC_64
        put(&mut buf, 4, 0x0100_000c); // CPU_TYPE_ARM64
        put(&mut buf, 12, 2); // MH_EXECUTE
        put(&mut buf, 16, 1); // ncmds
        put(&mut buf, 20, 72 + 2 * 80); // sizeofcmds
        let seg = 32;
        put(&mut buf, seg, 0x19); // LC_SEGMENT_64
        put(&mut buf, seg + 4, 72 + 2 * 80);
        put(&mut buf, seg + 64, 2); // nsects (after segname16 + 4×u64 + 2×u32)
        let sect1 = seg + 72;
        let trailing = buf.len() as u32 - 8;
        put(&mut buf, sect1 + 56, trailing); // reloff -> the trailing 8 bytes
        put(&mut buf, sect1 + 60, 1); // nreloc = 1
        let sect2 = sect1 + 80;
        put(&mut buf, sect2 + 60, u32::MAX); // nreloc = u32::MAX
        assert!(summarize(&buf).is_err());
    }
}
