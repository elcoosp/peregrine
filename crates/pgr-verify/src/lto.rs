//! M5 row: the LTO pass-through carrier's read-side backstop — the
//! `__LLVM,__bitcode` section the relocatable output carries (the input
//! bitcode's bytes, verbatim; the M5-row noun "LTO object pass-through",
//! the scope line "bitcode/LTO object lowering (pass-through only)") must
//! carry a LLVM bitcode container's magic. The consumer of the carried
//! bytes (`llvm-dis`, the LTO backend, the bitcode bundle reader) keys on
//! the leading magic; a section that names the carrier pair but does not
//! carry bitcode is the malformed shape the producer never writes (the
//! M115/M118/M119 read-side-backstop pattern: the gate reports regardless
//! of how the section was produced).
//!
//! The prefix is the whole honest gate: the carrier is a byte window by
//! contract — the bytes' content beyond the magic is the consumer's own
//! business (validating the bitstream would be the lowering the plan
//! scopes out).

use crate::{Code, Issue, Report};
use pgr_format::bitcode::{BITCODE_MAGIC, BITCODE_WRAPPER_MAGIC};

/// Validates the image's LTO pass-through carriers: every
/// `__LLVM,__bitcode` section carries a LLVM bitcode container's magic
/// (raw `BC\xC0\xDE` or the `0x0B17C0DE` wrapper) and is large enough to
/// carry one. Runs on every image kind — the carrier's subject face is
/// the relocatable object (`-r`), where the producer's emit-side gate
/// (the parse-slot carrier builder) mirrors this check.
pub(crate) fn check_lto_bitcode(bytes: &[u8], report: &mut Report) {
    let Ok(hdr) = pgr_format::MachHeader64::parse(bytes) else {
        return; // the header gate reports its own issue
    };
    let Ok(mut it) = pgr_format::LoadCommandIter::new(
        bytes,
        pgr_format::MachHeader64::SIZE,
        hdr.ncmds,
        hdr.sizeofcmds,
    ) else {
        return;
    };
    while let Ok(Some(cmd)) = it.next_command() {
        if cmd.kind != pgr_format::LoadCommandKind::Segment64 {
            continue;
        }
        let Ok(seg) = pgr_format::SegmentCommand64::parse(cmd.bytes, 0) else {
            continue; // the segment/section shape gates ride `segments`
        };
        let Ok(sects) = seg.sections(bytes, cmd.offset + pgr_format::SegmentCommand64::SIZE) else {
            continue;
        };
        for s in sects {
            if cstr(&s.segname) != "__LLVM" || cstr(&s.sectname) != "__bitcode" {
                continue;
            }
            let offset = u64::from(s.offset);
            let size = s.size;
            let payload = bytes
                .get(offset as usize..)
                .and_then(|tail| tail.get(..size as usize));
            let carries = payload.is_some_and(|p| {
                (p.len() >= BITCODE_MAGIC.len() && p.starts_with(&BITCODE_MAGIC))
                    || (p.len() >= BITCODE_WRAPPER_MAGIC.len()
                        && p.starts_with(&BITCODE_WRAPPER_MAGIC))
            });
            if !carries {
                report.issues.push(Issue::error(
                    Code::LtoBitcode,
                    format!(
                        "LTO pass-through carrier section __LLVM,__bitcode (offset \
                         {offset:#x}, size {size}) does not carry a LLVM bitcode container's \
                         magic (raw `BC\\xC0\\xDE` or the `0x0B17C0DE` wrapper) — the carrier \
                         is a byte window the consumer reads from its head; relink the image \
                         (the producer's carrier builder admits bitcode magic only)"
                    ),
                    Some(offset),
                ));
            }
        }
    }
}

/// One NUL-terminated 16-byte section-name field, as a string.
fn cstr(field: &[u8; 16]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::check_lto_bitcode;
    use crate::{Code, Options, Report, verify};

    /// A well-formed `MH_OBJECT` image with an `__LLVM,__bitcode` section
    /// whose payload carries the raw magic: the walk reports nothing.
    #[test]
    fn a_real_carrier_reports_nothing() {
        let image = carrier_image(&magic_body());
        let mut report = Report::default();
        check_lto_bitcode(&image, &mut report);
        assert!(
            report.issues.iter().all(|i| i.code != Code::LtoBitcode),
            "the real carrier reports nothing: {:?}",
            report.issues
        );
    }

    /// A carrier section whose payload does not carry the magic reports
    /// — the malformed shape the producer never writes still reports
    /// (the read-side-backstop premise).
    #[test]
    fn a_non_bitcode_carrier_reports() {
        let image = carrier_image(&[0x00; 32]);
        let mut report = Report::default();
        check_lto_bitcode(&image, &mut report);
        let hit = report
            .issues
            .iter()
            .find(|i| i.code == Code::LtoBitcode)
            .expect("the malformed carrier reports");
        assert!(hit.message.contains("__LLVM,__bitcode"));
    }

    /// A truncated carrier (the section names a size the file does not
    /// carry) reports the same family.
    #[test]
    fn a_truncated_carrier_reports() {
        let image = carrier_image(&magic_body());
        let mut report = Report::default();
        check_lto_bitcode(&image[..image.len() - 8], &mut report);
        assert!(
            report.issues.iter().any(|i| i.code == Code::LtoBitcode),
            "the truncated carrier reports"
        );
    }

    /// The full strict engine on a real pass-through image: the
    /// `structure` family's contract plus this family, no errors.
    #[test]
    fn the_strict_engine_admits_a_real_carrier() {
        let image = carrier_image(&magic_body());
        let report = verify(&image, &Options::default());
        assert!(
            report.issues.iter().all(|i| i.code != Code::LtoBitcode),
            "the strict engine's carrier face reports nothing"
        );
    }

    fn magic_body() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&pgr_format::bitcode::BITCODE_MAGIC);
        v.extend_from_slice(&[0x35, 0x14, 0x00, 0x00]);
        v
    }

    /// Builds a minimal `MH_OBJECT` arm64 image carrying one
    /// `__LLVM,__bitcode` section with `payload`.
    fn carrier_image(payload: &[u8]) -> Vec<u8> {
        use pgr_format::consts::{
            CPU_SUBTYPE_ARM64_ALL, CPU_TYPE_ARM64, LC_SEGMENT_64, MH_MAGIC_64, MH_OBJECT, S_REGULAR,
        };
        let seg = b"__LLVM\0\0\0\0\0\0\0\0\0\0";
        let sect = b"__bitcode\0\0\0\0\0\0\0";
        // Header (32) + one segment command (72) + one section record (80)
        // = 184; the payload follows, 8-aligned.
        let header_size = 32usize;
        let cmd_size = 72usize;
        let sect_size = 80usize;
        let payload_off = header_size + cmd_size + sect_size;
        let mut image = Vec::new();
        image.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        image.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        image.extend_from_slice(&CPU_SUBTYPE_ARM64_ALL.to_le_bytes());
        image.extend_from_slice(&MH_OBJECT.to_le_bytes());
        image.extend_from_slice(&1u32.to_le_bytes()); // ncmds
        image.extend_from_slice(&(cmd_size as u32).to_le_bytes()); // sizeofcmds
        image.extend_from_slice(&0u32.to_le_bytes()); // flags
        image.extend_from_slice(&0u32.to_le_bytes()); // reserved
        // segment_command_64
        image.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        image.extend_from_slice(&(cmd_size as u32).to_le_bytes());
        image.extend_from_slice(seg);
        image.extend_from_slice(&0u64.to_le_bytes()); // vmaddr
        image.extend_from_slice(&(payload.len() as u64).to_le_bytes()); // vmsize
        image.extend_from_slice(&(payload_off as u64).to_le_bytes()); // fileoff
        image.extend_from_slice(&(payload.len() as u64).to_le_bytes()); // filesize
        image.extend_from_slice(&7u32.to_le_bytes()); // maxprot rwx
        image.extend_from_slice(&5u32.to_le_bytes()); // initprot r-x
        image.extend_from_slice(&1u32.to_le_bytes()); // nsects
        image.extend_from_slice(&0u32.to_le_bytes()); // flags
        // section_64
        image.extend_from_slice(sect);
        image.extend_from_slice(seg);
        image.extend_from_slice(&(payload_off as u64).to_le_bytes()); // addr
        image.extend_from_slice(&(payload.len() as u64).to_le_bytes()); // size
        image.extend_from_slice(&(payload_off as u32).to_le_bytes()); // offset
        image.extend_from_slice(&2u32.to_le_bytes()); // align 2^2
        image.extend_from_slice(&0u32.to_le_bytes()); // reloff
        image.extend_from_slice(&0u32.to_le_bytes()); // nreloc
        image.extend_from_slice(&S_REGULAR.to_le_bytes());
        image.extend_from_slice(&[0u8; 12]); // reserved1..3
        image.extend_from_slice(payload);
        image
    }
}
