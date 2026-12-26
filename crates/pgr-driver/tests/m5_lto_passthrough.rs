//! M5 row — the driver's LTO pass-through face end to end: a bitcode
//! input rides `pgr -r` as the whole-file `__LLVM,__bitcode` carrier
//! (TDD §12's M5 row, the "LTO object pass-through" noun; the scope line
//! "bitcode/LTO object lowering (pass-through only)" — the lowering is
//! the non-goal, the bytes ride), while a final output keeps the M6
//! refusal with the `-r` fix named (the execution seam is still roadmap —
//! the README's "Still on the roadmap" row).
//!
//! The spawn gates run the real binary (`CARGO_BIN_EXE_pgr`): the argv
//! face is the external interface the plan assigns, the strict verifier
//! is the read-side contract.

use std::path::{Path, PathBuf};
use std::process::Command;

use pgr_verify::{Options as VerifyOptions, verify};

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pgr-m5-lto-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch dir builds");
    dir
}

/// One arm64 object: `_main` over a `ret`, the hello-main shape.
fn hello_main(dir: &Path) -> PathBuf {
    let mut b = pgr_fixtures::ObjectBuilder::new("hello_main.o");
    let text = b.add_section(pgr_fixtures::ObjectSection::text(
        "__text",
        vec![0xC0, 0x03, 0x5F, 0xD6], // ret
        vec![],
    ));
    b.add_symbol(pgr_fixtures::ObjectSymbol::Defined {
        name: "_main".into(),
        section_index: text,
        value: 0,
        weak: false,
    });
    let p = dir.join("hello_main.o");
    std::fs::write(&p, b.build().unwrap()).expect("the object writes");
    p
}

/// A real bitcode file (the fixture bytes — rustc `--emit=llvm-bc`
/// output, the raw `BC\xC0\xDE` magic).
fn hello_bc(dir: &Path) -> PathBuf {
    let p = dir.join("hello.bc");
    std::fs::write(&p, pgr_fixtures::bitcode::hello_bc()).expect("the bitcode writes");
    p
}

fn spawn_pgr(argv: &[&str]) -> (Option<i32>, String, Vec<u8>) {
    let out = Command::new(env!("CARGO_BIN_EXE_pgr"))
        .args(argv)
        .output()
        .expect("the pgr binary spawns");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.stdout,
    )
}

/// The `__LLVM,__bitcode` sections of a Mach-O image: `(offset, size)`.
fn bitcode_sections(bytes: &[u8]) -> Vec<(u64, u64)> {
    let header =
        pgr_format::MachHeader64::parse(bytes).expect("the output parses as a Mach-O header");
    let mut out = Vec::new();
    let mut cmds = pgr_format::LoadCommandIter::new(
        bytes,
        pgr_format::MachHeader64::SIZE,
        header.ncmds,
        header.sizeofcmds,
    )
    .expect("the load commands walk");
    while let Ok(Some(cmd)) = cmds.next_command() {
        if cmd.kind != pgr_format::LoadCommandKind::Segment64 {
            continue;
        }
        let Ok(seg) = pgr_format::SegmentCommand64::parse(cmd.bytes, 0) else {
            continue;
        };
        let Ok(sects) = seg.sections(bytes, cmd.offset + pgr_format::SegmentCommand64::SIZE) else {
            continue;
        };
        for s in sects {
            let seg_name = cstr(&s.segname);
            let sect_name = cstr(&s.sectname);
            if seg_name == "__LLVM" && sect_name == "__bitcode" {
                out.push((u64::from(s.offset), s.size));
            }
        }
    }
    out
}

fn cstr(field: &[u8; 16]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn strict(image: &[u8]) {
    let opts = VerifyOptions::default();
    let report = verify(image, &opts);
    let errors: Vec<String> = report
        .issues
        .iter()
        .filter(|i| i.severity == pgr_verify::Severity::Error)
        .map(|i| format!("{}: {}", i.code.as_str(), i.message))
        .collect();
    assert!(report.is_ok(&opts), "the image strict-verifies: {errors:?}");
}

/// The e2e pass-through: `pgr -r hello.bc hello_main.o -o out.o` runs
/// (exit 0), the output carries the bitcode bytes verbatim, and the
/// image strict-verifies (the `lto` family reads the producer's own
/// output clean).
#[test]
fn pgr_r_carries_a_bitcode_input_end_to_end() {
    let dir = scratch("carry");
    let obj = hello_main(&dir);
    let bc = hello_bc(&dir);
    let out = dir.join("out.o");
    let bc_arg = bc.display().to_string();
    let obj_arg = obj.display().to_string();
    let out_arg = out.display().to_string();
    let argv = [
        "-r",
        bc_arg.as_str(),
        obj_arg.as_str(),
        "-o",
        out_arg.as_str(),
    ];
    let (code, stderr, _) = spawn_pgr(&argv);
    assert_eq!(code, Some(0), "the pass-through link runs: {stderr}");

    let image = std::fs::read(&out).expect("the output reads");
    let mut sections = bitcode_sections(&image);
    assert_eq!(sections.len(), 1, "one carrier section rides");
    let (offset, size) = sections.remove(0);
    let start = usize::try_from(offset).expect("offset fits");
    let end = start + usize::try_from(size).expect("size fits");
    assert_eq!(&image[start..end], pgr_fixtures::bitcode::hello_bc());
    strict(&image);
}

/// The refusal face: a bitcode input on a final output (the default
/// executable kind) refuses with the `-r` fix named — the execution
/// seam stays roadmap. A `-dylib` link refuses the same way.
#[test]
fn a_final_output_still_refuses_bitcode_with_the_r_fix_named() {
    let dir = scratch("refuse");
    let bc = hello_bc(&dir);
    let out = dir.join("out.bin");
    let bc_arg = bc.display().to_string();
    let out_arg = out.display().to_string();

    let (code, stderr, _) = spawn_pgr(&[bc_arg.as_str(), "-o", out_arg.as_str()]);
    assert_ne!(code, Some(0), "the executable link refuses bitcode");
    assert!(
        stderr.contains("LLVM bitcode") && stderr.contains("-r"),
        "the refusal names the carrier face: {stderr}"
    );
    assert!(
        stderr.contains("-fno-lto"),
        "the refusal names the fix: {stderr}"
    );

    let dylib_out = dir.join("libout.dylib");
    let (code, stderr, _) = spawn_pgr(&[
        "-dylib",
        bc_arg.as_str(),
        "-o",
        dylib_out.display().to_string().as_str(),
    ]);
    assert_ne!(code, Some(0), "the dylib link refuses bitcode");
    assert!(
        stderr.contains("-r"),
        "the dylib refusal names the fix: {stderr}"
    );
}

/// The default face: a corpus without bitcode inputs plans no `__LLVM`
/// segment — the object below is the M10 reloc shape, no carrier.
#[test]
fn a_bitcode_free_object_stays_carrier_free() {
    let dir = scratch("default");
    let obj = hello_main(&dir);
    let out = dir.join("out.o");
    let obj_arg = obj.display().to_string();
    let (code, stderr, _) = spawn_pgr(&[
        "-r",
        obj_arg.as_str(),
        "-o",
        out.display().to_string().as_str(),
    ]);
    assert_eq!(code, Some(0), "the plain reloc link runs: {stderr}");
    let image = std::fs::read(&out).expect("the output reads");
    assert!(
        bitcode_sections(&image).is_empty(),
        "no carrier section without a bitcode input"
    );
    strict(&image);
}
