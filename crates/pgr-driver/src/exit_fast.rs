//! D11 — free at exit (perf doc §3 D11, realized over §6's platform
//! table row *"Exit: `_exit` after writers join and the signature is
//! closed"*): *"After the writers join, `_exit` without teardown."* The
//! arenas and the emit buffer die with the process instead of dropping
//! byte by byte — mold's paper names the same trick (TDD §2.1.1's
//! borrow matrix carries it as "optional, M5"), and the two-process
//! fork that hides teardown stays the fallback (nothing here needs it).
//!
//! The seam is the binary's run tail and nobody else's. Every product
//! the link owes — the image (renamed into place), the dependency
//! record, the map, the record sidecar, the reports, the summary line —
//! is durable *before* the call, so the process's own teardown is the
//! only thing skipped. [`finish`] flushes stdio first (the summary line
//! is the run's last word), then ends the process with the given code.
//! Library consumers never meet it: [`run`](crate::run) returns its
//! outcome normally and the caller owns the process.
//!
//! The default keeps every pre-D11 link byte-identical and every exit
//! code identical — the process lifetime is the only observable that
//! changes (the arenas' drops: tens of ms at gigabyte scale, D11's own
//! premise; the `exit_fast` bench prices the drop the seam skips).

/// The binary tail's exit: flush stdout and stderr (the run's last
/// words — the summary line, the diagnostics), then end the process
/// with `code` without running the arena teardown. Every product the
/// link owes is durable before this runs; the flush is the contract
/// that the faces printed before the process vanished.
pub fn finish(code: u8) -> ! {
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let _ = std::io::Write::flush(&mut std::io::stderr());
    std::process::exit(i32::from(code));
}
