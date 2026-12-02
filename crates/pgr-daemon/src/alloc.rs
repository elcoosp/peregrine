//! The §10.4 allocator seat — the process-wide global allocator the
//! resident linker runs on (the one-shot driver's seat,
//! `pgr_driver::alloc`, one binary over).
//!
//! Plan fidelity: docs/TDD.md §10.4 — "`mimalloc` as the global allocator
//! (`mimalloc` crate, secure mode off)" — the §12 M4 scope row's allocator
//! edge, the performance architecture doc §8's allocator row, and §7.2's
//! resident-server shape: `pgrd` keeps the interner, the parsed state and
//! the output buffer alive across links (the §10.4 M8 row's
//! "page-fault cost eliminated (buffer reuse)"), so the resident process
//! is where the allocator's multi-link residency story actually runs.
//!
//! The decisions are the driver seat's, carried verbatim: **secure mode
//! off**, **the v2 line**, **the linker binaries only**. This module rides
//! the `pgrd` binary's own module tree — the daemon's library stays
//! seat-free (the driver links that library, and a binary's dependency
//! graph may name the global allocator exactly once), so a consumer
//! embedding the daemon client keeps their own allocator. The resident
//! lane's byte-identity contract (the M8/M81 parity gates: resident
//! output byte-identical to one-shot in deterministic mode) rides
//! unchanged — a global allocator names where bytes live, never what
//! they are.

use mimalloc::MiMalloc;

#[global_allocator]
static SEAT: MiMalloc = MiMalloc;
