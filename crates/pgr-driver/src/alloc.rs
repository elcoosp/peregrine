//! The §10.4 allocator seat — the process-wide global allocator the
//! shipped linker runs on.
//!
//! Plan fidelity: docs/TDD.md §10.4 — "`mimalloc` as the global allocator
//! (`mimalloc` crate, secure mode off)" — the §12 M4 scope row's allocator
//! edge ("disjoint-range emit + writer pool; mimalloc; `--time`
//! instrumentation"), the performance architecture doc §8's allocator row
//! ("Allocator: `mimalloc` (TDD §10.4). Re-measure on macOS in Year 1; the
//! paper's numbers are for Linux") and §6.5's output-buffer shape
//! ("mimalloc-backed; §10"). The M4 row landed without the edge — the only
//! mimalloc mention in the tree's history was the design record — so the
//! seat lands as the drift repair, the M130 pattern: the milestone rides
//! the row the plan named.
//!
//! The decisions the plan names, carried here:
//!
//! * **secure mode off** — the `secure` feature stays out of the
//!   dependency edge (TDD §10.4's parenthetical);
//! * **the v2 line** — the maintained mimalloc branch (the dependency
//!   edge's `v2` feature);
//! * **the linker binaries only** — the seat is a leaf-crate decision:
//!   the driver's library carries it for the `pgr` binary (and its own
//!   tests, benches and examples — every byte-identity gate now runs
//!   under the seat), the daemon's carries it for the resident `pgrd`.
//!   No library crate below them carries it, so a consumer embedding
//!   `pgr-core`/`pgr-verify` keeps their own allocator, and the read-side
//!   `pgr-verify` CLI stays on the system allocator (it is the verifier,
//!   not the linker the plan's allocator row names).
//!
//! The seat is behavior-neutral by contract (§4.3 determinism, §5 rule 8
//! "determinism is a performance feature"): a global allocator names
//! where bytes live, never what they are. The neutrality gates ride
//! `tests/m4_allocator.rs` — the double link, the cached-vs-uncached pair
//! and the strict verifier under the seat — and every pre-existing
//! byte-identity gate in the tree runs under it from this module's
//! inclusion in the library.

use mimalloc::MiMalloc;

/// The seat's own name — the plan's allocator (TDD §10.4), the
/// compile-surface the gate matrix reads.
pub const SEAT_NAME: &str = "mimalloc";

#[global_allocator]
static SEAT: MiMalloc = MiMalloc;
