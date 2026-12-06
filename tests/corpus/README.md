# The recorded corpus

The real-app linker corpus — the A1 corpus gate's artifacts, produced by
`xtask corpus record` on the Apple rig and replayed by
`xtask corpus replay`. The rig records what the Apple toolchain
**actually passes its linker** when it builds the pinned
`apple/sample-food-truck` sample, so compatibility work is proven
against real invocations instead of synthetic shapes.

## Layout

```
tests/corpus/
├── README.md            this file (the only committed artifact by default)
└── foodtruck/           the Food Truck corpus (`xtask corpus record --out`)
    ├── link-0000.json   one snapshot per linker invocation, in capture order
    ├── link-0001.json   — argv, cwd, env, and the copied transient inputs
    ├── inputs/          the captured `@response` / `-filelist` bytes
    │   └── link-0000-response-0-FoodTruck.LinkResponse.args
    ├── pgr-corpus-shim  the generated linker shim (a per-record artifact,
    │   │                machine paths inside — never committed)
    │   └── build/       the checkout (`checkout/`) and `DerivedData/`
    │                    the replay needs to resolve the recorded paths
    └── replay/          the replay outputs (`ld/`, `pgr/`)
```

The `build/` and `replay/` subtrees are machine-local working areas
(gitignored); the `link-*.json` documents and their `inputs/` copies are
the corpus itself — relocatable as a unit, every copy path inside the
JSON is snapshot-relative.

## Record (macOS rig)

```sh
cargo run -p xtask -- corpus record
# snapshot dir, repo, ref, project, scheme, SDK, arch, config are flags;
# the defaults are the plan's pinned values:
#   --out tests/corpus/foodtruck
#   --repo https://github.com/apple/sample-food-truck
#   --ref 3954a769e99f
#   --sdk iphonesimulator --arch arm64 --config Debug
```

The build runs with `LD=<shim>` and `OTHER_LDFLAGS=-fuse-ld=<shim>`;
the shim snapshots every linker invocation (argv, cwd, env, copies of
the transient `@response` / `-filelist` inputs) and then execs the real
`ld`, so the build proceeds unmodified while the corpus fills.

## Replay (the gate)

```sh
cargo run -p xtask -- corpus replay --dir tests/corpus/foodtruck --linker ld
```

The A1 gate: every recorded invocation reproduces, and each reproduced
binary rides `codesign --verify --deep --strict` clean. `--linker pgr`
runs the same invocations through Peregrine's own driver — the A2
app-state gate's input (its verdict — `pgr-verify --strict`, the
simulator boot, the double-link byte-identity — rides that gate). On a
non-macOS host the codesign stage skips with a named marker; the gate
itself runs on the Apple rig.
