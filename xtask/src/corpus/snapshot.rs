//! The corpus snapshot: the schema one linker invocation records into
//! (the A1 gate's `link-*.json` documents), the capture that writes
//! them, and the materialization the replay reads them back through.
//!
//! The schema pins what the plan names: **argv, cwd, env, plus copies
//! of the transient `@response` / `-filelist` inputs** — the inputs a
//! build system deletes after the link, whose bytes the corpus must
//! carry or the replay could not reconstruct the link. Copies ride the
//! snapshot directory's `inputs/` subtree with the snapshot's index in
//! the file name; the JSON names each copy relative to the snapshot
//! directory, so a recorded corpus is relocatable as a unit.
//!
//! Slot numbering: one `link-NNNN.json` per linker invocation, the
//! index claimed by exclusive file creation (create-new is the only
//! race-free primitive `#![forbid(unsafe_code)]` code has) — parallel
//! Xcode targets each claim their own slot, no index is ever written
//! twice, and the replay walks the documents in index order.

use std::fs;
use std::path::{Path, PathBuf};

use crate::corpus::json::Json;

/// The schema tag every snapshot document carries — a reader that sees
/// another tag refuses instead of guessing.
pub const SNAPSHOT_SCHEMA: &str = "pgr-corpus-link-v1";

/// The default snapshot directory the record writes and the replay
/// reads — the A1 gate's own path (`tests/corpus/foodtruck`).
pub const DEFAULT_CORPUS_DIR: &str = "tests/corpus/foodtruck";

/// The pinned Food Truck sample the record clones.
pub const FOOD_TRUCK_REPO: &str = "https://github.com/apple/sample-food-truck";

/// The pinned commit the record checks out (the plan's `@3954a769e99f`).
pub const FOOD_TRUCK_REF: &str = "3954a769e99f";

/// The highest index the capture claims before refusing — a corpus of
/// ten thousand linker invocations is not a link, it is a build system
/// gone wrong, and the refusal says so.
const MAX_SNAPSHOTS: u32 = 10_000;

/// One captured transient input: the argv token that referenced it, the
/// original path the build system later deletes, the copy the snapshot
/// directory carries, and the copy's byte count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedInput {
    /// The argv token that referenced the input, verbatim — a response
    /// file's token carries its leading `@`, a filelist's token carries
    /// any `,dir` suffix ld64's `-filelist` grammar allows.
    pub reference: String,
    /// The path the token named (a response file's path without the
    /// `@`; a filelist's path without the suffix) — the transient file.
    pub original_path: PathBuf,
    /// The token's tail after the path (a filelist's `,dir` base-dir
    /// suffix, or empty) — the replay reconstructs the token from the
    /// materialized copy plus this tail.
    pub suffix: Option<String>,
    /// The copy's path relative to the snapshot directory.
    pub copy: PathBuf,
    /// The copy's byte count (0 when the read failed).
    pub bytes: usize,
    /// The read refusal when the transient input could not be copied —
    /// the replay refuses that snapshot with this message instead of
    /// guessing at the missing bytes.
    pub read_error: Option<String>,
}

/// One recorded linker invocation — the document one `link-NNNN.json`
/// carries, and the unit the replay walks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkSnapshot {
    /// The invocation's slot (the `NNNN` in the file name).
    pub index: u32,
    /// The linker's argument vector, program name excluded (the shim's
    /// own path never rides — the replay names the linker it replays
    /// with).
    pub argv: Vec<String>,
    /// The working directory the linker ran in (relative `-filelist`
    /// entries resolve against it — the replay chdirs there first).
    pub cwd: PathBuf,
    /// The environment, sorted by name (duplicates collapse last-wins —
    /// `std::env::vars` can repeat a name on Unix).
    pub env: Vec<(String, String)>,
    /// The captured `@response` inputs, in argv order.
    pub response_files: Vec<CapturedInput>,
    /// The captured `-filelist` inputs, in argv order.
    pub filelists: Vec<CapturedInput>,
}

/// One snapshot refusal: the filesystem's, the schema reader's, or the
/// capture cap's.
#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    /// The filesystem refused (the context names the file).
    #[error("corpus snapshot {context}: {detail}")]
    Io {
        /// What the refusal touched.
        context: String,
        /// The underlying refusal.
        detail: String,
    },
    /// The document is not the schema at this byte.
    #[error("corpus snapshot JSON at byte {at}: {detail}")]
    Syntax {
        /// The byte the reader died at.
        at: usize,
        /// What the reader expected there.
        detail: String,
    },
    /// A required field is missing, mistyped, or out of range.
    #[error("corpus snapshot field `{name}`: {detail}")]
    Field {
        /// The offending field.
        name: &'static str,
        /// What the field required.
        detail: String,
    },
}

impl From<crate::corpus::json::JsonError> for SnapshotError {
    fn from(e: crate::corpus::json::JsonError) -> Self {
        SnapshotError::Syntax {
            at: e.at,
            detail: e.detail,
        }
    }
}

impl LinkSnapshot {
    /// Writes the deterministic compact document (fixed key order — two
    /// captures of the same invocation write byte-identical files).
    #[must_use]
    pub fn to_json(&self) -> String {
        let env = Json::Obj(
            self.env
                .iter()
                .map(|(k, v)| (k.clone(), Json::Str(v.clone())))
                .collect(),
        );
        let argv = Json::Arr(
            self.argv
                .iter()
                .map(|t| Json::Str(t.clone()))
                .collect::<Vec<_>>(),
        );
        let inputs = |list: &[CapturedInput]| -> Json {
            Json::Arr(
                list.iter()
                    .map(|c| {
                        let mut fields = vec![
                            ("reference".to_string(), Json::Str(c.reference.clone())),
                            (
                                "path".to_string(),
                                Json::Str(c.original_path.display().to_string()),
                            ),
                            ("copy".to_string(), Json::Str(c.copy.display().to_string())),
                            ("bytes".to_string(), Json::Int(c.bytes as i64)),
                        ];
                        if let Some(suffix) = &c.suffix {
                            fields.push(("suffix".to_string(), Json::Str(suffix.clone())));
                        }
                        if let Some(err) = &c.read_error {
                            fields.push(("read_error".to_string(), Json::Str(err.clone())));
                        }
                        Json::Obj(fields)
                    })
                    .collect(),
            )
        };
        Json::Obj(vec![
            ("schema".to_string(), Json::Str(SNAPSHOT_SCHEMA.to_string())),
            ("index".to_string(), Json::Int(i64::from(self.index))),
            ("argv".to_string(), argv),
            ("cwd".to_string(), Json::Str(self.cwd.display().to_string())),
            ("env".to_string(), env),
            ("response_files".to_string(), inputs(&self.response_files)),
            ("filelists".to_string(), inputs(&self.filelists)),
        ])
        .write()
    }

    /// Reads one document back — the schema tag, every field's shape and
    /// the copy paths' containment (a `copy` that escapes the snapshot
    /// directory refuses: the corpus is hostile input like any other).
    ///
    /// # Errors
    /// A [`SnapshotError`] naming the field, when the document is not
    /// the schema.
    pub fn from_json(text: &str) -> Result<LinkSnapshot, SnapshotError> {
        let doc = Json::parse(text)?;
        let schema = field_str(&doc, "schema")?;
        if schema != SNAPSHOT_SCHEMA {
            return Err(SnapshotError::Field {
                name: "schema",
                detail: format!(
                    "`{schema}` is not the rig's schema (`{SNAPSHOT_SCHEMA}`) — the document \
                     was written by another writer"
                ),
            });
        }
        let index = doc
            .get("index")
            .and_then(Json::as_int)
            .ok_or(SnapshotError::Field {
                name: "index",
                detail: "an integer is required".to_string(),
            })?;
        if !(0..=i64::from(MAX_SNAPSHOTS)).contains(&index) {
            return Err(SnapshotError::Field {
                name: "index",
                detail: format!("{index} is out of the slot range (0..{MAX_SNAPSHOTS})"),
            });
        }
        let argv = field_str_array(&doc, "argv")?;
        let cwd = PathBuf::from(field_str(&doc, "cwd")?);
        let env = field_env(&doc)?;
        let response_files = field_inputs(&doc, "response_files")?;
        let filelists = field_inputs(&doc, "filelists")?;
        Ok(LinkSnapshot {
            index: index as u32,
            argv,
            cwd,
            env,
            response_files,
            filelists,
        })
    }
}

/// Reads one string field out of the document.
fn field_str(doc: &Json, name: &'static str) -> Result<String, SnapshotError> {
    doc.get(name)
        .and_then(Json::as_str)
        .map(str::to_string)
        .ok_or(SnapshotError::Field {
            name,
            detail: "a string is required".to_string(),
        })
}

/// Reads one array-of-strings field.
fn field_str_array(doc: &Json, name: &'static str) -> Result<Vec<String>, SnapshotError> {
    let items = doc
        .get(name)
        .and_then(Json::as_arr)
        .ok_or(SnapshotError::Field {
            name,
            detail: "an array of strings is required".to_string(),
        })?;
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_string)
                .ok_or(SnapshotError::Field {
                    name,
                    detail: "every element is a string".to_string(),
                })
        })
        .collect()
}

/// Reads the env object (sorted by name, duplicates collapse last-wins).
fn field_env(doc: &Json) -> Result<Vec<(String, String)>, SnapshotError> {
    let entries = doc
        .get("env")
        .and_then(Json::as_obj)
        .ok_or(SnapshotError::Field {
            name: "env",
            detail: "an object of strings is required".to_string(),
        })?;
    let mut env: Vec<(String, String)> = Vec::new();
    for (key, value) in entries {
        let Some(v) = value.as_str() else {
            return Err(SnapshotError::Field {
                name: "env",
                detail: format!("`{key}` carries a non-string value"),
            });
        };
        if let Some(slot) = env.iter_mut().find(|(k, _)| k == key) {
            slot.1 = v.to_string();
        } else {
            env.push((key.clone(), v.to_string()));
        }
    }
    env.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(env)
}

/// Reads one captured-input array (the copy path must stay inside the
/// snapshot directory).
fn field_inputs(doc: &Json, name: &'static str) -> Result<Vec<CapturedInput>, SnapshotError> {
    let empty = Vec::new();
    let items = doc.get(name).and_then(Json::as_arr).unwrap_or(&empty);
    items
        .iter()
        .map(|item| {
            let reference = item
                .get("reference")
                .and_then(Json::as_str)
                .ok_or(SnapshotError::Field {
                    name,
                    detail: "every input names its `reference` token".to_string(),
                })?
                .to_string();
            let original_path = PathBuf::from(item.get("path").and_then(Json::as_str).ok_or(
                SnapshotError::Field {
                    name,
                    detail: "every input names its transient `path`".to_string(),
                },
            )?);
            let copy_text =
                item.get("copy")
                    .and_then(Json::as_str)
                    .ok_or(SnapshotError::Field {
                        name,
                        detail: "every input names its `copy`".to_string(),
                    })?;
            let copy = PathBuf::from(copy_text);
            if copy.is_absolute()
                || copy
                    .components()
                    .any(|c| c == std::path::Component::ParentDir)
            {
                return Err(SnapshotError::Field {
                    name,
                    detail: format!(
                        "`{copy_text}` escapes the snapshot directory (the copies are \
                         snapshot-relative)"
                    ),
                });
            }
            let bytes = item
                .get("bytes")
                .and_then(Json::as_int)
                .ok_or(SnapshotError::Field {
                    name,
                    detail: "every input records its `bytes`".to_string(),
                })?;
            if bytes < 0 {
                return Err(SnapshotError::Field {
                    name,
                    detail: "the byte count is not negative".to_string(),
                });
            }
            let suffix = item
                .get("suffix")
                .and_then(Json::as_str)
                .map(str::to_string);
            let read_error = item
                .get("read_error")
                .and_then(Json::as_str)
                .map(str::to_string);
            Ok(CapturedInput {
                reference,
                original_path,
                suffix,
                copy,
                bytes: bytes as usize,
                read_error,
            })
        })
        .collect()
}

/// Splits a `-filelist` token into its path and its `,dir` suffix — the
/// split rides the last comma, but only when the pre-comma part names
/// an existing file (a path may itself carry commas; the file that
/// exists wins).
#[must_use]
pub fn split_filelist_token(token: &str) -> (String, Option<String>) {
    match token.rsplit_once(',') {
        Some((path, suffix)) if Path::new(path).is_file() => {
            (path.to_string(), Some(suffix.to_string()))
        }
        _ => (token.to_string(), None),
    }
}

/// Claims the next free slot by exclusive creation — the only
/// race-free primitive safe Rust carries; parallel linker invocations
/// each claim their own slot and no index is written twice.
///
/// # Errors
/// The filesystem's refusal, or the slot cap's ([`MAX_SNAPSHOTS`]).
fn claim_slot(dir: &Path) -> Result<(u32, PathBuf), SnapshotError> {
    for index in 0..=MAX_SNAPSHOTS {
        let path = dir.join(format!("link-{index:04}.json"));
        match fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
        {
            Ok(_) => return Ok((index, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(SnapshotError::Io {
                    context: format!("claiming {}", path.display()),
                    detail: e.to_string(),
                });
            }
        }
    }
    Err(SnapshotError::Io {
        context: "claiming a snapshot slot".to_string(),
        detail: format!(
            "the corpus already carries {MAX_SNAPSHOTS} snapshots — this is not a \
                         link, re-record with --force"
        ),
    })
}

/// Copies one transient input into the snapshot directory — the bytes
/// the build system deletes after the link, without which the replay
/// could not reconstruct the invocation. An unreadable input records
/// its refusal instead of failing the capture (the snapshot names the
/// hole; the replay refuses that snapshot with the same message).
fn capture_input(
    snap_dir: &Path,
    index: u32,
    kind: &str,
    ordinal: usize,
    reference: &str,
    original_path: &Path,
    suffix: Option<String>,
) -> CapturedInput {
    let basename = original_path.file_name().map_or_else(
        || "unnamed".to_string(),
        |n| n.to_string_lossy().to_string(),
    );
    let copy = PathBuf::from(format!(
        "inputs/link-{index:04}-{kind}-{ordinal}-{basename}"
    ));
    match fs::read(original_path) {
        Ok(bytes) => {
            let full = snap_dir.join(&copy);
            if let Some(parent) = full.parent() {
                let _ = fs::create_dir_all(parent);
            }
            match fs::write(&full, &bytes) {
                Ok(()) => CapturedInput {
                    reference: reference.to_string(),
                    original_path: original_path.to_path_buf(),
                    suffix,
                    copy,
                    bytes: bytes.len(),
                    read_error: None,
                },
                Err(e) => CapturedInput {
                    reference: reference.to_string(),
                    original_path: original_path.to_path_buf(),
                    suffix,
                    copy,
                    bytes: 0,
                    read_error: Some(format!("the copy failed: {e}")),
                },
            }
        }
        Err(e) => CapturedInput {
            reference: reference.to_string(),
            original_path: original_path.to_path_buf(),
            suffix,
            copy,
            bytes: 0,
            read_error: Some(format!("the input could not be read: {e}")),
        },
    }
}

/// Whether an argv token is a dyld runtime search-path placeholder rather
/// than an `@response` file. `@rpath/`, `@loader_path/`, `@executable_path/`
/// name install-name/reexport references the linker resolves through its
/// `-rpath` search paths at link time — not transient files to copy. The
/// capture must pass them through verbatim (Xcode 26's `ENABLE_DEBUG_DYLIB`
/// links reference `@rpath/<Target>.debug.dylib` this way).
fn is_dyld_placeholder(token: &str) -> bool {
    token.starts_with("@rpath/")
        || token.starts_with("@loader_path/")
        || token.starts_with("@executable_path/")
}

/// Scans the argv for the transient inputs the schema captures: every
/// `@response` token and every `-filelist <token>` pair.
fn scan_transient_inputs(
    snap_dir: &Path,
    index: u32,
    argv: &[String],
) -> (Vec<CapturedInput>, Vec<CapturedInput>) {
    let mut response_files = Vec::new();
    let mut filelists = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let token = &argv[i];
        if let Some(path) = token.strip_prefix('@') {
            if !path.is_empty() && !is_dyld_placeholder(token) {
                response_files.push(capture_input(
                    snap_dir,
                    index,
                    "response",
                    response_files.len(),
                    token,
                    Path::new(path),
                    None,
                ));
            }
        } else if token == "-filelist" {
            if let Some(next) = argv.get(i + 1) {
                let (path, suffix) = split_filelist_token(next);
                filelists.push(capture_input(
                    snap_dir,
                    index,
                    "filelist",
                    filelists.len(),
                    next,
                    Path::new(&path),
                    suffix,
                ));
            }
        }
        i += 1;
    }
    (response_files, filelists)
}

/// Captures one linker invocation: claims the slot, copies the
/// transient inputs, writes `link-NNNN.json` — the shim calls this for
/// every invocation the build runs, and the replay reads the corpus
/// back through [`list_snapshots`].
///
/// # Errors
/// The slot claim's or the write's [`SnapshotError`].
pub fn capture_invocation(
    snap_dir: &Path,
    argv: &[String],
    cwd: &Path,
    env: &[(String, String)],
) -> Result<PathBuf, SnapshotError> {
    fs::create_dir_all(snap_dir).map_err(|e| SnapshotError::Io {
        context: format!("creating {}", snap_dir.display()),
        detail: e.to_string(),
    })?;
    let (index, path) = claim_slot(snap_dir)?;
    let (response_files, filelists) = scan_transient_inputs(snap_dir, index, argv);
    let mut env = env.to_vec();
    env.sort_by(|a, b| a.0.cmp(&b.0));
    env.dedup_by(|a, b| a.0 == b.0);
    let snapshot = LinkSnapshot {
        index,
        argv: argv.to_vec(),
        cwd: cwd.to_path_buf(),
        env,
        response_files,
        filelists,
    };
    fs::write(&path, snapshot.to_json()).map_err(|e| SnapshotError::Io {
        context: format!("writing {}", path.display()),
        detail: e.to_string(),
    })?;
    Ok(path)
}

/// Lists the snapshot documents in index order — the replay's walk.
///
/// # Errors
/// The directory read's [`SnapshotError`].
pub fn list_snapshots(snap_dir: &Path) -> Result<Vec<PathBuf>, SnapshotError> {
    let entries = fs::read_dir(snap_dir).map_err(|e| SnapshotError::Io {
        context: format!("reading {}", snap_dir.display()),
        detail: e.to_string(),
    })?;
    let mut named: Vec<(u32, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix("link-") else {
            continue;
        };
        let Some(numeral) = rest.strip_suffix(".json") else {
            continue;
        };
        if let Ok(index) = numeral.parse::<u32>() {
            named.push((index, entry.path()));
        }
    }
    named.sort_by_key(|(index, path)| (*index, path.clone()));
    Ok(named.into_iter().map(|(_, path)| path).collect())
}

/// Materializes one snapshot's recorded copies into the replay's input
/// directory — fresh files the replayed linker reads instead of the
/// (long-deleted) transient originals. Returns the argv token to
/// rewritten-path pairs [`replay_argv`] splices in.
///
/// # Errors
/// A recorded [`CapturedInput::read_error`] (the capture named the
/// hole), or the copy's filesystem refusal.
pub fn materialize_inputs(
    snapshot: &LinkSnapshot,
    snap_dir: &Path,
    inputs_dir: &Path,
) -> Result<Vec<(String, PathBuf)>, SnapshotError> {
    fs::create_dir_all(inputs_dir).map_err(|e| SnapshotError::Io {
        context: format!("creating {}", inputs_dir.display()),
        detail: e.to_string(),
    })?;
    let mut materialized = Vec::new();
    for captured in snapshot
        .response_files
        .iter()
        .chain(snapshot.filelists.iter())
    {
        if let Some(err) = &captured.read_error {
            return Err(SnapshotError::Field {
                name: "read_error",
                detail: format!(
                    "link-{index:04} recorded `{reference}` as unreadable: {err}",
                    index = snapshot.index,
                    reference = captured.reference
                ),
            });
        }
        let source = snap_dir.join(&captured.copy);
        let target = inputs_dir.join(captured.copy.file_name().map_or_else(
            || "unnamed".to_string(),
            |n| n.to_string_lossy().to_string(),
        ));
        fs::copy(&source, &target).map_err(|e| SnapshotError::Io {
            context: format!("materializing {} -> {}", source.display(), target.display()),
            detail: e.to_string(),
        })?;
        materialized.push((captured.reference.clone(), target));
    }
    Ok(materialized)
}

/// Rebuilds the replayed link's argv: the linker binary rides program
/// name, every captured token rewrites onto its materialized copy (a
/// response token keeps its `@`, a filelist token keeps its `,dir`
/// suffix), and the `-o` value rewrites onto the replay's output path
/// (an argv without `-o` rides verbatim — relocatable links carry
/// none).
#[must_use]
pub fn replay_argv(
    snapshot: &LinkSnapshot,
    linker_bin: &Path,
    output_path: &Path,
    materialized: &[(String, PathBuf)],
) -> Vec<String> {
    let mut rebuilt: Vec<String> = Vec::with_capacity(snapshot.argv.len() + 1);
    rebuilt.push(linker_bin.display().to_string());
    for token in &snapshot.argv {
        let mut token = token.clone();
        for (reference, target) in materialized {
            if &token == reference {
                let target = target.display().to_string();
                token = if reference.starts_with('@') {
                    format!("@{target}")
                } else {
                    // A filelist token: the copy plus the recorded
                    // suffix (the `,dir` base dir, when one rode).
                    match &snapshot
                        .filelists
                        .iter()
                        .find(|c| c.reference == *reference)
                        .map_or(String::new(), |c| {
                            c.suffix
                                .as_ref()
                                .map_or_else(String::new, |s| format!(",{s}"))
                        }) {
                        suffix if suffix.is_empty() => target,
                        suffix => format!("{target}{suffix}"),
                    }
                };
                break;
            }
        }
        rebuilt.push(token);
    }
    if let Some(o_position) = rebuilt.iter().position(|t| t == "-o") {
        if let Some(slot) = rebuilt.get_mut(o_position + 1) {
            *slot = output_path.display().to_string();
        }
    }
    rebuilt
}

/// The replay's environment: the recorded env minus the three names
/// that cannot survive the trip (`PWD` and `OLDPWD` are stale the
/// moment the replay chdirs, `_` is the shim's own last command — the
/// recorded corpus's `_` names the shim, never the linker).
#[must_use]
pub fn replay_env(recorded: &[(String, String)]) -> Vec<(String, String)> {
    recorded
        .iter()
        .filter(|(k, _)| k != "PWD" && k != "OLDPWD" && k != "_")
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_filelist_token_splits_on_its_comma_suffix() {
        // A real path wins the split; a missing one rides whole.
        let dir = std::env::temp_dir().join(format!("pgr-split-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("the scratch dir creates");
        let list = dir.join("fl.lst");
        fs::write(&list, "obj.o\n").expect("the filelist writes");
        let (path, suffix) = split_filelist_token(&format!("{},DerivedData/x", list.display()));
        assert_eq!(path, list.display().to_string());
        assert_eq!(suffix.as_deref(), Some("DerivedData/x"));
        let (path, suffix) = split_filelist_token("/missing/fl.lst,dir");
        assert_eq!(
            path, "/missing/fl.lst,dir",
            "a nonexistent file rides whole"
        );
        assert_eq!(suffix, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_replay_env_drops_exactly_the_three_stale_names() {
        let recorded = vec![
            ("PWD".to_string(), "/stale".to_string()),
            ("OLDPWD".to_string(), "/older".to_string()),
            ("_".to_string(), "/the/shim".to_string()),
            ("SDKROOT".to_string(), "/sdk".to_string()),
        ];
        let env = replay_env(&recorded);
        assert_eq!(env, vec![("SDKROOT".to_string(), "/sdk".to_string())]);
    }

    #[test]
    fn the_replay_argv_rewrites_tokens_and_the_output() {
        let snapshot = LinkSnapshot {
            index: 0,
            argv: vec![
                "-arch".to_string(),
                "arm64".to_string(),
                "-o".to_string(),
                "/built/app".to_string(),
                "@resp.args".to_string(),
                "-filelist".to_string(),
                "fl.lst,dir".to_string(),
            ],
            cwd: "/cwd".into(),
            env: Vec::new(),
            response_files: vec![CapturedInput {
                reference: "@resp.args".to_string(),
                original_path: "/orig/resp.args".into(),
                suffix: None,
                copy: "inputs/link-0000-response-0-resp.args".into(),
                bytes: 4,
                read_error: None,
            }],
            filelists: vec![CapturedInput {
                reference: "fl.lst,dir".to_string(),
                original_path: "/orig/fl.lst".into(),
                suffix: Some("dir".to_string()),
                copy: "inputs/link-0000-filelist-0-fl.lst".into(),
                bytes: 8,
                read_error: None,
            }],
        };
        let materialized = vec![
            ("@resp.args".to_string(), PathBuf::from("/replay/resp.args")),
            ("fl.lst,dir".to_string(), PathBuf::from("/replay/fl.lst")),
        ];
        let argv = replay_argv(
            &snapshot,
            Path::new("/usr/bin/ld"),
            Path::new("/replay/out"),
            &materialized,
        );
        assert_eq!(
            argv,
            vec![
                "/usr/bin/ld",
                "-arch",
                "arm64",
                "-o",
                "/replay/out",
                "@/replay/resp.args",
                "-filelist",
                "/replay/fl.lst,dir",
            ],
            "the tokens rewrite, the suffix survives, the -o lands on the replay output"
        );
    }

    #[test]
    fn a_copy_that_escapes_the_snapshot_directory_refuses() {
        let doc = r#"{
            "schema": "pgr-corpus-link-v1",
            "index": 0,
            "argv": ["-o", "app"],
            "cwd": "/cwd",
            "env": {},
            "response_files": [{"reference": "@x", "path": "/x", "copy": "../escape", "bytes": 1}],
            "filelists": []
        }"#;
        let err = LinkSnapshot::from_json(doc).expect_err("the escaping copy refuses");
        assert!(
            err.to_string().contains("escapes"),
            "the refusal names the escape: {err}"
        );
    }

    #[test]
    fn dyld_placeholders_are_not_response_files() {
        let dir = std::env::temp_dir().join(format!("pgr-dyld-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("scratch dir");
        let argv = vec![
            "-o".to_string(),
            "app".to_string(),
            "@rpath/Widgets.debug.dylib".to_string(),
            "@loader_path/Foo.dylib".to_string(),
            "@executable_path/Bar.dylib".to_string(),
            "@real-response.args".to_string(),
        ];
        let (responses, filelists) = scan_transient_inputs(&dir, 0, &argv);
        assert!(
            responses.iter().all(|c| !c.reference.starts_with("@rpath/")
                && !c.reference.starts_with("@loader_path/")
                && !c.reference.starts_with("@executable_path/")),
            "dyld placeholders must NOT be captured as response files: {responses:?}"
        );
        assert_eq!(filelists.len(), 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
