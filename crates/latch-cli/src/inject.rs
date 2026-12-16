//! `latch inject`: renders `{{ latch://... }}` / `{{ deadbolt://... }}` placeholders in a
//! template through one `inject_prepare` grant and writes the result atomically.
//!
//! A rendered file is recorded in `<data_dir>/injected.json` by `(dev, ino, mtime, sha256)`.
//! Later renders only replace a file whose identity still matches that record, so a file the
//! user created or edited is never overwritten without `--force`. Concurrent renders take an
//! exclusive lock on `injected.json.lock`, reload the records, and merge their own, so no
//! render loses another's record.

use crate::client::send_agent_request;
use latch_protocol::{
    AgentRequest, AgentResponse, AgentResponsePayload, DecisionCode, InjectTarget,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const STATE_FILE: &str = "injected.json";
/// Lock file serializing updates of `STATE_FILE`. The state file itself is replaced by
/// rename on every save, so it cannot carry the lock.
const LOCK_FILE: &str = "injected.json.lock";
const STATE_VERSION: u32 = 1;
/// Templates are config files; refuse anything that would not fit in one agent RPC anyway.
const MAX_TEMPLATE_BYTES: u64 = 4 * 1024 * 1024;

/// One `{{ ref }}` placeholder: its byte range in the template and the reference inside.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Placeholder {
    start: usize,
    end: usize,
    reference: String,
}

/// Finds `{{ latch://... }}` and `{{ deadbolt://... }}` placeholders. Any other `{{ ... }}`
/// (Go, Jinja, Handlebars templates) is left untouched.
fn find_placeholders(template: &str) -> Vec<Placeholder> {
    let mut out = Vec::new();
    let mut cursor = 0;
    while let Some(open) = template.get(cursor..).and_then(|rest| rest.find("{{")) {
        let start = cursor + open;
        let inner_start = start + 2;
        let Some(close) = template.get(inner_start..).and_then(|rest| rest.find("}}")) else {
            break;
        };
        let end = inner_start + close + 2;
        let inner = template.get(inner_start..inner_start + close).unwrap_or("");
        let reference = inner.trim();
        if crate::run::is_secret_ref(reference)
            && !reference.contains(char::is_whitespace)
            && !reference.contains('{')
        {
            out.push(Placeholder {
                start,
                end,
                reference: reference.to_owned(),
            });
            cursor = end;
        } else {
            cursor = inner_start;
        }
    }
    out
}

/// Distinct references in first-seen order.
fn unique_refs(placeholders: &[Placeholder]) -> Vec<String> {
    let mut refs: Vec<String> = Vec::new();
    for p in placeholders {
        if !refs.contains(&p.reference) {
            refs.push(p.reference.clone());
        }
    }
    refs
}

fn render(
    template: &str,
    placeholders: &[Placeholder],
    values: &BTreeMap<String, String>,
) -> Result<Zeroizing<String>, String> {
    let mut out = Zeroizing::new(String::with_capacity(template.len()));
    let mut cursor = 0;
    for p in placeholders {
        let value = values
            .get(&p.reference)
            .ok_or_else(|| format!("latchd returned no value for `{}`", p.reference))?;
        out.push_str(template.get(cursor..p.start).unwrap_or(""));
        out.push_str(value);
        cursor = p.end;
    }
    out.push_str(template.get(cursor..).unwrap_or(""));
    Ok(out)
}

/// The canonical output path: the parent directory resolved through symlinks, the final
/// component kept as given. The final component itself must not be a symlink.
fn canonical_output(path: &Path) -> Result<PathBuf, String> {
    let file_name = path
        .file_name()
        .filter(|n| *n != "." && *n != "..")
        .ok_or_else(|| format!("output `{}` must name a file", path.display()))?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let parent = std::fs::canonicalize(&parent)
        .map_err(|e| format!("output directory `{}`: {e}", parent.display()))?;
    let out = parent.join(file_name);
    match std::fs::symlink_metadata(&out) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing to write through symlink `{}`",
            out.display()
        )),
        Ok(meta) if !meta.is_file() => Err(format!("`{}` is not a regular file", out.display())),
        Ok(_) => Ok(out),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(out),
        Err(e) => Err(format!("cannot inspect `{}`: {e}", out.display())),
    }
}

/// Identity of a file latch wrote, used to detect later edits or replacement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FileRecord {
    dev: u64,
    ino: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    sha256: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct InjectState {
    version: u32,
    #[serde(default)]
    files: BTreeMap<String, FileRecord>,
}

struct StateStore {
    path: PathBuf,
    lock_path: PathBuf,
}

impl StateStore {
    fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join(STATE_FILE),
            lock_path: data_dir.join(LOCK_FILE),
        }
    }

    /// Runs `change` on the latest records under an exclusive lock and saves the result.
    /// Records written by concurrent renders since this process last read them are kept.
    fn update<T>(
        &self,
        change: impl FnOnce(&mut InjectState) -> Result<T, String>,
    ) -> Result<T, String> {
        let dir = self
            .path
            .parent()
            .ok_or_else(|| format!("invalid state path `{}`", self.path.display()))?;
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create `{}`: {e}", dir.display()))?;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.lock_path)
            .map_err(|e| format!("cannot open `{}`: {e}", self.lock_path.display()))?;
        lock.lock()
            .map_err(|e| format!("cannot lock `{}`: {e}", self.lock_path.display()))?;
        let mut state = self.load()?;
        let value = change(&mut state)?;
        state.version = STATE_VERSION;
        self.save(&state)?;
        // Closing the lock file releases the lock, after the rename is durable.
        drop(lock);
        Ok(value)
    }

    fn load(&self) -> Result<InjectState, String> {
        match std::fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("corrupt `{}`: {e}", self.path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(InjectState {
                version: STATE_VERSION,
                files: BTreeMap::new(),
            }),
            Err(e) => Err(format!("cannot read `{}`: {e}", self.path.display())),
        }
    }

    /// Callers hold the update lock; the directory already exists.
    fn save(&self, state: &InjectState) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
        atomic_write_0600(&self.path, &bytes)
    }
}

/// Opens `path` without following a symlink and returns its identity, or `None` if absent.
fn current_record(path: &Path) -> Result<Option<FileRecord>, String> {
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot open `{}`: {e}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat `{}`: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("`{}` is not a regular file", path.display()));
    }
    let mut contents = Zeroizing::new(Vec::new());
    file.read_to_end(&mut contents)
        .map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
    Ok(Some(FileRecord {
        dev: meta.dev(),
        ino: meta.ino(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        sha256: hex::encode(Sha256::digest(&*contents)),
    }))
}

/// Refuses to replace a file latch did not write, or one changed since latch wrote it.
fn check_overwrite(state: &InjectState, key: &str, path: &Path, force: bool) -> Result<(), String> {
    if force {
        return Ok(());
    }
    let Some(current) = current_record(path)? else {
        return Ok(());
    };
    match state.files.get(key) {
        Some(recorded) if *recorded == current => Ok(()),
        Some(_) => Err(format!(
            "`{}` changed since latch rendered it; pass --force to overwrite",
            path.display()
        )),
        None => Err(format!(
            "`{}` exists and was not rendered by latch; pass --force to overwrite",
            path.display()
        )),
    }
}

/// Writes `bytes` to a fresh `0600` sibling temp file (`O_EXCL | O_NOFOLLOW`), fsyncs, and
/// renames it over `path`.
fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid path `{}`", path.display()))?;
    let suffix = hex::encode(
        latch_crypto::random_bytes::<8>().map_err(|e| format!("randomness unavailable: {e}"))?,
    );
    let tmp = path.with_file_name(format!(".{name}.latch-tmp-{suffix}"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("cannot create `{}`: {e}", tmp.display()))?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.set_permissions(std::fs::Permissions::from_mode(0o600)))
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write `{}`: {e}", path.display()));
    }
    if let Some(dir) = path.parent()
        && let Ok(dir) = std::fs::File::open(dir)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Parsed `latch inject` arguments.
pub struct InjectArgs {
    pub input: Option<PathBuf>,
    /// `None` or `-` renders to stdout.
    pub output: Option<PathBuf>,
    pub force: bool,
    pub wait_timeout_secs: Option<u64>,
    pub lease_token: Option<String>,
}

/// What `latch inject` did, for printing.
pub enum InjectOutcome {
    Written {
        path: PathBuf,
        refs: usize,
    },
    Stdout,
    /// latchd answered with something other than resolved values (pending, denied, ...).
    Refused(Box<AgentResponse>),
}

fn read_template(input: Option<&Path>) -> Result<Zeroizing<String>, String> {
    let mut raw = Zeroizing::new(Vec::new());
    let reader: Box<dyn std::io::Read> = match input {
        Some(p) if p != Path::new("-") => Box::new(
            std::fs::File::open(p).map_err(|e| format!("cannot open `{}`: {e}", p.display()))?,
        ),
        _ => Box::new(std::io::stdin()),
    };
    reader
        .take(MAX_TEMPLATE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read template: {e}"))?;
    if raw.len() as u64 > MAX_TEMPLATE_BYTES {
        return Err(format!("template exceeds {MAX_TEMPLATE_BYTES} bytes"));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| "template is not valid UTF-8".to_owned())?
        .to_owned();
    Ok(Zeroizing::new(text))
}

pub fn inject(
    agent_sock: &Path,
    session_id: &str,
    data_dir: &Path,
    args: InjectArgs,
) -> Result<InjectOutcome, String> {
    let template = read_template(args.input.as_deref())?;
    let placeholders = find_placeholders(&template);
    let refs = unique_refs(&placeholders);
    if refs.is_empty() {
        return Err(
            "template has no `{{ latch://... }}` or `{{ deadbolt://... }}` placeholders".to_owned(),
        );
    }

    let file_target = match args.output.as_deref() {
        Some(p) if p != Path::new("-") => {
            let path = canonical_output(p)?;
            let key = path.display().to_string();
            let wire_target = InjectTarget::new(key.clone())
                .map_err(|e| format!("invalid output path `{}`: {e}", path.display()))?;
            if !matches!(wire_target, InjectTarget::File(_)) {
                return Err(format!(
                    "output `{}` must name a regular file",
                    path.display()
                ));
            }
            let store = StateStore::new(data_dir);
            let state = store.load()?;
            // Refuse before asking for an approval that could not be used.
            check_overwrite(&state, &key, &path, args.force)?;
            Some((path, key, store, wire_target))
        }
        _ => None,
    };

    let output_path = file_target
        .as_ref()
        .map_or(InjectTarget::Stdout, |(_, _, _, wire)| wire.clone());
    let resp = send_agent_request(
        agent_sock,
        session_id,
        AgentRequest::InjectPrepare {
            refs: refs.clone(),
            output_path,
            lease_token: args.lease_token,
            wait_timeout_secs: args.wait_timeout_secs,
        },
    )
    .map_err(|e| format!("broker unreachable: {e}"))?;
    if resp.code != DecisionCode::Ok {
        return Ok(InjectOutcome::Refused(Box::new(resp)));
    }
    let Some(AgentResponsePayload::InjectResolved(values)) = &resp.payload else {
        return Err("unexpected reply payload from latchd".to_owned());
    };
    let rendered = render(&template, &placeholders, &values.values)?;
    drop(resp);

    let Some((path, key, store, _)) = file_target else {
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(rendered.as_bytes())
            .and_then(|()| stdout.flush())
            .map_err(|e| format!("cannot write stdout: {e}"))?;
        return Ok(InjectOutcome::Stdout);
    };
    // Re-check right before replacing, against the latest records and under the lock: the
    // file may have changed during the approval wait, or another render may have written it.
    store.update(|state| {
        check_overwrite(state, &key, &path, args.force)?;
        atomic_write_0600(&path, rendered.as_bytes())?;
        let record = current_record(&path)?
            .ok_or_else(|| format!("`{}` vanished after writing", path.display()))?;
        state.files.insert(key, record);
        Ok(())
    })?;
    drop(rendered);
    Ok(InjectOutcome::Written {
        path,
        refs: refs.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_latch_and_deadbolt_placeholders() {
        let t = "a={{ latch://v/api/password }} b={{deadbolt://x/field:token}} go={{ .Values.x }} j={{ name }} {{ latch://v/api/password }}";
        let found = find_placeholders(t);
        let refs: Vec<&str> = found.iter().map(|p| p.reference.as_str()).collect();
        assert_eq!(
            refs,
            [
                "latch://v/api/password",
                "deadbolt://x/field:token",
                "latch://v/api/password"
            ]
        );
        assert_eq!(unique_refs(&found).len(), 2);
        let values = BTreeMap::from([
            ("latch://v/api/password".to_owned(), "P".to_owned()),
            ("deadbolt://x/field:token".to_owned(), "T".to_owned()),
        ]);
        assert_eq!(
            render(t, &found, &values).map(|s| s.to_string()),
            Ok("a=P b=T go={{ .Values.x }} j={{ name }} P".to_owned())
        );
    }

    #[test]
    fn nested_and_unterminated_braces_are_left_alone() {
        assert!(find_placeholders("{{ latch:// }}").is_empty());
        assert!(find_placeholders("{{ latch://a/b").is_empty());
        assert!(find_placeholders("{{ latch://a b/c }}").is_empty());
        let found = find_placeholders("{{ {{ latch://a/b }}");
        assert_eq!(found.len(), 1);
        assert_eq!(found.first().map(|p| p.start), Some(3));
    }

    #[test]
    fn overwrite_requires_matching_record_or_force() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("out.json");
        let key = path.display().to_string();
        let mut state = InjectState::default();
        assert!(check_overwrite(&state, &key, &path, false).is_ok());
        std::fs::write(&path, "user content")?;
        assert!(check_overwrite(&state, &key, &path, false).is_err());
        assert!(check_overwrite(&state, &key, &path, true).is_ok());
        atomic_write_0600(&path, b"rendered")?;
        let record = current_record(&path)?.ok_or("missing")?;
        state.files.insert(key.clone(), record);
        assert!(check_overwrite(&state, &key, &path, false).is_ok());
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600
        );
        std::fs::write(&path, "edited")?;
        assert!(check_overwrite(&state, &key, &path, false).is_err());
        Ok(())
    }

    #[test]
    fn output_symlink_is_refused() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let real = dir.path().join("real");
        std::fs::write(&real, "x")?;
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link)?;
        assert!(canonical_output(&link).is_err());
        assert!(current_record(&link).is_err());
        let fresh = canonical_output(&dir.path().join("new.conf"))?;
        assert_eq!(fresh, std::fs::canonicalize(dir.path())?.join("new.conf"));
        Ok(())
    }

    /// Renders racing on one data directory each keep their record: every update reloads
    /// `injected.json` under the lock and merges into it.
    #[test]
    fn concurrent_renders_keep_every_record() -> Result<(), Box<dyn std::error::Error>> {
        const WRITERS: usize = 16;
        const ROUNDS: usize = 4;
        let dir = tempfile::tempdir()?;
        let data_dir = dir.path().join("data");
        let out_dir = dir.path().join("out");
        std::fs::create_dir(&out_dir)?;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(WRITERS));
        let workers: Vec<_> = (0..WRITERS)
            .map(|writer| {
                let (data_dir, out_dir) = (data_dir.clone(), out_dir.clone());
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || -> Result<(), String> {
                    let store = StateStore::new(&data_dir);
                    barrier.wait();
                    for round in 0..ROUNDS {
                        let path = out_dir.join(format!("w{writer}-r{round}.conf"));
                        let key = path.display().to_string();
                        store.update(|state| {
                            check_overwrite(state, &key, &path, false)?;
                            atomic_write_0600(&path, key.as_bytes())?;
                            let record = current_record(&path)?.ok_or("vanished")?;
                            state.files.insert(key.clone(), record);
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
            })
            .collect();
        for worker in workers {
            worker.join().map_err(|_| "writer panicked")??;
        }
        let state = StateStore::new(&data_dir).load()?;
        assert_eq!(state.version, STATE_VERSION);
        assert_eq!(state.files.len(), WRITERS * ROUNDS);
        for writer in 0..WRITERS {
            for round in 0..ROUNDS {
                let path = out_dir.join(format!("w{writer}-r{round}.conf"));
                let recorded = state.files.get(&path.display().to_string());
                assert_eq!(
                    recorded,
                    current_record(&path)?.as_ref(),
                    "{}",
                    path.display()
                );
            }
        }
        // No temp files are left behind next to the state file.
        let leftovers: Vec<_> = std::fs::read_dir(&data_dir)?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != STATE_FILE && n != LOCK_FILE)
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        Ok(())
    }
}
