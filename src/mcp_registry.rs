//! Conservative cleanup of local MCP discovery records and bounded lifecycle history.
//!
//! A failed TCP connection is not evidence that its GUI has exited. Only prune
//! records with an owner PID that the operating system confirms is absent.
//! A reused PID is deliberately retained: it may leave a stale record, but can
//! never cause a live registration to be removed on that basis.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions, TryLockError},
    io::{Read, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

const LIFECYCLE_LOG_NAME: &str = ".lifecycle.log";
const LIFECYCLE_LOCK_NAME: &str = ".lifecycle.lock";
const LIFECYCLE_PENDING_LOG_NAME: &str = ".lifecycle.pending.log";
const LIFECYCLE_PENDING_LOCK_NAME: &str = ".lifecycle.pending.lock";
const LIFECYCLE_OVERFLOW_PREFIX: &str = ".lifecycle.ovf.";
const LIFECYCLE_OVERFLOW_SUFFIX: &str = ".evt";
const OVERFLOW_SLOT_PREFIX: &str = ".lifecycle.ovf.slot.";
/// Legacy pending spool directory kept read-only for backward compatibility during drain/lookup.
const LIFECYCLE_PENDING_DIR: &str = ".lifecycle.pending";
const MAX_LIFECYCLE_RECORDS: usize = 64;
const MAX_LIFECYCLE_BYTES: u64 = 64 * 1024;
const MAX_PENDING_EVENT_BYTES: u64 = 4096;
/// Total per-shutdown lock-wait budgets (split across primary + pending locks so
/// dual contention never incurs cumulative sequential timeout penalties).
const EXPLICIT_CLOSE_LOCK_WAIT: Duration = Duration::from_millis(100);
const EXPLICIT_CLOSE_PRIMARY_WAIT: Duration = Duration::from_millis(70);
const GUI_CLOSE_LOCK_WAIT: Duration = Duration::from_millis(25);
const GUI_CLOSE_PRIMARY_WAIT: Duration = Duration::from_millis(15);
const PENDING_DRAIN_LOCK_WAIT: Duration = Duration::from_millis(25);
pub(super) const DISCOVERY_LOCK_WAIT: Duration = Duration::from_millis(25);
const MAX_PRUNED_REPORTED: usize = 16;

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn is_owned_by_current_user(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid` is thread-safe and infallible.
        meta.uid() == unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

fn is_safe_owned_regular(meta: &fs::Metadata) -> bool {
    meta.file_type().is_file()
        && !meta.file_type().is_symlink()
        && !is_reparse_point(meta)
        && is_owned_by_current_user(meta)
}

pub(super) fn is_safe_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.file_type().is_file() && !m.file_type().is_symlink() && !is_reparse_point(&m)
    })
}

fn is_safe_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.file_type().is_dir() && !m.file_type().is_symlink() && !is_reparse_point(&m)
    })
}

fn is_safe_owned_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.file_type().is_dir()
            && !m.file_type().is_symlink()
            && !is_reparse_point(&m)
            && is_owned_by_current_user(&m)
    })
}

fn is_safe_event_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn read_legacy_pending_event_file(path: &Path) -> Option<(Vec<u8>, LifecycleRecord)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !is_safe_owned_regular(&meta) || meta.len() > MAX_PENDING_EVENT_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_PENDING_EVENT_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_PENDING_EVENT_BYTES {
        return None;
    }
    let record = serde_json::from_slice::<LifecycleRecord>(&bytes).ok()?;
    Some((bytes, record))
}

fn collect_legacy_pending_events(directory: &Path) -> Vec<(PathBuf, Vec<u8>, LifecycleRecord)> {
    let pending = directory.join(LIFECYCLE_PENDING_DIR);
    if !is_safe_owned_directory(&pending) {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&pending) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.take(MAX_LIFECYCLE_RECORDS * 2).flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "evt") {
            continue;
        }
        if let Some((bytes, record)) = read_legacy_pending_event_file(&path) {
            out.push((path, bytes, record));
        }
    }
    out
}

fn is_overflow_event_name(name: &str) -> bool {
    name.starts_with(LIFECYCLE_OVERFLOW_PREFIX) && name.ends_with(LIFECYCLE_OVERFLOW_SUFFIX)
}

fn collect_overflow_events(directory: &Path) -> Vec<(PathBuf, Vec<u8>, LifecycleRecord)> {
    if !is_safe_directory(directory) {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        if !file_name.to_str().is_some_and(is_overflow_event_name) {
            continue;
        }
        let path = entry.path();
        if let Some((bytes, record)) = read_legacy_pending_event_file(&path) {
            out.push((path, bytes, record));
            if out.len() >= MAX_LIFECYCLE_RECORDS * 2 {
                break;
            }
        }
    }
    out
}

fn has_overflow_events(directory: &Path) -> bool {
    fs::read_dir(directory).ok().is_some_and(|mut it| {
        it.any(|entry| {
            entry
                .ok()
                .and_then(|e| e.file_name().into_string().ok())
                .is_some_and(|name| is_overflow_event_name(&name))
        })
    })
}

fn has_legacy_pending_events(directory: &Path) -> bool {
    let legacy_dir = directory.join(LIFECYCLE_PENDING_DIR);
    is_safe_owned_directory(&legacy_dir)
        && fs::read_dir(&legacy_dir).ok().is_some_and(|mut it| {
            it.any(|entry| {
                entry
                    .ok()
                    .is_some_and(|e| e.path().extension().is_some_and(|ext| ext == "evt"))
            })
        })
}

fn read_pending_log_records_strict(directory: &Path) -> std::io::Result<Vec<LifecycleRecord>> {
    read_lifecycle_file_strict(&directory.join(LIFECYCLE_PENDING_LOG_NAME))
}

#[cfg(test)]
fn read_pending_log_records(directory: &Path) -> Vec<LifecycleRecord> {
    read_lifecycle_file_lossy(&directory.join(LIFECYCLE_PENDING_LOG_NAME)).0
}

fn has_pending_records(directory: &Path) -> bool {
    let pending_log = directory.join(LIFECYCLE_PENDING_LOG_NAME);
    let pending_nonempty =
        fs::symlink_metadata(&pending_log).is_ok_and(|m| is_safe_owned_regular(&m) && m.len() > 0);
    pending_nonempty || has_overflow_events(directory) || has_legacy_pending_events(directory)
}

/// Merge existing and incoming lifecycle records by `instance_id`, keeping the
/// newest record per instance, globally sorting by `(timestamp_unix_ms, instance_id)`
/// with deterministic tie-breaking, and retaining at most `MAX_LIFECYCLE_RECORDS`.
fn merge_lifecycle_records(
    existing: Vec<LifecycleRecord>,
    incoming: Vec<LifecycleRecord>,
) -> Vec<LifecycleRecord> {
    // Track `(record, is_incoming, seq)` so equal timestamps for the same
    // `instance_id` deterministically prefer newer incoming updates.
    let mut by_id: BTreeMap<String, (LifecycleRecord, bool, usize)> = BTreeMap::new();
    let mut insert = |record: LifecycleRecord, is_incoming: bool, seq: usize| {
        let key = record.instance_id.clone();
        match by_id.get(&key) {
            Some((cur, cur_inc, cur_seq)) => {
                let better = match record.timestamp_unix_ms.cmp(&cur.timestamp_unix_ms) {
                    std::cmp::Ordering::Greater => true,
                    std::cmp::Ordering::Less => false,
                    std::cmp::Ordering::Equal => {
                        (
                            is_incoming,
                            seq,
                            &record.availability,
                            &record.reason,
                            &record.instance_mode,
                            record.owner_pid,
                        ) >= (
                            *cur_inc,
                            *cur_seq,
                            &cur.availability,
                            &cur.reason,
                            &cur.instance_mode,
                            cur.owner_pid,
                        )
                    }
                };
                if better {
                    by_id.insert(key, (record, is_incoming, seq));
                }
            }
            None => {
                by_id.insert(key, (record, is_incoming, seq));
            }
        }
    };
    for (seq, record) in existing.into_iter().enumerate() {
        insert(record, false, seq);
    }
    for (seq, record) in incoming.into_iter().enumerate() {
        insert(record, true, seq);
    }
    let mut merged: Vec<LifecycleRecord> = by_id.into_values().map(|(r, _, _)| r).collect();
    merged.sort_by(|a, b| {
        a.timestamp_unix_ms
            .cmp(&b.timestamp_unix_ms)
            .then_with(|| a.instance_id.cmp(&b.instance_id))
            .then_with(|| a.availability.cmp(&b.availability))
            .then_with(|| a.reason.cmp(&b.reason))
    });
    if merged.len() > MAX_LIFECYCLE_RECORDS {
        let excess = merged.len() - MAX_LIFECYCLE_RECORDS;
        merged.drain(..excess);
    }
    merged
}

struct HeldLifecycleLock(File);

impl Drop for HeldLifecycleLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Lock ordering invariant (strict, never inverted):
///   Level 1: `.lifecycle.lock` (`acquire_lifecycle_lock`)
///   Level 2: `.lifecycle.pending.lock` (`acquire_pending_lock`)
/// Callers may hold L1 -> L2, L1 only, or L2 only, never L2 -> L1.
fn acquire_lock_file(
    directory: &Path,
    lock_name: &str,
    wait_budget: Duration,
) -> Option<HeldLifecycleLock> {
    if !is_safe_directory(directory) {
        return None;
    }
    let lock_path = directory.join(lock_name);
    if fs::symlink_metadata(&lock_path).is_ok_and(|m| !is_safe_owned_regular(&m)) {
        return None;
    }
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&lock_path).ok()?;
    let metadata = file.metadata().ok()?;
    if !is_safe_owned_regular(&metadata) {
        return None;
    }
    if wait_budget.is_zero() {
        return match file.try_lock() {
            Ok(()) => Some(HeldLifecycleLock(file)),
            Err(_) => None,
        };
    }
    let deadline = Instant::now() + wait_budget;
    let mut backoff = Duration::from_millis(1);
    loop {
        match file.try_lock() {
            Ok(()) => return Some(HeldLifecycleLock(file)),
            Err(TryLockError::WouldBlock) => {
                let now = Instant::now();
                if now >= deadline {
                    return None;
                }
                thread::sleep(backoff.min(deadline.saturating_duration_since(now)));
                backoff = (backoff * 2).min(Duration::from_millis(5));
            }
            Err(TryLockError::Error(_)) => return None,
        }
    }
}

fn acquire_lifecycle_lock(directory: &Path, wait_budget: Duration) -> Option<HeldLifecycleLock> {
    acquire_lock_file(directory, LIFECYCLE_LOCK_NAME, wait_budget)
}

fn acquire_pending_lock(directory: &Path, wait_budget: Duration) -> Option<HeldLifecycleLock> {
    acquire_lock_file(directory, LIFECYCLE_PENDING_LOCK_NAME, wait_budget)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct LifecycleRecord {
    pub(super) instance_id: String,
    pub(super) availability: String,
    pub(super) reason: String,
    pub(super) instance_mode: String,
    #[serde(default)]
    pub(super) owner_pid: Option<u32>,
    pub(super) timestamp_unix_ms: u64,
}

pub(super) struct DeadRegistrationCandidate {
    pub(super) path: PathBuf,
    pub(super) original_bytes: Vec<u8>,
    pub(super) owner_pid: u32,
    pub(super) event: LifecycleRecord,
}

/// Write a registration file privately and atomically without overwriting an
/// existing registration or exposing a half-written `.json` file to discovery.
pub(super) fn write_registration_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Registration path has no parent directory"))?;
    let nonce = super::random_id()?;
    let tmp = parent.join(format!(".reg.{}.{}.tmp", std::process::id(), &nonce[..16]));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let write_result = (|| -> anyhow::Result<()> {
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.flush()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    match fs::hard_link(&tmp, path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
            Err(err.into())
        }
        Err(_) => {
            if path.exists() {
                let _ = fs::remove_file(&tmp);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "Registration already exists",
                )
                .into());
            }
            if let Err(err) = fs::rename(&tmp, path) {
                let _ = fs::remove_file(&tmp);
                return Err(err.into());
            }
            Ok(())
        }
    }
}

/// Remove a server's own registration file only if it is still a regular file
/// with identical bytes, never disturbing a replacement registration.
pub(super) fn remove_own(path: &Path, original: &[u8]) {
    if !is_safe_regular_file(path) {
        return;
    }
    if fs::read(path).is_ok_and(|bytes| bytes == original) {
        let _ = fs::remove_file(path);
    }
}

/// Strictly read a lifecycle ledger for mutation paths.
/// Distinguishes a genuinely missing file (`Ok(Vec::new())`) from permission
/// failures, unsafe file types, oversize files, I/O errors, or malformed JSONL
/// (`Err(...)`) so callers NEVER overwrite existing history after a failed read.
fn read_lifecycle_file_strict(path: &Path) -> std::io::Result<Vec<LifecycleRecord>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    if !is_safe_owned_regular(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing to read non-regular, symlink, reparse-point, or foreign-owned lifecycle ledger",
        ));
    }
    if meta.len() > MAX_LIFECYCLE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Lifecycle ledger exceeds maximum size bound",
        ));
    }
    let file = fs::File::open(path)?;
    let mut text = String::new();
    file.take(MAX_LIFECYCLE_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_LIFECYCLE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Lifecycle ledger exceeded maximum size bound during read",
        ));
    }
    let mut records = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let record = serde_json::from_str::<LifecycleRecord>(line)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        records.push(record);
    }
    Ok(records)
}

/// Resilient read-only helper for diagnostic lookups. Returns `(records, had_io_error)`
/// so transient filesystem errors never break lookups while still signaling retry eligibility.
fn read_lifecycle_file_lossy(path: &Path) -> (Vec<LifecycleRecord>, bool) {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return (Vec::new(), false),
        Err(_) => return (Vec::new(), true),
    };
    if !is_safe_owned_regular(&meta) {
        return (Vec::new(), true);
    }
    let Ok(file) = fs::File::open(path) else {
        return (Vec::new(), true);
    };
    let mut text = String::new();
    if file
        .take(MAX_LIFECYCLE_BYTES)
        .read_to_string(&mut text)
        .is_err()
    {
        return (Vec::new(), true);
    }
    let records = text
        .lines()
        .filter_map(|line| serde_json::from_str::<LifecycleRecord>(line).ok())
        .collect();
    (records, false)
}

fn read_lifecycle_records_strict(directory: &Path) -> std::io::Result<Vec<LifecycleRecord>> {
    read_lifecycle_file_strict(&directory.join(LIFECYCLE_LOG_NAME))
}

#[cfg(test)]
fn read_lifecycle_records(directory: &Path) -> Vec<LifecycleRecord> {
    read_lifecycle_file_lossy(&directory.join(LIFECYCLE_LOG_NAME)).0
}

fn validate_replace_target(target: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if !is_safe_owned_regular(&meta) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Refusing to replace non-regular, symlink, reparse-point, or foreign-owned lifecycle ledger",
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Atomically replace `target` with `tmp` without ever deleting a valid `target`
/// prior to replacement. If replacement fails, `target` remains intact and readable.
#[cfg(not(windows))]
fn replace_file_atomically(tmp: &Path, target: &Path) -> std::io::Result<()> {
    validate_replace_target(target)?;
    fs::rename(tmp, target)
}

#[cfg(windows)]
fn replace_file_atomically(tmp: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(
            lpExistingFileName: *const u16,
            lpNewFileName: *const u16,
            dwFlags: u32,
        ) -> i32;
    }

    let tmp_wide: Vec<u16> = tmp.as_os_str().encode_wide().chain(Some(0)).collect();
    let target_wide: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut backoff = Duration::from_millis(2);
    let max_attempts = 5;
    for attempt in 0..max_attempts {
        validate_replace_target(target)?;
        // SAFETY: Both pointers are valid null-terminated UTF-16 buffers for this call.
        let ok = unsafe {
            MoveFileExW(
                tmp_wide.as_ptr(),
                target_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        let transient = matches!(
            err.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION | ERROR_ACCESS_DENIED)
        );
        if !transient || attempt + 1 == max_attempts {
            return Err(err);
        }
        thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_millis(20));
    }
    unreachable!()
}

fn write_jsonl_atomic<F>(
    directory: &Path,
    target_name: &str,
    tmp_prefix: &str,
    records: &[LifecycleRecord],
    replace: F,
) -> bool
where
    F: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    let target = directory.join(target_name);
    if validate_replace_target(&target).is_err() {
        return false;
    }
    let Ok(nonce) = super::random_id() else {
        return false;
    };
    let tmp = directory.join(format!(
        "{tmp_prefix}.{}.{}.tmp",
        std::process::id(),
        &nonce[..16]
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let written = (|| -> std::io::Result<()> {
        let mut file = options.open(&tmp)?;
        for entry in records {
            if let Ok(line) = serde_json::to_string(entry) {
                file.write_all(line.as_bytes())?;
                file.write_all(b"\n")?;
            }
        }
        file.flush()
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
        return false;
    }
    if replace(&tmp, &target).is_err() {
        let _ = fs::remove_file(&tmp);
        return false;
    }
    true
}

fn clear_pending_log_locked(directory: &Path) {
    let pending_log = directory.join(LIFECYCLE_PENDING_LOG_NAME);
    if fs::symlink_metadata(&pending_log).is_ok_and(|m| is_safe_owned_regular(&m))
        && fs::remove_file(&pending_log).is_err()
    {
        // On Windows a concurrent lock-free reader may momentarily hold the file;
        // atomically replace it with an empty file if unlink is rejected.
        let _ = write_jsonl_atomic(
            directory,
            LIFECYCLE_PENDING_LOG_NAME,
            ".lifecycle.pending",
            &[],
            replace_file_atomically,
        );
    }
}

/// Both ledgers are busy or unreadable. Publish into a fixed set of slots so
/// concurrent processes cannot all claim the last free place in the directory.
fn write_overflow_event(directory: &Path, record: &LifecycleRecord) -> std::io::Result<()> {
    if !is_safe_event_id(&record.instance_id) || !is_safe_directory(directory) {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    // Reserve room for earlier builds' per-instance files until they drain.
    let mut slots = MAX_LIFECYCLE_RECORDS;
    for entry in fs::read_dir(directory)? {
        if entry?.file_name().to_str().is_some_and(|name| {
            is_overflow_event_name(name) && !name.starts_with(OVERFLOW_SLOT_PREFIX)
        }) {
            slots = slots.saturating_sub(1);
        }
    }
    let mut tmp = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer(&mut tmp, record)?;
    tmp.flush()?;
    for slot in 0..slots {
        let target = directory.join(format!(
            "{OVERFLOW_SLOT_PREFIX}{slot}{LIFECYCLE_OVERFLOW_SUFFIX}"
        ));
        match tmp.persist_noclobber(target) {
            Ok(_) => return Ok(()),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => tmp = e.file,
            Err(e) => return Err(e.error),
        }
    }
    Err(std::io::Error::other("Lifecycle overflow is full"))
}

/// Synchronized pending-ledger write (acquires Level 2 `.lifecycle.pending.lock`
/// only, never Level 1 `.lifecycle.lock`). Strictly reads `.lifecycle.pending.log`
/// so an unreadable or corrupt pending ledger is NEVER overwritten; merges in
/// memory, enforces the 64-record cap globally by timestamp, and atomically
/// replaces `.lifecycle.pending.log`.
fn write_pending_event_with<F>(
    directory: &Path,
    record: &LifecycleRecord,
    wait_budget: Duration,
    replace: F,
) -> bool
where
    F: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    if !is_safe_event_id(&record.instance_id) || !is_safe_directory(directory) {
        return false;
    }
    let Some(_pending_lock) = acquire_pending_lock(directory, wait_budget) else {
        return false;
    };
    let Ok(mut existing) = read_pending_log_records_strict(directory) else {
        return false;
    };
    let overflow = collect_overflow_events(directory);
    let legacy = collect_legacy_pending_events(directory);
    existing.extend(overflow.iter().map(|(_, _, r)| r.clone()));
    existing.extend(legacy.iter().map(|(_, _, r)| r.clone()));
    let merged = merge_lifecycle_records(existing, vec![record.clone()]);
    if !write_jsonl_atomic(
        directory,
        LIFECYCLE_PENDING_LOG_NAME,
        ".lifecycle.pending",
        &merged,
        replace,
    ) {
        return false;
    }
    for (path, bytes, _) in overflow {
        remove_own(&path, &bytes);
    }
    for (path, bytes, _) in legacy {
        remove_own(&path, &bytes);
    }
    true
}

/// Caller must already hold Level 1 (`.lifecycle.lock`).
/// Acquires Level 2 (`.lifecycle.pending.lock`) only if pending records exist,
/// strictly maintaining L1 -> L2 ordering. Propagates read failures on both
/// primary and pending ledgers so existing history is never overwritten or cleared.
fn write_lifecycle_records_locked<F>(
    directory: &Path,
    new_records: &[LifecycleRecord],
    replace: F,
) -> bool
where
    F: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    let Ok(existing) = read_lifecycle_records_strict(directory) else {
        return false;
    };
    let pending_lock = if has_pending_records(directory) {
        acquire_pending_lock(directory, PENDING_DRAIN_LOCK_WAIT)
    } else {
        None
    };
    let mut pending_records = Vec::new();
    let mut overflow_files = Vec::new();
    let mut legacy_files = Vec::new();
    let mut clear_pending_log = false;
    if pending_lock.is_some() {
        match read_pending_log_records_strict(directory) {
            Ok(recs) => {
                pending_records.extend(recs);
                clear_pending_log = true;
            }
            Err(_) => {
                // Pending ledger exists but could not be read; never clear or overwrite it.
                if new_records.is_empty() {
                    return false;
                }
            }
        }
        overflow_files = collect_overflow_events(directory);
        legacy_files = collect_legacy_pending_events(directory);
        pending_records.extend(overflow_files.iter().map(|(_, _, r)| r.clone()));
        pending_records.extend(legacy_files.iter().map(|(_, _, r)| r.clone()));
    }
    if new_records.is_empty() && pending_records.is_empty() {
        return true;
    }
    let mut incoming = pending_records;
    incoming.extend(new_records.iter().cloned());
    let merged = merge_lifecycle_records(existing, incoming);
    if !write_jsonl_atomic(
        directory,
        LIFECYCLE_LOG_NAME,
        ".lifecycle",
        &merged,
        replace,
    ) {
        return false;
    }
    if clear_pending_log {
        clear_pending_log_locked(directory);
    }
    if pending_lock.is_some() {
        for (path, bytes, _) in overflow_files {
            remove_own(&path, &bytes);
        }
        for (path, bytes, _) in legacy_files {
            remove_own(&path, &bytes);
        }
    }
    true
}

/// Opportunistically fold any pending `.lifecycle.pending.log`, overflow
/// `.lifecycle.ovf.*.evt`, or legacy `.lifecycle.pending/*.evt` records into
/// `.lifecycle.log` without blocking when contended.
pub(super) fn flush_pending_lifecycle(directory: &Path, wait_budget: Duration) -> bool {
    if !has_pending_records(directory) {
        return true;
    }
    let Some(_lock) = acquire_lifecycle_lock(directory, wait_budget) else {
        return false;
    };
    write_lifecycle_records_locked(directory, &[], replace_file_atomically)
}

/// Record a batch of lifecycle transitions under one coordinated cross-process lock
/// and one atomic ledger replacement. Returns `true` iff committed.
pub(super) fn record_lifecycle_batch(
    directory: &Path,
    records: &[LifecycleRecord],
    wait_budget: Duration,
) -> bool {
    if records.is_empty() {
        return flush_pending_lifecycle(directory, wait_budget);
    }
    let Some(_lock) = acquire_lifecycle_lock(directory, wait_budget) else {
        return false;
    };
    write_lifecycle_records_locked(directory, records, replace_file_atomically)
}

/// Record a single lifecycle transition for explicit shutdown/closure diagnostics.
/// Enforces a single total bounded lock-wait budget (`25 ms` GUI / `100 ms` headless)
/// split across L1 (`.lifecycle.lock`) and L2 (`.lifecycle.pending.lock`) so dual
/// lock contention never causes cumulative sequential timeouts. If both locks are
/// contended (or ledgers are temporarily unreadable), persists atomically to a
/// lock-free, 64-file-bounded `.lifecycle.ovf.slot.<n>.evt` overflow record that
/// survives immediate process exit and drains into `.lifecycle.log` on recovery.
pub(super) fn record_lifecycle(directory: &Path, record: LifecycleRecord) {
    if !is_safe_directory(directory) {
        return;
    }
    let (total_budget, primary_slice) = if record.instance_mode == "gui" {
        (GUI_CLOSE_LOCK_WAIT, GUI_CLOSE_PRIMARY_WAIT)
    } else {
        (EXPLICIT_CLOSE_LOCK_WAIT, EXPLICIT_CLOSE_PRIMARY_WAIT)
    };
    let deadline = Instant::now() + total_budget;
    if record_lifecycle_batch(directory, std::slice::from_ref(&record), primary_slice) {
        return;
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if write_pending_event_with(directory, &record, remaining, replace_file_atomically) {
        return;
    }
    let _ = write_overflow_event(directory, &record);
}

pub(super) fn is_owner_absent(owner_pid: Option<u32>) -> bool {
    owner_pid.is_some_and(process_is_absent)
}

fn verify_dead_candidate(candidate: &DeadRegistrationCandidate) -> bool {
    process_is_absent(candidate.owner_pid)
        && is_safe_regular_file(&candidate.path)
        && fs::read(&candidate.path).is_ok_and(|bytes| bytes == candidate.original_bytes)
        && process_is_absent(candidate.owner_pid)
}

fn commit_pruned_batch_with<F>(
    directory: &Path,
    candidates: &[DeadRegistrationCandidate],
    wait_budget: Duration,
    replace: F,
) -> Vec<LifecycleRecord>
where
    F: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    if candidates.is_empty() || !is_safe_directory(directory) {
        return Vec::new();
    }
    // Acquire the lifecycle lock ONCE for the entire batch. If contended,
    // leave every stale registration file intact so lifecycle evidence is
    // preserved for direct lookup and the next uncontended scan.
    let Some(_lock) = acquire_lifecycle_lock(directory, wait_budget) else {
        return Vec::new();
    };
    let verified: Vec<&DeadRegistrationCandidate> = candidates
        .iter()
        .filter(|c| verify_dead_candidate(c))
        .collect();
    if verified.is_empty() {
        return Vec::new();
    }
    let events: Vec<LifecycleRecord> = verified.iter().map(|c| c.event.clone()).collect();
    if !write_lifecycle_records_locked(directory, &events, replace) {
        return Vec::new();
    }
    let mut pruned = Vec::new();
    for candidate in verified {
        if verify_dead_candidate(candidate)
            && fs::remove_file(&candidate.path).is_ok()
            && pruned.len() < MAX_PRUNED_REPORTED
        {
            pruned.push(candidate.event.clone());
        }
    }
    pruned
}

/// Atomically record lifecycle events for a batch of confirmed-dead registrations
/// under a single bounded lock acquisition, removing their `.json` files ONLY
/// after the ledger commit succeeds.
pub(super) fn commit_pruned_batch(
    directory: &Path,
    candidates: &[DeadRegistrationCandidate],
    wait_budget: Duration,
) -> Vec<LifecycleRecord> {
    commit_pruned_batch_with(directory, candidates, wait_budget, replace_file_atomically)
}

/// Single lock-free lookup pass reading strictly in reverse migration order:
///   1. overflow (`.lifecycle.ovf.*.evt`) + legacy (`.lifecycle.pending/<id>.evt`)
///   2. pending ledger (`.lifecycle.pending.log`)
///   3. primary committed ledger (`.lifecycle.log`)
///
/// Because drainers always commit destination BEFORE clearing source
/// (`primary` before clearing `pending`/`ovf`; `pending` before clearing `ovf`),
/// reading source-before-destination eliminates the visibility gap during
/// concurrent migration without blocking readers.
fn lookup_lifecycle_pass(
    directory: &Path,
    instance_id: &str,
) -> (Option<LifecycleRecord>, bool, bool) {
    let mut best: Option<LifecycleRecord> = None;
    let mut saw_pending = false;
    let mut had_error = false;
    let mut consider = |entry: LifecycleRecord, prefer_on_tie: bool| {
        if entry.instance_id != instance_id {
            return;
        }
        let take = match &best {
            None => true,
            Some(cur) => {
                entry.timestamp_unix_ms > cur.timestamp_unix_ms
                    || (prefer_on_tie && entry.timestamp_unix_ms == cur.timestamp_unix_ms)
            }
        };
        if take {
            best = Some(entry);
        }
    };

    if is_safe_event_id(instance_id) {
        for (_, _, entry) in collect_overflow_events(directory) {
            saw_pending = true;
            consider(entry, true);
        }
        let pending_dir = directory.join(LIFECYCLE_PENDING_DIR);
        if is_safe_owned_directory(&pending_dir)
            && let Some((_, entry)) =
                read_legacy_pending_event_file(&pending_dir.join(format!("{instance_id}.evt")))
        {
            saw_pending = true;
            consider(entry, true);
        }
    }

    let (pending_records, pending_err) =
        read_lifecycle_file_lossy(&directory.join(LIFECYCLE_PENDING_LOG_NAME));
    had_error |= pending_err;
    if !pending_records.is_empty() {
        saw_pending = true;
        for entry in pending_records {
            consider(entry, false);
        }
    }

    let (committed_records, primary_err) =
        read_lifecycle_file_lossy(&directory.join(LIFECYCLE_LOG_NAME));
    had_error |= primary_err;
    for entry in committed_records.into_iter().rev() {
        consider(entry, false);
    }

    (best, saw_pending, had_error)
}

pub(super) fn lookup_lifecycle(directory: &Path, instance_id: &str) -> Option<LifecycleRecord> {
    let (mut best, mut saw_pending, had_error) = lookup_lifecycle_pass(directory, instance_id);
    // Bounded single consistency retry if a transient read error occurred while missing.
    if best.is_none() && had_error {
        let (retry_best, retry_pending, _) = lookup_lifecycle_pass(directory, instance_id);
        best = retry_best;
        saw_pending |= retry_pending;
    }
    // Best-effort non-blocking drain once `.lifecycle.lock` is released.
    if saw_pending || has_pending_records(directory) {
        let _ = flush_pending_lifecycle(directory, Duration::ZERO);
    }
    best
}

/// Forget one explicitly selected discovery record. The caller must verify the
/// instance identity and refuse reachable instances before invoking this helper.
/// This removes only the registration file; it never signals its owner.
pub(super) fn forget(path: &Path, original: &[u8]) -> anyhow::Result<()> {
    anyhow::ensure!(
        fs::symlink_metadata(path)?.file_type().is_file(),
        "Registration must be a regular file"
    );
    anyhow::ensure!(
        fs::read(path)? == original,
        "Registration changed during forget; retry discovery"
    );
    fs::remove_file(path)?;
    Ok(())
}

#[cfg(test)]
pub(super) fn prune_if_dead(path: &Path, original: &[u8], owner_pid: Option<u32>) -> bool {
    let Some(pid) = owner_pid else {
        // Older records do not contain process identity.
        return false;
    };
    if !process_is_absent(pid) {
        return false;
    }
    // Retain symlinks and records replaced since discovery read them.
    if !fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
        || fs::read(path).map_or(true, |bytes| bytes != original)
        || !process_is_absent(pid)
    {
        return false;
    }
    fs::remove_file(path).is_ok()
}

#[cfg(unix)]
fn process_is_absent(pid: u32) -> bool {
    // kill(0, 0) and negative PIDs address process groups, not one owner.
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 checks existence/permission without delivering a signal.
    (unsafe { libc::kill(pid, 0) }) == -1
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(not(unix))]
fn process_is_absent(_pid: u32) -> bool {
    // An unsupported existence probe is an unknown state, never proof of exit.
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(std::path::PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "rdx-registry-{}",
                super::super::random_id().unwrap()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn live_unreachable_and_legacy_records_are_retained() {
        let directory = TestDir::new();
        let path = directory.path().join("instance.json");
        let bytes = br#"{"address":"127.0.0.1:1"}"#;
        fs::write(&path, bytes).unwrap();
        assert!(!prune_if_dead(&path, bytes, Some(std::process::id())));
        assert!(!prune_if_dead(&path, bytes, None));
        assert!(!prune_if_dead(&path, bytes, Some(0)));
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn explicit_forget_removes_only_the_unchanged_selected_record() {
        let directory = TestDir::new();
        let selected = directory.path().join("selected.json");
        let other = directory.path().join("other.json");
        fs::write(&selected, b"selected").unwrap();
        fs::write(&other, b"other").unwrap();
        assert!(forget(&selected, b"old contents").is_err());
        assert_eq!(fs::read(&selected).unwrap(), b"selected");
        forget(&selected, b"selected").unwrap();
        assert!(!selected.exists());
        assert_eq!(fs::read(other).unwrap(), b"other");
    }

    #[cfg(unix)]
    #[test]
    fn explicit_forget_refuses_symlink_and_preserves_target() {
        let directory = TestDir::new();
        let target = directory.path().join("target.json");
        let link = directory.path().join("link.json");
        fs::write(&target, b"target").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(forget(&link, b"target").is_err());
        assert!(fs::symlink_metadata(link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(target).unwrap(), b"target");
    }

    #[cfg(unix)]
    #[test]
    fn exited_owner_is_pruned_but_replaced_record_is_retained() {
        let directory = TestDir::new();
        let path = directory.path().join("instance.json");
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let pid = child.id();
        child.wait().unwrap();
        let original = b"original record";
        fs::write(&path, b"replacement record").unwrap();
        assert!(!prune_if_dead(&path, original, Some(pid)));
        assert!(path.exists());
        fs::write(&path, original).unwrap();
        assert!(prune_if_dead(&path, original, Some(pid)));
        assert!(!path.exists());
    }

    #[test]
    fn lifecycle_ledger_preserves_concurrent_thread_updates_and_respects_cap_and_symlinks() {
        let directory = TestDir::new();
        let dir_path = directory.path().to_path_buf();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(6));
        std::thread::scope(|scope| {
            for i in 0..6 {
                let b = barrier.clone();
                let d = dir_path.clone();
                scope.spawn(move || {
                    b.wait();
                    record_lifecycle(
                        &d,
                        LifecycleRecord {
                            instance_id: format!("{i:064x}"),
                            availability: "closed_project".into(),
                            reason: "project_closed".into(),
                            instance_mode: "headless".into(),
                            owner_pid: Some(std::process::id()),
                            timestamp_unix_ms: 1000 + i as u64,
                        },
                    );
                });
            }
        });
        for i in 0..6 {
            let id = format!("{i:064x}");
            assert!(
                lookup_lifecycle(directory.path(), &id).is_some(),
                "missing concurrent record {id}"
            );
        }

        // Verify 64-record cap.
        for i in 0..80 {
            record_lifecycle(
                directory.path(),
                LifecycleRecord {
                    instance_id: format!("cap-{i:060x}"),
                    availability: "closed_project".into(),
                    reason: "project_closed".into(),
                    instance_mode: "headless".into(),
                    owner_pid: Some(std::process::id()),
                    timestamp_unix_ms: 2000 + i as u64,
                },
            );
        }
        assert_eq!(read_lifecycle_records(directory.path()).len(), 64);
        assert!(lookup_lifecycle(directory.path(), &format!("cap-{:060x}", 79)).is_some());
        assert!(lookup_lifecycle(directory.path(), &format!("cap-{:060x}", 0)).is_none());

        // Symlink safeguard: never follow a symlinked lock or log file.
        #[cfg(unix)]
        {
            let sym_dir = TestDir::new();
            let outside = sym_dir.path().join("outside.txt");
            fs::write(&outside, b"untouched").unwrap();
            std::os::unix::fs::symlink(&outside, sym_dir.path().join(LIFECYCLE_LOCK_NAME)).unwrap();
            record_lifecycle(
                sym_dir.path(),
                LifecycleRecord {
                    instance_id: "a".repeat(64),
                    availability: "closed_project".into(),
                    reason: "project_closed".into(),
                    instance_mode: "gui".into(),
                    owner_pid: Some(std::process::id()),
                    timestamp_unix_ms: 1,
                },
            );
            assert_eq!(fs::read(&outside).unwrap(), b"untouched");
        }
    }

    #[test]
    fn lifecycle_replacement_failure_preserves_existing_ledger_and_cleans_temp() {
        let directory = TestDir::new();
        let initial = LifecycleRecord {
            instance_id: "1".repeat(64),
            availability: "closed_project".into(),
            reason: "project_closed".into(),
            instance_mode: "headless".into(),
            owner_pid: Some(std::process::id()),
            timestamp_unix_ms: 1000,
        };
        assert!(record_lifecycle_batch(
            directory.path(),
            std::slice::from_ref(&initial),
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        let target = directory.path().join(LIFECYCLE_LOG_NAME);
        let before_bytes = fs::read(&target).unwrap();

        // Inject deterministic replacement failure (simulates Windows sharing violation / rename failure).
        let second = LifecycleRecord {
            instance_id: "2".repeat(64),
            availability: "disconnected_gateway".into(),
            reason: "owner_process_exited".into(),
            instance_mode: "headless".into(),
            owner_pid: Some(std::process::id()),
            timestamp_unix_ms: 2000,
        };
        let committed = {
            let _lock = acquire_lifecycle_lock(directory.path(), EXPLICIT_CLOSE_LOCK_WAIT).unwrap();
            write_lifecycle_records_locked(
                directory.path(),
                std::slice::from_ref(&second),
                |_tmp, _dst| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "simulated sharing violation during atomic replace",
                    ))
                },
            )
        };
        assert!(!committed, "injected replacement failure must return false");

        // Existing ledger must remain byte-for-byte identical and readable.
        assert_eq!(fs::read(&target).unwrap(), before_bytes);
        assert_eq!(
            lookup_lifecycle(directory.path(), &initial.instance_id),
            Some(initial.clone())
        );
        assert!(lookup_lifecycle(directory.path(), &second.instance_id).is_none());

        // No temporary `.lifecycle.*.tmp` files leaked.
        let leftover_tmps: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftover_tmps.is_empty(), "leaked temps: {leftover_tmps:?}");

        // Subsequent normal write succeeds and preserves both records.
        assert!(record_lifecycle_batch(
            directory.path(),
            std::slice::from_ref(&second),
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        assert_eq!(
            lookup_lifecycle(directory.path(), &initial.instance_id),
            Some(initial)
        );
        assert_eq!(
            lookup_lifecycle(directory.path(), &second.instance_id),
            Some(second)
        );
    }

    #[cfg(unix)]
    #[test]
    fn pruned_batch_replacement_failure_preserves_stale_registrations_and_ledger() {
        let directory = TestDir::new();
        let initial = LifecycleRecord {
            instance_id: "3".repeat(64),
            availability: "closed_project".into(),
            reason: "gui_shutdown".into(),
            instance_mode: "gui".into(),
            owner_pid: Some(std::process::id()),
            timestamp_unix_ms: 1000,
        };
        record_lifecycle(directory.path(), initial.clone());
        let ledger_before = fs::read(directory.path().join(LIFECYCLE_LOG_NAME)).unwrap();

        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let dead_pid = child.id();
        child.wait().unwrap();

        let stale_id = "4".repeat(64);
        let stale_path = directory.path().join(format!("{stale_id}.json"));
        let stale_bytes = b"{\"stale\":true}".to_vec();
        fs::write(&stale_path, &stale_bytes).unwrap();
        let candidate = DeadRegistrationCandidate {
            path: stale_path.clone(),
            original_bytes: stale_bytes.clone(),
            owner_pid: dead_pid,
            event: LifecycleRecord {
                instance_id: stale_id.clone(),
                availability: "closed_project".into(),
                reason: "owner_process_exited".into(),
                instance_mode: "gui".into(),
                owner_pid: Some(dead_pid),
                timestamp_unix_ms: 2000,
            },
        };

        let pruned = commit_pruned_batch_with(
            directory.path(),
            std::slice::from_ref(&candidate),
            DISCOVERY_LOCK_WAIT,
            |_tmp, _dst| Err(std::io::Error::other("injected replace failure")),
        );
        assert!(pruned.is_empty());
        // Stale registration file must be preserved when ledger commit failed.
        assert_eq!(fs::read(&stale_path).unwrap(), stale_bytes);
        // Existing ledger must remain untouched.
        assert_eq!(
            fs::read(directory.path().join(LIFECYCLE_LOG_NAME)).unwrap(),
            ledger_before
        );

        // Once replacement succeeds, both ledger and stale cleanup complete cleanly.
        let pruned_ok = commit_pruned_batch(
            directory.path(),
            std::slice::from_ref(&candidate),
            DISCOVERY_LOCK_WAIT,
        );
        assert_eq!(pruned_ok.len(), 1);
        assert!(!stale_path.exists());
        assert!(lookup_lifecycle(directory.path(), &initial.instance_id).is_some());
        assert!(lookup_lifecycle(directory.path(), &stale_id).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_target_ledger_is_never_replaced() {
        let directory = TestDir::new();
        let outside = directory.path().join("outside-ledger.txt");
        fs::write(&outside, b"do not overwrite").unwrap();
        std::os::unix::fs::symlink(&outside, directory.path().join(LIFECYCLE_LOG_NAME)).unwrap();
        let ok = record_lifecycle_batch(
            directory.path(),
            &[LifecycleRecord {
                instance_id: "5".repeat(64),
                availability: "closed_project".into(),
                reason: "project_closed".into(),
                instance_mode: "gui".into(),
                owner_pid: Some(std::process::id()),
                timestamp_unix_ms: 1,
            }],
            EXPLICIT_CLOSE_LOCK_WAIT,
        );
        assert!(!ok);
        assert_eq!(fs::read(&outside).unwrap(), b"do not overwrite");
        assert!(
            fs::symlink_metadata(directory.path().join(LIFECYCLE_LOG_NAME))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn pending_spool_enforces_64_record_bound_and_drains_on_lock_release() {
        let directory = TestDir::new();
        let lock = acquire_lifecycle_lock(directory.path(), EXPLICIT_CLOSE_LOCK_WAIT).unwrap();

        // Write 75 records while `.lifecycle.lock` is held; pending ledger must stay <= 64 records.
        for i in 0..75u64 {
            let rec = LifecycleRecord {
                instance_id: format!("{i:064x}"),
                availability: "closed_project".into(),
                reason: "gui_shutdown".into(),
                instance_mode: "gui".into(),
                owner_pid: Some(std::process::id()),
                timestamp_unix_ms: 10_000 + i,
            };
            assert!(write_pending_event_with(
                directory.path(),
                &rec,
                GUI_CLOSE_LOCK_WAIT,
                replace_file_atomically,
            ));
            assert!(
                read_pending_log_records(directory.path()).len() <= MAX_LIFECYCLE_RECORDS,
                "pending log exceeded 64 at step {i}"
            );
        }
        let pending_count = read_pending_log_records(directory.path()).len();
        assert_eq!(pending_count, MAX_LIFECYCLE_RECORDS);
        // Newest 64 preserved, oldest 11 evicted.
        assert!(lookup_lifecycle(directory.path(), &format!("{:064x}", 74)).is_some());
        assert!(lookup_lifecycle(directory.path(), &format!("{:064x}", 11)).is_some());
        assert!(lookup_lifecycle(directory.path(), &format!("{:064x}", 0)).is_none());

        // Also place a legacy `.lifecycle.pending/<id>.evt` file to verify backward compatibility.
        let legacy_dir = directory.path().join(LIFECYCLE_PENDING_DIR);
        fs::create_dir(&legacy_dir).unwrap();
        let legacy_id = format!("{:064x}", 999u64);
        let legacy_rec = LifecycleRecord {
            instance_id: legacy_id.clone(),
            availability: "closed_project".into(),
            reason: "project_closed".into(),
            instance_mode: "headless".into(),
            owner_pid: Some(std::process::id()),
            timestamp_unix_ms: 20_000,
        };
        fs::write(
            legacy_dir.join(format!("{legacy_id}.evt")),
            serde_json::to_vec(&legacy_rec).unwrap(),
        )
        .unwrap();
        assert_eq!(
            lookup_lifecycle(directory.path(), &legacy_id),
            Some(legacy_rec.clone())
        );

        // Release lock -> flush folds both `.lifecycle.pending.log` and legacy `.evt` into `.lifecycle.log`.
        drop(lock);
        assert!(flush_pending_lifecycle(
            directory.path(),
            EXPLICIT_CLOSE_LOCK_WAIT
        ));
        assert!(!has_pending_records(directory.path()));
        assert!(read_pending_log_records(directory.path()).is_empty());
        assert!(collect_legacy_pending_events(directory.path()).is_empty());
        assert_eq!(
            read_lifecycle_records(directory.path()).len(),
            MAX_LIFECYCLE_RECORDS
        );
        assert_eq!(
            lookup_lifecycle(directory.path(), &legacy_id),
            Some(legacy_rec)
        );
        assert!(lookup_lifecycle(directory.path(), &format!("{:064x}", 74)).is_some());

        // Symlinked `.lifecycle.pending.log` and `.lifecycle.pending.lock` must be rejected safely.
        #[cfg(unix)]
        {
            for sym_name in [LIFECYCLE_PENDING_LOG_NAME, LIFECYCLE_PENDING_LOCK_NAME] {
                let sym_dir = TestDir::new();
                let outside = sym_dir.path().join("outside.txt");
                fs::write(&outside, b"untouched").unwrap();
                std::os::unix::fs::symlink(&outside, sym_dir.path().join(sym_name)).unwrap();
                let rec = LifecycleRecord {
                    instance_id: "9".repeat(64),
                    availability: "closed_project".into(),
                    reason: "project_closed".into(),
                    instance_mode: "headless".into(),
                    owner_pid: Some(std::process::id()),
                    timestamp_unix_ms: 1,
                };
                assert!(!write_pending_event_with(
                    sym_dir.path(),
                    &rec,
                    EXPLICIT_CLOSE_LOCK_WAIT,
                    replace_file_atomically,
                ));
                assert_eq!(fs::read(&outside).unwrap(), b"untouched");
            }
        }
    }

    #[test]
    fn pending_write_failure_at_capacity_preserves_all_64_existing_records() {
        let directory = TestDir::new();
        for i in 1..=64u64 {
            let rec = LifecycleRecord {
                instance_id: format!("{i:064x}"),
                availability: "closed_project".into(),
                reason: "project_closed".into(),
                instance_mode: "headless".into(),
                owner_pid: Some(std::process::id()),
                timestamp_unix_ms: i,
            };
            assert!(write_pending_event_with(
                directory.path(),
                &rec,
                EXPLICIT_CLOSE_LOCK_WAIT,
                replace_file_atomically,
            ));
        }
        let pending_path = directory.path().join(LIFECYCLE_PENDING_LOG_NAME);
        let before_bytes = fs::read(&pending_path).unwrap();
        let before_records = read_pending_log_records(directory.path());
        assert_eq!(before_records.len(), 64);

        // Inject PermissionDenied for record 65: must fail cleanly WITHOUT evicting record 1.
        let rec65 = LifecycleRecord {
            instance_id: format!("{:064x}", 65u64),
            availability: "closed_project".into(),
            reason: "project_closed".into(),
            instance_mode: "headless".into(),
            owner_pid: Some(std::process::id()),
            timestamp_unix_ms: 65,
        };
        let ok = write_pending_event_with(
            directory.path(),
            &rec65,
            EXPLICIT_CLOSE_LOCK_WAIT,
            |_tmp, _dst| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected pending replacement failure",
                ))
            },
        );
        assert!(!ok);
        assert_eq!(fs::read(&pending_path).unwrap(), before_bytes);
        let after_records = read_pending_log_records(directory.path());
        assert_eq!(after_records.len(), 64);
        assert_eq!(after_records, before_records);
        assert!(
            after_records
                .iter()
                .any(|r| r.instance_id == format!("{:064x}", 1u64)),
            "oldest existing record must not be lost on failed write"
        );
        let leftover_tmps: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftover_tmps.is_empty(), "leaked temps: {leftover_tmps:?}");
    }

    #[test]
    fn delayed_older_event_duplicate_ids_and_equal_timestamps_merge_deterministically() {
        // 1. Exact reproduction 2B: committed ledger has timestamps 2..=65; delayed pending ts=1 arrives.
        let directory = TestDir::new();
        let initial: Vec<LifecycleRecord> = (2..=65u64)
            .map(|ts| LifecycleRecord {
                instance_id: format!("{ts:064x}"),
                availability: "closed_project".into(),
                reason: "project_closed".into(),
                instance_mode: "headless".into(),
                owner_pid: Some(std::process::id()),
                timestamp_unix_ms: ts,
            })
            .collect();
        assert!(record_lifecycle_batch(
            directory.path(),
            &initial,
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        let delayed = LifecycleRecord {
            instance_id: format!("{:064x}", 1u64),
            availability: "closed_project".into(),
            reason: "project_closed".into(),
            instance_mode: "headless".into(),
            owner_pid: Some(std::process::id()),
            timestamp_unix_ms: 1,
        };
        assert!(write_pending_event_with(
            directory.path(),
            &delayed,
            EXPLICIT_CLOSE_LOCK_WAIT,
            replace_file_atomically,
        ));
        assert!(flush_pending_lifecycle(
            directory.path(),
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        let committed = read_lifecycle_records(directory.path());
        assert_eq!(committed.len(), 64);
        assert!(
            !committed
                .iter()
                .any(|r| r.instance_id == format!("{:064x}", 1u64)),
            "delayed ts=1 must NOT evict ts=2"
        );
        for ts in 2..=65u64 {
            assert!(
                committed
                    .iter()
                    .any(|r| r.instance_id == format!("{ts:064x}") && r.timestamp_unix_ms == ts),
                "committed ts={ts} was incorrectly evicted"
            );
        }

        // 2. Duplicate instance IDs: older pending event must NOT overwrite newer committed record;
        //    newer pending event MUST replace older committed record.
        let dup_id = format!("{:064x}", 50u64);
        let older_dup = LifecycleRecord {
            instance_id: dup_id.clone(),
            availability: "disconnected_gateway".into(),
            reason: "stale_older_event".into(),
            instance_mode: "headless".into(),
            owner_pid: Some(std::process::id()),
            timestamp_unix_ms: 10,
        };
        assert!(write_pending_event_with(
            directory.path(),
            &older_dup,
            EXPLICIT_CLOSE_LOCK_WAIT,
            replace_file_atomically,
        ));
        assert!(flush_pending_lifecycle(
            directory.path(),
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        let kept = lookup_lifecycle(directory.path(), &dup_id).unwrap();
        assert_eq!(kept.timestamp_unix_ms, 50);
        assert_eq!(kept.reason, "project_closed");

        let newer_dup = LifecycleRecord {
            instance_id: dup_id.clone(),
            availability: "closed_project".into(),
            reason: "project_replaced".into(),
            instance_mode: "gui".into(),
            owner_pid: Some(std::process::id()),
            timestamp_unix_ms: 100,
        };
        assert!(write_pending_event_with(
            directory.path(),
            &newer_dup,
            EXPLICIT_CLOSE_LOCK_WAIT,
            replace_file_atomically,
        ));
        assert!(flush_pending_lifecycle(
            directory.path(),
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        let updated = lookup_lifecycle(directory.path(), &dup_id).unwrap();
        assert_eq!(updated.timestamp_unix_ms, 100);
        assert_eq!(updated.reason, "project_replaced");

        // 3. Equal timestamps: deterministic tie-breaking by instance_id regardless of input order.
        let equal_a: Vec<LifecycleRecord> = (0..65u64)
            .map(|i| LifecycleRecord {
                instance_id: format!("{i:064x}"),
                availability: "closed_project".into(),
                reason: "project_closed".into(),
                instance_mode: "headless".into(),
                owner_pid: Some(std::process::id()),
                timestamp_unix_ms: 500,
            })
            .collect();
        let mut equal_b = equal_a.clone();
        equal_b.reverse();
        let merged_a = merge_lifecycle_records(Vec::new(), equal_a);
        let merged_b = merge_lifecycle_records(Vec::new(), equal_b);
        assert_eq!(merged_a.len(), 64);
        assert_eq!(merged_a, merged_b);
        assert_eq!(
            merged_a.first().unwrap().instance_id,
            format!("{:064x}", 1u64)
        );
        assert_eq!(
            merged_a.last().unwrap().instance_id,
            format!("{:064x}", 64u64)
        );
    }

    #[test]
    fn concurrent_pending_publication_drain_and_interrupted_recovery_stay_bounded_and_deadlock_free()
     {
        let directory = TestDir::new();
        let dir = directory.path().to_path_buf();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let max_pending = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        // 6 concurrent pending writers + 2 concurrent drainers hammering L2 and L1->L2.
        std::thread::scope(|scope| {
            for writer in 0..6u64 {
                let b = barrier.clone();
                let d = dir.clone();
                let mp = max_pending.clone();
                scope.spawn(move || {
                    b.wait();
                    for round in 0..25u64 {
                        let ts = 1000 + round * 10 + writer;
                        let rec = LifecycleRecord {
                            instance_id: format!("w{writer:02x}-{round:060x}"),
                            availability: "closed_project".into(),
                            reason: "project_closed".into(),
                            instance_mode: "headless".into(),
                            owner_pid: Some(std::process::id()),
                            timestamp_unix_ms: ts,
                        };
                        // Use the same fallback as record_lifecycle when a busy
                        // writer or drainer holds the pending lock past the deadline.
                        if !write_pending_event_with(
                            &d,
                            &rec,
                            EXPLICIT_CLOSE_LOCK_WAIT,
                            replace_file_atomically,
                        ) {
                            write_overflow_event(&d, &rec)
                                .unwrap_or_else(|e| panic!("failed to publish {ts}: {e}"));
                        }
                        let count = read_pending_log_records(&d).len();
                        mp.fetch_max(count, std::sync::atomic::Ordering::Relaxed);
                    }
                });
            }
            for _drainer in 0..2 {
                let b = barrier.clone();
                let d = dir.clone();
                let mp = max_pending.clone();
                scope.spawn(move || {
                    b.wait();
                    for _ in 0..25 {
                        let _ = flush_pending_lifecycle(&d, DISCOVERY_LOCK_WAIT);
                        let count = read_pending_log_records(&d).len();
                        mp.fetch_max(count, std::sync::atomic::Ordering::Relaxed);
                        thread::sleep(Duration::from_millis(1));
                    }
                });
            }
        });

        let observed_max = max_pending.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            observed_max <= MAX_LIFECYCLE_RECORDS,
            "pending count exceeded 64 during concurrent publish/drain: {observed_max}"
        );
        assert!(flush_pending_lifecycle(
            directory.path(),
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        assert!(!has_pending_records(directory.path()));
        let committed = read_lifecycle_records(directory.path());
        assert_eq!(committed.len(), MAX_LIFECYCLE_RECORDS);
        let expected = (0..25u64)
            .flat_map(|round| (0..6).map(move |writer| 1000 + round * 10 + writer))
            .rev()
            .take(MAX_LIFECYCLE_RECORDS);
        assert!(
            committed
                .iter()
                .rev()
                .map(|r| r.timestamp_unix_ms)
                .eq(expected),
            "expected the newest 64 of all 150 publications: {committed:?}"
        );

        // Simulate interrupted drain: primary `.lifecycle.log` committed, but `.lifecycle.pending.log`
        // was left behind with overlapping records. Re-draining must be idempotent and keep 64 records.
        let copy_bytes = fs::read(directory.path().join(LIFECYCLE_LOG_NAME)).unwrap();
        fs::write(
            directory.path().join(LIFECYCLE_PENDING_LOG_NAME),
            &copy_bytes,
        )
        .unwrap();
        assert!(flush_pending_lifecycle(
            directory.path(),
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        assert!(!has_pending_records(directory.path()));
        assert_eq!(read_lifecycle_records(directory.path()), committed);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_primary_and_pending_ledgers_preserve_all_64_records() {
        use std::os::unix::fs::PermissionsExt;

        // Part A: Unreadable primary `.lifecycle.log` (chmod 0200) must NEVER be overwritten.
        let primary_dir = TestDir::new();
        let initial: Vec<LifecycleRecord> = (1..=64u64)
            .map(|ts| LifecycleRecord {
                instance_id: format!("{ts:064x}"),
                availability: "closed_project".into(),
                reason: "project_closed".into(),
                instance_mode: "headless".into(),
                owner_pid: Some(std::process::id()),
                timestamp_unix_ms: ts,
            })
            .collect();
        assert!(record_lifecycle_batch(
            primary_dir.path(),
            &initial,
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        let primary_path = primary_dir.path().join(LIFECYCLE_LOG_NAME);
        let primary_before = fs::read(&primary_path).unwrap();

        fs::set_permissions(&primary_path, fs::Permissions::from_mode(0o200)).unwrap();
        let rec65 = LifecycleRecord {
            instance_id: format!("{:064x}", 65u64),
            availability: "closed_project".into(),
            reason: "project_closed".into(),
            instance_mode: "headless".into(),
            owner_pid: Some(std::process::id()),
            timestamp_unix_ms: 65,
        };
        assert!(!record_lifecycle_batch(
            primary_dir.path(),
            std::slice::from_ref(&rec65),
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        // `record_lifecycle` must leave unreadable primary untouched and spill #65 to pending.
        record_lifecycle(primary_dir.path(), rec65.clone());
        assert_eq!(
            lookup_lifecycle(primary_dir.path(), &rec65.instance_id),
            Some(rec65.clone())
        );

        // Restore permissions: all 64 original primary records must survive byte-for-byte!
        fs::set_permissions(&primary_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read(&primary_path).unwrap(), primary_before);
        assert_eq!(read_lifecycle_records(primary_dir.path()).len(), 64);

        // Once readable again, draining pending merges #65 cleanly with 2..=64 -> 2..=65.
        assert!(flush_pending_lifecycle(
            primary_dir.path(),
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        let merged = read_lifecycle_records(primary_dir.path());
        assert_eq!(merged.len(), 64);
        assert_eq!(merged.first().unwrap().timestamp_unix_ms, 2);
        assert_eq!(merged.last().unwrap().timestamp_unix_ms, 65);

        // Part B: Unreadable pending `.lifecycle.pending.log` (chmod 0200) must NEVER be overwritten or cleared.
        let pending_dir = TestDir::new();
        for rec in &initial {
            assert!(write_pending_event_with(
                pending_dir.path(),
                rec,
                EXPLICIT_CLOSE_LOCK_WAIT,
                replace_file_atomically,
            ));
        }
        let pending_path = pending_dir.path().join(LIFECYCLE_PENDING_LOG_NAME);
        let pending_before = fs::read(&pending_path).unwrap();

        fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o200)).unwrap();
        assert!(!write_pending_event_with(
            pending_dir.path(),
            &rec65,
            EXPLICIT_CLOSE_LOCK_WAIT,
            replace_file_atomically,
        ));
        assert!(!flush_pending_lifecycle(
            pending_dir.path(),
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read(&pending_path).unwrap(), pending_before);
        assert_eq!(read_pending_log_records(pending_dir.path()).len(), 64);

        // Part C: Malformed/corrupt existing ledger must not be silently overwritten on mutation.
        let corrupt_dir = TestDir::new();
        let corrupt_path = corrupt_dir.path().join(LIFECYCLE_LOG_NAME);
        let corrupt_bytes = b"{corrupt-not-json\n";
        fs::write(&corrupt_path, corrupt_bytes).unwrap();
        assert!(!record_lifecycle_batch(
            corrupt_dir.path(),
            std::slice::from_ref(&rec65),
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        assert_eq!(fs::read(&corrupt_path).unwrap(), corrupt_bytes);
    }

    #[test]
    fn dual_lock_contention_preserves_closure_within_shutdown_budget() {
        let directory = TestDir::new();
        let lock_primary =
            acquire_lifecycle_lock(directory.path(), EXPLICIT_CLOSE_LOCK_WAIT).unwrap();
        let lock_pending =
            acquire_pending_lock(directory.path(), EXPLICIT_CLOSE_LOCK_WAIT).unwrap();

        let gui_rec = LifecycleRecord {
            instance_id: "a".repeat(64),
            availability: "closed_project".into(),
            reason: "gui_shutdown".into(),
            instance_mode: "gui".into(),
            owner_pid: Some(std::process::id()),
            timestamp_unix_ms: 5000,
        };
        let t_gui = Instant::now();
        record_lifecycle(directory.path(), gui_rec.clone());
        let gui_ms = t_gui.elapsed().as_millis();
        assert!(
            gui_ms < 120,
            "GUI shutdown under dual lock contention took {gui_ms}ms (expected ~25ms budget)"
        );

        let headless_rec = LifecycleRecord {
            instance_id: "b".repeat(64),
            availability: "closed_project".into(),
            reason: "project_closed".into(),
            instance_mode: "headless".into(),
            owner_pid: Some(std::process::id()),
            timestamp_unix_ms: 5001,
        };
        let t_headless = Instant::now();
        record_lifecycle(directory.path(), headless_rec.clone());
        let headless_ms = t_headless.elapsed().as_millis();
        assert!(
            headless_ms < 250,
            "headless closure under dual lock contention took {headless_ms}ms (expected ~100ms budget)"
        );
        eprintln!(
            "Review 5 dual-lock record_lifecycle latency: gui={gui_ms}ms, headless={headless_ms}ms"
        );

        // Overflow files are `.evt` (never `.json`) and immediately visible to lookup while locked.
        assert_eq!(collect_overflow_events(directory.path()).len(), 2);
        assert_eq!(
            lookup_lifecycle(directory.path(), &gui_rec.instance_id),
            Some(gui_rec.clone())
        );
        assert_eq!(
            lookup_lifecycle(directory.path(), &headless_rec.instance_id),
            Some(headless_rec.clone())
        );

        // Release both locks -> flush drains overflow into `.lifecycle.log` cleanly.
        drop(lock_pending);
        drop(lock_primary);
        assert!(flush_pending_lifecycle(
            directory.path(),
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));
        assert!(!has_pending_records(directory.path()));
        assert_eq!(
            lookup_lifecycle(directory.path(), &gui_rec.instance_id),
            Some(gui_rec)
        );
        assert_eq!(
            lookup_lifecycle(directory.path(), &headless_rec.instance_id),
            Some(headless_rec)
        );
    }

    #[test]
    fn simultaneous_overflow_writers_share_the_last_four_slots_without_overwriting() {
        let directory = TestDir::new();
        let dir = directory.path();
        let event = |id: u64| LifecycleRecord {
            instance_id: format!("{id:064x}"),
            availability: "closed_project".into(),
            reason: "project_closed".into(),
            instance_mode: "headless".into(),
            owner_pid: Some(std::process::id()),
            timestamp_unix_ms: id,
        };
        // Include one old per-instance record in the same capacity budget.
        let first = event(0);
        let legacy = dir.join(format!(".lifecycle.ovf.{}.evt", first.instance_id));
        fs::write(&legacy, serde_json::to_vec(&first).unwrap()).unwrap();
        for id in 1..60 {
            write_overflow_event(dir, &event(id)).unwrap();
        }
        let before = collect_overflow_events(dir);
        assert_eq!(before.len(), 60);
        let start = std::sync::Barrier::new(6);
        let winners = thread::scope(|scope| {
            let writers: Vec<_> = (60..66)
                .map(|id| {
                    let record = event(id);
                    let barrier = &start;
                    scope.spawn(move || {
                        barrier.wait();
                        write_overflow_event(dir, &record).is_ok().then_some(record)
                    })
                })
                .collect();
            writers
                .into_iter()
                .filter_map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(winners.len(), 4);
        assert!(write_overflow_event(dir, &event(66)).is_err());
        assert_eq!(fs::read_dir(dir).unwrap().count(), MAX_LIFECYCLE_RECORDS);
        for (path, bytes, _) in before {
            assert_eq!(fs::read(path).unwrap(), bytes);
        }
        assert!(flush_pending_lifecycle(dir, EXPLICIT_CLOSE_LOCK_WAIT));
        assert!(!has_overflow_events(dir));
        let committed = read_lifecycle_records(dir);
        assert_eq!(committed.len(), MAX_LIFECYCLE_RECORDS);
        assert!(committed.contains(&first));
        assert!(winners.iter().all(|r| committed.contains(r)));
    }

    #[test]
    fn concurrent_lookup_during_pending_migration_never_misses_retained_record() {
        let directory = TestDir::new();
        let initial: Vec<LifecycleRecord> = (1..=64u64)
            .map(|ts| LifecycleRecord {
                instance_id: format!("{ts:064x}"),
                availability: "closed_project".into(),
                reason: "project_closed".into(),
                instance_mode: "headless".into(),
                owner_pid: Some(std::process::id()),
                timestamp_unix_ms: ts,
            })
            .collect();
        assert!(record_lifecycle_batch(
            directory.path(),
            &initial,
            EXPLICIT_CLOSE_LOCK_WAIT,
        ));

        let mut total_lookups = 0usize;
        let mut misses = 0usize;
        let rounds = 150u64;

        for round in 0..rounds {
            let target_ts = 100 + round;
            let target_id = format!("m{round:063x}");
            let target_rec = LifecycleRecord {
                instance_id: target_id.clone(),
                availability: "closed_project".into(),
                reason: "project_closed".into(),
                instance_mode: "headless".into(),
                owner_pid: Some(std::process::id()),
                timestamp_unix_ms: target_ts,
            };
            // Alternate between pending log migration and overflow migration.
            if round.is_multiple_of(2) {
                assert!(write_pending_event_with(
                    directory.path(),
                    &target_rec,
                    EXPLICIT_CLOSE_LOCK_WAIT,
                    replace_file_atomically,
                ));
            } else {
                write_overflow_event(directory.path(), &target_rec).unwrap();
            }

            let dir = directory.path().to_path_buf();
            let id = target_id.clone();
            let start_barrier = std::sync::Arc::new(std::sync::Barrier::new(5));
            let mid_barrier = std::sync::Arc::new(std::sync::Barrier::new(5));
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let round_misses = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let round_lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

            std::thread::scope(|scope| {
                // 4 simultaneous lookup threads synchronized before and across atomic replacement.
                for _ in 0..4 {
                    let sb = start_barrier.clone();
                    let mb = mid_barrier.clone();
                    let d = dir.clone();
                    let tid = id.clone();
                    let done_flag = done.clone();
                    let m = round_misses.clone();
                    let l = round_lookups.clone();
                    scope.spawn(move || {
                        sb.wait();
                        if lookup_lifecycle(&d, &tid).is_none() {
                            m.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        l.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        mb.wait();
                        while !done_flag.load(std::sync::atomic::Ordering::Acquire) {
                            if lookup_lifecycle(&d, &tid).is_none() {
                                m.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            l.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        if lookup_lifecycle(&d, &tid).is_none() {
                            m.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        l.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    });
                }

                // Drainer thread using controlled replacement hook to maximize overlap with readers.
                let sb = start_barrier.clone();
                let mb = mid_barrier.clone();
                let d = dir.clone();
                let done_flag = done.clone();
                scope.spawn(move || {
                    let _lock = acquire_lifecycle_lock(&d, EXPLICIT_CLOSE_LOCK_WAIT).unwrap();
                    let ok = write_lifecycle_records_locked(&d, &[], |tmp, dst| {
                        sb.wait();
                        let res = replace_file_atomically(tmp, dst);
                        mb.wait();
                        res
                    });
                    assert!(ok, "controlled migration failed on round {round}");
                    done_flag.store(true, std::sync::atomic::Ordering::Release);
                });
            });

            total_lookups += round_lookups.load(std::sync::atomic::Ordering::Relaxed);
            misses += round_misses.load(std::sync::atomic::Ordering::Relaxed);
        }

        eprintln!(
            "Review 5 concurrent migration lookup check: total_lookups={total_lookups}, misses={misses}"
        );
        assert!(total_lookups >= 600);
        assert_eq!(
            misses, 0,
            "concurrent lookup missed {misses}/{total_lookups} retained records during migration"
        );
    }
}
