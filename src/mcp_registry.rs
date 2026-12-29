//! Conservative cleanup of local MCP discovery records and bounded lifecycle history.
//!
//! A failed TCP connection is not evidence that its GUI has exited. Only prune
//! records with an owner PID that the operating system confirms is absent.
//! A reused PID is deliberately retained: it may leave a stale record, but can
//! never cause a live registration to be removed on that basis.
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{Read, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

const LIFECYCLE_LOG_NAME: &str = ".lifecycle.log";
const LIFECYCLE_LOCK_NAME: &str = ".lifecycle.lock";
const LIFECYCLE_PENDING_DIR: &str = ".lifecycle.pending";
const MAX_LIFECYCLE_RECORDS: usize = 64;
const MAX_LIFECYCLE_BYTES: u64 = 64 * 1024;
const MAX_PENDING_EVENT_BYTES: u64 = 4096;
const EXPLICIT_CLOSE_LOCK_WAIT: Duration = Duration::from_millis(100);
const GUI_CLOSE_LOCK_WAIT: Duration = Duration::from_millis(25);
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

fn is_safe_owned_regular(meta: &fs::Metadata) -> bool {
    if !meta.file_type().is_file() || meta.file_type().is_symlink() || is_reparse_point(meta) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid` is thread-safe and infallible.
        if meta.uid() != unsafe { libc::geteuid() } {
            return false;
        }
    }
    true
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
        if !m.file_type().is_dir() || m.file_type().is_symlink() || is_reparse_point(&m) {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: `geteuid` is thread-safe and infallible.
            if m.uid() != unsafe { libc::geteuid() } {
                return false;
            }
        }
        true
    })
}

fn is_safe_event_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn ensure_pending_dir(directory: &Path) -> Option<PathBuf> {
    if !is_safe_directory(directory) {
        return None;
    }
    let pending = directory.join(LIFECYCLE_PENDING_DIR);
    match fs::create_dir(&pending) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&pending, fs::Permissions::from_mode(0o700));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    is_safe_owned_directory(&pending).then_some(pending)
}

fn read_pending_event_file(path: &Path) -> Option<(Vec<u8>, LifecycleRecord)> {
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

fn collect_pending_events(directory: &Path) -> Vec<(PathBuf, Vec<u8>, LifecycleRecord)> {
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
        if let Some((bytes, record)) = read_pending_event_file(&path) {
            out.push((path, bytes, record));
        }
    }
    out.sort_by(|a, b| {
        a.2.timestamp_unix_ms
            .cmp(&b.2.timestamp_unix_ms)
            .then_with(|| a.2.instance_id.cmp(&b.2.instance_id))
    });
    out
}

fn write_pending_event_with<F>(directory: &Path, record: &LifecycleRecord, replace: F) -> bool
where
    F: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    if !is_safe_event_id(&record.instance_id) {
        return false;
    }
    let Some(pending) = ensure_pending_dir(directory) else {
        return false;
    };
    let target = pending.join(format!("{}.evt", record.instance_id));
    if validate_replace_target(&target).is_err() {
        return false;
    }
    // Enforce strict file-count bound on `.lifecycle.pending/` before adding a new entry.
    if !target.exists() {
        let existing = collect_pending_events(directory);
        if existing.len() >= MAX_LIFECYCLE_RECORDS {
            let to_evict = existing.len() + 1 - MAX_LIFECYCLE_RECORDS;
            for (old_path, old_bytes, _) in existing.into_iter().take(to_evict) {
                remove_own(&old_path, &old_bytes);
            }
        }
    }
    let Ok(payload) = serde_json::to_vec(record) else {
        return false;
    };
    let Ok(nonce) = super::random_id() else {
        return false;
    };
    let tmp = pending.join(format!(".ev.{}.{}.tmp", std::process::id(), &nonce[..16]));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let written = (|| -> std::io::Result<()> {
        let mut file = options.open(&tmp)?;
        file.write_all(&payload)?;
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

struct HeldLifecycleLock(File);

impl Drop for HeldLifecycleLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn acquire_lifecycle_lock(directory: &Path, wait_budget: Duration) -> Option<HeldLifecycleLock> {
    if !is_safe_directory(directory) {
        return None;
    }
    let lock_path = directory.join(LIFECYCLE_LOCK_NAME);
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

fn read_lifecycle_records(directory: &Path) -> Vec<LifecycleRecord> {
    let path = directory.join(LIFECYCLE_LOG_NAME);
    if !is_safe_regular_file(&path) {
        return Vec::new();
    }
    let Ok(file) = fs::File::open(&path) else {
        return Vec::new();
    };
    let mut text = String::new();
    if file
        .take(MAX_LIFECYCLE_BYTES)
        .read_to_string(&mut text)
        .is_err()
    {
        return Vec::new();
    }
    text.lines()
        .filter_map(|line| serde_json::from_str::<LifecycleRecord>(line).ok())
        .collect()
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

fn write_lifecycle_records_locked<F>(
    directory: &Path,
    new_records: &[LifecycleRecord],
    replace: F,
) -> bool
where
    F: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    let pending = collect_pending_events(directory);
    if new_records.is_empty() && pending.is_empty() {
        return true;
    }
    let target = directory.join(LIFECYCLE_LOG_NAME);
    if validate_replace_target(&target).is_err() {
        return false;
    }
    let mut records = read_lifecycle_records(directory);
    let mut incoming: Vec<LifecycleRecord> = pending.iter().map(|(_, _, r)| r.clone()).collect();
    incoming.extend(new_records.iter().cloned());
    incoming.sort_by_key(|r| r.timestamp_unix_ms);
    for record in incoming {
        if let Some(pos) = records
            .iter()
            .position(|entry| entry.instance_id == record.instance_id)
        {
            if records[pos].timestamp_unix_ms > record.timestamp_unix_ms {
                continue;
            }
            records.remove(pos);
        }
        records.push(record);
    }
    if records.len() > MAX_LIFECYCLE_RECORDS {
        let excess = records.len() - MAX_LIFECYCLE_RECORDS;
        records.drain(..excess);
    }
    let Ok(nonce) = super::random_id() else {
        return false;
    };
    let tmp = directory.join(format!(
        ".lifecycle.{}.{}.tmp",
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
        for entry in &records {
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
    // Only remove drained pending files after the atomic ledger replacement succeeded,
    // verifying unchanged bytes so a newer concurrent event for the same ID is kept.
    for (path, bytes, _) in pending {
        remove_own(&path, &bytes);
    }
    true
}

/// Opportunistically fold any pending `.lifecycle.pending/*.evt` records into
/// `.lifecycle.log` without blocking when contended.
pub(super) fn flush_pending_lifecycle(directory: &Path, wait_budget: Duration) -> bool {
    let pending = directory.join(LIFECYCLE_PENDING_DIR);
    if !is_safe_owned_directory(&pending) {
        return true;
    }
    let has_pending = fs::read_dir(&pending).ok().is_some_and(|mut it| {
        it.any(|entry| {
            entry
                .ok()
                .is_some_and(|e| e.path().extension().is_some_and(|ext| ext == "evt"))
        })
    });
    if !has_pending {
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
/// Uses a short bounded lock wait (`GUI_CLOSE_LOCK_WAIT` for GUI shutdown/replacement,
/// `EXPLICIT_CLOSE_LOCK_WAIT` for headless closure) so neither GUI nor `close_project`
/// stalls; under contention or transient failure, persists atomically into the bounded
/// `.lifecycle.pending/` spool so evidence survives process exit and is folded into
/// `.lifecycle.log` as soon as the lock is free.
pub(super) fn record_lifecycle(directory: &Path, record: LifecycleRecord) {
    if !is_safe_directory(directory) {
        return;
    }
    let wait = if record.instance_mode == "gui" {
        GUI_CLOSE_LOCK_WAIT
    } else {
        EXPLICIT_CLOSE_LOCK_WAIT
    };
    if record_lifecycle_batch(directory, std::slice::from_ref(&record), wait) {
        return;
    }
    let _ = write_pending_event_with(directory, &record, replace_file_atomically);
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

pub(super) fn lookup_lifecycle(directory: &Path, instance_id: &str) -> Option<LifecycleRecord> {
    let pending_record = if is_safe_event_id(instance_id) {
        let pending_dir = directory.join(LIFECYCLE_PENDING_DIR);
        if is_safe_owned_directory(&pending_dir) {
            read_pending_event_file(&pending_dir.join(format!("{instance_id}.evt")))
                .map(|(_, record)| record)
        } else {
            None
        }
    } else {
        None
    };
    let committed_record = read_lifecycle_records(directory)
        .into_iter()
        .rev()
        .find(|entry| entry.instance_id == instance_id);
    // Best-effort non-blocking drain once `.lifecycle.lock` is released.
    if pending_record.is_some() {
        let _ = flush_pending_lifecycle(directory, Duration::ZERO);
    }
    match (pending_record, committed_record) {
        (Some(p), Some(c)) => {
            if p.timestamp_unix_ms >= c.timestamp_unix_ms {
                Some(p)
            } else {
                Some(c)
            }
        }
        (Some(p), None) => Some(p),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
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

        // Write 75 records while `.lifecycle.lock` is held; spool must stay <= 64 files.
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
                replace_file_atomically
            ));
        }
        let pending_count = collect_pending_events(directory.path()).len();
        assert_eq!(pending_count, MAX_LIFECYCLE_RECORDS);
        // Newest 64 preserved, oldest 11 evicted.
        assert!(lookup_lifecycle(directory.path(), &format!("{:064x}", 74)).is_some());
        assert!(lookup_lifecycle(directory.path(), &format!("{:064x}", 11)).is_some());
        assert!(lookup_lifecycle(directory.path(), &format!("{:064x}", 0)).is_none());

        // Release lock -> flush folds pending into `.lifecycle.log` and empties spool.
        drop(lock);
        assert!(flush_pending_lifecycle(
            directory.path(),
            EXPLICIT_CLOSE_LOCK_WAIT
        ));
        assert!(collect_pending_events(directory.path()).is_empty());
        assert_eq!(
            read_lifecycle_records(directory.path()).len(),
            MAX_LIFECYCLE_RECORDS
        );
        assert!(lookup_lifecycle(directory.path(), &format!("{:064x}", 74)).is_some());

        // Symlinked `.lifecycle.pending` directory must be rejected without writing outside.
        #[cfg(unix)]
        {
            let sym_dir = TestDir::new();
            let outside_dir = TestDir::new();
            std::os::unix::fs::symlink(
                outside_dir.path(),
                sym_dir.path().join(LIFECYCLE_PENDING_DIR),
            )
            .unwrap();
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
                replace_file_atomically
            ));
            assert_eq!(fs::read_dir(outside_dir.path()).unwrap().count(), 0);
        }
    }
}
