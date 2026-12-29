//! Real multi-process MCP lifecycle & concurrency regression tests.
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};

struct GatewayChild {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl GatewayChild {
    fn spawn(home: &Path, extra_env: &[(&str, &str)], remove_env: &[&str]) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rdx"));
        cmd.arg("mcp")
            .env("HOME", home)
            .env("LOCALAPPDATA", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        for k in remove_env {
            cmd.env_remove(k);
        }
        let mut child = cmd.spawn().expect("spawn rdx mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut gw = Self {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        };
        gw.initialize();
        gw
    }

    fn send(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{msg}").expect("write jsonrpc");
        stdin.flush().expect("flush jsonrpc");
    }

    fn read_reply(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read jsonrpc");
        assert!(n > 0, "unexpected EOF from rdx mcp");
        serde_json::from_str(&line).expect("parse jsonrpc")
    }

    fn initialize(&mut self) {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "lifecycle-test", "version": "1.0" }
            }
        }));
        let reply = self.read_reply();
        assert_eq!(reply["id"], id);
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
    }

    fn call(&mut self, name: &str, arguments: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }));
        let reply = self.read_reply();
        assert_eq!(reply["id"], id);
        reply["result"].clone()
    }

    fn open_headless_and_wait(&mut self, apk: &Path, request_key: &str) -> (String, String) {
        let open = self.call(
            "open_apk",
            json!({
                "path": apk,
                "request_key": request_key,
                "headless": true
            }),
        );
        assert_eq!(open["isError"], false, "open_apk failed: {open}");
        let instance_id = open["structuredContent"]["instance_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let info = self.call("get_instance_info", json!({"instance_id": instance_id}));
            if info["isError"] == false && info["structuredContent"]["state"] == "Running" {
                let project_id = info["structuredContent"]["project_id"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                return (instance_id, project_id);
            }
            assert!(
                Instant::now() < deadline,
                "headless instance never became Running: {info}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn disconnect(mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

impl Drop for GatewayChild {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

fn hello_apk() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hello.apk")
}

/// P2.1: Six independent OS processes closing projects simultaneously must retain
/// all 6 lifecycle records in `.lifecycle.log`, repeated across 20 consecutive rounds.
#[test]
fn six_concurrent_process_closures_retain_all_records_across_20_rounds() {
    let apk = hello_apk();
    for round in 0..20 {
        let home = tempfile::tempdir().unwrap();
        let home_path = home.path().to_path_buf();
        // Force one round through the pending path even on idle hosts.
        let primary =
            (round == 0).then(|| lock_ledger(&home_path.join(".rdx/mcp"), ".lifecycle.lock"));
        let barrier = Arc::new(Barrier::new(6));

        let ids: Vec<String> = thread::scope(|scope| {
            let mut handles = Vec::new();
            for worker in 0..6 {
                let b = barrier.clone();
                let h = home_path.clone();
                let a = apk.clone();
                handles.push(scope.spawn(move || {
                    let mut gw = GatewayChild::spawn(&h, &[], &[]);
                    let (iid, pid) = gw.open_headless_and_wait(&a, &format!("r{round}-w{worker}"));
                    // Synchronize all 6 OS processes so they execute close_project simultaneously.
                    b.wait();
                    let closed = gw.call(
                        "close_project",
                        json!({"instance_id": iid, "project_id": pid}),
                    );
                    assert_eq!(
                        closed["isError"], false,
                        "round {round} worker {worker}: {closed}"
                    );
                    gw.disconnect();
                    iid
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("worker panicked"))
                .collect()
        });

        drop(primary);
        // A writer that timed out on the primary lock may have published to
        // pending storage. The next gateway must see all closures and drain it.
        let mut inspector = GatewayChild::spawn(&home_path, &[], &[]);
        for iid in &ids {
            let res = inspector.call("get_instance_info", json!({"instance_id": iid}));
            assert_eq!(res["isError"], true);
            assert_eq!(
                res["structuredContent"]["error"]["code"], "CLOSED_PROJECT",
                "round {round}: wrong diagnostic for {iid}: {res}"
            );
        }
        inspector.disconnect();
        assert!(pending_records(&home_path.join(".rdx/mcp")).is_empty());

        let log_path = home_path.join(".rdx/mcp/.lifecycle.log");
        let text = fs::read_to_string(&log_path)
            .unwrap_or_else(|e| panic!("round {round}: failed reading lifecycle log: {e}"));
        let entries: Vec<Value> = text
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        assert_eq!(
            entries.len(),
            6,
            "round {round}: expected all 6 lifecycle records, got {}:\n{text}",
            entries.len()
        );
        for iid in &ids {
            assert!(
                entries.iter().any(|e| e["instance_id"] == iid.as_str()
                    && e["availability"] == "closed_project"
                    && e["reason"] == "project_closed"),
                "round {round}: missing record for {iid}:\n{text}"
            );
        }
    }
}

/// P1.4: Parent launched with RDX_MCP_INSTANCE/RDX_MCP_AUTO_START and an independent
/// child spawned with those inherited vars cleared coexist cleanly, and closing either
/// preserves the other's registration.
#[test]
fn parent_and_independent_child_coexist_without_registration_collision() {
    let home = tempfile::tempdir().unwrap();
    let apk = hello_apk();
    let pinned_env_id = "c".repeat(64);

    // Parent process inherits explicit RDX_MCP_INSTANCE / RDX_MCP_AUTO_START.
    let mut parent = GatewayChild::spawn(
        home.path(),
        &[
            ("RDX_MCP_INSTANCE", &pinned_env_id),
            ("RDX_MCP_AUTO_START", "1"),
        ],
        &[],
    );
    let (parent_id, parent_project) = parent.open_headless_and_wait(&apk, "parent-1");

    // Independent child clears RDX_MCP_INSTANCE / RDX_MCP_AUTO_START (matching App::new_instance_command).
    let mut child = GatewayChild::spawn(
        home.path(),
        &[],
        &["RDX_MCP_INSTANCE", "RDX_MCP_AUTO_START"],
    );
    let (child_id, child_project) = child.open_headless_and_wait(&apk, "child-1");
    assert_ne!(parent_id, child_id);

    // Both registrations coexist and are simultaneously discoverable.
    let listed = parent.call("list_instances", json!({}));
    assert_eq!(listed["isError"], false);
    let items = listed["structuredContent"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "expected both parent and child: {listed}");
    assert!(items.iter().any(|i| i["instance_id"] == parent_id));
    assert!(items.iter().any(|i| i["instance_id"] == child_id));

    // Closing the child preserves the parent's registration and leaves it healthy.
    let closed_child = child.call(
        "close_project",
        json!({"instance_id": child_id, "project_id": child_project}),
    );
    assert_eq!(closed_child["isError"], false);
    child.disconnect();

    let parent_info = parent.call("get_instance_info", json!({"instance_id": parent_id}));
    assert_eq!(parent_info["isError"], false);
    assert_eq!(parent_info["structuredContent"]["state"], "Running");

    // And querying the closed child from parent distinguishes CLOSED_PROJECT.
    let child_after = parent.call("get_instance_info", json!({"instance_id": child_id}));
    assert_eq!(child_after["isError"], true);
    assert_eq!(
        child_after["structuredContent"]["error"]["code"],
        "CLOSED_PROJECT"
    );

    // Disconnecting the parent without close_project records DISCONNECTED_GATEWAY.
    let _ = parent_project;
    parent.disconnect();
    let mut observer = GatewayChild::spawn(home.path(), &[], &[]);
    let parent_after = observer.call("get_instance_info", json!({"instance_id": parent_id}));
    assert_eq!(parent_after["isError"], true);
    assert_eq!(
        parent_after["structuredContent"]["error"]["code"],
        "DISCONNECTED_GATEWAY"
    );
    observer.disconnect();
}

/// Helper invoked as an isolated child process by
/// `gui_parent_with_pinned_env_and_cleared_child_register_independently`.
#[test]
fn gui_child_server_registration_helper() {
    let Ok(ready_file) = std::env::var("RDX_TEST_READY_FILE") else {
        return;
    };
    let stop_file = std::env::var("RDX_TEST_STOP_FILE").expect("RDX_TEST_STOP_FILE");
    let apk = hello_apk();
    let snapshot = rdx::project_snapshot::ProjectSnapshot::open(&apk).expect("open hello.apk");
    let server = rdx::mcp::Server::start_shared_plugins(snapshot, Default::default())
        .expect("start_shared_plugins must not fail with File exists (os error 17)");
    fs::write(&ready_file, &server.instance_id).expect("write ready file");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !Path::new(&stop_file).exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    server.set_stop_reason(rdx::mcp::StopReason::NormalShutdown);
    drop(server);
}

#[test]
fn gui_parent_with_pinned_env_and_cleared_child_register_independently() {
    let home = tempfile::tempdir().unwrap();
    let pinned_id = "d".repeat(64);
    let exe = std::env::current_exe().unwrap();

    let parent_ready = home.path().join("parent.ready");
    let parent_stop = home.path().join("parent.stop");
    let child_ready = home.path().join("child.ready");
    let child_stop = home.path().join("child.stop");

    // 1. Parent GUI process launched by open_apk with RDX_MCP_INSTANCE + RDX_MCP_AUTO_START.
    let mut parent = Command::new(&exe)
        .args([
            "--exact",
            "gui_child_server_registration_helper",
            "--nocapture",
        ])
        .env("HOME", home.path())
        .env("LOCALAPPDATA", home.path())
        .env("RDX_MCP_INSTANCE", &pinned_id)
        .env("RDX_MCP_AUTO_START", "1")
        .env("RDX_TEST_READY_FILE", &parent_ready)
        .env("RDX_TEST_STOP_FILE", &parent_stop)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn parent GUI helper");

    let wait_ready = |path: &Path| -> String {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Ok(text) = fs::read_to_string(path)
                && text.len() == 64
            {
                return text;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {}",
                path.display()
            );
            thread::sleep(Duration::from_millis(10));
        }
    };

    let actual_parent_id = wait_ready(&parent_ready);
    assert_eq!(
        actual_parent_id, pinned_id,
        "explicit MCP open_apk launch must preserve RDX_MCP_INSTANCE"
    );

    // 2. Child GUI window spawned with inherited MCP env vars cleared (App::new_instance_command).
    let mut child = Command::new(&exe)
        .args([
            "--exact",
            "gui_child_server_registration_helper",
            "--nocapture",
        ])
        .env("HOME", home.path())
        .env("LOCALAPPDATA", home.path())
        .env_remove("RDX_MCP_INSTANCE")
        .env_remove("RDX_MCP_AUTO_START")
        .env("RDX_TEST_READY_FILE", &child_ready)
        .env("RDX_TEST_STOP_FILE", &child_stop)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn independent child GUI helper");

    let actual_child_id = wait_ready(&child_ready);
    assert_ne!(
        actual_child_id, pinned_id,
        "independent child GUI must not inherit parent RDX_MCP_INSTANCE"
    );

    let parent_reg = home
        .path()
        .join(format!(".rdx/mcp/{actual_parent_id}.json"));
    let child_reg = home.path().join(format!(".rdx/mcp/{actual_child_id}.json"));
    assert!(parent_reg.is_file());
    assert!(child_reg.is_file());

    // Closing parent preserves child registration and records gui_shutdown.
    fs::write(&parent_stop, b"stop").unwrap();
    assert!(parent.wait().unwrap().success());
    assert!(!parent_reg.exists());
    assert!(
        child_reg.is_file(),
        "closing parent must preserve child registration"
    );

    // Closing child cleans up child registration cleanly.
    fs::write(&child_stop, b"stop").unwrap();
    assert!(child.wait().unwrap().success());
    assert!(!child_reg.exists());

    // Verify both gui_shutdown records survived in .lifecycle.log.
    let log = fs::read_to_string(home.path().join(".rdx/mcp/.lifecycle.log")).unwrap();
    assert!(
        log.contains(&actual_parent_id) && log.contains("gui_shutdown"),
        "{log}"
    );
    assert!(log.contains(&actual_child_id), "{log}");
}

/// Review 3 P2.1: Exact end-to-end reproduction of `close_project` while `.lifecycle.lock`
/// is held longer than the old 2-second timeout AND the closing process exits before the
/// lock is released.
#[test]
fn explicit_close_project_under_long_lock_contention_survives_process_exit() {
    let home = tempfile::tempdir().unwrap();
    let apk = hello_apk();
    let mcp_dir = home.path().join(".rdx/mcp");

    let mut gw = GatewayChild::spawn(home.path(), &[], &[]);
    let (instance_id, project_id) = gw.open_headless_and_wait(&apk, "contended-close-1");

    // Hold an exclusive OS lock on `.lifecycle.lock` in this parent process.
    let lock_path = mcp_dir.join(".lifecycle.lock");
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open .lifecycle.lock");
    lock_file.lock().expect("acquire exclusive .lifecycle.lock");
    let lock_acquired = Instant::now();

    // Call close_project while `.lifecycle.lock` is held.
    let t_close = Instant::now();
    let closed = gw.call(
        "close_project",
        json!({"instance_id": instance_id, "project_id": project_id}),
    );
    let close_ms = t_close.elapsed().as_millis();
    assert_eq!(closed["isError"], false, "close_project failed: {closed}");
    assert_eq!(closed["structuredContent"]["closed"], true);
    assert!(
        close_ms < 600,
        "close_project stalled for {close_ms}ms under lock contention (expected fast bounded spill)"
    );
    assert!(
        !mcp_dir.join(format!("{instance_id}.json")).exists(),
        "registration .json must be removed"
    );

    // Pending evidence must NOT appear as a live registration in list_instances.
    let listed = gw.call("list_instances", json!({}));
    assert_eq!(listed["isError"], false);
    assert!(
        listed["structuredContent"]["items"]
            .as_array()
            .unwrap()
            .is_empty(),
        "pending lifecycle evidence appeared as a live registration: {listed}"
    );

    // Exit the closing process completely while `.lifecycle.lock` is STILL held,
    // and keep the lock held past the old 2-second timeout (2.2s total).
    gw.disconnect();
    let min_hold = Duration::from_millis(2200);
    if let Some(remaining) = min_hold.checked_sub(lock_acquired.elapsed()) {
        thread::sleep(remaining);
    }

    // Release `.lifecycle.lock`.
    lock_file.unlock().expect("unlock .lifecycle.lock");
    drop(lock_file);

    // A fresh gateway process must report CLOSED_PROJECT (never UNKNOWN_INSTANCE)
    // and drain the pending spool into `.lifecycle.log`.
    let mut inspector = GatewayChild::spawn(home.path(), &[], &[]);
    let info = inspector.call("get_instance_info", json!({"instance_id": instance_id}));
    assert_eq!(info["isError"], true, "expected CLOSED_PROJECT: {info}");
    assert_eq!(
        info["structuredContent"]["error"]["code"], "CLOSED_PROJECT",
        "closed project lost lifecycle record under contention: {info}"
    );
    assert_eq!(
        info["structuredContent"]["error"]["details"]["reason"], "project_closed",
        "unexpected close reason: {info}"
    );
    inspector.disconnect();

    let log_text = fs::read_to_string(mcp_dir.join(".lifecycle.log")).expect("read .lifecycle.log");
    assert!(
        log_text.contains(&instance_id) && log_text.contains("project_closed"),
        "pending event was not folded into .lifecycle.log:\n{log_text}"
    );
    let pending_log = mcp_dir.join(".lifecycle.pending.log");
    assert!(
        !pending_log.exists() || fs::metadata(&pending_log).is_ok_and(|m| m.len() == 0),
        "pending log should be empty/removed after fold"
    );
    let remaining_evt = fs::read_dir(mcp_dir.join(".lifecycle.pending"))
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter(|e| e.path().extension().is_some_and(|ext| ext == "evt"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(remaining_evt, 0, "pending spool should be empty after fold");
    eprintln!("P2.1 multi-process close_project under 2.2s lock contention: close_ms={close_ms}ms");
}

fn lock_ledger(dir: &Path, name: &str) -> fs::File {
    fs::create_dir_all(dir).unwrap();
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(name))
        .unwrap();
    file.lock().unwrap();
    file
}

fn pending_records(dir: &Path) -> Vec<Value> {
    let mut records: Vec<Value> = match fs::read_to_string(dir.join(".lifecycle.pending.log")) {
        Ok(text) => text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => panic!("read pending ledger: {e}"),
    };
    assert!(records.len() <= 64, "pending ledger exceeded capacity");
    let mut overflow = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(".lifecycle.ovf.")
            && path.extension().is_some_and(|ext| ext == "evt")
        {
            overflow += 1;
            records.push(serde_json::from_slice(&fs::read(path).unwrap()).unwrap());
        }
    }
    assert!(overflow <= 64, "overflow exceeded capacity");
    assert!(
        !dir.join(".lifecycle.pending").exists(),
        "unexpected legacy spool"
    );
    records
}

/// The pending ledger and emergency slots each have a 64-record limit.
/// After recovery the primary ledger must contain exactly the newest 64.
#[test]
fn six_concurrent_processes_across_14_rounds_under_lock_never_exceed_64_pending() {
    let home = tempfile::tempdir().unwrap();
    let tmp_env = tempfile::tempdir().unwrap();
    let home_path = home.path().to_path_buf();
    let tmp_path = tmp_env.path().to_path_buf();
    let mcp_dir = home_path.join(".rdx/mcp");
    let apk = hello_apk();
    let lock_file = lock_ledger(&mcp_dir, ".lifecycle.lock");
    let mut history = std::collections::BTreeSet::new();
    for round in 0..14usize {
        // A slow worker can miss both lock deadlines. Exercise that path
        // deterministically before and after the pending ledger fills.
        let pending_lock =
            matches!(round, 0 | 13).then(|| lock_ledger(&mcp_dir, ".lifecycle.pending.lock"));
        let barrier = Arc::new(Barrier::new(6));
        let ids: Vec<String> = thread::scope(|scope| {
            let mut handles = Vec::new();
            for worker in 0..6usize {
                let b = barrier.clone();
                let h = home_path.clone();
                let t = tmp_path.clone();
                let a = apk.clone();
                handles.push(scope.spawn(move || {
                    let t_str = t.to_string_lossy().into_owned();
                    let mut gw = GatewayChild::spawn(&h, &[("TMPDIR", &t_str)], &[]);
                    let (iid, pid) =
                        gw.open_headless_and_wait(&a, &format!("p6x14-r{round}-w{worker}"));
                    b.wait();
                    let closed = gw.call(
                        "close_project",
                        json!({"instance_id": iid, "project_id": pid}),
                    );
                    assert_eq!(
                        closed["isError"], false,
                        "round {round} worker {worker} close_project failed: {closed}"
                    );
                    gw.disconnect();
                    iid
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("worker panicked"))
                .collect()
        });
        drop(pending_lock);
        let pending = pending_records(&mcp_dir);
        let mut recorded = std::collections::HashMap::new();
        for entry in &pending {
            let id = entry["instance_id"].as_str().unwrap();
            let time = entry["timestamp_unix_ms"].as_u64().unwrap();
            assert_eq!(entry["reason"], "project_closed");
            assert!(
                recorded.insert(id, time).is_none(),
                "duplicate closure {id}"
            );
        }
        for id in ids {
            let time = *recorded.get(id.as_str()).unwrap_or_else(|| {
                panic!("round {round}: missing closure {id} across pending and overflow")
            });
            assert!(history.insert((time, id)));
        }
        // Check the actual IDs after every round, including the boundary
        // round with tied timestamps. Never infer success from counts alone.
        for (time, id) in history.iter().rev().take(64) {
            assert_eq!(
                recorded.get(id.as_str()),
                Some(time),
                "round {round}: lost {id}"
            );
        }
    }
    assert_eq!(history.len(), 84);
    let expected_retained: Vec<_> = history
        .iter()
        .rev()
        .take(64)
        .map(|(_, id)| id.as_str())
        .collect();
    drop(lock_file);

    let t_str = tmp_path.to_string_lossy().into_owned();
    let mut inspector = GatewayChild::spawn(&home_path, &[("TMPDIR", &t_str)], &[]);
    let listed = inspector.call("list_instances", json!({}));
    assert_eq!(listed["isError"], false);
    assert!(
        listed["structuredContent"]["items"]
            .as_array()
            .unwrap()
            .is_empty(),
        "pending records must never appear as live instances"
    );
    for id in &expected_retained {
        let info = inspector.call("get_instance_info", json!({"instance_id": id}));
        assert_eq!(info["isError"], true);
        assert_eq!(
            info["structuredContent"]["error"]["code"], "CLOSED_PROJECT",
            "retained record {id} missing after drain: {info}"
        );
    }
    inspector.disconnect();

    assert!(
        pending_records(&mcp_dir).is_empty(),
        "pending ledger must be empty after drain"
    );
    let committed_text = fs::read_to_string(mcp_dir.join(".lifecycle.log")).unwrap();
    let committed: Vec<Value> = committed_text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let ids: Vec<_> = committed
        .iter()
        .rev()
        .map(|entry| entry["instance_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, expected_retained);
}

/// Review 5 P2.3: Exact multi-process reproduction of holding BOTH `.lifecycle.lock`
/// AND `.lifecycle.pending.lock` simultaneously during `close_project` followed by
/// immediate process exit. Must stay within the ~100ms headless shutdown budget,
/// preserve closure evidence without creating a live registration, and drain cleanly
/// into `.lifecycle.log` once both locks are released.
#[test]
fn dual_lock_contention_close_project_preserves_record_within_budget_and_survives_exit() {
    let home = tempfile::tempdir().unwrap();
    let tmp_env = tempfile::tempdir().unwrap();
    let tmp_str = tmp_env.path().to_string_lossy().into_owned();
    let apk = hello_apk();
    let mcp_dir = home.path().join(".rdx/mcp");

    let mut gw = GatewayChild::spawn(home.path(), &[("TMPDIR", &tmp_str)], &[]);
    let (instance_id, project_id) = gw.open_headless_and_wait(&apk, "dual-lock-close-1");

    // Hold BOTH `.lifecycle.lock` AND `.lifecycle.pending.lock` exclusively.
    let primary_lock = lock_ledger(&mcp_dir, ".lifecycle.lock");
    let pending_lock = lock_ledger(&mcp_dir, ".lifecycle.pending.lock");

    // Call close_project while BOTH locks are held.
    let t_close = Instant::now();
    let closed = gw.call(
        "close_project",
        json!({"instance_id": instance_id, "project_id": project_id}),
    );
    let close_ms = t_close.elapsed().as_millis();
    assert_eq!(closed["isError"], false, "close_project failed: {closed}");
    assert_eq!(closed["structuredContent"]["closed"], true);
    assert!(
        close_ms < 250,
        "close_project under dual lock contention took {close_ms}ms (expected ~100ms total budget, not cumulative 350ms)"
    );
    assert!(
        !mcp_dir.join(format!("{instance_id}.json")).exists(),
        "registration .json must be removed on close_project"
    );

    // Overflow evidence must NEVER appear as a live registration.
    let listed = gw.call("list_instances", json!({}));
    assert_eq!(listed["isError"], false);
    assert!(
        listed["structuredContent"]["items"]
            .as_array()
            .unwrap()
            .is_empty(),
        "overflow evidence appeared as live registration: {listed}"
    );

    // Exit the closing process immediately while BOTH locks remain held.
    gw.disconnect();

    // Even while BOTH locks are still held, a fresh gateway reports CLOSED_PROJECT.
    let mut locked_inspector = GatewayChild::spawn(home.path(), &[("TMPDIR", &tmp_str)], &[]);
    let locked_info =
        locked_inspector.call("get_instance_info", json!({"instance_id": instance_id}));
    assert_eq!(locked_info["isError"], true);
    assert_eq!(
        locked_info["structuredContent"]["error"]["code"], "CLOSED_PROJECT",
        "while both locks held: {locked_info}"
    );
    locked_inspector.disconnect();

    // Release both locks -> fresh gateway reports CLOSED_PROJECT and drains overflow into `.lifecycle.log`.
    pending_lock.unlock().expect("unlock pending lock");
    drop(pending_lock);
    primary_lock.unlock().expect("unlock primary lock");
    drop(primary_lock);

    let mut inspector = GatewayChild::spawn(home.path(), &[("TMPDIR", &tmp_str)], &[]);
    let info = inspector.call("get_instance_info", json!({"instance_id": instance_id}));
    assert_eq!(info["isError"], true);
    assert_eq!(
        info["structuredContent"]["error"]["code"], "CLOSED_PROJECT",
        "after releasing both locks: {info}"
    );
    assert_eq!(
        info["structuredContent"]["error"]["details"]["reason"], "project_closed",
        "unexpected reason: {info}"
    );
    inspector.disconnect();

    let log_text = fs::read_to_string(mcp_dir.join(".lifecycle.log")).expect("read .lifecycle.log");
    assert!(
        log_text.contains(&instance_id) && log_text.contains("project_closed"),
        "overflow event was not drained into .lifecycle.log:\n{log_text}"
    );
    assert!(
        !fs::read_dir(&mcp_dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".lifecycle.ovf.")
        }),
        "overflow file should be removed after drain"
    );
    eprintln!("Review 5 multi-process dual-lock close_project: close_ms={close_ms}ms");
}
