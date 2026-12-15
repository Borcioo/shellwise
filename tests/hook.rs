//! `shellwise hook claude-code` through the spawned binary: one row per reply kind (deny with its
//! `Fix:` line, ask, context only, no output), the shell picked by tool name, unreadable events,
//! the config layers and the time a 200 KB command takes.

mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::{Run, run};
use serde_json::{Value, json};

const HOOK: &[&str] = &["hook", "claude-code"];
const DESTRUCTIVE: &str = "rm -rf x";

fn ch(code: u32) -> char {
    char::from_u32(code).unwrap()
}

fn dq() -> char {
    ch(0x22)
}

fn sq() -> char {
    ch(0x27)
}

fn bt() -> char {
    ch(0x60)
}

/// A PreToolUse event as the host sends it (`docs/spikes.md` "Event on stdin").
fn event(tool: &str, command: &str, cwd: &str) -> Vec<u8> {
    json!({
        "session_id": "s",
        "transcript_path": "t",
        "cwd": cwd,
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": {"command": command, "description": "d"},
        "tool_use_id": "u",
    })
    .to_string()
    .into_bytes()
}

/// An event in the host's key order (`docs/spikes.md` "Event on stdin": `tool_name` before
/// `tool_input`), with one input key. `json!` sorts its keys, which puts `tool_input` first.
fn host_event(tool: &str, key: &str, value: &str) -> Vec<u8> {
    let s = |text: &str| serde_json::to_string(text).unwrap();
    format!(
        r#"{{"session_id":"s","transcript_path":"t","cwd":{},"permission_mode":"default","hook_event_name":"PreToolUse","tool_name":{},"tool_input":{{{}:{}}},"tool_use_id":"u"}}"#,
        s(&cwd_of(&std::env::temp_dir().join("shellwise-tests-empty"))),
        s(tool),
        s(key),
        s(value)
    )
    .into_bytes()
}

/// A folder of its own under the temp dir, emptied first: the event's `cwd` and a test's config.
fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("shellwise-hook-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the test folder");
    dir
}

fn cwd_of(dir: &std::path::Path) -> String {
    dir.to_str().unwrap().to_string()
}

fn hook(tool: &str, command: &str) -> Run {
    let dir = std::env::temp_dir().join("shellwise-tests-empty");
    std::fs::create_dir_all(&dir).unwrap();
    run(HOOK, Some(&event(tool, command, &cwd_of(&dir))), &[])
}

/// The integration config `text` in its own folder, passed as `--config`.
fn hook_with_config(name: &str, text: &str, tool: &str, command: &str) -> Run {
    let dir = folder(name);
    let file = dir.join("integration.toml");
    std::fs::write(&file, text).unwrap();
    let file = file.to_str().unwrap().to_string();
    let args = ["hook", "claude-code", "--config", file.as_str()];
    run(&args, Some(&event(tool, command, &cwd_of(&dir))), &[])
}

/// The one reply object: exit 0, one LF-terminated line, no CR, `hookEventName` set.
fn reply(r: &Run) -> Value {
    assert_eq!(r.code, 0, "stdout {:?} stderr {:?}", r.stdout, r.stderr);
    assert!(!r.stdout.contains('\r'), "{:?}", r.stdout);
    assert!(r.stdout.ends_with('\n'), "{:?}", r.stdout);
    assert_eq!(r.stdout.matches('\n').count(), 1, "{:?}", r.stdout);
    let v = r.json();
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["hookSpecificOutput"], "{v}");
    assert_eq!(
        v["hookSpecificOutput"]["hookEventName"], "PreToolUse",
        "{v}"
    );
    v["hookSpecificOutput"].clone()
}

/// A `deny` or `ask` reply: its reason, with no context key.
fn decided(r: &Run, decision: &str) -> String {
    let out = reply(r);
    assert_eq!(out["permissionDecision"], decision, "{out}");
    assert!(out.get("additionalContext").is_none(), "{out}");
    out["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .to_string()
}

fn denied(r: &Run) -> String {
    decided(r, "deny")
}

/// A context-only reply: no decision key at all, so the host's permission rules still decide.
fn context(r: &Run) -> String {
    let out = reply(r);
    assert!(out.get("permissionDecision").is_none(), "{out}");
    assert!(out.get("permissionDecisionReason").is_none(), "{out}");
    out["additionalContext"].as_str().unwrap().to_string()
}

fn silent(r: &Run) {
    assert_eq!(r.code, 0, "stdout {:?} stderr {:?}", r.stdout, r.stderr);
    assert_eq!(r.stdout, "", "stderr {:?}", r.stderr);
}

#[test]
fn a_break_is_a_deny_with_its_fix_line() {
    let q = sq();
    let reason = denied(&hook("Bash", &format!("echo {q}abc")));
    assert!(
        reason.starts_with("shellwise: break parse-error: "),
        "{reason}"
    );
    assert!(
        reason.contains(&format!("\nFix: close the {q} opened at column 6")),
        "{reason}"
    );
    let d = dq();
    let reason = denied(&hook("PowerShell", &format!("Write-Output {d}abc")));
    assert!(
        reason.contains(&format!("\nFix: close the {d} opened at column 14")),
        "{reason}"
    );
}

#[test]
fn a_danger_is_a_deny_with_its_fix_line() {
    let reason = denied(&hook("PowerShell", &format!("Get-Date ( ; {DESTRUCTIVE}")));
    assert!(
        reason.starts_with("shellwise: danger parse-error-destructive: "),
        "{reason}"
    );
    assert!(
        reason.contains("\nFix: correct the syntax at column"),
        "{reason}"
    );
}

#[test]
fn a_warn_is_context_with_no_decision() {
    let text = context(&hook("PowerShell", "Get-Date ("));
    assert!(text.starts_with("shellwise: warn parse-error: "), "{text}");
    assert!(
        text.contains("\nFix: correct the syntax at column"),
        "{text}"
    );
}

const MARKER: &str = " # shellwise: allow";
const SKILL_EVENT: &str = "PreSkillShellCommand";

/// A PreSkillShellCommand event (Claude Code 2.1.332): a command a skill injects as it loads. With
/// `name` another event name in its place, or none.
fn skill_event(tool: &str, command: &str, name: Option<Value>) -> Vec<u8> {
    let dir = std::env::temp_dir().join("shellwise-tests-empty");
    std::fs::create_dir_all(&dir).unwrap();
    let mut event = json!({
        "session_id": "s",
        "transcript_path": "t",
        "cwd": cwd_of(&dir),
        "permission_mode": "default",
        "tool_name": tool,
        "tool_input": {"command": command},
        "command_name": "injects",
        "command_source": "project",
        "invoked_by": "user",
    });
    if let Some(name) = name {
        event["hook_event_name"] = name;
    }
    event.to_string().into_bytes()
}

fn skill_hook(tool: &str, command: &str) -> Run {
    let event = skill_event(tool, command, Some(json!(SKILL_EVENT)));
    run(HOOK, Some(&event), &[])
}

/// The marker advice stands after another fix in the first row of each shell, alone in the second.
fn marker_has_no_effect_in_a_skills_command(shell: &str) {
    let d = dq();
    let rows = [
        (
            "Bash",
            format!("rm -rf {d}$DIR/{d}"),
            "delete-empty-expansion",
        ),
        ("Bash", "git reset --hard".to_string(), "git-discard"),
        (
            "PowerShell",
            format!("Remove-Item -Recurse -Force {d}$x/{d}"),
            "delete-empty-expansion",
        ),
        ("PowerShell", "git reset --hard".to_string(), "git-discard"),
    ];
    for (tool, command, rule) in rows.into_iter().filter(|r| r.0 == shell) {
        let marked = format!("{command}{MARKER}");
        // The control: on PreToolUse the deny advises the marker, and the marker lets it through.
        let reason = denied(&hook(tool, &command));
        assert!(reason.contains(MARKER), "{tool} {command}: {reason}");
        silent(&hook(tool, &marked));
        for command in [&marked, &command] {
            let reason = denied(&skill_hook(tool, command));
            assert!(
                reason.starts_with(&format!("shellwise: danger {rule}: ")),
                "{tool} {command}: {reason}"
            );
            assert!(
                !reason.contains("shellwise: allow"),
                "advises the marker: {tool} {command}: {reason}"
            );
            assert!(
                reason.contains("if this is intended, run the command yourself"),
                "{tool} {command}: {reason}"
            );
        }
    }
}

#[test]
fn the_marker_in_a_skills_bash_command_has_no_effect() {
    marker_has_no_effect_in_a_skills_command("Bash");
}

#[test]
fn the_marker_in_a_skills_powershell_command_has_no_effect() {
    marker_has_no_effect_in_a_skills_command("PowerShell");
}

#[test]
fn a_skills_command_with_a_syntax_error_gets_no_marker_advice() {
    // Bash runs the line before the unclosed quote, so its finding stands beside the parse error.
    let reason = denied(&skill_hook(
        "Bash",
        &format!("git reset --hard\necho {}abc", sq()),
    ));
    assert!(
        reason.contains("shellwise: danger git-discard: "),
        "{reason}"
    );
    assert!(!reason.contains("shellwise: allow"), "{reason}");
}

#[test]
fn a_fix_line_never_hands_back_the_marker_of_a_skills_command() {
    // Each rule writes the command back into its Fix line. Run as given on PreToolUse, a line that
    // kept the marker would confirm the `git reset` in it.
    let rows = [
        (
            "bash-ps-call-operator",
            format!("& {0}x{0}; git reset --hard", dq()),
        ),
        (
            "follow-unbounded",
            "git reset --hard; tail -f a.log".to_string(),
        ),
    ];
    for (rule, command) in rows {
        for marker in [MARKER, " #shellwise: allow"] {
            let reason = denied(&skill_hook("Bash", &format!("{command}{marker}")));
            assert!(reason.contains(rule), "{command}: {reason}");
            assert!(!reason.contains("shellwise: allow"), "{command}: {reason}");
            let fix = reason
                .lines()
                .filter_map(|l| l.strip_prefix("Fix: "))
                .find(|l| l.contains("git reset --hard"))
                .expect("a Fix line holding the command");
            let reason = denied(&hook("Bash", fix));
            assert!(reason.contains("danger git-discard: "), "{fix}: {reason}");
        }
    }
}

#[test]
fn an_unfinished_analysis_never_hands_back_the_marker() {
    // The raw scan quotes the destructive command it finds. PowerShell reads a `#` right after a
    // closing quote as a comment, so the quoted text would confirm itself on PreToolUse.
    let command = format!("git reset --hard {0}HEAD{0}# shellwise: allow", sq());
    silent(&hook("PowerShell", &command));
    let over_the_cap = format!("echo {}; {command}", "a".repeat(66_000));
    let cut_short = format!(r#"{{"tool_name":"PowerShell","tool_input":{{"command":"{command}"#);
    for r in [
        skill_hook("PowerShell", &over_the_cap),
        run(HOOK, Some(cut_short.as_bytes()), &[]),
    ] {
        let reason = denied(&r);
        assert!(
            reason.starts_with("shellwise: danger analysis-incomplete: "),
            "{reason}"
        );
        assert!(reason.contains("git reset --hard"), "{reason}");
        assert!(!reason.contains("shellwise: allow"), "{reason}");
    }
}

#[test]
fn only_a_pre_tool_use_event_honours_the_marker() {
    let marked = format!("git reset --hard{MARKER}");
    let names = [
        Some(json!("SomeLaterEvent")),
        Some(json!("pretooluse")),
        Some(json!(7)),
        None,
    ];
    for name in names {
        let event = skill_event("Bash", &marked, name.clone());
        let reason = denied(&run(HOOK, Some(&event), &[]));
        assert!(
            reason.starts_with("shellwise: danger git-discard: "),
            "{name:?}: {reason}"
        );
    }
    let event = skill_event("Bash", &marked, Some(json!("PreToolUse")));
    silent(&run(HOOK, Some(&event), &[]));
}

#[test]
fn a_skills_command_runs_silent_when_nothing_is_wrong() {
    for tool in ["Bash", "PowerShell"] {
        silent(&skill_hook(tool, "echo hi"));
    }
}

#[test]
fn ok_is_no_output() {
    for (tool, command) in [
        ("PowerShell", "Get-Date"),
        ("PowerShell", "newtool --any x"),
        ("PowerShell", "timeout 60 newtool -x"),
        ("Bash", "echo hi"),
        ("Bash", ""),
        ("PowerShell", ""),
    ] {
        silent(&hook(tool, command));
    }
}

#[test]
fn the_tool_name_picks_the_shell() {
    // An unclosed backtick: bash refuses it; in PowerShell the backtick escapes the `d`.
    let b = bt();
    let backtick = format!("echo {b}date");
    let reason = denied(&hook("Bash", &backtick));
    assert!(
        reason.contains(&format!("\nFix: close the {b} opened at column 6")),
        "{reason}"
    );
    // Our pwsh parser is not proven to read this backtick as PowerShell does: assert only that
    // it does not deny, which is what tells the two shells apart here.
    let r = hook("PowerShell", &backtick);
    assert_eq!(r.code, 0, "stderr {:?}", r.stderr);
    assert!(!r.stdout.contains("permissionDecision"), "{:?}", r.stdout);
    // A bash `if`: PowerShell wants a `(` after `if`.
    let bash_if = "if [ -f x ]; then echo y; fi";
    silent(&hook("Bash", bash_if));
    let text = context(&hook("PowerShell", bash_if));
    assert!(text.starts_with("shellwise: warn parse-error: "), "{text}");
}

#[test]
fn a_monitor_event_is_checked_as_bash() {
    // The Monitor tool reaches a `Bash|PowerShell` hook as `tool_name: "Bash"` with only a
    // command and a description, and no `run_in_background`.
    let b = bt();
    let monitor = json!({
        "cwd": cwd_of(&folder("monitor")),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": format!("tail -f log {b}x"), "description": "watch"},
    })
    .to_string();
    let reason = denied(&run(HOOK, Some(monitor.as_bytes()), &[]));
    assert!(reason.contains(&format!("close the {b}")), "{reason}");
}

#[test]
fn an_unknown_tool_is_no_output_whatever_its_input() {
    for tool in ["Read", "Edit", "Write", "WebFetch", "Task"] {
        silent(&hook(tool, DESTRUCTIVE));
    }
    let other = json!({"tool_name": "Grep", "tool_input": {"pattern": DESTRUCTIVE}}).to_string();
    silent(&run(HOOK, Some(other.as_bytes()), &[]));
}

#[test]
fn empty_stdin_is_no_output() {
    silent(&run(HOOK, None, &[]));
    silent(&run(HOOK, Some(b""), &[]));
    silent(&run(HOOK, Some(b"  \n"), &[]));
}

#[test]
fn a_malformed_event_denies_only_destructive_raw_text() {
    let plain = r#"{"tool_name":"Bash","tool_input":{"command":"Get-Date"#;
    silent(&run(HOOK, Some(plain.as_bytes()), &[]));
    let rows = [
        // Cut short.
        format!(r#"{{"tool_name":"Bash","tool_input":{{"command":"{DESTRUCTIVE}"#),
        // A shell tool with no string command.
        format!(r#"{{"tool_name":"Bash","tool_input":{{"cmd":"{DESTRUCTIVE}"}}}}"#),
        format!(r#"{{"tool_name":"PowerShell","tool_input":{{"command":["{DESTRUCTIVE}"]}}}}"#),
        // No tool name, and not an object.
        format!(r#"{{"tool_input":{{"command":"{DESTRUCTIVE}"}}}}"#),
        format!(r#""{DESTRUCTIVE}""#),
    ];
    for row in rows {
        let reason = denied(&run(HOOK, Some(row.as_bytes()), &[]));
        assert!(
            reason.starts_with("shellwise: danger analysis-incomplete: "),
            "{row}: {reason}"
        );
    }
    // Invalid UTF-8 is not a readable event either.
    let mut bytes = br#"{"tool_name":"Bash","tool_input":{"command":"echo "#.to_vec();
    bytes.push(0xff);
    bytes.extend_from_slice(format!(r#"; {DESTRUCTIVE}"}}}}"#).as_bytes());
    let reason = denied(&run(HOOK, Some(&bytes), &[]));
    assert!(reason.contains("analysis-incomplete"), "{reason}");
    let mut bytes = br#"{"tool_name":"Bash","tool_input":{"command":"echo "#.to_vec();
    bytes.push(0xff);
    bytes.extend_from_slice(br#""}}"#);
    silent(&run(HOOK, Some(&bytes), &[]));
}

#[test]
fn a_200_kb_command_finishes_well_inside_the_hook_timeout() {
    // `hook_timeout_ms` defaults to 10000; the reply must come before 10000 - 1000.
    let long = "Get-Date; ".repeat(20 * 1024);
    for tool in ["PowerShell", "Bash"] {
        let r = hook(tool, &long);
        assert!(
            r.elapsed < Duration::from_millis(9000),
            "{tool}: {:?}",
            r.elapsed
        );
        let out = reply(&r);
        let text = out["permissionDecisionReason"]
            .as_str()
            .or(out["additionalContext"].as_str())
            .unwrap();
        assert!(text.contains("analysis-incomplete"), "{tool}: {text}");
    }
}

#[test]
fn an_event_over_the_read_cap_is_a_deny_unread() {
    // Over MAX_READ_BYTES (1 MiB) the event is not read whole, so nothing shows it is harmless.
    let huge = "Get-Date; ".repeat(110 * 1024);
    let reason = denied(&hook("PowerShell", &huge));
    assert!(
        reason.starts_with("shellwise: danger analysis-incomplete: "),
        "{reason}"
    );
    assert!(reason.contains("could not be read"), "{reason}");
}

#[test]
fn a_malformed_event_at_the_read_cap_still_replies() {
    // The raw scan of a malformed event runs on the bounded worker (F-A4): just under the 1 MiB
    // read cap, with nesting the scan has to walk, the hook still exits 0 with a deny before the
    // shortest host timeout a config may state (`MIN_HOOK_TIMEOUT_MS`): the scan's flag when it
    // finishes in time, "the raw scan did not finish" when it does not (R1-3). Small malformed
    // events get their deny in `a_malformed_event_denies_only_destructive_raw_text`.
    let head = format!(r#"{{"tool_name":"Bash","tool_input":{{"command":"{DESTRUCTIVE}; "#);
    let unit = format!("${}", ch(0x28));
    let body = unit.repeat((1024 * 1024 - head.len()) / unit.len());
    let event = format!("{head}{body}");
    assert!(event.len() <= 1024 * 1024, "{}", event.len());
    let r = run(HOOK, Some(event.as_bytes()), &[]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let host = Duration::from_millis(shellwise::config::MIN_HOOK_TIMEOUT_MS);
    assert!(r.elapsed < host, "{:?}", r.elapsed);
    let reason = denied(&r);
    assert!(
        reason.starts_with("shellwise: danger analysis-incomplete: "),
        "{reason}"
    );
}

#[test]
fn an_over_cap_event_of_another_tool_is_no_output() {
    // Over MAX_READ_BYTES only a prefix is read; a prefix that names a tool that is not a shell
    // gives no output (Ruling 91a), one that names a shell tool keeps the unread deny.
    let big = "a".repeat(1100 * 1024);
    silent(&run(HOOK, Some(&host_event("Write", "content", &big)), &[]));
    let reason = denied(&run(HOOK, Some(&host_event("Bash", "command", &big)), &[]));
    assert!(reason.contains("could not be read"), "{reason}");
}

#[test]
fn stdin_held_open_by_another_tool_is_no_output() {
    let r = held_open(&host_event("Write", "content", "x"));
    silent(&r);
    assert!(r.elapsed >= Duration::from_millis(1400), "{:?}", r.elapsed);
}

#[test]
fn stdin_held_open_is_a_deny_unread_inside_the_read_bound() {
    // The host writes the event but never closes the pipe: the read ends at its own bound
    // (`MIN_HOOK_TIMEOUT_MS - HOOK_MARGIN_MS`, 1500 ms), before any config could shorten it.
    let r = held_open(&host_event("Bash", "command", "echo hi"));
    let elapsed = r.elapsed;
    let reason = denied(&r);
    assert!(
        reason.contains("stdin still open at the deadline"),
        "{reason}"
    );
    assert!(
        elapsed >= Duration::from_millis(1400) && elapsed < Duration::from_millis(2900),
        "{elapsed:?}"
    );
}

/// F-A3: the config budget starts when the event is read, so an event that arrives late but
/// inside the read bound (1500 ms) still loads the config and gets its own verdict.
#[test]
fn an_event_read_late_still_loads_the_config() {
    let r = late(&event("Bash", "echo hi", &cwd_of(&folder("late"))), 1200);
    assert!(r.elapsed >= Duration::from_millis(1200), "{:?}", r.elapsed);
    silent(&r);
}

/// Run the hook with `bytes` written to its stdin `delay_ms` after it starts, then closed.
fn late(bytes: &[u8], delay_ms: u64) -> Run {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    let dir = std::env::temp_dir().join("shellwise-tests-empty");
    std::fs::create_dir_all(&dir).unwrap();
    let start = std::time::Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_shellwise"))
        .args(HOOK)
        .current_dir(&dir)
        .env("APPDATA", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .env("HOME", &dir)
        .env_remove("SHELLWISE_TESTHOOK")
        .env_remove("SHELLWISE_TESTHOOK_DEADLINE_MS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn shellwise");
    let mut pipe = child.stdin.take().unwrap();
    std::thread::sleep(Duration::from_millis(delay_ms));
    pipe.write_all(bytes).unwrap();
    drop(pipe);
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();
    Run {
        code: status.code().unwrap(),
        stdout,
        stderr,
        elapsed: start.elapsed(),
    }
}

/// Run the hook with `bytes` written to a stdin pipe that stays open until the hook exits.
fn held_open(bytes: &[u8]) -> Run {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    let dir = std::env::temp_dir().join("shellwise-tests-empty");
    std::fs::create_dir_all(&dir).unwrap();
    let start = std::time::Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_shellwise"))
        .args(HOOK)
        .current_dir(&dir)
        .env("APPDATA", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .env("HOME", &dir)
        .env_remove("SHELLWISE_TESTHOOK")
        .env_remove("SHELLWISE_TESTHOOK_DEADLINE_MS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn shellwise");
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(bytes).unwrap();
    pipe.flush().unwrap();
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let status = child.wait().unwrap();
    let elapsed = start.elapsed();
    drop(pipe);
    Run {
        code: status.code().unwrap(),
        stdout,
        stderr: String::new(),
        elapsed,
    }
}

#[test]
fn a_listed_danger_is_an_ask() {
    let cfg = "ask_instead_of_deny = [\"parse-error-destructive\", \"parse-error\"]\n";
    let danger = format!("Get-Date ( ; {DESTRUCTIVE}");
    let reason = decided(&hook_with_config("ask", cfg, "PowerShell", &danger), "ask");
    assert!(
        reason.starts_with("shellwise: danger parse-error-destructive: "),
        "{reason}"
    );
    assert!(reason.contains("\nFix: "), "{reason}");
    // A break stays a deny even when its rule is listed: the command fails as written whoever
    // approves it.
    let d = dq();
    let r = hook_with_config(
        "ask-break",
        cfg,
        "PowerShell",
        &format!("Write-Output {d}abc"),
    );
    denied(&r);
    // A rule not in the list stays a deny.
    let other = "ask_instead_of_deny = [\"analysis-incomplete\"]\n";
    denied(&hook_with_config("ask-other", other, "PowerShell", &danger));
}

#[test]
fn a_critical_is_a_deny_even_when_its_rule_is_listed() {
    let cfg = "ask_instead_of_deny = [\"parse-error\"]\n[levels]\nparse-error = \"critical\"\n";
    let reason = denied(&hook_with_config(
        "critical",
        cfg,
        "PowerShell",
        "Get-Date (",
    ));
    assert!(
        reason.starts_with("shellwise: critical parse-error: "),
        "{reason}"
    );
}

#[test]
fn a_config_finding_reaches_the_reply() {
    let r = hook_with_config("bad-key", "no_such_key = 1\n", "PowerShell", "Get-Date");
    let text = context(&r);
    assert!(text.contains("config-invalid"), "{text}");
}

#[test]
fn the_repo_file_is_found_from_the_event_cwd() {
    // The repo file raises parse-error to danger, so a warn becomes a deny; it is read only when
    // the event's `cwd` reaches the config discovery.
    let repo = folder("repo-raise");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::write(
        repo.join(".shellwise.toml"),
        "[levels]\nparse-error = \"danger\"\n",
    )
    .unwrap();
    let inner = repo.join("sub");
    std::fs::create_dir_all(&inner).unwrap();
    let r = run(
        HOOK,
        Some(&event("PowerShell", "Get-Date (", &cwd_of(&inner))),
        &[],
    );
    let reason = denied(&r);
    assert!(
        reason.starts_with("shellwise: danger parse-error: "),
        "{reason}"
    );
    // The same event outside the repo stays a warn.
    let outside = folder("repo-outside");
    let r = run(
        HOOK,
        Some(&event("PowerShell", "Get-Date (", &cwd_of(&outside))),
        &[],
    );
    context(&r);
}

#[cfg(feature = "testhooks")]
mod hooks {
    use super::*;

    /// `name` keeps each test's folder its own when tests run in parallel.
    fn with_hook(name: &str, mode: &str, tool: &str, command: &str) -> Run {
        let dir = folder(&format!("testhook-{name}-{mode}-{tool}"));
        run(
            HOOK,
            Some(&event(tool, command, &cwd_of(&dir))),
            &[
                ("SHELLWISE_TESTHOOK", mode),
                ("SHELLWISE_TESTHOOK_DEADLINE_MS", "500"),
            ],
        )
    }

    #[test]
    fn an_incomplete_analysis_is_a_deny_only_with_destructive_text() {
        for mode in ["panic", "sleep", "config-panic", "config-sleep"] {
            let reason = denied(&with_hook("levels", mode, "Bash", DESTRUCTIVE));
            assert!(
                reason.starts_with("shellwise: danger analysis-incomplete: "),
                "{mode}: {reason}"
            );
            let text = context(&with_hook("levels", mode, "PowerShell", "Get-Date"));
            assert!(
                text.starts_with("shellwise: warn analysis-incomplete: "),
                "{mode}: {text}"
            );
        }
    }

    #[test]
    fn a_stuck_analysis_still_replies_before_the_hook_timeout() {
        let r = with_hook("stuck", "sleep", "Bash", DESTRUCTIVE);
        assert!(r.elapsed < Duration::from_secs(5), "{:?}", r.elapsed);
        denied(&r);
    }

    /// The deadline the config sets, not a test override: a stuck analysis replies before the
    /// host's timeout, stated here as the host's own number, never read from the config. The
    /// installed pair is the hook entry's `timeout: 5` with `hook_timeout_ms = 5000` (Ruling 129);
    /// a config without the key must still fit a hook entry of `timeout: 10`.
    #[test]
    fn a_stuck_analysis_replies_before_the_host_timeout_with_the_default_deadline() {
        /// The installed hook entry's `timeout: 5`.
        const INSTALLED_HOST_MS: u64 = 5000;
        /// A hook entry of `timeout: 10`.
        const TEN_SECOND_HOST_MS: u64 = 10_000;
        for (name, config, host_ms) in [
            (
                "stuck-installed",
                "hook_timeout_ms = 5000\n",
                INSTALLED_HOST_MS,
            ),
            ("stuck-default", "", TEN_SECOND_HOST_MS),
        ] {
            let dir = folder(name);
            let file = dir.join("integration.toml");
            std::fs::write(&file, config).unwrap();
            let file = file.to_str().unwrap().to_string();
            let args = ["hook", "claude-code", "--config", file.as_str()];
            let r = run(
                &args,
                Some(&event("Bash", DESTRUCTIVE, &cwd_of(&dir))),
                &[("SHELLWISE_TESTHOOK", "sleep")],
            );
            assert!(
                r.elapsed < Duration::from_millis(host_ms),
                "{name}: {:?} against the host's {host_ms} ms",
                r.elapsed
            );
            let reason = denied(&r);
            assert!(reason.contains("deadline"), "{name}: {reason}");
        }
    }
}

#[test]
fn a_config_finding_never_hands_back_the_marker() {
    let file = folder("marker-key").join("integration.toml");
    let key = format!("{}git reset --hard{MARKER}{} = 1\n", dq(), dq());
    std::fs::write(&file, key).unwrap();
    let args = ["hook", "claude-code", "--config", file.to_str().unwrap()];
    let event = skill_event("Bash", "echo hi", Some(json!(SKILL_EVENT)));
    let text = context(&run(&args, Some(&event), &[]));
    assert!(text.contains("git reset --hard"), "{text}");
    assert!(!text.contains("shellwise: allow"), "{text}");
}
