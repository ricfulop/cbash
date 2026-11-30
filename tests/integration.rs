use cbash::auth::PkcePair;
use cbash::domain::ExitCode;
use cbash::runner::classify_stderr;
use cbash::update::{release_target_for, sha256_hex};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use tempfile::TempDir;

const CBASH_BIN: &str = env!("CARGO_BIN_EXE_cbash");

struct Output {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_cbash(
    config_path: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    stdin_data: Option<&str>,
) -> Output {
    let mut cmd = Command::new(CBASH_BIN);
    cmd.args(args)
        .env("CBASH_CONFIG", config_path)
        .env_remove("CBASH_HOME")
        .env_remove("CBASH_PROFILE")
        .env_remove("CBASH_PROVIDER")
        .env_remove("CBASH_COMPUTE")
        .env_remove("CBASH_MODEL")
        .env_remove("CBASH_FORMAT")
        .env_remove("CBASH_SESSION")
        .env_remove("CBASH_PERMISSION")
        .env_remove("CBASH_TIMEOUT")
        .env_remove("CBASH_CLIENT")
        .env_remove("CBASH_TELEMETRY")
        .env_remove("CBASH_VAULT_PASSPHRASE")
        .env_remove("CBASH_GOOGLE_CLIENT_ID")
        .env_remove("CBASH_HF_CLIENT_ID")
        .env_remove("CBASH_GITHUB_CLIENT_ID")
        .env_remove("CBASH_OAUTH_CLIENT_ID")
        .env_remove("HF_TOKEN")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("OPEN_RESEARCH_API_KEY")
        .env_remove("OPEN_RESEARCH_BASE_URL")
        .env_remove("CBASH_UPDATE_API_URL")
        .env_remove("CBASH_UPDATE_DOWNLOAD_BASE")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(parent) = config_path.parent() {
        cmd.env("CBASH_HOME", parent);
    }

    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().expect("spawn cbash");
    if let Some(input) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes()).expect("write stdin");
        }
    }

    let out = child.wait_with_output().expect("wait on cbash");
    Output {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

#[test]
fn self_conformance_passes_human_and_json() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let human = run_cbash(&cfg, &["conformance", CBASH_BIN], &[], None);
    assert_eq!(
        human.code, 0,
        "stderr: {}\nstdout: {}",
        human.stderr, human.stdout
    );
    assert!(
        human.stdout.contains("CONFORMANT"),
        "stdout: {}",
        human.stdout
    );

    let json_out = run_cbash(&cfg, &["conformance", CBASH_BIN, "--json"], &[], None);
    assert_eq!(json_out.code, 0, "stderr: {}", json_out.stderr);
    let doc: Value = serde_json::from_str(&json_out.stdout).expect("valid conformance json");
    assert_eq!(doc["spec_version"], "cbash/v1");
    assert_eq!(doc["passed"], true);
    let checks = doc["checks"].as_array().expect("checks array");
    assert!(checks.len() >= 10);
    assert!(checks.iter().all(|c| c["passed"] == true));
    assert!(checks.iter().any(|c| c["level"] == 1));
    assert!(checks.iter().any(|c| c["level"] == 2));
    assert!(checks.iter().any(|c| c["level"] == 3));
}

#[test]
fn profile_crud_and_multi_account_isolation() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let r1 = run_cbash(
        &cfg,
        &[
            "profile",
            "add",
            "claude-personal",
            "--provider",
            "claude",
            "--tier",
            "personal",
            "--model",
            "claude-sonnet-4-6",
        ],
        &[],
        None,
    );
    assert_eq!(r1.code, 0, "stderr: {}", r1.stderr);

    let r2 = run_cbash(
        &cfg,
        &[
            "profile",
            "add",
            "claude-edu",
            "--provider",
            "claude",
            "--tier",
            "edu",
            "--model",
            "claude-opus-4-6",
        ],
        &[],
        None,
    );
    assert_eq!(r2.code, 0, "stderr: {}", r2.stderr);

    let r3 = run_cbash(
        &cfg,
        &[
            "profile",
            "add",
            "codex-work",
            "--provider",
            "codex",
            "--tier",
            "business",
            "--model",
            "gpt-5.4",
        ],
        &[],
        None,
    );
    assert_eq!(r3.code, 0, "stderr: {}", r3.stderr);

    let listed = run_cbash(&cfg, &["profile", "list", "--json"], &[], None);
    assert_eq!(listed.code, 0);
    let list_doc: Value = serde_json::from_str(&listed.stdout).unwrap();
    assert_eq!(list_doc["default_profile"], "claude-personal");
    assert_eq!(list_doc["profiles"].as_array().unwrap().len(), 3);

    let used = run_cbash(&cfg, &["profile", "use", "claude-edu"], &[], None);
    assert_eq!(used.code, 0);

    let shown = run_cbash(
        &cfg,
        &["profile", "show", "claude-edu", "--json"],
        &[],
        None,
    );
    assert_eq!(shown.code, 0);
    let show_doc: Value = serde_json::from_str(&shown.stdout).unwrap();
    assert_eq!(show_doc["default"], true);
    assert_eq!(show_doc["account_tier"], "edu");

    let d1 = run_cbash(
        &cfg,
        &[
            "run",
            "-P",
            "claude-personal",
            "--dry-run",
            "-f",
            "json",
            "hi",
        ],
        &[],
        None,
    );
    let d2 = run_cbash(
        &cfg,
        &["run", "-P", "claude-edu", "--dry-run", "-f", "json", "hi"],
        &[],
        None,
    );
    let d3 = run_cbash(
        &cfg,
        &["run", "-P", "codex-work", "--dry-run", "-f", "json", "hi"],
        &[],
        None,
    );
    assert_eq!(d1.code, 0);
    assert_eq!(d2.code, 0);
    assert_eq!(d3.code, 0);

    let v1: Value = serde_json::from_str(&d1.stdout).unwrap();
    let v2: Value = serde_json::from_str(&d2.stdout).unwrap();
    let v3: Value = serde_json::from_str(&d3.stdout).unwrap();

    let dir1 = v1["plan"]["env"]["CLAUDE_CONFIG_DIR"].as_str().unwrap();
    let dir2 = v2["plan"]["env"]["CLAUDE_CONFIG_DIR"].as_str().unwrap();
    let dir3 = v3["plan"]["env"]["CODEX_HOME"].as_str().unwrap();
    assert_ne!(dir1, dir2);
    assert!(dir1.contains("claude-personal"));
    assert!(dir2.contains("claude-edu"));
    assert!(dir3.contains("codex-work"));

    let removed = run_cbash(&cfg, &["profile", "remove", "claude-personal"], &[], None);
    assert_eq!(removed.code, 0);
    let missing = run_cbash(&cfg, &["profile", "show", "claude-personal"], &[], None);
    assert_eq!(missing.code, 2);
}

#[test]
fn dry_run_all_eight_providers_and_secret_redaction() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let providers = [
        ("claude", "subprocess"),
        ("codex", "subprocess"),
        ("grok", "subprocess"),
        ("gemini", "subprocess"),
        ("opencode", "subprocess"),
        ("ollama", "subprocess"),
        ("local", "open_ai_http"),
        ("posix", "subprocess"),
    ];

    for (provider, expected_kind) in providers {
        let out = run_cbash(
            &cfg,
            &["run", "-p", provider, "--dry-run", "-f", "json", "hello"],
            &[],
            None,
        );
        assert_eq!(out.code, 0, "provider={provider} stderr={}", out.stderr);
        let doc: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(doc["spec"], "cbash/v1");
        assert_eq!(doc["provider"], provider);
        assert_eq!(doc["dry_run"], true);
        assert_eq!(doc["plan"]["transport"]["kind"], expected_kind);
    }

    let add = run_cbash(
        &cfg,
        &[
            "profile",
            "add",
            "secret-test",
            "--provider",
            "claude",
            "--env",
            "CUSTOM_API_KEY=sk-live-secret-1",
            "--env",
            "ACCESS_TOKEN=tok-live-secret-2",
            "--env",
            "CLIENT_SECRET=sec-live-secret-3",
            "--env",
            "DB_PASSWORD=pw-live-secret-4",
            "--env",
            "PUBLIC_MODE=safe-value",
        ],
        &[],
        None,
    );
    assert_eq!(add.code, 0);

    let dry = run_cbash(
        &cfg,
        &[
            "run",
            "-P",
            "secret-test",
            "--dry-run",
            "-f",
            "json",
            "check",
        ],
        &[],
        None,
    );
    assert_eq!(dry.code, 0);
    for leaked in [
        "sk-live-secret-1",
        "tok-live-secret-2",
        "sec-live-secret-3",
        "pw-live-secret-4",
    ] {
        assert!(!dry.stdout.contains(leaked), "leaked secret {leaked}");
    }
    let doc: Value = serde_json::from_str(&dry.stdout).unwrap();
    assert_eq!(doc["plan"]["env"]["CUSTOM_API_KEY"], "[REDACTED]");
    assert_eq!(doc["plan"]["env"]["ACCESS_TOKEN"], "[REDACTED]");
    assert_eq!(doc["plan"]["env"]["CLIENT_SECRET"], "[REDACTED]");
    assert_eq!(doc["plan"]["env"]["DB_PASSWORD"], "[REDACTED]");
    assert_eq!(doc["plan"]["env"]["PUBLIC_MODE"], "safe-value");
}

#[test]
fn unsupported_flags_exit_13() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let out_text = run_cbash(
        &cfg,
        &[
            "run",
            "-p",
            "ollama",
            "--permission",
            "readonly",
            "--dry-run",
            "hi",
        ],
        &[],
        None,
    );
    assert_eq!(out_text.code, 13);

    let out_json = run_cbash(
        &cfg,
        &[
            "run",
            "-p",
            "codex",
            "--system",
            "be terse",
            "--dry-run",
            "-f",
            "json",
            "hi",
        ],
        &[],
        None,
    );
    assert_eq!(out_json.code, 13);
    let doc: Value = serde_json::from_str(&out_json.stdout).unwrap();
    assert_eq!(doc["exit_code"], 13);
    assert_eq!(doc["error"]["code"], "UNSUPPORTED");

    let out_ndjson = run_cbash(
        &cfg,
        &[
            "run",
            "-p",
            "local",
            "--session",
            "s1",
            "--dry-run",
            "-f",
            "ndjson",
            "hi",
        ],
        &[],
        None,
    );
    assert_eq!(out_ndjson.code, 13);
    let events: Vec<Value> = out_ndjson
        .stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.first().unwrap()["type"], "start");
    assert_eq!(events.last().unwrap()["type"], "done");
    assert_eq!(events.last().unwrap()["exit_code"], 13);
}

#[test]
fn stdin_dash_concatenation_and_separator() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let piped_only = run_cbash(
        &cfg,
        &["run", "-p", "claude", "--dry-run", "-f", "json"],
        &[],
        Some("from piped stdin"),
    );
    assert_eq!(piped_only.code, 0);
    let v: Value = serde_json::from_str(&piped_only.stdout).unwrap();
    assert_eq!(v["plan"]["transport"]["args"][1], "from piped stdin");

    let dash = run_cbash(
        &cfg,
        &["run", "-p", "claude", "--dry-run", "-f", "json", "-"],
        &[],
        Some("explicit dash stdin"),
    );
    assert_eq!(dash.code, 0);
    let v: Value = serde_json::from_str(&dash.stdout).unwrap();
    assert_eq!(v["plan"]["transport"]["args"][1], "explicit dash stdin");

    let combined = run_cbash(
        &cfg,
        &[
            "run",
            "-p",
            "claude",
            "--dry-run",
            "-f",
            "json",
            "--",
            "-leading-dash-prompt",
        ],
        &[],
        Some("diff context line\n"),
    );
    assert_eq!(combined.code, 0);
    let v: Value = serde_json::from_str(&combined.stdout).unwrap();
    assert_eq!(
        v["plan"]["transport"]["args"][1],
        "diff context line\n\n-leading-dash-prompt"
    );

    let zero_timeout = run_cbash(
        &cfg,
        &["run", "-p", "claude", "--timeout", "0", "--dry-run", "hi"],
        &[],
        None,
    );
    assert_eq!(zero_timeout.code, 2);

    let missing_prompt = run_cbash(&cfg, &["run", "-p", "claude", "--dry-run"], &[], None);
    assert_eq!(missing_prompt.code, 2);
}

#[test]
fn real_subprocess_execution_formats_exit_codes_and_stats() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let escaped_bin = CBASH_BIN.replace('\\', "\\\\");
    let config_toml = format!(
        r#"
default_profile = "posix-ok"

[telemetry]
enabled = false
local_log = true

[profiles.posix-ok]
provider = "posix"
account_tier = "personal"
binary = "{escaped_bin}"
extra_args = ["-p", "claude", "--dry-run"]

[profiles.posix-unsupported]
provider = "posix"
account_tier = "edu"
binary = "{escaped_bin}"
extra_args = ["-p", "ollama", "--permission", "readonly", "--dry-run"]

[profiles.missing-bin]
provider = "claude"
account_tier = "business"
binary = "definitely-nonexistent-cbash-binary-999"
"#
    );
    fs::write(&cfg, config_toml).unwrap();

    let text_run = run_cbash(
        &cfg,
        &["run", "-P", "posix-ok", "-f", "text", "hello text"],
        &[],
        None,
    );
    assert_eq!(text_run.code, 0, "stderr: {}", text_run.stderr);
    assert!(text_run.stdout.contains("hello text"));

    let json_run = run_cbash(
        &cfg,
        &["run", "-P", "posix-ok", "-f", "json", "hello json"],
        &[],
        None,
    );
    assert_eq!(json_run.code, 0, "stderr: {}", json_run.stderr);
    let jdoc: Value = serde_json::from_str(&json_run.stdout).unwrap();
    assert_eq!(jdoc["spec"], "cbash/v1");
    assert_eq!(jdoc["exit_code"], 0);
    assert!(jdoc["text"].as_str().unwrap().contains("hello json"));

    let ndjson_run = run_cbash(
        &cfg,
        &["run", "-P", "posix-ok", "-f", "ndjson", "hello ndjson"],
        &[],
        None,
    );
    assert_eq!(ndjson_run.code, 0, "stderr: {}", ndjson_run.stderr);
    assert!(!ndjson_run.stdout.contains("\r\n"));
    let events: Vec<Value> = ndjson_run
        .stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.first().unwrap()["type"], "start");
    assert_eq!(events.last().unwrap()["type"], "done");
    assert_eq!(events.last().unwrap()["exit_code"], 0);

    let unsupported = run_cbash(
        &cfg,
        &[
            "run",
            "-P",
            "posix-unsupported",
            "-f",
            "json",
            "should fail 13",
        ],
        &[],
        None,
    );
    assert_eq!(unsupported.code, 13);
    let udoc: Value = serde_json::from_str(&unsupported.stdout).unwrap();
    assert_eq!(udoc["exit_code"], 13);

    let missing = run_cbash(
        &cfg,
        &["run", "-P", "missing-bin", "-f", "ndjson", "should fail 10"],
        &[],
        None,
    );
    assert_eq!(missing.code, 10);
    let mevents: Vec<Value> = missing
        .stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mevents.first().unwrap()["type"], "start");
    assert_eq!(mevents.last().unwrap()["type"], "done");
    assert_eq!(mevents.last().unwrap()["exit_code"], 10);

    let stats = run_cbash(&cfg, &["stats", "--json"], &[], None);
    assert_eq!(stats.code, 0);
    let sdoc: Value = serde_json::from_str(&stats.stdout).unwrap();
    assert_eq!(sdoc["total_runs"], 5);
    assert_eq!(sdoc["succeeded"], 3);
    assert_eq!(sdoc["failed"], 2);
    assert_eq!(sdoc["by_provider"]["posix"], 4);
    assert_eq!(sdoc["by_provider"]["claude"], 1);
    assert_eq!(sdoc["remote_enabled"], false);
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;

    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let end = pos + 4;
                        header_end = Some(end);
                        let headers = String::from_utf8_lossy(&raw[..end]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if raw.len() >= end + content_len {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&raw).into_owned()
}

#[test]
fn local_openai_http_transport_success_and_rate_limit() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        for idx in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_http_request(&mut stream);
            if idx == 0 {
                assert!(req.contains("Authorization: Bearer local-test-secret"));
                let body = r#"{"choices":[{"message":{"content":"hello from mock http"}}],"usage":{"total_tokens":7}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            } else {
                let body = r#"{"error":{"message":"rate limit exceeded"}}"#;
                let resp = format!(
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    });

    let endpoint = format!("http://{addr}/v1/chat/completions");
    let add = run_cbash(
        &cfg,
        &[
            "profile",
            "add",
            "local-mock",
            "--provider",
            "local",
            "--tier",
            "local",
            "--model",
            "qwen-test",
            "--endpoint",
            &endpoint,
            "--api-key-env",
            "LOCAL_MOCK_KEY",
        ],
        &[],
        None,
    );
    assert_eq!(add.code, 0);

    let ok_run = run_cbash(
        &cfg,
        &["run", "-P", "local-mock", "-f", "json", "say hi"],
        &[("LOCAL_MOCK_KEY", "local-test-secret")],
        None,
    );
    assert_eq!(ok_run.code, 0, "stderr: {}", ok_run.stderr);
    let ok_doc: Value = serde_json::from_str(&ok_run.stdout).unwrap();
    assert_eq!(ok_doc["text"], "hello from mock http");
    assert_eq!(ok_doc["usage"]["total_tokens"], 7);

    let rl_run = run_cbash(
        &cfg,
        &["run", "-P", "local-mock", "-f", "json", "trigger 429"],
        &[("LOCAL_MOCK_KEY", "local-test-secret")],
        None,
    );
    assert_eq!(rl_run.code, 12);
    let rl_doc: Value = serde_json::from_str(&rl_run.stdout).unwrap();
    assert_eq!(rl_doc["exit_code"], 12);
    assert_eq!(rl_doc["error"]["code"], "RATE_LIMITED");

    server.join().unwrap();
}

#[test]
fn telemetry_inspect_payload_strict_privacy() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let first = run_cbash(&cfg, &["stats", "--inspect-payload"], &[], None);
    assert_eq!(first.code, 0);
    let doc: Value = serde_json::from_str(&first.stdout).unwrap();

    assert_eq!(doc["schema_version"], "cbash/telemetry/v1");
    let hash = doc["install_hash"].as_str().unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    let allowed_tiers = ["personal", "edu", "business", "local", "other"];
    assert!(allowed_tiers.contains(&doc["account_tier"].as_str().unwrap()));

    let allowed_keys: BTreeSet<&str> = [
        "schema_version",
        "timestamp",
        "install_hash",
        "provider",
        "model",
        "account_tier",
        "exit_code",
        "duration_ms",
        "input_bytes",
        "output_bytes",
        "format",
        "client_tool",
        "os",
        "arch",
        "cbash_version",
    ]
    .into_iter()
    .collect();
    let actual_keys: BTreeSet<&str> = doc
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(actual_keys, allowed_keys);

    let second = run_cbash(&cfg, &["stats", "--inspect-payload"], &[], None);
    let doc2: Value = serde_json::from_str(&second.stdout).unwrap();
    assert_eq!(doc2["install_hash"], doc["install_hash"]);

    fs::remove_file(tmp.path().join("install-id")).unwrap();
    let rotated = run_cbash(&cfg, &["stats", "--inspect-payload"], &[], None);
    let doc3: Value = serde_json::from_str(&rotated.stdout).unwrap();
    assert_ne!(doc3["install_hash"], doc["install_hash"]);
}

#[test]
fn stderr_semantic_classification_matrix() {
    assert_eq!(
        classify_stderr(Some(1), "HTTP 401 unauthorized", ""),
        ExitCode::AuthError
    );
    assert_eq!(
        classify_stderr(Some(1), "429 Too Many Requests", ""),
        ExitCode::RateLimited
    );
    assert_eq!(
        classify_stderr(Some(1), "maximum context length exceeded", ""),
        ExitCode::ContextExceeded
    );
    assert_eq!(
        classify_stderr(Some(1), "action blocked by policy in sandbox", ""),
        ExitCode::PermissionDenied
    );
    assert_eq!(
        classify_stderr(Some(1), "request timed out after 30s", ""),
        ExitCode::Timeout
    );
    assert_eq!(
        classify_stderr(Some(1), "connection refused by upstream", ""),
        ExitCode::NetworkError
    );
    assert_eq!(
        classify_stderr(Some(127), "command not found", ""),
        ExitCode::ProviderNotFound
    );
    assert_eq!(classify_stderr(Some(130), "", ""), ExitCode::Interrupted);
}

#[test]
fn init_doctor_and_capabilities_work_offline() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let init = run_cbash(&cfg, &["init", "--json"], &[], None);
    assert_eq!(init.code, 0, "stderr: {}", init.stderr);
    assert!(cfg.exists());

    let doctor = run_cbash(&cfg, &["doctor", "--json"], &[], None);
    assert_eq!(doctor.code, 0, "stderr: {}", doctor.stderr);
    let ddoc: Value = serde_json::from_str(&doctor.stdout).unwrap();
    assert_eq!(ddoc["config_exists"], true);
    assert_eq!(ddoc["remote_telemetry_enabled"], false);

    let cap = run_cbash(&cfg, &["capabilities", "--json"], &[], None);
    assert_eq!(cap.code, 0, "stderr: {}", cap.stderr);
    let cdoc: Value = serde_json::from_str(&cap.stdout).unwrap();
    assert_eq!(cdoc["spec_version"], "cbash/v1");
    assert_eq!(cdoc["providers"].as_array().unwrap().len(), 11);
    assert_eq!(cdoc["free_models"].as_array().unwrap().len(), 4);
    assert_eq!(cdoc["compute_providers"].as_array().unwrap().len(), 9);
    assert_eq!(cdoc["vault"]["initialized"], false);
    assert_eq!(cdoc["vault"]["cipher"], "xchacha20-poly1305");
    assert_eq!(cdoc["vault"]["kdf"], "argon2id");
}

#[test]
fn free_catalog_and_free_providers_dry_run_and_init() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let free_out = run_cbash(
        &cfg,
        &["free", "--json"],
        &[("HF_TOKEN", "hf_dummy_token")],
        None,
    );
    assert_eq!(free_out.code, 0, "stderr: {}", free_out.stderr);
    let fdoc: Value = serde_json::from_str(&free_out.stdout).unwrap();
    let models = fdoc["free_models"].as_array().unwrap();
    assert_eq!(models.len(), 4);
    let hf = models.iter().find(|m| m["id"] == "hf-qwen-coder").unwrap();
    assert_eq!(hf["provider"], "huggingface");
    assert_eq!(hf["ready"], true);

    let free_human = run_cbash(&cfg, &["free"], &[], None);
    assert_eq!(free_human.code, 0);
    assert!(free_human.stdout.contains("open-research-deepseek"));
    assert!(free_human.stdout.contains("hf-qwen-coder"));
    assert!(free_human.stdout.contains("openrouter-free"));
    assert!(free_human.stdout.contains("ollama-local"));

    for (provider, expected_endpoint, expected_model, expected_env) in [
        (
            "huggingface",
            "https://router.huggingface.co/v1/chat/completions",
            "Qwen/Qwen2.5-Coder-32B-Instruct",
            "HF_TOKEN",
        ),
        (
            "openrouter",
            "https://openrouter.ai/api/v1/chat/completions",
            "openrouter/free",
            "OPENROUTER_API_KEY",
        ),
        (
            "open-research",
            "https://api.freeinference.org/v1/chat/completions",
            "deepseek-ai/DeepSeek-R1",
            "OPEN_RESEARCH_API_KEY",
        ),
    ] {
        let out = run_cbash(
            &cfg,
            &["run", "-p", provider, "--dry-run", "-f", "json", "ping"],
            &[],
            None,
        );
        assert_eq!(out.code, 0, "provider={provider} stderr={}", out.stderr);
        let doc: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(doc["provider"], provider);
        assert_eq!(doc["plan"]["account_tier"], "free");
        assert_eq!(doc["plan"]["transport"]["kind"], "open_ai_http");
        assert_eq!(doc["plan"]["transport"]["endpoint"], expected_endpoint);
        assert_eq!(doc["plan"]["transport"]["model"], expected_model);
        assert_eq!(doc["plan"]["transport"]["api_key_env"], expected_env);
    }

    let custom_or = run_cbash(
        &cfg,
        &[
            "run",
            "-p",
            "open-research",
            "--dry-run",
            "-f",
            "json",
            "ping",
        ],
        &[("OPEN_RESEARCH_BASE_URL", "https://custom.example/v1/chat")],
        None,
    );
    assert_eq!(custom_or.code, 0);
    let custom_doc: Value = serde_json::from_str(&custom_or.stdout).unwrap();
    assert_eq!(
        custom_doc["plan"]["transport"]["endpoint"],
        "https://custom.example/v1/chat"
    );

    let add_existing = run_cbash(
        &cfg,
        &[
            "profile",
            "add",
            "free-openrouter",
            "--provider",
            "openrouter",
            "--tier",
            "free",
            "--model",
            "custom/my-model:free",
        ],
        &[],
        None,
    );
    assert_eq!(add_existing.code, 0);

    let init = run_cbash(&cfg, &["init", "--json"], &[], None);
    assert_eq!(init.code, 0, "stderr: {}", init.stderr);

    let list = run_cbash(&cfg, &["profile", "list", "--json"], &[], None);
    assert_eq!(list.code, 0);
    let ldoc: Value = serde_json::from_str(&list.stdout).unwrap();
    let profiles = ldoc["profiles"].as_array().unwrap();
    for id in ["free-open-research", "free-huggingface", "free-openrouter"] {
        assert!(
            profiles.iter().any(|p| p["id"] == id),
            "missing free profile {id}"
        );
    }
    let kept = profiles
        .iter()
        .find(|p| p["id"] == "free-openrouter")
        .unwrap();
    assert_eq!(kept["model"], "custom/my-model:free");
}

#[test]
fn compute_crud_and_dry_run_all_nine_backends() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let backends = [
        ("c-modal", "modal", "serverless", "subprocess", "modal"),
        ("c-tinker", "tinker", "training", "subprocess", "tinker"),
        ("c-hf", "hf-jobs", "serverless", "subprocess", "hf"),
        ("c-or", "open-research", "cluster", "http_job", "http"),
        ("c-k8s", "kubernetes", "cluster", "subprocess", "kubectl"),
        (
            "c-vercel",
            "vercel-sandbox",
            "sandbox",
            "subprocess",
            "vercel",
        ),
        (
            "c-prime",
            "prime-intellect",
            "sandbox",
            "subprocess",
            "prime",
        ),
        ("c-slurm", "slurm", "cluster", "subprocess", "srun"),
        ("c-ray", "ray", "cluster", "subprocess", "ray"),
    ];

    for (id, backend, _, _, _) in backends {
        let mut args = vec![
            "compute",
            "add",
            id,
            "--backend",
            backend,
            "--tier",
            "edu",
            "--target",
            "lab-cluster",
            "--namespace",
            "ml-team",
            "--partition",
            "gpu-a100",
            "--gpu",
            "A100",
            "--image",
            "pytorch/pytorch:2.4",
            "--env",
            "COMPUTE_TOKEN=super-secret-token",
            "--env",
            "PUBLIC_ENV=ok",
        ];
        if backend == "open-research" {
            args.extend(["--secret-ref", "vault:OR_COMPUTE_KEY"]);
        }
        let add = run_cbash(&cfg, &args, &[], None);
        assert_eq!(add.code, 0, "backend={backend} stderr={}", add.stderr);
    }

    let list = run_cbash(&cfg, &["compute", "list", "--json"], &[], None);
    assert_eq!(list.code, 0, "stderr: {}", list.stderr);
    let ldoc: Value = serde_json::from_str(&list.stdout).unwrap();
    assert_eq!(ldoc["default_compute"], "c-modal");
    assert_eq!(ldoc["profiles"].as_array().unwrap().len(), 9);
    assert_eq!(ldoc["providers"].as_array().unwrap().len(), 9);

    let used = run_cbash(&cfg, &["compute", "use", "c-slurm"], &[], None);
    assert_eq!(used.code, 0);

    let show = run_cbash(&cfg, &["compute", "show", "c-slurm", "--json"], &[], None);
    assert_eq!(show.code, 0);
    let sdoc: Value = serde_json::from_str(&show.stdout).unwrap();
    assert_eq!(sdoc["default"], true);
    assert_eq!(sdoc["backend"], "slurm");
    assert_eq!(sdoc["env"]["COMPUTE_TOKEN"], "[REDACTED]");
    assert_eq!(sdoc["env"]["PUBLIC_ENV"], "ok");

    for (id, backend, category, transport_kind, program) in backends {
        let dry = run_cbash(
            &cfg,
            &[
                "compute",
                "run",
                "-C",
                id,
                "--dry-run",
                "-f",
                "json",
                "--",
                "python",
                "train.py",
                "--epochs",
                "2",
            ],
            &[],
            None,
        );
        assert_eq!(dry.code, 0, "backend={backend} stderr={}", dry.stderr);
        assert!(!dry.stdout.contains("super-secret-token"));
        assert!(!dry.stdout.contains("OR_COMPUTE_KEY"));
        let doc: Value = serde_json::from_str(&dry.stdout).unwrap();
        assert_eq!(doc["spec"], "cbash/v1");
        assert_eq!(doc["backend"], backend);
        assert_eq!(doc["category"], category);
        assert_eq!(doc["dry_run"], true);
        assert_eq!(doc["plan"]["env"]["COMPUTE_TOKEN"], "[REDACTED]");
        assert_eq!(doc["plan"]["transport"]["kind"], transport_kind);
        if transport_kind == "subprocess" {
            assert_eq!(doc["plan"]["transport"]["program"], program);
        } else {
            assert_eq!(doc["plan"]["transport"]["secret_ref"], "vault:[REDACTED]");
        }
    }

    let cap = run_cbash(&cfg, &["capabilities", "--json"], &[], None);
    assert_eq!(cap.code, 0);
    let cdoc: Value = serde_json::from_str(&cap.stdout).unwrap();
    assert_eq!(cdoc["default_compute"], "c-slurm");
    assert_eq!(cdoc["compute_profiles"].as_array().unwrap().len(), 9);

    let removed = run_cbash(&cfg, &["compute", "remove", "c-modal"], &[], None);
    assert_eq!(removed.code, 0);
    let missing = run_cbash(&cfg, &["compute", "show", "c-modal"], &[], None);
    assert_eq!(missing.code, 2);
}

#[test]
fn vault_lifecycle_and_loopback_http_secret_resolution() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");
    let pass_env = [("CBASH_VAULT_PASSPHRASE", "my-strong-test-passphrase")];

    let st_before = run_cbash(&cfg, &["vault", "status", "--json"], &[], None);
    assert_eq!(st_before.code, 0);
    let st_doc: Value = serde_json::from_str(&st_before.stdout).unwrap();
    assert_eq!(st_doc["initialized"], false);
    assert_eq!(st_doc["cipher"], "xchacha20-poly1305");
    assert_eq!(st_doc["kdf"], "argon2id");

    let init = run_cbash(&cfg, &["vault", "init"], &pass_env, None);
    assert_eq!(init.code, 0, "stderr: {}", init.stderr);

    let st_after = run_cbash(&cfg, &["vault", "status", "--json"], &[], None);
    assert_eq!(st_after.code, 0);
    let st_after_doc: Value = serde_json::from_str(&st_after.stdout).unwrap();
    assert_eq!(st_after_doc["initialized"], true);

    let set_stdin = run_cbash(
        &cfg,
        &["vault", "set", "MY_LOCAL_KEY", "--value-stdin"],
        &pass_env,
        Some("vault-decrypted-secret-999\n"),
    );
    assert_eq!(set_stdin.code, 0, "stderr: {}", set_stdin.stderr);
    assert!(!set_stdin.stdout.contains("vault-decrypted-secret-999"));

    let set_env = run_cbash(
        &cfg,
        &["vault", "set", "SECOND_KEY", "--from-env", "SRC_SECRET"],
        &[
            ("CBASH_VAULT_PASSPHRASE", "my-strong-test-passphrase"),
            ("SRC_SECRET", "second-secret-value"),
        ],
        None,
    );
    assert_eq!(set_env.code, 0, "stderr: {}", set_env.stderr);

    let listed = run_cbash(&cfg, &["vault", "list", "--json"], &pass_env, None);
    assert_eq!(listed.code, 0, "stderr: {}", listed.stderr);
    assert!(!listed.stdout.contains("vault-decrypted-secret-999"));
    assert!(!listed.stdout.contains("second-secret-value"));
    let ldoc: Value = serde_json::from_str(&listed.stdout).unwrap();
    assert_eq!(
        ldoc["keys"],
        serde_json::json!(["MY_LOCAL_KEY", "SECOND_KEY"])
    );

    let bad_list = run_cbash(
        &cfg,
        &["vault", "list"],
        &[("CBASH_VAULT_PASSPHRASE", "wrong-passphrase")],
        None,
    );
    assert_eq!(bad_list.code, 11);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let req = read_http_request(&mut stream);
        assert!(
            req.contains("Authorization: Bearer vault-decrypted-secret-999"),
            "unexpected auth header in request: {req}"
        );
        let body =
            r#"{"choices":[{"message":{"content":"vault auth ok"}}],"usage":{"total_tokens":5}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Both);
    });

    let endpoint = format!("http://{addr}/v1/chat/completions");
    let add_prof = run_cbash(
        &cfg,
        &[
            "profile",
            "add",
            "vault-local",
            "--provider",
            "local",
            "--tier",
            "local",
            "--model",
            "qwen-vault",
            "--endpoint",
            &endpoint,
            "--secret-ref",
            "vault:MY_LOCAL_KEY",
        ],
        &[],
        None,
    );
    assert_eq!(add_prof.code, 0, "stderr: {}", add_prof.stderr);

    let dry_no_pass = run_cbash(
        &cfg,
        &[
            "run",
            "-P",
            "vault-local",
            "--dry-run",
            "-f",
            "json",
            "check",
        ],
        &[],
        None,
    );
    assert_eq!(dry_no_pass.code, 0, "stderr: {}", dry_no_pass.stderr);
    assert!(!dry_no_pass.stdout.contains("MY_LOCAL_KEY"));
    assert!(!dry_no_pass.stdout.contains("vault-decrypted-secret-999"));
    let dry_doc: Value = serde_json::from_str(&dry_no_pass.stdout).unwrap();
    assert_eq!(
        dry_doc["plan"]["transport"]["secret_ref"],
        "vault:[REDACTED]"
    );

    let wrong_pass_run = run_cbash(
        &cfg,
        &["run", "-P", "vault-local", "-f", "json", "say hi"],
        &[("CBASH_VAULT_PASSPHRASE", "wrong-passphrase")],
        None,
    );
    assert_eq!(wrong_pass_run.code, 11);
    let wp_doc: Value = serde_json::from_str(&wrong_pass_run.stdout).unwrap();
    assert_eq!(wp_doc["exit_code"], 11);
    assert_eq!(wp_doc["error"]["code"], "AUTH_ERROR");

    let ok_run = run_cbash(
        &cfg,
        &["run", "-P", "vault-local", "-f", "json", "say hi"],
        &pass_env,
        None,
    );
    assert_eq!(ok_run.code, 0, "stderr: {}", ok_run.stderr);
    let ok_doc: Value = serde_json::from_str(&ok_run.stdout).unwrap();
    assert_eq!(ok_doc["text"], "vault auth ok");
    assert_eq!(ok_doc["usage"]["total_tokens"], 5);

    server.join().unwrap();

    let removed = run_cbash(&cfg, &["vault", "remove", "SECOND_KEY"], &pass_env, None);
    assert_eq!(removed.code, 0);
    let listed_after = run_cbash(&cfg, &["vault", "list", "--json"], &pass_env, None);
    assert_eq!(listed_after.code, 0);
    let la_doc: Value = serde_json::from_str(&listed_after.stdout).unwrap();
    assert_eq!(la_doc["keys"], serde_json::json!(["MY_LOCAL_KEY"]));
}

fn parse_simple_query(query: &str) -> BTreeMap<String, String> {
    fn decode(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'+' {
                out.push(b' ');
                i += 1;
            } else if b[i] == b'%' && i + 2 < b.len() {
                if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    let mut map = BTreeMap::new();
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(decode(k), decode(v));
        }
    }
    map
}

#[test]
fn oauth_pkce_loopback_login_captures_name_email_and_infers_edu_tier() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let expected_challenge: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let expected_challenge_srv = Arc::clone(&expected_challenge);

    let mock_server = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = mock_listener.accept().unwrap();
            let req = read_http_request(&mut stream);
            let first_line = req.lines().next().unwrap_or("");
            if first_line.starts_with("POST /token") {
                let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                let params = parse_simple_query(body);
                assert_eq!(params.get("code").map(String::as_str), Some("authcode123"));
                assert_eq!(
                    params.get("client_id").map(String::as_str),
                    Some("test-client")
                );
                let verifier = params
                    .get("code_verifier")
                    .expect("missing code_verifier in /token request");
                let computed = PkcePair::challenge_for(verifier);
                let expected = expected_challenge_srv
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("expected challenge recorded");
                assert_eq!(computed, expected, "PKCE S256 verifier mismatch");

                let resp_body =
                    r#"{"access_token":"oauth-live-access-token-xyz","token_type":"Bearer"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            } else if first_line.starts_with("GET /userinfo") {
                assert!(
                    req.contains("Authorization: Bearer oauth-live-access-token-xyz"),
                    "missing bearer token in /userinfo: {req}"
                );
                let resp_body =
                    r#"{"name":"Ric Fulop","email":"ricfulop@mit.edu","sub":"user-42"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            } else {
                panic!("unexpected mock OAuth request: {first_line}");
            }
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    });

    let auth_url_base = format!("http://{mock_addr}/authorize");
    let token_url = format!("http://{mock_addr}/token");
    let userinfo_url = format!("http://{mock_addr}/userinfo");

    let mut child = Command::new(CBASH_BIN)
        .args([
            "login",
            "gemini",
            "--no-browser",
            "--authorize-url",
            &auth_url_base,
            "--token-url",
            &token_url,
            "--userinfo-url",
            &userinfo_url,
            "--client-id",
            "test-client",
            "--timeout",
            "15",
            "--json",
        ])
        .env("CBASH_CONFIG", &cfg)
        .env_remove("CBASH_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cbash login");

    let stderr = child.stderr.take().expect("stderr pipe");
    let mut reader = BufReader::new(stderr);
    let mut oauth_url = String::new();
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
        if let Some(rest) = line.trim().strip_prefix("CBASH_OAUTH_URL=") {
            oauth_url = rest.to_string();
            break;
        }
        line.clear();
    }
    assert!(!oauth_url.is_empty(), "did not receive CBASH_OAUTH_URL");

    let (_, query) = oauth_url.split_once('?').expect("oauth url query");
    let query_params = parse_simple_query(query);
    let redirect_uri = query_params
        .get("redirect_uri")
        .expect("redirect_uri in oauth url")
        .clone();
    let state = query_params
        .get("state")
        .expect("state in oauth url")
        .clone();
    let challenge = query_params
        .get("code_challenge")
        .expect("code_challenge in oauth url")
        .clone();
    assert_eq!(
        query_params
            .get("code_challenge_method")
            .map(String::as_str),
        Some("S256")
    );
    *expected_challenge.lock().unwrap() = Some(challenge);

    let host_port = redirect_uri
        .strip_prefix("http://")
        .expect("http redirect_uri")
        .split('/')
        .next()
        .expect("host:port");

    let mut cb_stream = TcpStream::connect(host_port).expect("connect to cbash callback");
    let cb_req = format!(
        "GET /callback?code=authcode123&state={state} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
    );
    cb_stream.write_all(cb_req.as_bytes()).unwrap();
    cb_stream.flush().unwrap();
    let mut cb_resp = String::new();
    cb_stream.read_to_string(&mut cb_resp).unwrap();
    assert!(cb_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(cb_resp.contains("#000000"));
    assert!(cb_resp.contains("#00e676"));
    assert!(cb_resp.contains("#ffb000"));
    assert!(cb_resp.contains("CBASH.AI"));
    assert!(cb_resp.contains("SIGNED IN"));
    assert!(!cb_resp.contains("#2563eb"));
    assert!(!cb_resp.contains("#c8102e"));

    let out = child.wait_with_output().expect("wait on cbash login");
    mock_server.join().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.status.code(), Some(0), "stdout={stdout}");
    let login_doc: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(login_doc["profile"], "gemini-default");
    assert_eq!(login_doc["provider"], "gemini");
    assert_eq!(login_doc["account_tier"], "edu");
    assert_eq!(login_doc["auth_method"], "oauth_pkce");
    assert_eq!(login_doc["user_name"], "Ric Fulop");
    assert_eq!(login_doc["user_email"], "ricfulop@mit.edu");
    assert_eq!(login_doc["subject"], "user-42");
    assert_eq!(login_doc["token_storage"], "token_file");

    let raw_cfg = fs::read_to_string(&cfg).unwrap();
    assert!(
        !raw_cfg.contains("oauth-live-access-token-xyz"),
        "access token leaked into config.toml"
    );

    let tok_file = tmp.path().join("tokens").join("gemini-default.json");
    assert!(tok_file.is_file(), "expected token file at {:?}", tok_file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&tok_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let whoami = run_cbash(&cfg, &["whoami", "--json"], &[], None);
    assert_eq!(whoami.code, 0, "stderr: {}", whoami.stderr);
    let wdoc: Value = serde_json::from_str(&whoami.stdout).unwrap();
    let profiles = wdoc["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0]["user_name"], "Ric Fulop");
    assert_eq!(profiles[0]["user_email"], "ricfulop@mit.edu");
    assert_eq!(profiles[0]["account_tier"], "edu");
    assert_eq!(profiles[0]["auth_method"], "oauth_pkce");

    let cap = run_cbash(&cfg, &["capabilities", "--json"], &[], None);
    assert_eq!(cap.code, 0);
    let cdoc: Value = serde_json::from_str(&cap.stdout).unwrap();
    let cap_prof = cdoc["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "gemini-default")
        .unwrap();
    assert_eq!(cap_prof["signed_in"], true);
    assert_eq!(cap_prof["user_name"], "Ric Fulop");
    assert_eq!(cap_prof["user_email"], "ricfulop@mit.edu");

    let card_masked = run_cbash(&cfg, &["card", "--json"], &[], None);
    assert_eq!(card_masked.code, 0, "stderr: {}", card_masked.stderr);
    assert!(
        !card_masked.stdout.contains("ricfulop@mit.edu"),
        "raw email leaked into default card --json"
    );
    let cm_doc: Value = serde_json::from_str(&card_masked.stdout).unwrap();
    assert_eq!(cm_doc["accounts"][0]["user_email"], "r***@mit.edu");
    assert_eq!(cm_doc["accounts"][0]["email_masked"], true);

    let card_revealed = run_cbash(&cfg, &["flex", "--show-identity", "--json"], &[], None);
    assert_eq!(card_revealed.code, 0, "stderr: {}", card_revealed.stderr);
    let cr_doc: Value = serde_json::from_str(&card_revealed.stdout).unwrap();
    assert_eq!(cr_doc["accounts"][0]["user_email"], "ricfulop@mit.edu");
    assert_eq!(cr_doc["accounts"][0]["email_masked"], false);

    let inspect = run_cbash(&cfg, &["stats", "--inspect-payload"], &[], None);
    assert_eq!(inspect.code, 0);
    assert!(!inspect.stdout.contains("ricfulop"));
    assert!(!inspect.stdout.contains("Ric Fulop"));
    assert!(!inspect.stdout.contains("user_email"));
    assert!(!inspect.stdout.contains("user_name"));

    let logout = run_cbash(&cfg, &["logout", "gemini-default", "--json"], &[], None);
    assert_eq!(logout.code, 0, "stderr: {}", logout.stderr);
    let ldoc: Value = serde_json::from_str(&logout.stdout).unwrap();
    assert_eq!(ldoc["logged_out"], true);
    assert_eq!(ldoc["token_file_removed"], true);
    assert!(!tok_file.exists());

    let whoami_after = run_cbash(&cfg, &["whoami", "--json"], &[], None);
    assert_eq!(whoami_after.code, 0);
    let wa_doc: Value = serde_json::from_str(&whoami_after.stdout).unwrap();
    assert!(wa_doc["profiles"].as_array().unwrap().is_empty());
}

#[test]
fn setup_and_card_markdown_svg_and_boring_mode() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let install_hook = "curl -fsSL https://cbash.ai/install.sh | sh";

    let setup = run_cbash(&cfg, &["setup", "--non-interactive"], &[], None);
    assert_eq!(setup.code, 0, "stderr: {}", setup.stderr);
    assert!(cfg.is_file());
    assert!(!setup.stdout.contains('\x1b'));
    assert!(setup.stdout.contains("CBASH.AI"));
    assert!(setup.stdout.contains("Next steps:"));
    assert!(setup.stdout.contains("> cbash login --all"));
    assert!(setup.stdout.contains("cbash login open-research"));
    assert!(setup.stdout.contains("cbash login huggingface"));
    assert!(
        setup.stdout.contains(&format!("> {install_hook}")),
        "terminal rig card missing install hook:\n{}",
        setup.stdout
    );

    let setup_json = run_cbash(&cfg, &["setup", "--non-interactive", "--json"], &[], None);
    assert_eq!(setup_json.code, 0, "stderr: {}", setup_json.stderr);
    assert!(!setup_json.stdout.contains('\x1b'));
    let sdoc: Value = serde_json::from_str(&setup_json.stdout).unwrap();
    assert!(sdoc["card"]["archetype"].as_str().is_some());
    assert_eq!(sdoc["card"]["install_hook"], install_hook);
    let next_steps: Vec<&str> = sdoc["next_steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(next_steps.first(), Some(&"cbash login --all"));
    assert!(next_steps.contains(&"cbash login open-research"));
    assert!(next_steps.contains(&"cbash login huggingface"));

    let md = run_cbash(&cfg, &["card", "--markdown"], &[], None);
    assert_eq!(md.code, 0, "stderr: {}", md.stderr);
    assert!(md.stdout.contains("### `cbash`"));
    assert!(md.stdout.contains("| Surface | Status |"));
    assert!(md.stdout.contains(install_hook));

    let svg_path = tmp.path().join("rig.svg");
    let svg_cmd = run_cbash(
        &cfg,
        &["card", "--svg", svg_path.to_str().unwrap()],
        &[],
        None,
    );
    assert_eq!(svg_cmd.code, 0, "stderr: {}", svg_cmd.stderr);
    let svg = fs::read_to_string(&svg_path).unwrap();
    assert!(svg.starts_with("<svg"));
    assert!(svg.contains("#000000"));
    assert!(svg.contains("#00e676"));
    assert!(svg.contains("#ffb000"));
    assert!(svg.contains("CBASH.AI"));
    assert!(svg.contains("https://cbash.ai/install.sh"));
    assert!(!svg.contains("#2563eb"));
    assert!(!svg.contains("#c8102e"));
    assert!(!svg.contains("#0d1117"));
    assert!(!svg.contains("#161b22"));

    let boring = run_cbash(
        &cfg,
        &["card"],
        &[("CBASH_BORING", "1"), ("NO_COLOR", "1")],
        None,
    );
    assert_eq!(boring.code, 0, "stderr: {}", boring.stderr);
    assert!(!boring.stdout.contains('\x1b'));
    assert!(boring.stdout.contains("CBASH.AI"));
    assert!(boring.stdout.contains(&format!("> {install_hook}")));
    let tagline = sdoc["card"]["tagline"].as_str().unwrap();
    assert!(!boring.stdout.contains(tagline));

    let dry_login = run_cbash(&cfg, &["login", "gemini", "--dry-run", "--json"], &[], None);
    assert_eq!(dry_login.code, 0, "stderr: {}", dry_login.stderr);
    let dl_doc: Value = serde_json::from_str(&dry_login.stdout).unwrap();
    assert_eq!(dl_doc["dry_run"], true);
    assert_eq!(dl_doc["plan"]["pkce_method"], "S256");
}

#[test]
fn oauth_config_section_supplies_client_id_and_overrides_in_login_dry_run() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    fs::write(
        &cfg,
        r#"
[oauth.gemini]
client_id = "from-config-id"
scope = "openid email"
"#,
    )
    .unwrap();

    let from_cfg = run_cbash(&cfg, &["login", "gemini", "--dry-run", "--json"], &[], None);
    assert_eq!(from_cfg.code, 0, "stderr: {}", from_cfg.stderr);
    let doc: Value = serde_json::from_str(&from_cfg.stdout).unwrap();
    assert_eq!(doc["dry_run"], true);
    assert_eq!(doc["plan"]["client_id"], "from-config-id");
    assert_eq!(doc["plan"]["scope"], "openid email");
    assert_eq!(doc["plan"]["pkce_method"], "S256");

    let from_env = run_cbash(
        &cfg,
        &["login", "gemini", "--dry-run", "--json"],
        &[("CBASH_GOOGLE_CLIENT_ID", "from-env-id")],
        None,
    );
    assert_eq!(from_env.code, 0, "stderr: {}", from_env.stderr);
    let env_doc: Value = serde_json::from_str(&from_env.stdout).unwrap();
    assert_eq!(env_doc["plan"]["client_id"], "from-env-id");

    let from_cli = run_cbash(
        &cfg,
        &[
            "login",
            "gemini",
            "--client-id",
            "from-cli-id",
            "--dry-run",
            "--json",
        ],
        &[("CBASH_GOOGLE_CLIENT_ID", "from-env-id")],
        None,
    );
    assert_eq!(from_cli.code, 0, "stderr: {}", from_cli.stderr);
    let cli_doc: Value = serde_json::from_str(&from_cli.stdout).unwrap();
    assert_eq!(cli_doc["plan"]["client_id"], "from-cli-id");

    let empty_cfg = tmp.path().join("empty.toml");
    let missing = run_cbash(
        &empty_cfg,
        &["login", "gemini", "--no-browser", "--json"],
        &[],
        None,
    );
    if option_env!("CBASH_PUBLIC_GOOGLE_CLIENT_ID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        assert_eq!(missing.code, 2, "stderr: {}", missing.stderr);
        assert!(missing.stderr.contains("CBASH_GOOGLE_CLIENT_ID"));
        assert!(missing.stderr.contains("[oauth.gemini]"));
        assert!(missing.stderr.contains("docs/oauth-app-setup.md"));
    }
}

#[cfg(unix)]
#[test]
fn native_gh_and_hf_cli_fallback_captures_identity_when_no_client_id() {
    use std::os::unix::fs::PermissionsExt;

    if option_env!("CBASH_PUBLIC_GITHUB_CLIENT_ID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some()
        || option_env!("CBASH_PUBLIC_HF_CLIENT_ID")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some()
    {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    let gh_script = bin_dir.join("gh");
    fs::write(
        &gh_script,
        r#"#!/bin/sh
if [ "$1" = "api" ] && [ "$2" = "user" ]; then
  printf '{"id":9001,"login":"octoresearch","name":"Octo Researcher","email":null}\n'
  exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "user/emails" ]; then
  printf '[{"email":"octo@mit.edu","primary":true,"verified":true}]\n'
  exit 0
fi
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&gh_script, fs::Permissions::from_mode(0o755)).unwrap();

    let hf_script = bin_dir.join("hf");
    fs::write(
        &hf_script,
        r#"#!/bin/sh
if [ "$1" = "auth" ] && [ "$2" = "whoami" ]; then
  printf 'user: hfdev\nfullname: HF Builder\nemail: builder@example.com\n'
  exit 0
fi
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&hf_script, fs::Permissions::from_mode(0o755)).unwrap();

    let cfg = tmp.path().join("config.toml");
    let path_str = bin_dir.to_str().unwrap();

    let or_login = run_cbash(
        &cfg,
        &["login", "open-research", "--json"],
        &[("PATH", path_str)],
        None,
    );
    assert_eq!(or_login.code, 0, "stderr: {}", or_login.stderr);
    let or_doc: Value = serde_json::from_str(&or_login.stdout).unwrap();
    assert_eq!(or_doc["auth_method"], "vendor_cli");
    assert_eq!(or_doc["user_name"], "Octo Researcher");
    assert_eq!(or_doc["user_email"], "octo@mit.edu");
    assert_eq!(or_doc["account_tier"], "edu");

    let hf_login = run_cbash(
        &cfg,
        &["login", "huggingface", "--json"],
        &[("PATH", path_str)],
        None,
    );
    assert_eq!(hf_login.code, 0, "stderr: {}", hf_login.stderr);
    let hf_doc: Value = serde_json::from_str(&hf_login.stdout).unwrap();
    assert_eq!(hf_doc["auth_method"], "vendor_cli");
    assert_eq!(hf_doc["user_name"], "HF Builder");
    assert_eq!(hf_doc["user_email"], "builder@example.com");
    assert_eq!(hf_doc["account_tier"], "business");

    let empty_bin = tmp.path().join("empty_bin");
    fs::create_dir_all(&empty_bin).unwrap();
    let missing_or = run_cbash(
        &cfg,
        &["login", "open-research", "--json"],
        &[("PATH", empty_bin.to_str().unwrap())],
        None,
    );
    assert_eq!(missing_or.code, 2, "stderr: {}", missing_or.stderr);
    assert!(missing_or.stderr.contains("CBASH_GITHUB_CLIENT_ID"));
    assert!(missing_or.stderr.contains("[oauth.open-research]"));
    assert!(missing_or.stderr.contains("docs/oauth-app-setup.md"));
}

#[test]
fn github_device_flow_loopback_captures_name_email_and_infers_edu_tier() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let verification_uri = format!("http://{mock_addr}/login/device");
    let verification_uri_srv = verification_uri.clone();

    let mock_server = thread::spawn(move || {
        let mut token_polls = 0u32;
        for _ in 0..5 {
            let (mut stream, _) = mock_listener.accept().unwrap();
            let req = read_http_request(&mut stream);
            let first_line = req.lines().next().unwrap_or("");
            let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

            let resp_body = if first_line.starts_with("POST /login/device/code ") {
                let params = parse_simple_query(body);
                assert_eq!(
                    params.get("client_id").map(String::as_str),
                    Some("Iv1.cbashpublictest")
                );
                assert!(
                    !params.contains_key("client_secret"),
                    "device flow must be secretless"
                );
                assert_eq!(
                    params.get("scope").map(String::as_str),
                    Some("read:user user:email")
                );
                format!(
                    r#"{{"device_code":"dev_code_999","user_code":"CBA-4242","verification_uri":"{verification_uri_srv}","expires_in":60,"interval":0}}"#
                )
            } else if first_line.starts_with("POST /login/oauth/access_token ") {
                let params = parse_simple_query(body);
                assert_eq!(
                    params.get("client_id").map(String::as_str),
                    Some("Iv1.cbashpublictest")
                );
                assert_eq!(
                    params.get("device_code").map(String::as_str),
                    Some("dev_code_999")
                );
                assert_eq!(
                    params.get("grant_type").map(String::as_str),
                    Some("urn:ietf:params:oauth:grant-type:device_code")
                );
                assert!(
                    !params.contains_key("client_secret"),
                    "device token poll must be secretless"
                );
                token_polls += 1;
                if token_polls == 1 {
                    r#"{"error":"authorization_pending"}"#.to_string()
                } else {
                    r#"{"access_token":"gho_device_test_token","token_type":"bearer"}"#.to_string()
                }
            } else if first_line.starts_with("GET /user ") {
                assert!(
                    req.contains("Authorization: Bearer gho_device_test_token"),
                    "missing bearer token in /user: {req}"
                );
                r#"{"login":"ricfulop","name":"Ric Fulop","email":null,"id":77}"#.to_string()
            } else if first_line.starts_with("GET /user/emails ") {
                assert!(
                    req.contains("Authorization: Bearer gho_device_test_token"),
                    "missing bearer token in /user/emails: {req}"
                );
                r#"[{"email":"ricfulop@mit.edu","primary":true,"verified":true}]"#.to_string()
            } else {
                panic!("unexpected mock device flow request: {first_line}");
            };

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        assert_eq!(
            token_polls, 2,
            "expected 1 pending poll then 1 success poll"
        );
    });

    let device_code_url = format!("http://{mock_addr}/login/device/code");
    let token_url = format!("http://{mock_addr}/login/oauth/access_token");
    let userinfo_url = format!("http://{mock_addr}/user");

    let login = run_cbash(
        &cfg,
        &[
            "login",
            "open-research",
            "--no-browser",
            "--device-code-url",
            &device_code_url,
            "--token-url",
            &token_url,
            "--userinfo-url",
            &userinfo_url,
            "--client-id",
            "Iv1.cbashpublictest",
            "--timeout",
            "15",
            "--json",
        ],
        &[],
        None,
    );
    mock_server.join().unwrap();

    assert_eq!(login.code, 0, "stderr: {}", login.stderr);
    assert!(
        login.stderr.contains("CBASH_DEVICE_CODE=CBA-4242"),
        "missing machine-readable device code on stderr: {}",
        login.stderr
    );
    assert!(
        login
            .stderr
            .contains(&format!("CBASH_VERIFICATION_URI={verification_uri}")),
        "missing machine-readable verification URI on stderr: {}",
        login.stderr
    );

    let login_doc: Value = serde_json::from_str(&login.stdout).unwrap();
    assert_eq!(login_doc["profile"], "open-research-default");
    assert_eq!(login_doc["provider"], "open-research");
    assert_eq!(login_doc["auth_method"], "device_flow");
    assert_eq!(login_doc["user_name"], "Ric Fulop");
    assert_eq!(login_doc["user_email"], "ricfulop@mit.edu");
    assert_eq!(login_doc["account_tier"], "edu");
    assert_eq!(login_doc["subject"], "77");
    assert_eq!(login_doc["token_storage"], "token_file");

    let raw_cfg = fs::read_to_string(&cfg).unwrap();
    assert!(
        !raw_cfg.contains("gho_device_test_token"),
        "access token leaked into config.toml"
    );

    let tok_file = tmp.path().join("tokens").join("open-research-default.json");
    assert!(tok_file.is_file(), "expected token file at {:?}", tok_file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&tok_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let whoami = run_cbash(&cfg, &["whoami", "--json"], &[], None);
    assert_eq!(whoami.code, 0, "stderr: {}", whoami.stderr);
    let wdoc: Value = serde_json::from_str(&whoami.stdout).unwrap();
    let profiles = wdoc["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0]["user_name"], "Ric Fulop");
    assert_eq!(profiles[0]["user_email"], "ricfulop@mit.edu");
    assert_eq!(profiles[0]["account_tier"], "edu");
    assert_eq!(profiles[0]["auth_method"], "device_flow");

    let card = run_cbash(&cfg, &["card", "--json"], &[], None);
    assert_eq!(card.code, 0, "stderr: {}", card.stderr);
    assert!(
        !card.stdout.contains("ricfulop@mit.edu"),
        "raw email leaked into default card --json"
    );
    let cdoc: Value = serde_json::from_str(&card.stdout).unwrap();
    assert_eq!(cdoc["accounts"][0]["user_email"], "r***@mit.edu");
    assert_eq!(cdoc["accounts"][0]["email_masked"], true);
}

#[test]
fn github_device_flow_access_denied_exits_with_auth_error() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let verification_uri = format!("http://{mock_addr}/login/device");

    let mock_server = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = mock_listener.accept().unwrap();
            let req = read_http_request(&mut stream);
            let first_line = req.lines().next().unwrap_or("");
            let (status, resp_body) = if first_line.starts_with("POST /login/device/code ") {
                (
                    "200 OK",
                    format!(
                        r#"{{"device_code":"dev_code_deny","user_code":"DENY-0001","verification_uri":"{verification_uri}","expires_in":60,"interval":0}}"#
                    ),
                )
            } else if first_line.starts_with("POST /login/oauth/access_token ") {
                (
                    "400 Bad Request",
                    r#"{"error":"access_denied","error_description":"user denied authorization"}"#
                        .to_string(),
                )
            } else {
                panic!("unexpected mock request: {first_line}");
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    });

    let device_code_url = format!("http://{mock_addr}/login/device/code");
    let token_url = format!("http://{mock_addr}/login/oauth/access_token");

    let login = run_cbash(
        &cfg,
        &[
            "login",
            "open-research",
            "--no-browser",
            "--device-code-url",
            &device_code_url,
            "--token-url",
            &token_url,
            "--client-id",
            "Iv1.cbashpublictest",
            "--timeout",
            "15",
            "--json",
        ],
        &[],
        None,
    );
    mock_server.join().unwrap();

    assert_eq!(login.code, 11, "stderr: {}", login.stderr);
    assert!(login.stderr.contains("access_denied"));
}

#[test]
fn login_all_dry_run_plans_services_and_respects_only_skip_and_already_signed_in() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");
    let empty_bin = tmp.path().join("empty_bin");
    fs::create_dir_all(&empty_bin).unwrap();
    let path_str = empty_bin.to_str().unwrap();

    let flag_all = run_cbash(
        &cfg,
        &["login", "--all", "--dry-run", "--json"],
        &[
            ("PATH", path_str),
            ("CBASH_GITHUB_CLIENT_ID", "Iv1.testghclient"),
        ],
        None,
    );
    assert_eq!(flag_all.code, 0, "stderr: {}", flag_all.stderr);
    assert!(!flag_all.stdout.contains('\x1b'));
    let flag_doc: Value = serde_json::from_str(&flag_all.stdout).unwrap();
    assert_eq!(flag_doc["dry_run"], true);
    assert_eq!(flag_doc["force"], false);
    let results = flag_doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 8);

    let find_item = |items: &[Value], provider: &str| -> Value {
        items
            .iter()
            .find(|item| item["provider"] == provider)
            .cloned()
            .unwrap_or_else(|| panic!("missing provider {provider} in {items:?}"))
    };

    let or_item = find_item(results, "open-research");
    assert_eq!(or_item["profile"], "open-research-default");
    assert_eq!(or_item["auth_method"], "device_flow");
    assert_eq!(or_item["status"], "dry_run");

    let openrouter_item = find_item(results, "openrouter");
    assert_eq!(openrouter_item["profile"], "openrouter-default");
    assert_eq!(openrouter_item["auth_method"], "oauth_pkce");
    assert_eq!(openrouter_item["status"], "dry_run");

    let claude_item = find_item(results, "claude");
    assert_eq!(claude_item["auth_method"], "vendor_cli");
    assert_eq!(claude_item["status"], "skipped");
    assert!(claude_item["reason"]
        .as_str()
        .unwrap()
        .contains("not found on PATH"));

    let pos_all = run_cbash(
        &cfg,
        &["login", "all", "--dry-run", "--json"],
        &[
            ("PATH", path_str),
            ("CBASH_GITHUB_CLIENT_ID", "Iv1.testghclient"),
        ],
        None,
    );
    assert_eq!(pos_all.code, 0, "stderr: {}", pos_all.stderr);
    let pos_doc: Value = serde_json::from_str(&pos_all.stdout).unwrap();
    assert_eq!(pos_doc["summary"], flag_doc["summary"]);
    assert_eq!(pos_doc["results"].as_array().unwrap().len(), results.len());

    let only_run = run_cbash(
        &cfg,
        &[
            "login",
            "--all",
            "--dry-run",
            "--only",
            "openrouter,open-research",
            "--json",
        ],
        &[
            ("PATH", path_str),
            ("CBASH_GITHUB_CLIENT_ID", "Iv1.testghclient"),
        ],
        None,
    );
    assert_eq!(only_run.code, 0, "stderr: {}", only_run.stderr);
    let only_doc: Value = serde_json::from_str(&only_run.stdout).unwrap();
    let only_providers: Vec<&str> = only_doc["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["provider"].as_str())
        .collect();
    assert_eq!(only_providers, vec!["open-research", "openrouter"]);

    let skip_run = run_cbash(
        &cfg,
        &[
            "login",
            "--all",
            "--dry-run",
            "--only",
            "openrouter,open-research",
            "--skip",
            "openrouter",
            "--json",
        ],
        &[
            ("PATH", path_str),
            ("CBASH_GITHUB_CLIENT_ID", "Iv1.testghclient"),
        ],
        None,
    );
    assert_eq!(skip_run.code, 0, "stderr: {}", skip_run.stderr);
    let skip_doc: Value = serde_json::from_str(&skip_run.stdout).unwrap();
    let skip_providers: Vec<&str> = skip_doc["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["provider"].as_str())
        .collect();
    assert_eq!(skip_providers, vec!["open-research"]);

    fs::write(
        &cfg,
        r#"
[profiles.openrouter-default]
provider = "openrouter"
account_tier = "personal"

[profiles.openrouter-default.identity]
user_name = "Ada Lovelace"
user_email = "ada@mit.edu"
auth_method = "oauth_pkce"
signed_in_at = "2026-01-01T00:00:00Z"
"#,
    )
    .unwrap();

    let signed_in_run = run_cbash(
        &cfg,
        &[
            "login",
            "--all",
            "--dry-run",
            "--only",
            "openrouter",
            "--json",
        ],
        &[("PATH", path_str)],
        None,
    );
    assert_eq!(signed_in_run.code, 0, "stderr: {}", signed_in_run.stderr);
    let si_doc: Value = serde_json::from_str(&signed_in_run.stdout).unwrap();
    assert_eq!(si_doc["summary"]["already_signed_in"], 1);
    assert_eq!(si_doc["summary"]["dry_run"], 0);
    assert_eq!(si_doc["results"][0]["status"], "already_signed_in");
    assert_eq!(si_doc["results"][0]["user_email"], "ada@mit.edu");

    let forced_run = run_cbash(
        &cfg,
        &[
            "login",
            "--all",
            "--dry-run",
            "--force",
            "--only",
            "openrouter",
            "--json",
        ],
        &[("PATH", path_str)],
        None,
    );
    assert_eq!(forced_run.code, 0, "stderr: {}", forced_run.stderr);
    let f_doc: Value = serde_json::from_str(&forced_run.stdout).unwrap();
    assert_eq!(f_doc["force"], true);
    assert_eq!(f_doc["summary"]["already_signed_in"], 0);
    assert_eq!(f_doc["summary"]["dry_run"], 1);
    assert_eq!(f_doc["results"][0]["status"], "dry_run");

    let human = run_cbash(
        &cfg,
        &["login", "--all", "--dry-run", "--only", "openrouter,claude"],
        &[("PATH", path_str)],
        None,
    );
    assert_eq!(human.code, 0, "stderr: {}", human.stderr);
    assert!(!human.stdout.contains('\x1b'));
    assert!(human.stdout.contains("cbash login --all"));
    assert!(human.stdout.contains("CBASH.AI"));
    assert!(human.stdout.contains("already signed in"));
    assert!(human.stdout.contains("skipped"));
}

#[test]
fn login_all_without_provider_or_flag_exits_2() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let out = run_cbash(&cfg, &["login"], &[], None);
    assert_eq!(out.code, 2, "stderr: {}", out.stderr);
    assert!(
        out.stderr.contains("USAGE_ERROR"),
        "expected USAGE_ERROR in stderr: {}",
        out.stderr
    );
    assert!(
        out.stderr.contains("--all"),
        "expected --all guidance in stderr: {}",
        out.stderr
    );
}

#[cfg(unix)]
#[test]
fn login_all_continues_after_provider_failure_and_returns_first_failure_code() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    let claude_script = bin_dir.join("claude");
    fs::write(
        &claude_script,
        "#!/bin/sh\necho 'mock auth failed' >&2\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&claude_script, fs::Permissions::from_mode(0o755)).unwrap();

    let codex_script = bin_dir.join("codex");
    fs::write(
        &codex_script,
        "#!/bin/sh\nprintf '%s\\n' '{\"tokens\":{\"id_token\":\"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJjb2RleC0xIiwibmFtZSI6IkNvZGV4IERldiIsImVtYWlsIjoiY29kZXhAbWl0LmVkdSJ9.sig\"}}' > \"$CODEX_HOME/auth.json\"\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&codex_script, fs::Permissions::from_mode(0o755)).unwrap();

    let out = run_cbash(
        &cfg,
        &["login", "--all", "--only", "claude,codex", "--json"],
        &[("PATH", bin_dir.to_str().unwrap())],
        None,
    );
    assert_eq!(
        out.code, 11,
        "stderr: {}\nstdout: {}",
        out.stderr, out.stdout
    );
    let doc: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(doc["summary"]["total"], 2);
    assert_eq!(doc["summary"]["failed"], 1);
    assert_eq!(doc["summary"]["signed_in"], 1);

    let results = doc["results"].as_array().unwrap();
    assert_eq!(results[0]["provider"], "claude");
    assert_eq!(results[0]["status"], "failed");
    assert_eq!(results[0]["exit_code"], 11);
    assert_eq!(results[1]["provider"], "codex");
    assert_eq!(results[1]["status"], "signed_in");
    assert_eq!(results[1]["user_name"], "Codex Dev");
    assert_eq!(results[1]["user_email"], "codex@mit.edu");
    assert_eq!(results[1]["account_tier"], "edu");
}

#[test]
fn discover_and_setup_imports_multi_claude_folders_and_login_all_skips_signed_in() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("cbash").join("config.toml");
    let home = tmp.path().join("home");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    for dir in [".claude", ".claude-2", ".claude-3", ".claude-science"] {
        let path = home.join(dir);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("settings.json"), r#"{"theme":"dark"}"#).unwrap();
    }

    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    // Payload: {"sub":"auth0|ric","name":"Ric Fulop","email":"ricfulop@mit.edu","https://api.openai.com/auth":{"chatgpt_plan_type":"pro"}}
    let codex_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhdXRoMHxyaWMiLCJuYW1lIjoiUmljIEZ1bG9wIiwiZW1haWwiOiJyaWNmdWxvcEBtaXQuZWR1IiwiaHR0cHM6Ly9hcGkub3BlbmFpLmNvbS9hdXRoIjp7ImNoYXRncHRfcGxhbl90eXBlIjoicHJvIn19.sig";
    fs::write(
        codex_dir.join("auth.json"),
        serde_json::json!({
            "tokens": {
                "id_token": codex_jwt,
                "access_token": "tok-secret-do-not-copy"
            }
        })
        .to_string(),
    )
    .unwrap();

    let codex_backup = home.join(".codex-backup-20260913-132040");
    fs::create_dir_all(&codex_backup).unwrap();
    fs::write(codex_backup.join("auth.json"), "{}").unwrap();

    let grokbot = home.join(".grokbot");
    fs::create_dir_all(&grokbot).unwrap();
    fs::write(grokbot.join("state.json"), "{}").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Stub claude CLI that returns loggedIn=false so we verify unsigned claude folders
        let claude_bin = bin_dir.join("claude");
        fs::write(
            &claude_bin,
            "#!/bin/sh\necho '{\"loggedIn\":false}'\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&claude_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let codex_bin = bin_dir.join("codex");
        fs::write(&codex_bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&codex_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let home_str = home.to_str().unwrap();
    let path_str = bin_dir.to_str().unwrap();
    let env = [("CBASH_HOME", home_str), ("PATH", path_str)];

    // 1. Read-only `cbash discover --json`
    let disc = run_cbash(&cfg, &["discover", "--json"], &env, None);
    assert_eq!(disc.code, 0, "stderr: {}", disc.stderr);
    assert!(
        !cfg.exists(),
        "read-only discover must not write config.toml"
    );
    let ddoc: Value = serde_json::from_str(&disc.stdout).unwrap();
    assert_eq!(ddoc["saved"], false);
    assert_eq!(ddoc["total"], 5);
    assert_eq!(ddoc["signed_in"], 1);
    let ids: Vec<&str> = ddoc["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["profile_id"].as_str())
        .collect();
    assert_eq!(
        ids,
        vec!["claude", "claude-2", "claude-3", "claude-science", "codex"]
    );
    let codex_disc = ddoc["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["profile_id"] == "codex")
        .unwrap();
    assert_eq!(codex_disc["signed_in"], true);
    assert_eq!(codex_disc["account_tier"], "edu");
    assert_eq!(codex_disc["plan"], "pro");
    assert_eq!(codex_disc["identity"]["user_email"], "ricfulop@mit.edu");

    // 2. Human read-only `cbash discover`
    let disc_human = run_cbash(&cfg, &["discover"], &env, None);
    assert_eq!(disc_human.code, 0, "stderr: {}", disc_human.stderr);
    assert!(!disc_human.stdout.contains('\x1b'));
    assert!(disc_human.stdout.contains("CBASH.AI"));
    assert!(disc_human.stdout.contains("claude-science"));
    assert!(disc_human.stdout.contains("cbash discover --save"));
    assert!(disc_human.stdout.contains("cbash setup"));

    // 3. `cbash discover --no-sniff --json`
    let no_sniff = run_cbash(&cfg, &["discover", "--no-sniff", "--json"], &env, None);
    assert_eq!(no_sniff.code, 0, "stderr: {}", no_sniff.stderr);
    let ns_doc: Value = serde_json::from_str(&no_sniff.stdout).unwrap();
    assert_eq!(ns_doc["total"], 5);
    assert_eq!(ns_doc["signed_in"], 0);

    // 4. `cbash setup --non-interactive --json` registers all 5 without redundant claude-default
    let setup = run_cbash(&cfg, &["setup", "--non-interactive", "--json"], &env, None);
    assert_eq!(setup.code, 0, "stderr: {}", setup.stderr);
    assert!(cfg.is_file());
    let sdoc: Value = serde_json::from_str(&setup.stdout).unwrap();
    assert_eq!(sdoc["default_profile"], "codex");
    assert_eq!(sdoc["discovered_profiles"].as_array().unwrap().len(), 5);

    // Email must be masked in Rig Card by default
    let accounts = sdoc["card"]["accounts"].as_array().unwrap();
    let codex_acc = accounts
        .iter()
        .find(|a| a["profile"] == "codex")
        .expect("codex account on rig card");
    assert_eq!(codex_acc["email_masked"], true);
    assert_eq!(codex_acc["user_email"], "r***@mit.edu");

    let list = run_cbash(&cfg, &["profile", "list", "--json"], &env, None);
    assert_eq!(list.code, 0, "stderr: {}", list.stderr);
    let ldoc: Value = serde_json::from_str(&list.stdout).unwrap();
    let profile_ids: Vec<&str> = ldoc["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    for expected in ["claude", "claude-2", "claude-3", "claude-science", "codex"] {
        assert!(
            profile_ids.contains(&expected),
            "missing profile {expected} in {profile_ids:?}"
        );
    }
    assert!(
        !profile_ids.contains(&"claude-default"),
        "setup should not create redundant claude-default when claude folders were discovered: {profile_ids:?}"
    );
    assert!(
        !profile_ids.contains(&"codex-default"),
        "setup should not create redundant codex-default when codex folder was discovered: {profile_ids:?}"
    );

    // Ensure no raw token leaked into config.toml
    let saved_toml = fs::read_to_string(&cfg).unwrap();
    assert!(!saved_toml.contains("tok-secret-do-not-copy"));

    // 5. `cbash login --all --dry-run --json` includes all 4 Claude folders and skips signed-in codex
    let login_all = run_cbash(&cfg, &["login", "--all", "--dry-run", "--json"], &env, None);
    assert_eq!(login_all.code, 0, "stderr: {}", login_all.stderr);
    let la_doc: Value = serde_json::from_str(&login_all.stdout).unwrap();
    let results = la_doc["results"].as_array().unwrap();

    let claude_profiles: Vec<&str> = results
        .iter()
        .filter(|r| r["provider"] == "claude")
        .filter_map(|r| r["profile"].as_str())
        .collect();
    assert_eq!(
        claude_profiles,
        vec!["claude", "claude-2", "claude-3", "claude-science"]
    );
    #[cfg(unix)]
    for r in results.iter().filter(|r| r["provider"] == "claude") {
        assert_eq!(r["status"], "dry_run");
    }

    let codex_login = results
        .iter()
        .find(|r| r["profile"] == "codex")
        .expect("codex entry in login --all");
    assert_eq!(codex_login["status"], "already_signed_in");
    assert_eq!(codex_login["user_email"], "ricfulop@mit.edu");

    // 6. `cbash discover --save --json` is idempotent on already-configured config.toml
    let disc_save = run_cbash(&cfg, &["discover", "--save", "--json"], &env, None);
    assert_eq!(disc_save.code, 0, "stderr: {}", disc_save.stderr);
    let ds_doc: Value = serde_json::from_str(&disc_save.stdout).unwrap();
    assert_eq!(ds_doc["saved"], true);
    assert_eq!(ds_doc["imported_count"], 0);
}

struct MockReleaseServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockReleaseServer {
    fn start(routes: BTreeMap<String, (&'static str, Vec<u8>)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let req = read_http_request(&mut stream);
                let path = req
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("");
                if let Some((content_type, body)) = routes.get(path) {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(body);
                } else {
                    let body = format!("not found: {path}");
                    let header = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(body.as_bytes());
                }
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });

        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

impl Drop for MockReleaseServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn build_test_release_archive(
    tmp: &Path,
    archive_name: &str,
    ext: &str,
    payload: &[u8],
) -> Vec<u8> {
    let stage = tmp.join("archive-stage");
    fs::create_dir_all(&stage).unwrap();
    let bin_name = if cfg!(windows) { "cbash.exe" } else { "cbash" };
    let staged_bin = stage.join(bin_name);
    fs::write(&staged_bin, payload).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let archive_path = tmp.join(archive_name);
    match ext {
        "tar.gz" => {
            let status = Command::new("tar")
                .arg("-czf")
                .arg(&archive_path)
                .arg("-C")
                .arg(&stage)
                .arg(bin_name)
                .status()
                .expect("run tar");
            assert!(status.success(), "tar failed to create test archive");
        }
        "zip" => {
            #[cfg(windows)]
            {
                let src = stage.display().to_string().replace('\'', "''");
                let dst = archive_path.display().to_string().replace('\'', "''");
                let script = format!(
                    "$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::CreateFromDirectory('{src}', '{dst}')"
                );
                let status = Command::new("powershell")
                    .args(["-NoProfile", "-Command", &script])
                    .status()
                    .expect("run powershell ZipFile::CreateFromDirectory");
                assert!(status.success(), "ZipFile::CreateFromDirectory failed");
            }
            #[cfg(not(windows))]
            {
                let status = Command::new("zip")
                    .arg("-j")
                    .arg(&archive_path)
                    .arg(&staged_bin)
                    .status()
                    .expect("run zip");
                assert!(status.success(), "zip failed to create test archive");
            }
        }
        other => panic!("unsupported test archive ext: {other}"),
    }

    fs::read(&archive_path).unwrap()
}

#[test]
fn update_check_dry_run_and_verified_loopback_install() {
    let Some((target, ext)) = release_target_for(std::env::consts::OS, std::env::consts::ARCH)
    else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let original_payload = b"#!/bin/sh\necho old-cbash-v0\n";
    let new_payload = b"#!/bin/sh\necho new-cbash-v9.9.9\n";
    let target_bin = tmp.path().join(if cfg!(windows) {
        "fake-cbash.exe"
    } else {
        "fake-cbash"
    });
    fs::write(&target_bin, original_payload).unwrap();

    let archive_name = format!("cbash-v9.9.9-{target}.{ext}");
    let archive_bytes = build_test_release_archive(tmp.path(), &archive_name, ext, new_payload);
    let archive_sha = sha256_hex(&archive_bytes);
    let checksums_body = format!("{archive_sha}  {archive_name}\n").into_bytes();

    let mut routes = BTreeMap::new();
    routes.insert(
        "/releases/latest".to_string(),
        ("application/json", br#"{"tag_name":"v9.9.9"}"#.to_vec()),
    );
    routes.insert(
        format!("/download/v9.9.9/{archive_name}"),
        ("application/octet-stream", archive_bytes),
    );
    routes.insert(
        "/download/v9.9.9/checksums.txt".to_string(),
        ("text/plain", checksums_body),
    );
    let server = MockReleaseServer::start(routes);

    let api_url = server.url("/releases/latest");
    let download_base = server.url("/download");
    let env = [
        ("CBASH_UPDATE_API_URL", api_url.as_str()),
        ("CBASH_UPDATE_DOWNLOAD_BASE", download_base.as_str()),
    ];
    let target_str = target_bin.to_str().unwrap();

    // 0. Custom update URLs via env var must be rejected unless --allow-unsafe-update-url is passed
    let blocked = run_cbash(&cfg, &["update", "--check", "--json"], &env, None);
    assert_eq!(
        blocked.code, 11,
        "custom update URL without explicit opt-in must exit 11 (AuthError), got {}: stderr={}",
        blocked.code, blocked.stderr
    );
    assert!(blocked.stderr.contains("--allow-unsafe-update-url"));

    // 1. `cbash update --check --json` detects v9.9.9 without downloading or modifying binary
    let check = run_cbash(
        &cfg,
        &[
            "update",
            "--check",
            "--allow-unsafe-update-url",
            "--target-path",
            target_str,
            "--json",
        ],
        &env,
        None,
    );
    assert_eq!(check.code, 0, "stderr: {}", check.stderr);
    let check_doc: Value = serde_json::from_str(&check.stdout).unwrap();
    assert_eq!(check_doc["status"], "update_available");
    assert_eq!(check_doc["latest_version"], "v9.9.9");
    assert_eq!(check_doc["sha256_verified"], false);
    assert_eq!(fs::read(&target_bin).unwrap(), original_payload);

    // Alias `upgrade` works identically and emits zero ANSI when piped
    let alias_human = run_cbash(
        &cfg,
        &["upgrade", "--check", "--allow-unsafe-update-url"],
        &env,
        None,
    );
    assert_eq!(alias_human.code, 0, "stderr: {}", alias_human.stderr);
    assert!(!alias_human.stdout.contains('\x1b'));
    assert!(alias_human.stdout.contains("v9.9.9"));

    // 2. `cbash update --dry-run --json` reports dry_run and leaves target untouched
    let dry = run_cbash(
        &cfg,
        &[
            "update",
            "--dry-run",
            "--allow-unsafe-update-url",
            "--target-path",
            target_str,
            "--json",
        ],
        &env,
        None,
    );
    assert_eq!(dry.code, 0, "stderr: {}", dry.stderr);
    let dry_doc: Value = serde_json::from_str(&dry.stdout).unwrap();
    assert_eq!(dry_doc["status"], "dry_run");
    assert_eq!(dry_doc["latest_version"], "v9.9.9");
    assert_eq!(fs::read(&target_bin).unwrap(), original_payload);

    // 3. `cbash update --target-path <tmp/fake-cbash> --json` downloads, verifies SHA-256, and atomically installs
    let updated = run_cbash(
        &cfg,
        &[
            "update",
            "--allow-unsafe-update-url",
            "--target-path",
            target_str,
            "--json",
        ],
        &env,
        None,
    );
    assert_eq!(updated.code, 0, "stderr: {}", updated.stderr);
    let up_doc: Value = serde_json::from_str(&updated.stdout).unwrap();
    assert_eq!(up_doc["status"], "updated");
    assert_eq!(up_doc["latest_version"], "v9.9.9");
    assert_eq!(up_doc["sha256_verified"], true);
    assert_eq!(up_doc["sha256"], archive_sha);
    assert_eq!(fs::read(&target_bin).unwrap(), new_payload);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&target_bin).unwrap().permissions().mode();
        assert_ne!(mode & 0o111, 0, "installed binary should be executable");
    }
}

#[test]
fn update_rejects_tampered_sha256_and_preserves_original_binary() {
    let Some((target, ext)) = release_target_for(std::env::consts::OS, std::env::consts::ARCH)
    else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");

    let original_payload = b"original-trusted-cbash-binary-bytes";
    let tampered_payload = b"tampered-untrusted-binary-bytes";
    let target_bin = tmp.path().join(if cfg!(windows) {
        "fake-cbash.exe"
    } else {
        "fake-cbash"
    });
    fs::write(&target_bin, original_payload).unwrap();

    let archive_name = format!("cbash-v9.9.9-{target}.{ext}");
    let archive_bytes =
        build_test_release_archive(tmp.path(), &archive_name, ext, tampered_payload);
    let bogus_sha = "0".repeat(64);
    let checksums_body = format!("{bogus_sha}  {archive_name}\n").into_bytes();

    let mut routes = BTreeMap::new();
    routes.insert(
        "/releases/latest".to_string(),
        ("application/json", br#"{"tag_name":"v9.9.9"}"#.to_vec()),
    );
    routes.insert(
        format!("/download/v9.9.9/{archive_name}"),
        ("application/octet-stream", archive_bytes),
    );
    routes.insert(
        "/download/v9.9.9/checksums.txt".to_string(),
        ("text/plain", checksums_body),
    );
    let server = MockReleaseServer::start(routes);

    let api_url = server.url("/releases/latest");
    let download_base = server.url("/download");
    let env = [
        ("CBASH_UPDATE_API_URL", api_url.as_str()),
        ("CBASH_UPDATE_DOWNLOAD_BASE", download_base.as_str()),
    ];
    let target_str = target_bin.to_str().unwrap();

    let out = run_cbash(
        &cfg,
        &[
            "update",
            "--allow-unsafe-update-url",
            "--target-path",
            target_str,
            "--json",
        ],
        &env,
        None,
    );
    assert_eq!(
        out.code, 11,
        "expected exit code 11 (AuthError), got {}: stdout={} stderr={}",
        out.code, out.stdout, out.stderr
    );
    assert!(
        out.stderr.contains("SHA-256 checksum mismatch"),
        "expected checksum mismatch message in stderr: {}",
        out.stderr
    );
    assert_eq!(
        fs::read(&target_bin).unwrap(),
        original_payload,
        "original binary must remain completely untouched after checksum failure"
    );
}

#[test]
fn accounts_command_lists_inference_and_platform_services_without_leaking_secrets() {
    use base64::Engine as _;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let xdg = home.join(".config");
    let cfg = tmp.path().join("config.toml");

    // Seed a signed-in Codex folder and two platform CLIs (gh + modal) inside mocked CBASH_HOME.
    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "name": "Ada Lovelace",
            "email": "ada@uni.edu",
            "sub": "sub-ada"
        })
        .to_string(),
    );
    let jwt = format!("eyJhbGciOiJSUzI1NiJ9.{payload_b64}.sig");
    fs::write(
        codex_dir.join("auth.json"),
        serde_json::json!({ "tokens": { "id_token": jwt } }).to_string(),
    )
    .unwrap();

    fs::create_dir_all(xdg.join("gh")).unwrap();
    fs::write(
        xdg.join("gh").join("hosts.yml"),
        "github.com:\n    oauth_token: gho_NEVERLEAKTHIS\n    user: adalovelace\n",
    )
    .unwrap();
    fs::write(
        home.join(".modal.toml"),
        "[ada-modal]\ntoken_id = \"ak-NEVERLEAK\"\nactive = true\n",
    )
    .unwrap();

    let home_str = home.to_str().unwrap();
    let out = run_cbash(
        &cfg,
        &["accounts", "--json"],
        &[("CBASH_HOME", home_str)],
        None,
    );
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(!out.stdout.contains("NEVERLEAK"));

    let doc: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(doc["inference_count"], 1);
    assert_eq!(doc["service_count"], 2);
    assert_eq!(doc["total"], 3);
    assert_eq!(doc["accounts"][0]["account"], "codex");
    assert_eq!(doc["accounts"][0]["user_email"], "ada@uni.edu");
    assert_eq!(doc["services"][0]["service"], "github");
    assert_eq!(doc["services"][1]["service"], "modal");

    // Alias `accts` human output renders cleanly with zero ANSI when piped.
    let human = run_cbash(&cfg, &["accts"], &[("CBASH_HOME", home_str)], None);
    assert_eq!(human.code, 0, "stderr: {}", human.stderr);
    assert!(!human.stdout.contains('\x1b'));
    assert!(human.stdout.contains("ada@uni.edu"));
    assert!(human.stdout.contains("adalovelace"));
    assert!(human.stdout.contains("ada-modal"));
    assert!(human.stdout.contains("Total: 3 logged-in account(s)"));

    // SDK discovery emits cbash-sdk/v1 with masked email by default and zero secrets.
    let sdk = run_cbash(
        &cfg,
        &["sdk", "discover", "--json"],
        &[("CBASH_HOME", home_str)],
        None,
    );
    assert_eq!(sdk.code, 0, "stderr: {}", sdk.stderr);
    assert!(!sdk.stdout.contains("NEVERLEAK"));
    let sdoc: Value = serde_json::from_str(&sdk.stdout).unwrap();
    assert_eq!(sdoc["sdk_version"], "cbash-sdk/v1");
    assert_eq!(sdoc["subscriptions"][0]["id"], "codex");
    assert_eq!(sdoc["subscriptions"][0]["account_hint"], "a***@uni.edu");
    assert_eq!(sdoc["subscriptions"][0]["invoke"]["argv"][0], "cbash");

    // SDK snippets work across languages.
    let snippet = run_cbash(&cfg, &["sdk", "snippet", "ts"], &[], None);
    assert_eq!(snippet.code, 0, "stderr: {}", snippet.stderr);
    assert!(snippet.stdout.contains("discoverSubscriptions"));

    // Analytics command aggregates local logs and toggles Tokenmaxxing leaderboard opt-in.
    let opt = run_cbash(
        &cfg,
        &["analytics", "--opt-in", "--json"],
        &[("CBASH_HOME", home_str)],
        None,
    );
    assert_eq!(opt.code, 0, "stderr: {}", opt.stderr);
    let adoc: Value = serde_json::from_str(&opt.stdout).unwrap();
    assert_eq!(adoc["schema_version"], "tokenmaxxing/v1");
    assert_eq!(adoc["local_analytics_enabled"], true);
    assert_eq!(adoc["leaderboard_opt_in"], true);
}

#[test]
fn sdk_grants_scope_discovery_enforce_run_caps_and_strict_auth() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let cfg = tmp.path().join("config.toml");
    let home_str = home.to_str().unwrap();

    // Create two profiles: personal (granted) and work (ungranted).
    assert_eq!(
        run_cbash(
            &cfg,
            &[
                "profile",
                "add",
                "claude-personal",
                "--provider",
                "claude",
                "--tier",
                "personal",
            ],
            &[("CBASH_HOME", home_str)],
            None,
        )
        .code,
        0
    );
    assert_eq!(
        run_cbash(
            &cfg,
            &[
                "profile",
                "add",
                "claude-work",
                "--provider",
                "claude",
                "--tier",
                "business",
            ],
            &[("CBASH_HOME", home_str)],
            None,
        )
        .code,
        0
    );

    // Grant app access ONLY to claude-personal with readonly cap.
    let granted = run_cbash(
        &cfg,
        &[
            "sdk",
            "grant",
            "demo-agent",
            "--profiles",
            "claude-personal",
            "--max-permission",
            "readonly",
            "--daily-limit",
            "5",
            "--json",
        ],
        &[("CBASH_HOME", home_str)],
        None,
    );
    assert_eq!(granted.code, 0, "stderr: {}", granted.stderr);
    let gdoc: Value = serde_json::from_str(&granted.stdout).unwrap();
    let token = gdoc["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("cbash_app_"));

    // Scoped discovery with CBASH_APP_TOKEN sees ONLY claude-personal (claude-work hidden).
    let disc = run_cbash(
        &cfg,
        &["sdk", "discover", "--cached", "--all", "--json"],
        &[("CBASH_HOME", home_str), ("CBASH_APP_TOKEN", &token)],
        None,
    );
    assert_eq!(disc.code, 0, "stderr: {}", disc.stderr);
    let ddoc: Value = serde_json::from_str(&disc.stdout).unwrap();
    let sub_ids: Vec<&str> = ddoc["subscriptions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(sub_ids, vec!["claude-personal"]);

    // Invoking ungranted profile exits 15 (PermissionDenied).
    let denied_prof = run_cbash(
        &cfg,
        &["run", "-P", "claude-work", "--dry-run", "hi"],
        &[("CBASH_HOME", home_str), ("CBASH_APP_TOKEN", &token)],
        None,
    );
    assert_eq!(denied_prof.code, 15, "stderr: {}", denied_prof.stderr);

    // Requesting --permission yolo when capped at readonly exits 15.
    let denied_perm = run_cbash(
        &cfg,
        &[
            "run",
            "-P",
            "claude-personal",
            "--permission",
            "yolo",
            "--dry-run",
            "hi",
        ],
        &[("CBASH_HOME", home_str), ("CBASH_APP_TOKEN", &token)],
        None,
    );
    assert_eq!(denied_perm.code, 15, "stderr: {}", denied_perm.stderr);

    // Invoking granted profile without explicit permission auto-caps to readonly (--permission-mode plan for claude).
    let ok_run = run_cbash(
        &cfg,
        &["run", "-P", "claude-personal", "--dry-run", "hi"],
        &[("CBASH_HOME", home_str), ("CBASH_APP_TOKEN", &token)],
        None,
    );
    assert_eq!(ok_run.code, 0, "stderr: {}", ok_run.stderr);
    assert!(ok_run.stdout.contains("plan"));

    // Enable strict_auth -> non-interactive discover without CBASH_APP_TOKEN exits 11 (AuthError).
    let pol = run_cbash(
        &cfg,
        &["sdk", "policy", "--strict-auth", "true", "--json"],
        &[("CBASH_HOME", home_str)],
        None,
    );
    assert_eq!(pol.code, 0, "stderr: {}", pol.stderr);
    let blocked = run_cbash(
        &cfg,
        &["sdk", "discover", "--cached", "--json"],
        &[("CBASH_HOME", home_str)],
        None,
    );
    assert_eq!(blocked.code, 11, "stderr: {}", blocked.stderr);

    // Revoking app immediately invalidates token (exit 11).
    let rev = run_cbash(
        &cfg,
        &["sdk", "revoke", "demo-agent", "--json"],
        &[("CBASH_HOME", home_str)],
        None,
    );
    assert_eq!(rev.code, 0, "stderr: {}", rev.stderr);
    let after_rev = run_cbash(
        &cfg,
        &["sdk", "discover", "--cached", "--json"],
        &[("CBASH_HOME", home_str), ("CBASH_APP_TOKEN", &token)],
        None,
    );
    assert_eq!(after_rev.code, 11, "stderr: {}", after_rev.stderr);

    // 2FA keyfile vault init via CLI with --generate-passphrase reports two_factor = "keyfile".
    let keyfile = tmp.path().join("vault-2fa.key");
    let vinit = run_cbash(
        &cfg,
        &[
            "vault",
            "init",
            "--generate-passphrase",
            "--keyfile",
            keyfile.to_str().unwrap(),
        ],
        &[("CBASH_HOME", home_str)],
        None,
    );
    assert_eq!(vinit.code, 0, "stderr: {}", vinit.stderr);
    assert!(keyfile.is_file());
    let vstat = run_cbash(
        &cfg,
        &["vault", "status", "--json"],
        &[("CBASH_HOME", home_str)],
        None,
    );
    assert_eq!(vstat.code, 0, "stderr: {}", vstat.stderr);
    let vsdoc: Value = serde_json::from_str(&vstat.stdout).unwrap();
    assert_eq!(vsdoc["two_factor"], "keyfile");
}
