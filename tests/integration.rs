use cbash::domain::ExitCode;
use cbash::runner::classify_stderr;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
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
        .env_remove("HF_TOKEN")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("OPEN_RESEARCH_API_KEY")
        .env_remove("OPEN_RESEARCH_BASE_URL")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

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
