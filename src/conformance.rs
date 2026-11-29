use crate::domain::{SPEC_VERSION, TELEMETRY_SCHEMA_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub level: u8,
    pub id: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConformanceReport {
    pub spec_version: String,
    pub executable: String,
    pub passed: bool,
    pub checks: Vec<CheckResult>,
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new() -> std::io::Result<Self> {
        let path = std::env::temp_dir().join(format!("cbash-conformance-{}", Uuid::new_v4()));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct CmdOutput {
    code: i32,
    stdout: String,
    stderr: String,
}

fn invoke(
    exe: &Path,
    config_path: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    stdin_input: Option<&str>,
) -> Result<CmdOutput, String> {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .env("CBASH_CONFIG", config_path)
        .env_remove("CBASH_PROFILE")
        .env_remove("CBASH_PROVIDER")
        .env_remove("CBASH_MODEL")
        .env_remove("CBASH_FORMAT")
        .env_remove("CBASH_PERMISSION")
        .env_remove("CBASH_TIMEOUT")
        .env_remove("CBASH_TELEMETRY")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(parent) = config_path.parent() {
        cmd.env("CBASH_HOME", parent);
    }

    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    if stdin_input.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .map_err(|err| format!("failed to spawn {}: {err}", exe.display()))?;

    if let Some(input) = stdin_input {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(input.as_bytes());
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed to wait on {}: {err}", exe.display()))?;

    Ok(CmdOutput {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn check(level: u8, id: &str, passed: bool, detail: impl Into<String>) -> CheckResult {
    CheckResult {
        level,
        id: id.to_string(),
        passed,
        detail: detail.into(),
    }
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn run_conformance(exe: &Path) -> ConformanceReport {
    let mut checks = Vec::new();
    let guard = match TempDirGuard::new() {
        Ok(g) => g,
        Err(err) => {
            return ConformanceReport {
                spec_version: SPEC_VERSION.to_string(),
                executable: exe.display().to_string(),
                passed: false,
                checks: vec![check(1, "setup.temp_dir", false, err.to_string())],
            };
        }
    };
    let config_path = guard.path.join("config.toml");

    match invoke(exe, &config_path, &["--version"], &[], None) {
        Ok(out) => {
            let ok = out.code == 0 && !out.stdout.trim().is_empty();
            checks.push(check(
                1,
                "l1.version",
                ok,
                if ok {
                    format!("version: {}", out.stdout.trim())
                } else {
                    format!(
                        "exit={} stdout={:?} stderr={:?}",
                        out.code, out.stdout, out.stderr
                    )
                },
            ));
        }
        Err(err) => checks.push(check(1, "l1.version", false, err)),
    }

    match invoke(exe, &config_path, &["--help"], &[], None) {
        Ok(out) => {
            let ok = out.code == 0 && !out.stdout.trim().is_empty();
            checks.push(check(
                1,
                "l1.help",
                ok,
                if ok {
                    "help printed to stdout".to_string()
                } else {
                    format!("exit={} stderr={:?}", out.code, out.stderr)
                },
            ));
        }
        Err(err) => checks.push(check(1, "l1.help", false, err)),
    }

    match invoke(
        exe,
        &config_path,
        &["run", "--definitely-unknown-cbash-flag"],
        &[],
        None,
    ) {
        Ok(out) => {
            let ok = out.code == 2;
            checks.push(check(
                1,
                "l1.usage_exit_code",
                ok,
                format!("exit_code={} (expected 2)", out.code),
            ));
        }
        Err(err) => checks.push(check(1, "l1.usage_exit_code", false, err)),
    }

    match invoke(
        exe,
        &config_path,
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
        &[("NO_COLOR", "1")],
        Some("piped stdin context\n"),
    ) {
        Ok(out) => {
            let has_ansi = out.stdout.contains('\x1b');
            let parsed: Result<Value, _> = serde_json::from_str(out.stdout.trim());
            let mut ok = out.code == 0 && !has_ansi;
            let detail = match parsed {
                Ok(val) => {
                    let text_or_plan = val.to_string();
                    let has_combined = text_or_plan
                        .contains("piped stdin context\\n\\n-leading-dash-prompt")
                        || val
                            .get("text")
                            .and_then(Value::as_str)
                            .map(|t| t.contains("piped stdin context\\n\\n-leading-dash-prompt"))
                            .unwrap_or(false);
                    if !has_combined {
                        ok = false;
                        "combined stdin + positional prompt separated by \\n\\n not found"
                            .to_string()
                    } else if has_ansi {
                        "stdout contained ANSI escape codes under NO_COLOR=1".to_string()
                    } else {
                        "stdin prepend, `--` separator, and NO_COLOR verified".to_string()
                    }
                }
                Err(err) => {
                    ok = false;
                    format!("invalid JSON output: {err}")
                }
            };
            checks.push(check(1, "l1.stdin_separator_no_color", ok, detail));
        }
        Err(err) => checks.push(check(1, "l1.stdin_separator_no_color", false, err)),
    }

    match invoke(exe, &config_path, &["capabilities", "--json"], &[], None) {
        Ok(out) => {
            let ok_status = out.code == 0 && !out.stdout.contains('\x1b');
            match serde_json::from_str::<Value>(out.stdout.trim()) {
                Ok(val) => {
                    let valid = ok_status
                        && val.get("spec_version").and_then(Value::as_str) == Some(SPEC_VERSION)
                        && val.pointer("/tool/name").and_then(Value::as_str).is_some()
                        && val
                            .pointer("/tool/version")
                            .and_then(Value::as_str)
                            .is_some()
                        && val
                            .pointer("/platform/os")
                            .and_then(Value::as_str)
                            .is_some()
                        && val
                            .pointer("/platform/arch")
                            .and_then(Value::as_str)
                            .is_some()
                        && val.get("profiles").and_then(Value::as_array).is_some()
                        && val
                            .get("providers")
                            .and_then(Value::as_array)
                            .map(|arr| !arr.is_empty())
                            .unwrap_or(false);
                    checks.push(check(
                        1,
                        "l1.capabilities_json",
                        valid,
                        if valid {
                            "capabilities document matches cbash/v1 schema".to_string()
                        } else {
                            "capabilities JSON missing required fields".to_string()
                        },
                    ));
                }
                Err(err) => checks.push(check(
                    1,
                    "l1.capabilities_json",
                    false,
                    format!("invalid JSON: {err}"),
                )),
            }
        }
        Err(err) => checks.push(check(1, "l1.capabilities_json", false, err)),
    }

    match invoke(
        exe,
        &config_path,
        &["run", "-p", "claude", "--dry-run", "-f", "json", "ping"],
        &[],
        None,
    ) {
        Ok(out) => {
            let lf_only = !out.stdout.contains("\r\n");
            match serde_json::from_str::<Value>(out.stdout.trim()) {
                Ok(val) => {
                    let valid = out.code == 0
                        && lf_only
                        && val.get("spec").and_then(Value::as_str) == Some(SPEC_VERSION)
                        && val.get("run_id").and_then(Value::as_str).is_some()
                        && val.get("provider").and_then(Value::as_str) == Some("claude")
                        && val.get("exit_code").and_then(Value::as_u64) == Some(0)
                        && val.get("duration_ms").and_then(Value::as_u64).is_some();
                    checks.push(check(
                        2,
                        "l2.json_envelope",
                        valid,
                        if valid {
                            "valid cbash/v1 json result envelope with LF endings".to_string()
                        } else {
                            format!("invalid json envelope: exit={} lf={lf_only}", out.code)
                        },
                    ));
                }
                Err(err) => checks.push(check(
                    2,
                    "l2.json_envelope",
                    false,
                    format!("invalid JSON: {err}"),
                )),
            }
        }
        Err(err) => checks.push(check(2, "l2.json_envelope", false, err)),
    }

    match invoke(
        exe,
        &config_path,
        &["run", "-p", "claude", "--dry-run", "-f", "ndjson", "ping"],
        &[],
        None,
    ) {
        Ok(out) => {
            let lf_only = !out.stdout.contains("\r\n");
            let lines: Vec<&str> = out
                .stdout
                .lines()
                .filter(|l| !l.trim().is_empty())
                .collect();
            let parsed: Result<Vec<Value>, _> = lines
                .iter()
                .map(|l| serde_json::from_str::<Value>(l))
                .collect();
            match parsed {
                Ok(events) => {
                    let all_valid = events.iter().all(|e| {
                        e.get("spec").and_then(Value::as_str) == Some(SPEC_VERSION)
                            && e.get("timestamp").and_then(Value::as_str).is_some()
                            && e.get("run_id")
                                .and_then(Value::as_str)
                                .map(|s| !s.is_empty())
                                .unwrap_or(false)
                    });
                    let first_start = events
                        .first()
                        .and_then(|e| e.get("type"))
                        .and_then(Value::as_str)
                        == Some("start");
                    let last_done = events
                        .last()
                        .and_then(|e| e.get("type"))
                        .and_then(Value::as_str)
                        == Some("done")
                        && events
                            .last()
                            .and_then(|e| e.get("exit_code"))
                            .and_then(Value::as_u64)
                            == Some(0);
                    let ok = out.code == 0
                        && lf_only
                        && events.len() >= 2
                        && all_valid
                        && first_start
                        && last_done;
                    checks.push(check(
                        2,
                        "l2.ndjson_stream",
                        ok,
                        if ok {
                            format!("{} valid cbash/v1 ndjson events (start..done)", events.len())
                        } else {
                            format!(
                                "exit={} lf={lf_only} count={} first_start={first_start} last_done={last_done}",
                                out.code,
                                events.len()
                            )
                        },
                    ));
                }
                Err(err) => checks.push(check(
                    2,
                    "l2.ndjson_stream",
                    false,
                    format!("invalid NDJSON line: {err}"),
                )),
            }
        }
        Err(err) => checks.push(check(2, "l2.ndjson_stream", false, err)),
    }

    match invoke(
        exe,
        &config_path,
        &[
            "run",
            "-p",
            "ollama",
            "--permission",
            "readonly",
            "--dry-run",
            "ping",
        ],
        &[],
        None,
    ) {
        Ok(out) => {
            let ok = out.code == 13;
            checks.push(check(
                2,
                "l2.unsupported_exit_13",
                ok,
                format!("exit_code={} (expected 13)", out.code),
            ));
        }
        Err(err) => checks.push(check(2, "l2.unsupported_exit_13", false, err)),
    }

    let p1 = invoke(
        exe,
        &config_path,
        &[
            "profile",
            "add",
            "conformance-personal",
            "--provider",
            "claude",
            "--tier",
            "personal",
        ],
        &[],
        None,
    );
    let p2 = invoke(
        exe,
        &config_path,
        &[
            "profile",
            "add",
            "conformance-edu",
            "--provider",
            "claude",
            "--tier",
            "edu",
        ],
        &[],
        None,
    );
    let list = invoke(exe, &config_path, &["profile", "list", "--json"], &[], None);
    let dry1 = invoke(
        exe,
        &config_path,
        &[
            "run",
            "-P",
            "conformance-personal",
            "--dry-run",
            "-f",
            "json",
            "hi",
        ],
        &[],
        None,
    );
    let dry2 = invoke(
        exe,
        &config_path,
        &[
            "run",
            "-P",
            "conformance-edu",
            "--dry-run",
            "-f",
            "json",
            "hi",
        ],
        &[],
        None,
    );

    match (p1, p2, list, dry1, dry2) {
        (Ok(a), Ok(b), Ok(l), Ok(d1), Ok(d2)) => {
            let list_ok = a.code == 0
                && b.code == 0
                && l.code == 0
                && serde_json::from_str::<Value>(l.stdout.trim())
                    .ok()
                    .and_then(|v| v.get("profiles").cloned())
                    .and_then(|v| v.as_array().cloned())
                    .map(|arr| arr.len() >= 2)
                    .unwrap_or(false);
            let dir1 = serde_json::from_str::<Value>(d1.stdout.trim())
                .ok()
                .and_then(|v| {
                    v.pointer("/plan/env/CLAUDE_CONFIG_DIR")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
            let dir2 = serde_json::from_str::<Value>(d2.stdout.trim())
                .ok()
                .and_then(|v| {
                    v.pointer("/plan/env/CLAUDE_CONFIG_DIR")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
            let isolated =
                d1.code == 0 && d2.code == 0 && dir1.is_some() && dir2.is_some() && dir1 != dir2;
            let ok = list_ok && isolated;
            checks.push(check(
                3,
                "l3.profile_isolation",
                ok,
                if ok {
                    "multi-account profiles listed and isolated with distinct CLAUDE_CONFIG_DIR"
                        .to_string()
                } else {
                    format!("list_ok={list_ok} dir1={dir1:?} dir2={dir2:?}")
                },
            ));
        }
        _ => checks.push(check(
            3,
            "l3.profile_isolation",
            false,
            "failed to invoke profile isolation subcommands",
        )),
    }

    match invoke(
        exe,
        &config_path,
        &["stats", "--inspect-payload"],
        &[],
        None,
    ) {
        Ok(out) => match serde_json::from_str::<Value>(out.stdout.trim()) {
            Ok(val) => {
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
                let allowed_tiers = ["personal", "edu", "business", "local", "free", "other"];
                let obj = val.as_object();
                let keys_ok = obj
                    .map(|m| m.keys().all(|k| allowed_keys.contains(k.as_str())))
                    .unwrap_or(false);
                let schema_ok = val.get("schema_version").and_then(Value::as_str)
                    == Some(TELEMETRY_SCHEMA_VERSION);
                let hash_ok = val
                    .get("install_hash")
                    .and_then(Value::as_str)
                    .map(is_hex64)
                    .unwrap_or(false);
                let tier_ok = val
                    .get("account_tier")
                    .and_then(Value::as_str)
                    .map(|t| allowed_tiers.contains(&t))
                    .unwrap_or(false);
                let ok = out.code == 0 && keys_ok && schema_ok && hash_ok && tier_ok;
                checks.push(check(
                    3,
                    "l3.telemetry_privacy",
                    ok,
                    if ok {
                        "telemetry payload strictly matches cbash/telemetry/v1 allowlist".to_string()
                    } else {
                        format!(
                            "exit={} keys_ok={keys_ok} schema_ok={schema_ok} hash_ok={hash_ok} tier_ok={tier_ok}",
                            out.code
                        )
                    },
                ));
            }
            Err(err) => checks.push(check(
                3,
                "l3.telemetry_privacy",
                false,
                format!("invalid JSON: {err}"),
            )),
        },
        Err(err) => checks.push(check(3, "l3.telemetry_privacy", false, err)),
    }

    match invoke(exe, &config_path, &["capabilities", "--json"], &[], None) {
        Ok(out) => match serde_json::from_str::<Value>(out.stdout.trim()) {
            Ok(val) => {
                let free_ok = val
                    .get("free_models")
                    .and_then(Value::as_array)
                    .map(|arr| !arr.is_empty())
                    .unwrap_or(false);
                let compute_ok = val
                    .get("compute_providers")
                    .and_then(Value::as_array)
                    .map(|arr| !arr.is_empty())
                    .unwrap_or(false)
                    && val
                        .get("compute_profiles")
                        .and_then(Value::as_array)
                        .is_some();
                let vault_ok = val
                    .pointer("/vault/initialized")
                    .and_then(Value::as_bool)
                    .is_some()
                    && val
                        .pointer("/vault/cipher")
                        .and_then(Value::as_str)
                        .is_some()
                    && val.pointer("/vault/kdf").and_then(Value::as_str).is_some();
                let ok = out.code == 0 && free_ok && compute_ok && vault_ok;
                checks.push(check(
                    3,
                    "l3.free_compute_vault_capabilities",
                    ok,
                    if ok {
                        "capabilities exposes free_models, compute_providers, and vault metadata"
                            .to_string()
                    } else {
                        format!(
                            "exit={} free_ok={free_ok} compute_ok={compute_ok} vault_ok={vault_ok}",
                            out.code
                        )
                    },
                ));
            }
            Err(err) => checks.push(check(
                3,
                "l3.free_compute_vault_capabilities",
                false,
                format!("invalid JSON: {err}"),
            )),
        },
        Err(err) => checks.push(check(3, "l3.free_compute_vault_capabilities", false, err)),
    }

    let whoami = invoke(exe, &config_path, &["whoami", "--json"], &[], None);
    let card_json = invoke(exe, &config_path, &["card", "--json"], &[], None);
    let card_plain = invoke(exe, &config_path, &["card"], &[("NO_COLOR", "1")], None);
    match (whoami, card_json, card_plain) {
        (Ok(w), Ok(cj), Ok(cp)) => {
            let whoami_ok = w.code == 0
                && !w.stdout.contains('\x1b')
                && serde_json::from_str::<Value>(w.stdout.trim())
                    .ok()
                    .and_then(|v| v.get("profiles").and_then(Value::as_array).cloned())
                    .is_some();
            let card_json_ok = cj.code == 0
                && !cj.stdout.contains('\x1b')
                && serde_json::from_str::<Value>(cj.stdout.trim())
                    .ok()
                    .map(|v| {
                        let has_arch = v.get("archetype").and_then(Value::as_str).is_some();
                        let accounts_masked = v
                            .get("accounts")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter().all(|a| {
                                    a.get("user_email").and_then(Value::as_str).is_none()
                                        || a.get("email_masked").and_then(Value::as_bool)
                                            == Some(true)
                                })
                            })
                            .unwrap_or(false);
                        has_arch && accounts_masked
                    })
                    .unwrap_or(false);
            let card_no_color_ok =
                cp.code == 0 && !cp.stdout.contains('\x1b') && !cp.stdout.trim().is_empty();
            let ok = whoami_ok && card_json_ok && card_no_color_ok;
            checks.push(check(
                3,
                "l3.card_privacy",
                ok,
                if ok {
                    "whoami --json, card --json email masking, and NO_COLOR card verified"
                        .to_string()
                } else {
                    format!(
                        "whoami_ok={whoami_ok} card_json_ok={card_json_ok} card_no_color_ok={card_no_color_ok}"
                    )
                },
            ));
        }
        _ => checks.push(check(
            3,
            "l3.card_privacy",
            false,
            "failed to invoke whoami or card subcommands",
        )),
    }

    let passed = checks.iter().all(|c| c.passed);
    ConformanceReport {
        spec_version: SPEC_VERSION.to_string(),
        executable: exe.display().to_string(),
        passed,
        checks,
    }
}
