use crate::domain::{
    EventType, ExitCode, InvocationPlan, OutputFormat, ProviderKind, RunErrorDetail, RunRequest,
    RunResult, StreamEvent, TransportKind, SPEC_VERSION,
};
use crate::vault;
use serde_json::{json, Value};
use std::env;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub run_id: String,
    pub exit_code: ExitCode,
    pub text: String,
    pub stderr_text: String,
    pub duration_ms: u64,
    pub usage: Option<Value>,
    pub error: Option<RunErrorDetail>,
    pub dry_run: bool,
}

fn normalize_lf(input: &str) -> String {
    input.replace("\r\n", "\n")
}

pub fn classify_stderr(exit_status: Option<i32>, stderr: &str, stdout: &str) -> ExitCode {
    if exit_status == Some(0) {
        return ExitCode::Ok;
    }
    if exit_status == Some(130) {
        return ExitCode::Interrupted;
    }
    if exit_status == Some(127) {
        return ExitCode::ProviderNotFound;
    }

    let combined = format!("{stderr}\n{stdout}").to_ascii_lowercase();
    if combined.contains("429")
        || combined.contains("rate limit")
        || combined.contains("rate_limit")
        || combined.contains("too many requests")
        || combined.contains("quota exceeded")
        || combined.contains("resource_exhausted")
    {
        return ExitCode::RateLimited;
    }
    if combined.contains("401")
        || combined.contains("403")
        || combined.contains("unauthorized")
        || combined.contains("invalid api key")
        || combined.contains("invalid_api_key")
        || combined.contains("authentication")
        || combined.contains("not logged in")
        || combined.contains("login required")
        || combined.contains("expired token")
        || combined.contains("missing credentials")
    {
        return ExitCode::AuthError;
    }
    if combined.contains("context length")
        || combined.contains("context window")
        || combined.contains("maximum context")
        || combined.contains("too many tokens")
        || combined.contains("prompt is too long")
        || combined.contains("token limit")
    {
        return ExitCode::ContextExceeded;
    }
    if combined.contains("permission denied")
        || combined.contains("blocked by policy")
        || combined.contains("sandbox")
        || combined.contains("approval required")
    {
        return ExitCode::PermissionDenied;
    }
    if combined.contains("timed out")
        || combined.contains("timeout")
        || combined.contains("deadline exceeded")
    {
        return ExitCode::Timeout;
    }
    if combined.contains("connection refused")
        || combined.contains("could not resolve")
        || combined.contains("failed to connect")
        || combined.contains("network")
        || combined.contains("dns")
        || combined.contains("econnreset")
        || combined.contains("502 bad gateway")
        || combined.contains("503 service")
        || combined.contains("504 gateway")
    {
        return ExitCode::NetworkError;
    }
    if combined.contains("command not found") || combined.contains("no such file or directory") {
        return ExitCode::ProviderNotFound;
    }
    if exit_status == Some(2) {
        return ExitCode::UsageError;
    }
    if exit_status == Some(13) {
        return ExitCode::Unsupported;
    }
    ExitCode::GeneralError
}

fn execute_subprocess(
    plan: &InvocationPlan,
    program: &str,
    args: &[String],
) -> (
    ExitCode,
    String,
    String,
    Option<Value>,
    Option<RunErrorDetail>,
) {
    let mut cmd = Command::new(program);
    if plan.provider == ProviderKind::Claude && !plan.env.contains_key("CLAUDE_CONFIG_DIR") {
        cmd.env_remove("CLAUDE_CONFIG_DIR");
    }
    cmd.args(args)
        .envs(&plan.env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cwd) = &plan.cwd {
        cmd.current_dir(cwd);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            let code = if err.kind() == io::ErrorKind::NotFound {
                ExitCode::ProviderNotFound
            } else if err.kind() == io::ErrorKind::PermissionDenied {
                ExitCode::PermissionDenied
            } else {
                ExitCode::GeneralError
            };
            let msg = format!("failed to launch '{program}': {err}");
            return (
                code,
                String::new(),
                msg.clone(),
                None,
                Some(RunErrorDetail {
                    code: code.name().to_string(),
                    message: msg,
                }),
            );
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || {
        let mut buf = String::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_string(&mut buf);
        }
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = String::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_string(&mut buf);
        }
        buf
    });

    let mut timed_out = false;
    let status = if let Some(secs) = plan.timeout_secs {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break None,
            }
        }
    } else {
        child.wait().ok()
    };

    let raw_stdout = stdout_handle.join().unwrap_or_default();
    let raw_stderr = stderr_handle.join().unwrap_or_default();
    let stdout_lf = normalize_lf(&raw_stdout);
    let stderr_lf = normalize_lf(&raw_stderr);

    if timed_out {
        let msg = format!(
            "execution timed out after {}s",
            plan.timeout_secs.unwrap_or_default()
        );
        return (
            ExitCode::Timeout,
            stdout_lf,
            if stderr_lf.is_empty() {
                msg.clone()
            } else {
                stderr_lf
            },
            None,
            Some(RunErrorDetail {
                code: ExitCode::Timeout.name().to_string(),
                message: msg,
            }),
        );
    }

    let raw_code = status.and_then(|s| s.code());
    let exit_code = if plan.provider == ProviderKind::Posix {
        raw_code
            .and_then(ExitCode::from_semantic_code)
            .unwrap_or_else(|| classify_stderr(raw_code, &stderr_lf, &stdout_lf))
    } else {
        classify_stderr(raw_code, &stderr_lf, &stdout_lf)
    };

    let (text, usage, nested_err) = if plan.provider == ProviderKind::Posix {
        extract_posix_output(&stdout_lf)
    } else {
        (stdout_lf, None, None)
    };

    let error = if exit_code == ExitCode::Ok {
        None
    } else if let Some(err) = nested_err {
        Some(err)
    } else {
        let msg = if !stderr_lf.trim().is_empty() {
            stderr_lf.trim().to_string()
        } else if !text.trim().is_empty() {
            text.trim().to_string()
        } else {
            format!("provider exited with status {}", raw_code.unwrap_or(1))
        };
        Some(RunErrorDetail {
            code: exit_code.name().to_string(),
            message: msg,
        })
    };

    (exit_code, text, stderr_lf, usage, error)
}

fn extract_posix_output(raw_stdout: &str) -> (String, Option<Value>, Option<RunErrorDetail>) {
    let trimmed = raw_stdout.trim();
    if trimmed.is_empty() {
        return (String::new(), None, None);
    }
    if let Ok(result) = serde_json::from_str::<RunResult>(trimmed) {
        if result.spec == SPEC_VERSION {
            return (result.text, result.usage, result.error);
        }
    }

    let mut chunks = Vec::new();
    let mut parsed_any = false;
    let mut last_err = None;
    for line in trimmed.lines() {
        if let Ok(ev) = serde_json::from_str::<StreamEvent>(line) {
            if ev.spec == SPEC_VERSION {
                parsed_any = true;
                match ev.event_type {
                    EventType::Message | EventType::Delta => {
                        if let Some(t) = ev.text {
                            chunks.push(t);
                        }
                    }
                    EventType::Error => {
                        last_err = Some(RunErrorDetail {
                            code: ev.code.unwrap_or_else(|| "GENERAL_ERROR".to_string()),
                            message: ev.message.unwrap_or_default(),
                        });
                    }
                    _ => {}
                }
            }
        }
    }
    if parsed_any {
        return (chunks.join(""), None, last_err);
    }

    (raw_stdout.to_string(), None, None)
}

#[allow(clippy::too_many_arguments)]
fn execute_openai_http(
    plan: &InvocationPlan,
    state_dir: &Path,
    endpoint: &str,
    model: &str,
    system: Option<&str>,
    prompt: &str,
    api_key_env: Option<&str>,
    secret_ref: Option<&str>,
) -> (
    ExitCode,
    String,
    String,
    Option<Value>,
    Option<RunErrorDetail>,
) {
    let timeout = Duration::from_secs(plan.timeout_secs.unwrap_or(120));
    let agent = ureq::AgentBuilder::new().timeout(timeout).build();

    let mut messages = Vec::new();
    if let Some(sys) = system {
        messages.push(json!({ "role": "system", "content": sys }));
    }
    messages.push(json!({ "role": "user", "content": prompt }));
    let payload = json!({
        "model": model,
        "messages": messages,
    });

    let mut request = agent.post(endpoint).set("Content-Type", "application/json");

    let mut auth_applied = false;
    if let Some(sref) = secret_ref.filter(|s| !s.trim().is_empty()) {
        match vault::resolve_secret_ref(state_dir, sref) {
            Ok(Some(token)) => {
                request = request.set("Authorization", &format!("Bearer {}", token.as_str()));
                auth_applied = true;
            }
            Ok(None) => {}
            Err(err) => {
                let code = err.exit_code();
                let msg = err.to_string();
                return (
                    code,
                    String::new(),
                    msg.clone(),
                    None,
                    Some(RunErrorDetail {
                        code: code.name().to_string(),
                        message: msg,
                    }),
                );
            }
        }
    }

    if !auth_applied {
        if let Some(key_env) = api_key_env.filter(|s| !s.trim().is_empty()) {
            let token = plan
                .env
                .get(key_env)
                .cloned()
                .or_else(|| env::var(key_env).ok());
            if let Some(token) = token.filter(|t| !t.is_empty()) {
                request = request.set("Authorization", &format!("Bearer {token}"));
            }
        }
    }

    match request.send_json(payload) {
        Ok(resp) => match resp.into_json::<Value>() {
            Ok(body) => {
                let text = body
                    .pointer("/choices/0/message/content")
                    .and_then(Value::as_str)
                    .map(normalize_lf)
                    .unwrap_or_default();
                let usage = body.get("usage").cloned();
                (ExitCode::Ok, text, String::new(), usage, None)
            }
            Err(err) => {
                let msg = format!("failed to parse HTTP response JSON: {err}");
                (
                    ExitCode::GeneralError,
                    String::new(),
                    msg.clone(),
                    None,
                    Some(RunErrorDetail {
                        code: ExitCode::GeneralError.name().to_string(),
                        message: msg,
                    }),
                )
            }
        },
        Err(ureq::Error::Status(status, resp)) => {
            let body_text = resp.into_string().unwrap_or_default();
            let code = match status {
                401 | 403 => ExitCode::AuthError,
                404 => ExitCode::ProviderNotFound,
                429 => ExitCode::RateLimited,
                400 => {
                    let lower = body_text.to_ascii_lowercase();
                    if lower.contains("context") || lower.contains("token") {
                        ExitCode::ContextExceeded
                    } else {
                        ExitCode::UsageError
                    }
                }
                500..=599 => ExitCode::NetworkError,
                _ => ExitCode::GeneralError,
            };
            let msg = if body_text.trim().is_empty() {
                format!("HTTP {status} from {endpoint}")
            } else {
                format!("HTTP {status}: {}", body_text.trim())
            };
            (
                code,
                String::new(),
                msg.clone(),
                None,
                Some(RunErrorDetail {
                    code: code.name().to_string(),
                    message: msg,
                }),
            )
        }
        Err(ureq::Error::Transport(transport)) => {
            let msg = format!("HTTP transport error for {endpoint}: {transport}");
            let lower = msg.to_ascii_lowercase();
            let code = if lower.contains("timed out") || lower.contains("timeout") {
                ExitCode::Timeout
            } else {
                ExitCode::NetworkError
            };
            (
                code,
                String::new(),
                msg.clone(),
                None,
                Some(RunErrorDetail {
                    code: code.name().to_string(),
                    message: msg,
                }),
            )
        }
    }
}

pub fn execute_and_emit(
    req: &RunRequest,
    plan: &InvocationPlan,
    state_dir: &Path,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> io::Result<RunOutcome> {
    let run_id = Uuid::new_v4().to_string();
    let profile = plan.profile.as_deref();
    let model = plan.model.as_deref();

    if req.dry_run {
        let redacted = plan.redacted();
        let pretty_plan =
            serde_json::to_string_pretty(&redacted).unwrap_or_else(|_| "{}".to_string());
        let compact_plan = serde_json::to_string(&redacted).unwrap_or_else(|_| "{}".to_string());

        match req.format {
            OutputFormat::Text => {
                writeln!(out, "{pretty_plan}")?;
            }
            OutputFormat::Json => {
                let result = RunResult {
                    spec: SPEC_VERSION.to_string(),
                    run_id: run_id.clone(),
                    profile: plan.profile.clone(),
                    provider: plan.provider.as_str().to_string(),
                    model: plan.model.clone(),
                    text: compact_plan.clone(),
                    exit_code: ExitCode::Ok.code(),
                    duration_ms: 0,
                    dry_run: Some(true),
                    plan: Some(redacted),
                    usage: None,
                    error: None,
                };
                let line = serde_json::to_string(&result).unwrap_or_else(|_| "{}".to_string());
                writeln!(out, "{line}")?;
            }
            OutputFormat::Ndjson => {
                let start = StreamEvent::start(&run_id, profile, plan.provider, model);
                let msg = StreamEvent::message(
                    &run_id,
                    profile,
                    plan.provider,
                    model,
                    compact_plan.clone(),
                );
                let done =
                    StreamEvent::done(&run_id, profile, plan.provider, model, ExitCode::Ok, 0);
                writeln!(out, "{}", serde_json::to_string(&start).unwrap())?;
                writeln!(out, "{}", serde_json::to_string(&msg).unwrap())?;
                writeln!(out, "{}", serde_json::to_string(&done).unwrap())?;
            }
        }
        out.flush()?;
        return Ok(RunOutcome {
            run_id,
            exit_code: ExitCode::Ok,
            text: compact_plan,
            stderr_text: String::new(),
            duration_ms: 0,
            usage: None,
            error: None,
            dry_run: true,
        });
    }

    let started = Instant::now();
    let (exit_code, text, stderr_text, usage, error) = match &plan.transport {
        TransportKind::Subprocess { program, args } => execute_subprocess(plan, program, args),
        TransportKind::OpenAiHttp {
            endpoint,
            model: http_model,
            system,
            prompt,
            api_key_env,
            secret_ref,
        } => execute_openai_http(
            plan,
            state_dir,
            endpoint,
            http_model,
            system.as_deref(),
            prompt,
            api_key_env.as_deref(),
            secret_ref.as_deref(),
        ),
    };
    let duration_ms = started.elapsed().as_millis() as u64;

    match req.format {
        OutputFormat::Text => {
            if !text.is_empty() {
                if text.ends_with('\n') {
                    write!(out, "{text}")?;
                } else {
                    writeln!(out, "{text}")?;
                }
            }
            if exit_code != ExitCode::Ok {
                if !stderr_text.trim().is_empty() {
                    writeln!(err_out, "{}", stderr_text.trim())?;
                } else if let Some(err) = &error {
                    writeln!(err_out, "{}: {}", err.code, err.message)?;
                }
            }
        }
        OutputFormat::Json => {
            let result = RunResult {
                spec: SPEC_VERSION.to_string(),
                run_id: run_id.clone(),
                profile: plan.profile.clone(),
                provider: plan.provider.as_str().to_string(),
                model: plan.model.clone(),
                text: text.clone(),
                exit_code: exit_code.code(),
                duration_ms,
                dry_run: None,
                plan: None,
                usage: usage.clone(),
                error: error.clone(),
            };
            let line = serde_json::to_string(&result).unwrap_or_else(|_| "{}".to_string());
            writeln!(out, "{line}")?;
        }
        OutputFormat::Ndjson => {
            let start = StreamEvent::start(&run_id, profile, plan.provider, model);
            writeln!(out, "{}", serde_json::to_string(&start).unwrap())?;
            if !text.is_empty() {
                let msg =
                    StreamEvent::message(&run_id, profile, plan.provider, model, text.clone());
                writeln!(out, "{}", serde_json::to_string(&msg).unwrap())?;
            }
            if let Some(err) = &error {
                let err_ev = StreamEvent::error(
                    &run_id,
                    profile,
                    plan.provider,
                    model,
                    &err.code,
                    err.message.clone(),
                );
                writeln!(out, "{}", serde_json::to_string(&err_ev).unwrap())?;
            }
            let done = StreamEvent::done(
                &run_id,
                profile,
                plan.provider,
                model,
                exit_code,
                duration_ms,
            );
            writeln!(out, "{}", serde_json::to_string(&done).unwrap())?;
        }
    }

    out.flush()?;
    err_out.flush()?;

    Ok(RunOutcome {
        run_id,
        exit_code,
        text,
        stderr_text,
        duration_ms,
        usage,
        error,
        dry_run: false,
    })
}

pub fn run_interactive_chat(plan: &InvocationPlan) -> ExitCode {
    let TransportKind::Subprocess { program, args } = &plan.transport else {
        return ExitCode::Unsupported;
    };

    let mut cmd = Command::new(program);
    if plan.provider == ProviderKind::Claude && !plan.env.contains_key("CLAUDE_CONFIG_DIR") {
        cmd.env_remove("CLAUDE_CONFIG_DIR");
    }
    cmd.args(args)
        .envs(&plan.env)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(cwd) = &plan.cwd {
        cmd.current_dir(cwd);
    }

    match cmd.status() {
        Ok(status) => {
            if status.success() {
                ExitCode::Ok
            } else {
                status
                    .code()
                    .and_then(ExitCode::from_semantic_code)
                    .unwrap_or(ExitCode::GeneralError)
            }
        }
        Err(err) => {
            if err.kind() == io::ErrorKind::NotFound {
                ExitCode::ProviderNotFound
            } else {
                ExitCode::GeneralError
            }
        }
    }
}
