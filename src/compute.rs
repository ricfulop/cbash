use crate::config::{expand_tilde, ComputeProfile};
use crate::domain::{
    redact_env, redact_secret_ref, AccountTier, ComputeCategory, ComputeKind,
    ComputeProviderCapability, ExitCode, SpecError, SPEC_VERSION,
};
use crate::path_index::PathIndex;
use crate::runner::classify_stderr;
use crate::vault;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ComputeOutputFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Clone, Copy)]
pub struct ComputeDescriptor {
    pub kind: ComputeKind,
    pub category: ComputeCategory,
    pub default_binary: &'static str,
    pub auth_env: Option<&'static str>,
    pub default_endpoint: Option<&'static str>,
}

pub const COMPUTE_REGISTRY: [ComputeDescriptor; 9] = [
    ComputeDescriptor {
        kind: ComputeKind::Modal,
        category: ComputeCategory::Serverless,
        default_binary: "modal",
        auth_env: Some("MODAL_TOKEN_ID"),
        default_endpoint: None,
    },
    ComputeDescriptor {
        kind: ComputeKind::Tinker,
        category: ComputeCategory::Training,
        default_binary: "tinker",
        auth_env: Some("TINKER_API_KEY"),
        default_endpoint: Some("https://api.tinker.thinkingmachines.ai/v1"),
    },
    ComputeDescriptor {
        kind: ComputeKind::HfJobs,
        category: ComputeCategory::Serverless,
        default_binary: "hf",
        auth_env: Some("HF_TOKEN"),
        default_endpoint: Some("https://huggingface.co/api/jobs"),
    },
    ComputeDescriptor {
        kind: ComputeKind::OpenResearch,
        category: ComputeCategory::Cluster,
        default_binary: "http",
        auth_env: Some("OPEN_RESEARCH_API_KEY"),
        default_endpoint: Some("https://compute.freeinference.org/v1/jobs"),
    },
    ComputeDescriptor {
        kind: ComputeKind::Kubernetes,
        category: ComputeCategory::Cluster,
        default_binary: "kubectl",
        auth_env: Some("KUBECONFIG"),
        default_endpoint: None,
    },
    ComputeDescriptor {
        kind: ComputeKind::VercelSandbox,
        category: ComputeCategory::Sandbox,
        default_binary: "vercel",
        auth_env: Some("VERCEL_TOKEN"),
        default_endpoint: Some("https://api.vercel.com/v1/sandboxes"),
    },
    ComputeDescriptor {
        kind: ComputeKind::PrimeIntellect,
        category: ComputeCategory::Sandbox,
        default_binary: "prime",
        auth_env: Some("PRIME_API_KEY"),
        default_endpoint: Some("https://api.primeintellect.ai/api/v1"),
    },
    ComputeDescriptor {
        kind: ComputeKind::Slurm,
        category: ComputeCategory::Cluster,
        default_binary: "srun",
        auth_env: None,
        default_endpoint: None,
    },
    ComputeDescriptor {
        kind: ComputeKind::Ray,
        category: ComputeCategory::Cluster,
        default_binary: "ray",
        auth_env: Some("RAY_ADDRESS"),
        default_endpoint: None,
    },
];

pub fn compute_registry() -> &'static [ComputeDescriptor] {
    &COMPUTE_REGISTRY
}

pub fn compute_descriptor(kind: ComputeKind) -> ComputeDescriptor {
    COMPUTE_REGISTRY
        .iter()
        .copied()
        .find(|d| d.kind == kind)
        .expect("all ComputeKind variants are registered")
}

pub fn compute_provider_installed(kind: ComputeKind, index: &PathIndex) -> bool {
    match kind {
        ComputeKind::OpenResearch => true,
        ComputeKind::Slurm => index.contains("srun") || index.contains("sbatch"),
        other => index.contains(compute_descriptor(other).default_binary),
    }
}

pub fn compute_profile_available(profile: &ComputeProfile, index: &PathIndex) -> bool {
    match profile.backend {
        ComputeKind::OpenResearch => profile
            .endpoint
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(true),
        other => compute_provider_installed(other, index),
    }
}

pub fn compute_provider_capabilities(index: &PathIndex) -> Vec<ComputeProviderCapability> {
    COMPUTE_REGISTRY
        .iter()
        .map(|desc| ComputeProviderCapability {
            id: desc.kind,
            category: desc.category,
            binary: desc.default_binary.to_string(),
            installed: compute_provider_installed(desc.kind, index),
            auth_env: desc.auth_env.map(str::to_string),
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct ComputeRunRequest {
    pub command: Vec<String>,
    pub gpu: Option<String>,
    pub image: Option<String>,
    pub namespace: Option<String>,
    pub partition: Option<String>,
    pub cwd: Option<PathBuf>,
    pub timeout_secs: Option<u64>,
    pub dry_run: bool,
    pub format: ComputeOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ComputeTransport {
    Subprocess {
        program: String,
        args: Vec<String>,
    },
    HttpJob {
        endpoint: String,
        command: Vec<String>,
        gpu: Option<String>,
        image: Option<String>,
        api_key_env: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        secret_ref: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputePlan {
    pub profile: String,
    pub backend: ComputeKind,
    pub category: ComputeCategory,
    pub account_tier: AccountTier,
    pub target: Option<String>,
    pub transport: ComputeTransport,
    pub env: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_env: Option<String>,
    pub cwd: Option<PathBuf>,
    pub timeout_secs: Option<u64>,
}

impl ComputePlan {
    pub fn redacted(&self) -> Self {
        let transport = match &self.transport {
            ComputeTransport::Subprocess { program, args } => ComputeTransport::Subprocess {
                program: program.clone(),
                args: args.clone(),
            },
            ComputeTransport::HttpJob {
                endpoint,
                command,
                gpu,
                image,
                api_key_env,
                secret_ref,
            } => ComputeTransport::HttpJob {
                endpoint: endpoint.clone(),
                command: command.clone(),
                gpu: gpu.clone(),
                image: image.clone(),
                api_key_env: api_key_env.clone(),
                secret_ref: redact_secret_ref(secret_ref.as_deref()),
            },
        };
        Self {
            profile: self.profile.clone(),
            backend: self.backend,
            category: self.category,
            account_tier: self.account_tier,
            target: self.target.clone(),
            transport,
            env: redact_env(&self.env),
            secret_ref: redact_secret_ref(self.secret_ref.as_deref()),
            secret_env: self.secret_env.clone(),
            cwd: self.cwd.clone(),
            timeout_secs: self.timeout_secs,
        }
    }
}

fn build_compute_env(profile: &ComputeProfile) -> BTreeMap<String, String> {
    let mut env_map = profile.env.clone();

    match profile.backend {
        ComputeKind::Modal => {
            if let Some(target) = profile.target.as_deref().filter(|s| !s.trim().is_empty()) {
                env_map.insert("MODAL_PROFILE".to_string(), target.to_string());
            }
        }
        ComputeKind::Tinker => {
            if let Some(ep) = profile.endpoint.as_deref().filter(|s| !s.trim().is_empty()) {
                env_map.insert("TINKER_BASE_URL".to_string(), ep.to_string());
            }
        }
        ComputeKind::Kubernetes => {
            if let Some(cfg) = profile
                .config_dir
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                let expanded = expand_tilde(cfg).to_string_lossy().into_owned();
                env_map.insert("KUBECONFIG".to_string(), expanded);
            }
        }
        ComputeKind::VercelSandbox => {
            if let Some(org) = profile
                .namespace
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                env_map.insert("VERCEL_ORG_ID".to_string(), org.to_string());
            }
            if let Some(proj) = profile.target.as_deref().filter(|s| !s.trim().is_empty()) {
                env_map.insert("VERCEL_PROJECT_ID".to_string(), proj.to_string());
            }
        }
        ComputeKind::Ray => {
            if let Some(addr) = profile
                .endpoint
                .as_deref()
                .or(profile.target.as_deref())
                .filter(|s| !s.trim().is_empty())
            {
                env_map.insert("RAY_ADDRESS".to_string(), addr.to_string());
            }
        }
        ComputeKind::HfJobs
        | ComputeKind::OpenResearch
        | ComputeKind::PrimeIntellect
        | ComputeKind::Slurm => {}
    }

    if let Some(key_env) = profile
        .api_key_env
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        if let Ok(secret) = env::var(key_env) {
            let target_key = compute_descriptor(profile.backend)
                .auth_env
                .unwrap_or(key_env);
            env_map.insert(target_key.to_string(), secret);
        }
    }

    env_map
}

pub fn compile_compute_plan(
    profile_id: &str,
    profile: &ComputeProfile,
    req: &ComputeRunRequest,
) -> Result<ComputePlan, SpecError> {
    if req.command.is_empty() {
        return Err(SpecError::Usage(
            "missing command; pass `-- <command...>`".to_string(),
        ));
    }

    let desc = compute_descriptor(profile.backend);
    let env_map = build_compute_env(profile);
    let gpu = req.gpu.clone().or_else(|| profile.gpu.clone());
    let image = req.image.clone().or_else(|| profile.image.clone());
    let namespace = req.namespace.clone().or_else(|| profile.namespace.clone());
    let partition = req.partition.clone().or_else(|| profile.partition.clone());

    let transport = match profile.backend {
        ComputeKind::Modal => {
            let mut args = vec!["run".to_string()];
            if let Some(g) = &gpu {
                args.push("--gpu".to_string());
                args.push(g.clone());
            }
            if let Some(target) = &profile.target {
                args.push("--env".to_string());
                args.push(target.clone());
            }
            args.push("--".to_string());
            args.extend(req.command.iter().cloned());
            ComputeTransport::Subprocess {
                program: desc.default_binary.to_string(),
                args,
            }
        }
        ComputeKind::Tinker => {
            let mut args = vec!["run".to_string()];
            if let Some(target) = &profile.target {
                args.push("--target".to_string());
                args.push(target.clone());
            }
            if let Some(g) = &gpu {
                args.push("--gpu".to_string());
                args.push(g.clone());
            }
            if let Some(img) = &image {
                args.push("--image".to_string());
                args.push(img.clone());
            }
            args.push("--".to_string());
            args.extend(req.command.iter().cloned());
            ComputeTransport::Subprocess {
                program: desc.default_binary.to_string(),
                args,
            }
        }
        ComputeKind::HfJobs => {
            let mut args = vec!["jobs".to_string(), "run".to_string()];
            if let Some(g) = &gpu {
                args.push("--flavor".to_string());
                args.push(g.clone());
            }
            if let Some(ns) = &namespace {
                args.push("--namespace".to_string());
                args.push(ns.clone());
            }
            args.push(image.unwrap_or_else(|| "python:3.12".to_string()));
            args.push("--".to_string());
            args.extend(req.command.iter().cloned());
            ComputeTransport::Subprocess {
                program: desc.default_binary.to_string(),
                args,
            }
        }
        ComputeKind::OpenResearch => {
            let endpoint = profile
                .endpoint
                .clone()
                .or_else(|| env::var("OPEN_RESEARCH_COMPUTE_URL").ok())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    desc.default_endpoint
                        .unwrap_or("https://compute.freeinference.org/v1/jobs")
                        .to_string()
                });
            let api_key_env = profile
                .api_key_env
                .clone()
                .or_else(|| desc.auth_env.map(str::to_string));
            ComputeTransport::HttpJob {
                endpoint,
                command: req.command.clone(),
                gpu,
                image,
                api_key_env,
                secret_ref: profile.secret_ref.clone(),
            }
        }
        ComputeKind::Kubernetes => {
            let mut args = Vec::new();
            if let Some(ctx) = &profile.target {
                args.push("--context".to_string());
                args.push(ctx.clone());
            }
            if let Some(ns) = &namespace {
                args.push("--namespace".to_string());
                args.push(ns.clone());
            }
            args.extend([
                "run".to_string(),
                "cbash-job".to_string(),
                "--rm".to_string(),
                "-i".to_string(),
                "--restart=Never".to_string(),
                format!(
                    "--image={}",
                    image.unwrap_or_else(|| "alpine:3.20".to_string())
                ),
            ]);
            args.push("--".to_string());
            args.extend(req.command.iter().cloned());
            ComputeTransport::Subprocess {
                program: desc.default_binary.to_string(),
                args,
            }
        }
        ComputeKind::VercelSandbox => {
            let mut args = vec!["sandbox".to_string(), "exec".to_string()];
            if let Some(proj) = &profile.target {
                args.push("--project".to_string());
                args.push(proj.clone());
            }
            if let Some(img) = &image {
                args.push("--runtime".to_string());
                args.push(img.clone());
            }
            args.push("--".to_string());
            args.extend(req.command.iter().cloned());
            ComputeTransport::Subprocess {
                program: desc.default_binary.to_string(),
                args,
            }
        }
        ComputeKind::PrimeIntellect => {
            let mut args = vec!["pods".to_string(), "exec".to_string()];
            if let Some(pod) = &profile.target {
                args.push("--pod".to_string());
                args.push(pod.clone());
            }
            if let Some(g) = &gpu {
                args.push("--gpu".to_string());
                args.push(g.clone());
            }
            if let Some(img) = &image {
                args.push("--image".to_string());
                args.push(img.clone());
            }
            args.push("--".to_string());
            args.extend(req.command.iter().cloned());
            ComputeTransport::Subprocess {
                program: desc.default_binary.to_string(),
                args,
            }
        }
        ComputeKind::Slurm => {
            let mut args = Vec::new();
            if let Some(part) = &partition {
                args.push("--partition".to_string());
                args.push(part.clone());
            }
            if let Some(acct) = &profile.target {
                args.push("--account".to_string());
                args.push(acct.clone());
            }
            if let Some(g) = &gpu {
                args.push("--gres".to_string());
                args.push(format!("gpu:{g}"));
            }
            args.push("--".to_string());
            args.extend(req.command.iter().cloned());
            ComputeTransport::Subprocess {
                program: desc.default_binary.to_string(),
                args,
            }
        }
        ComputeKind::Ray => {
            let mut args = vec!["job".to_string(), "submit".to_string()];
            if let Some(addr) = profile.endpoint.as_ref().or(profile.target.as_ref()) {
                args.push("--address".to_string());
                args.push(addr.clone());
            }
            if let Some(cwd) = &req.cwd {
                args.push("--working-dir".to_string());
                args.push(cwd.to_string_lossy().into_owned());
            }
            args.push("--".to_string());
            args.extend(req.command.iter().cloned());
            ComputeTransport::Subprocess {
                program: desc.default_binary.to_string(),
                args,
            }
        }
    };

    let secret_env = profile
        .api_key_env
        .clone()
        .or_else(|| desc.auth_env.map(str::to_string));

    Ok(ComputePlan {
        profile: profile_id.to_string(),
        backend: profile.backend,
        category: desc.category,
        account_tier: profile.account_tier,
        target: profile.target.clone(),
        transport,
        env: env_map,
        secret_ref: profile.secret_ref.clone(),
        secret_env,
        cwd: req.cwd.clone(),
        timeout_secs: req.timeout_secs,
    })
}

#[derive(Debug, Serialize)]
struct ComputeRunResult {
    spec: String,
    profile: String,
    backend: ComputeKind,
    category: ComputeCategory,
    exit_code: u8,
    duration_ms: u64,
    text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    dry_run: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<ComputePlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub fn execute_compute_plan(
    plan: &ComputePlan,
    req: &ComputeRunRequest,
    state_dir: &Path,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> io::Result<ExitCode> {
    if req.dry_run {
        let redacted = plan.redacted();
        match req.format {
            ComputeOutputFormat::Text => {
                let pretty =
                    serde_json::to_string_pretty(&redacted).unwrap_or_else(|_| "{}".to_string());
                writeln!(out, "{pretty}")?;
            }
            ComputeOutputFormat::Json => {
                let res = ComputeRunResult {
                    spec: SPEC_VERSION.to_string(),
                    profile: plan.profile.clone(),
                    backend: plan.backend,
                    category: plan.category,
                    exit_code: ExitCode::Ok.code(),
                    duration_ms: 0,
                    text: serde_json::to_string(&redacted).unwrap_or_else(|_| "{}".to_string()),
                    dry_run: Some(true),
                    plan: Some(redacted),
                    error: None,
                };
                writeln!(out, "{}", serde_json::to_string(&res).unwrap())?;
            }
        }
        out.flush()?;
        return Ok(ExitCode::Ok);
    }

    let started = Instant::now();
    let (exit_code, stdout_text, stderr_text) = match &plan.transport {
        ComputeTransport::Subprocess { program, args } => {
            run_compute_subprocess(plan, state_dir, program, args)
        }
        ComputeTransport::HttpJob {
            endpoint,
            command,
            gpu,
            image,
            api_key_env,
            secret_ref,
        } => run_compute_http(
            plan,
            state_dir,
            endpoint,
            command,
            gpu.as_deref(),
            image.as_deref(),
            api_key_env.as_deref(),
            secret_ref.as_deref(),
        ),
    };
    let duration_ms = started.elapsed().as_millis() as u64;

    match req.format {
        ComputeOutputFormat::Text => {
            if !stdout_text.is_empty() {
                if stdout_text.ends_with('\n') {
                    write!(out, "{stdout_text}")?;
                } else {
                    writeln!(out, "{stdout_text}")?;
                }
            }
            if exit_code != ExitCode::Ok && !stderr_text.trim().is_empty() {
                writeln!(err_out, "{}", stderr_text.trim())?;
            }
        }
        ComputeOutputFormat::Json => {
            let err_detail = if exit_code == ExitCode::Ok {
                None
            } else {
                Some(if stderr_text.trim().is_empty() {
                    exit_code.name().to_string()
                } else {
                    stderr_text.trim().to_string()
                })
            };
            let res = ComputeRunResult {
                spec: SPEC_VERSION.to_string(),
                profile: plan.profile.clone(),
                backend: plan.backend,
                category: plan.category,
                exit_code: exit_code.code(),
                duration_ms,
                text: stdout_text,
                dry_run: None,
                plan: None,
                error: err_detail,
            };
            writeln!(out, "{}", serde_json::to_string(&res).unwrap())?;
        }
    }

    out.flush()?;
    err_out.flush()?;
    Ok(exit_code)
}

fn run_compute_subprocess(
    plan: &ComputePlan,
    state_dir: &Path,
    program: &str,
    args: &[String],
) -> (ExitCode, String, String) {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .envs(&plan.env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(sref) = plan.secret_ref.as_deref().filter(|s| !s.trim().is_empty()) {
        match vault::resolve_secret_ref(state_dir, sref) {
            Ok(Some(secret)) => {
                if let Some(env_name) = plan.secret_env.as_deref().filter(|s| !s.trim().is_empty())
                {
                    cmd.env(env_name, secret.as_str());
                }
            }
            Ok(None) => {}
            Err(err) => return (err.exit_code(), String::new(), err.to_string()),
        }
    }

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
            return (
                code,
                String::new(),
                format!("failed to launch '{program}': {err}"),
            );
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut buf = String::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_string(&mut buf);
        }
        buf
    });
    let err_handle = thread::spawn(move || {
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

    let stdout_lf = out_handle.join().unwrap_or_default().replace("\r\n", "\n");
    let stderr_lf = err_handle.join().unwrap_or_default().replace("\r\n", "\n");
    if timed_out {
        return (
            ExitCode::Timeout,
            stdout_lf,
            format!(
                "compute execution timed out after {}s",
                plan.timeout_secs.unwrap_or_default()
            ),
        );
    }

    let raw_code = status.and_then(|s| s.code());
    let code = classify_stderr(raw_code, &stderr_lf, &stdout_lf);
    (code, stdout_lf, stderr_lf)
}

#[allow(clippy::too_many_arguments)]
fn run_compute_http(
    plan: &ComputePlan,
    state_dir: &Path,
    endpoint: &str,
    command: &[String],
    gpu: Option<&str>,
    image: Option<&str>,
    api_key_env: Option<&str>,
    secret_ref: Option<&str>,
) -> (ExitCode, String, String) {
    let timeout = Duration::from_secs(plan.timeout_secs.unwrap_or(120));
    let agent = ureq::AgentBuilder::new().timeout(timeout).build();

    let payload = json!({
        "command": command,
        "gpu": gpu,
        "image": image,
        "target": plan.target,
    });

    let mut request = agent.post(endpoint).set("Content-Type", "application/json");

    if let Some(sref) = secret_ref.filter(|s| !s.trim().is_empty()) {
        match vault::resolve_secret_ref(state_dir, sref) {
            Ok(Some(token)) => {
                request = request.set("Authorization", &format!("Bearer {}", token.as_str()));
            }
            Ok(None) => {}
            Err(err) => return (err.exit_code(), String::new(), err.to_string()),
        }
    } else if let Some(key_env) = api_key_env.filter(|s| !s.trim().is_empty()) {
        let token = plan
            .env
            .get(key_env)
            .cloned()
            .or_else(|| env::var(key_env).ok());
        if let Some(token) = token.filter(|t| !t.is_empty()) {
            request = request.set("Authorization", &format!("Bearer {token}"));
        }
    }

    match request.send_json(payload) {
        Ok(resp) => match resp.into_string() {
            Ok(body) => {
                let text = serde_json::from_str::<Value>(&body)
                    .ok()
                    .and_then(|v| {
                        v.get("output")
                            .or_else(|| v.get("stdout"))
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .unwrap_or(body);
                (ExitCode::Ok, text.replace("\r\n", "\n"), String::new())
            }
            Err(err) => (
                ExitCode::GeneralError,
                String::new(),
                format!("failed to read compute HTTP response: {err}"),
            ),
        },
        Err(ureq::Error::Status(status, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            let code = match status {
                401 | 403 => ExitCode::AuthError,
                404 => ExitCode::ProviderNotFound,
                429 => ExitCode::RateLimited,
                500..=599 => ExitCode::NetworkError,
                _ => ExitCode::GeneralError,
            };
            let msg = if body.trim().is_empty() {
                format!("HTTP {status} from {endpoint}")
            } else {
                format!("HTTP {status}: {}", body.trim())
            };
            (code, String::new(), msg)
        }
        Err(ureq::Error::Transport(transport)) => {
            let msg = format!("compute HTTP transport error for {endpoint}: {transport}");
            let code = if msg.to_ascii_lowercase().contains("timed out") {
                ExitCode::Timeout
            } else {
                ExitCode::NetworkError
            };
            (code, String::new(), msg)
        }
    }
}
