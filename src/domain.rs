use chrono::{SecondsFormat, Utc};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use thiserror::Error;

pub const SPEC_VERSION: &str = "cbash/v1";
pub const TELEMETRY_SCHEMA_VERSION: &str = "cbash/telemetry/v1";
pub const TOOL_NAME: &str = env!("CARGO_PKG_NAME");
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderKind {
    Claude,
    Codex,
    Grok,
    Gemini,
    Opencode,
    Ollama,
    Local,
    Huggingface,
    Openrouter,
    OpenResearch,
    Posix,
}

impl ProviderKind {
    pub const ALL: [ProviderKind; 11] = [
        ProviderKind::Claude,
        ProviderKind::Codex,
        ProviderKind::Grok,
        ProviderKind::Gemini,
        ProviderKind::Opencode,
        ProviderKind::Ollama,
        ProviderKind::Local,
        ProviderKind::Huggingface,
        ProviderKind::Openrouter,
        ProviderKind::OpenResearch,
        ProviderKind::Posix,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ProviderKind::Claude => "claude",
            ProviderKind::Codex => "codex",
            ProviderKind::Grok => "grok",
            ProviderKind::Gemini => "gemini",
            ProviderKind::Opencode => "opencode",
            ProviderKind::Ollama => "ollama",
            ProviderKind::Local => "local",
            ProviderKind::Huggingface => "huggingface",
            ProviderKind::Openrouter => "openrouter",
            ProviderKind::OpenResearch => "open-research",
            ProviderKind::Posix => "posix",
        }
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProviderKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "claude" => Ok(ProviderKind::Claude),
            "codex" => Ok(ProviderKind::Codex),
            "grok" => Ok(ProviderKind::Grok),
            "gemini" => Ok(ProviderKind::Gemini),
            "opencode" => Ok(ProviderKind::Opencode),
            "ollama" => Ok(ProviderKind::Ollama),
            "local" => Ok(ProviderKind::Local),
            "huggingface" => Ok(ProviderKind::Huggingface),
            "openrouter" => Ok(ProviderKind::Openrouter),
            "open-research" => Ok(ProviderKind::OpenResearch),
            "posix" => Ok(ProviderKind::Posix),
            other => Err(format!("unknown provider '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ComputeKind {
    Modal,
    Tinker,
    HfJobs,
    OpenResearch,
    Kubernetes,
    VercelSandbox,
    PrimeIntellect,
    Slurm,
    Ray,
}

impl ComputeKind {
    pub const ALL: [ComputeKind; 9] = [
        ComputeKind::Modal,
        ComputeKind::Tinker,
        ComputeKind::HfJobs,
        ComputeKind::OpenResearch,
        ComputeKind::Kubernetes,
        ComputeKind::VercelSandbox,
        ComputeKind::PrimeIntellect,
        ComputeKind::Slurm,
        ComputeKind::Ray,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ComputeKind::Modal => "modal",
            ComputeKind::Tinker => "tinker",
            ComputeKind::HfJobs => "hf-jobs",
            ComputeKind::OpenResearch => "open-research",
            ComputeKind::Kubernetes => "kubernetes",
            ComputeKind::VercelSandbox => "vercel-sandbox",
            ComputeKind::PrimeIntellect => "prime-intellect",
            ComputeKind::Slurm => "slurm",
            ComputeKind::Ray => "ray",
        }
    }
}

impl fmt::Display for ComputeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ComputeKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "modal" => Ok(ComputeKind::Modal),
            "tinker" => Ok(ComputeKind::Tinker),
            "hf-jobs" => Ok(ComputeKind::HfJobs),
            "open-research" => Ok(ComputeKind::OpenResearch),
            "kubernetes" => Ok(ComputeKind::Kubernetes),
            "vercel-sandbox" => Ok(ComputeKind::VercelSandbox),
            "prime-intellect" => Ok(ComputeKind::PrimeIntellect),
            "slurm" => Ok(ComputeKind::Slurm),
            "ray" => Ok(ComputeKind::Ray),
            other => Err(format!("unknown compute backend '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ComputeCategory {
    Serverless,
    Cluster,
    Sandbox,
    Training,
}

impl ComputeCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            ComputeCategory::Serverless => "serverless",
            ComputeCategory::Cluster => "cluster",
            ComputeCategory::Sandbox => "sandbox",
            ComputeCategory::Training => "training",
        }
    }
}

impl fmt::Display for ComputeCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum AccountTier {
    Personal,
    Edu,
    Business,
    Local,
    Free,
    #[default]
    Other,
}

impl AccountTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            AccountTier::Personal => "personal",
            AccountTier::Edu => "edu",
            AccountTier::Business => "business",
            AccountTier::Local => "local",
            AccountTier::Free => "free",
            AccountTier::Other => "other",
        }
    }
}

impl fmt::Display for AccountTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
    Ndjson,
}

impl OutputFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            OutputFormat::Text => "text",
            OutputFormat::Json => "json",
            OutputFormat::Ndjson => "ndjson",
        }
    }
}

impl fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum PermissionMode {
    Ask,
    Auto,
    Readonly,
    Yolo,
}

impl PermissionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            PermissionMode::Ask => "ask",
            PermissionMode::Auto => "auto",
            PermissionMode::Readonly => "readonly",
            PermissionMode::Yolo => "yolo",
        }
    }
}

impl fmt::Display for PermissionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExitCode {
    Ok = 0,
    GeneralError = 1,
    UsageError = 2,
    ProviderNotFound = 10,
    AuthError = 11,
    RateLimited = 12,
    Unsupported = 13,
    ContextExceeded = 14,
    PermissionDenied = 15,
    Timeout = 16,
    NetworkError = 17,
    Interrupted = 130,
}

impl ExitCode {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn i32_code(self) -> i32 {
        self as i32
    }

    pub const fn name(self) -> &'static str {
        match self {
            ExitCode::Ok => "OK",
            ExitCode::GeneralError => "GENERAL_ERROR",
            ExitCode::UsageError => "USAGE_ERROR",
            ExitCode::ProviderNotFound => "PROVIDER_NOT_FOUND",
            ExitCode::AuthError => "AUTH_ERROR",
            ExitCode::RateLimited => "RATE_LIMITED",
            ExitCode::Unsupported => "UNSUPPORTED",
            ExitCode::ContextExceeded => "CONTEXT_EXCEEDED",
            ExitCode::PermissionDenied => "PERMISSION_DENIED",
            ExitCode::Timeout => "TIMEOUT",
            ExitCode::NetworkError => "NETWORK_ERROR",
            ExitCode::Interrupted => "INTERRUPTED",
        }
    }

    pub const fn from_semantic_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(ExitCode::Ok),
            1 => Some(ExitCode::GeneralError),
            2 => Some(ExitCode::UsageError),
            10 => Some(ExitCode::ProviderNotFound),
            11 => Some(ExitCode::AuthError),
            12 => Some(ExitCode::RateLimited),
            13 => Some(ExitCode::Unsupported),
            14 => Some(ExitCode::ContextExceeded),
            15 => Some(ExitCode::PermissionDenied),
            16 => Some(ExitCode::Timeout),
            17 => Some(ExitCode::NetworkError),
            130 => Some(ExitCode::Interrupted),
            _ => None,
        }
    }
}

#[derive(Debug, Error)]
pub enum SpecError {
    #[error("{0}")]
    Usage(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("provider not found: {0}")]
    ProviderNotFound(String),
    #[error("authentication error: {0}")]
    Auth(String),
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("unsupported option: {0}")]
    Unsupported(String),
    #[error("context exceeded: {0}")]
    ContextExceeded(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("interrupted: {0}")]
    Interrupted(String),
    #[error("{0}")]
    General(String),
}

impl SpecError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            SpecError::Usage(_) | SpecError::Config(_) => ExitCode::UsageError,
            SpecError::ProviderNotFound(_) => ExitCode::ProviderNotFound,
            SpecError::Auth(_) => ExitCode::AuthError,
            SpecError::RateLimited(_) => ExitCode::RateLimited,
            SpecError::Unsupported(_) => ExitCode::Unsupported,
            SpecError::ContextExceeded(_) => ExitCode::ContextExceeded,
            SpecError::PermissionDenied(_) => ExitCode::PermissionDenied,
            SpecError::Timeout(_) => ExitCode::Timeout,
            SpecError::Network(_) => ExitCode::NetworkError,
            SpecError::Interrupted(_) => ExitCode::Interrupted,
            SpecError::General(_) => ExitCode::GeneralError,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RunRequest {
    pub prompt: String,
    pub profile_name: Option<String>,
    pub provider: ProviderKind,
    pub account_tier: AccountTier,
    pub model: Option<String>,
    pub format: OutputFormat,
    pub session: Option<String>,
    pub continue_session: bool,
    pub cwd: Option<PathBuf>,
    pub add_dirs: Vec<PathBuf>,
    pub system: Option<String>,
    pub permission: Option<PermissionMode>,
    pub timeout_secs: Option<u64>,
    pub dry_run: bool,
    pub client_tool: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransportKind {
    Subprocess {
        program: String,
        args: Vec<String>,
    },
    OpenAiHttp {
        endpoint: String,
        model: String,
        system: Option<String>,
        prompt: String,
        api_key_env: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        secret_ref: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvocationPlan {
    pub profile: Option<String>,
    pub provider: ProviderKind,
    pub account_tier: AccountTier,
    pub model: Option<String>,
    pub transport: TransportKind,
    pub env: BTreeMap<String, String>,
    pub cwd: Option<PathBuf>,
    pub timeout_secs: Option<u64>,
}

pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.contains("KEY")
        || upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
}

pub fn redact_env(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    env.iter()
        .map(|(k, v)| {
            let value = if is_sensitive_env_key(k) {
                "[REDACTED]".to_string()
            } else {
                v.clone()
            };
            (k.clone(), value)
        })
        .collect()
}

pub fn redact_secret_ref(secret_ref: Option<&str>) -> Option<String> {
    secret_ref.map(|s| {
        if s.starts_with("vault:") {
            "vault:[REDACTED]".to_string()
        } else {
            "[REDACTED]".to_string()
        }
    })
}

impl InvocationPlan {
    pub fn redacted(&self) -> Self {
        let transport = match &self.transport {
            TransportKind::Subprocess { program, args } => TransportKind::Subprocess {
                program: program.clone(),
                args: args.clone(),
            },
            TransportKind::OpenAiHttp {
                endpoint,
                model,
                system,
                prompt,
                api_key_env,
                secret_ref,
            } => TransportKind::OpenAiHttp {
                endpoint: endpoint.clone(),
                model: model.clone(),
                system: system.clone(),
                prompt: prompt.clone(),
                api_key_env: api_key_env.clone(),
                secret_ref: redact_secret_ref(secret_ref.as_deref()),
            },
        };
        Self {
            profile: self.profile.clone(),
            provider: self.provider,
            account_tier: self.account_tier,
            model: self.model.clone(),
            transport,
            env: redact_env(&self.env),
            cwd: self.cwd.clone(),
            timeout_secs: self.timeout_secs,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    Start,
    Delta,
    Message,
    ToolUse,
    Usage,
    Error,
    Done,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamEvent {
    pub spec: String,
    #[serde(rename = "type")]
    pub event_type: EventType,
    pub timestamp: String,
    pub run_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

pub fn utc_now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

impl StreamEvent {
    pub fn start(
        run_id: &str,
        profile: Option<&str>,
        provider: ProviderKind,
        model: Option<&str>,
    ) -> Self {
        Self {
            spec: SPEC_VERSION.to_string(),
            event_type: EventType::Start,
            timestamp: utc_now_rfc3339(),
            run_id: run_id.to_string(),
            profile: profile.map(str::to_string),
            provider: Some(provider.as_str().to_string()),
            model: model.map(str::to_string),
            text: None,
            exit_code: None,
            duration_ms: None,
            code: None,
            message: None,
        }
    }

    pub fn message(
        run_id: &str,
        profile: Option<&str>,
        provider: ProviderKind,
        model: Option<&str>,
        text: String,
    ) -> Self {
        Self {
            spec: SPEC_VERSION.to_string(),
            event_type: EventType::Message,
            timestamp: utc_now_rfc3339(),
            run_id: run_id.to_string(),
            profile: profile.map(str::to_string),
            provider: Some(provider.as_str().to_string()),
            model: model.map(str::to_string),
            text: Some(text),
            exit_code: None,
            duration_ms: None,
            code: None,
            message: None,
        }
    }

    pub fn error(
        run_id: &str,
        profile: Option<&str>,
        provider: ProviderKind,
        model: Option<&str>,
        code: &str,
        message: String,
    ) -> Self {
        Self {
            spec: SPEC_VERSION.to_string(),
            event_type: EventType::Error,
            timestamp: utc_now_rfc3339(),
            run_id: run_id.to_string(),
            profile: profile.map(str::to_string),
            provider: Some(provider.as_str().to_string()),
            model: model.map(str::to_string),
            text: None,
            exit_code: None,
            duration_ms: None,
            code: Some(code.to_string()),
            message: Some(message),
        }
    }

    pub fn done(
        run_id: &str,
        profile: Option<&str>,
        provider: ProviderKind,
        model: Option<&str>,
        exit_code: ExitCode,
        duration_ms: u64,
    ) -> Self {
        Self {
            spec: SPEC_VERSION.to_string(),
            event_type: EventType::Done,
            timestamp: utc_now_rfc3339(),
            run_id: run_id.to_string(),
            profile: profile.map(str::to_string),
            provider: Some(provider.as_str().to_string()),
            model: model.map(str::to_string),
            text: None,
            exit_code: Some(exit_code.code()),
            duration_ms: Some(duration_ms),
            code: None,
            message: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunErrorDetail {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunResult {
    pub spec: String,
    pub run_id: String,
    pub profile: Option<String>,
    pub provider: String,
    pub model: Option<String>,
    pub text: String,
    pub exit_code: u8,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<InvocationPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RunErrorDetail>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderFeatures {
    pub streaming: bool,
    pub sessions: bool,
    pub system_prompt: bool,
    pub permission_modes: bool,
    pub multi_account: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub os: String,
    pub arch: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthMethod {
    #[serde(rename = "oauth_pkce")]
    OAuthPkce,
    #[serde(rename = "device_flow")]
    DeviceFlow,
    #[serde(rename = "vendor_cli")]
    VendorCli,
    #[serde(rename = "env_token")]
    EnvToken,
}

impl AuthMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            AuthMethod::OAuthPkce => "oauth_pkce",
            AuthMethod::DeviceFlow => "device_flow",
            AuthMethod::VendorCli => "vendor_cli",
            AuthMethod::EnvToken => "env_token",
        }
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub auth_method: AuthMethod,
    pub signed_in_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileCapability {
    pub id: String,
    pub provider: ProviderKind,
    pub account_tier: AccountTier,
    pub model: Option<String>,
    pub available: bool,
    pub signed_in: bool,
    pub user_name: Option<String>,
    pub user_email: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderCapability {
    pub id: ProviderKind,
    pub binary: String,
    pub installed: bool,
    pub isolation_env: Option<String>,
    pub features: ProviderFeatures,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreeModelCapability {
    pub id: String,
    pub provider: ProviderKind,
    pub model: String,
    pub endpoint: String,
    pub auth_env: Option<String>,
    pub ready: bool,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeProfileCapability {
    pub id: String,
    pub backend: ComputeKind,
    pub account_tier: AccountTier,
    pub target: Option<String>,
    pub available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeProviderCapability {
    pub id: ComputeKind,
    pub category: ComputeCategory,
    pub binary: String,
    pub installed: bool,
    pub auth_env: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultCapability {
    pub initialized: bool,
    pub cipher: String,
    pub kdf: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitiesDoc {
    pub spec_version: String,
    pub tool: ToolInfo,
    pub platform: PlatformInfo,
    pub default_profile: Option<String>,
    pub default_compute: Option<String>,
    pub profiles: Vec<ProfileCapability>,
    pub providers: Vec<ProviderCapability>,
    pub free_models: Vec<FreeModelCapability>,
    pub compute_profiles: Vec<ComputeProfileCapability>,
    pub compute_providers: Vec<ComputeProviderCapability>,
    pub vault: VaultCapability,
}
