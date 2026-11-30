use crate::domain::{
    AccountTier, ComputeKind, PermissionMode, ProviderIdentity, ProviderKind, SpecError,
};
use crate::path_index::PathIndex;
use crate::providers::descriptor;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub local_log: bool,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub leaderboard_opt_in: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaderboard_url: Option<String>,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            local_log: true,
            endpoint: None,
            leaderboard_opt_in: false,
            leaderboard_url: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileConfig {
    pub provider: ProviderKind,
    #[serde(default, alias = "tier")]
    pub account_tier: AccountTier,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub binary: Option<String>,
    #[serde(default)]
    pub config_dir: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub secret_ref: Option<String>,
    #[serde(default)]
    pub permission: Option<PermissionMode>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<ProviderIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeProfile {
    pub backend: ComputeKind,
    #[serde(default, alias = "tier")]
    pub account_tier: AccountTier,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub partition: Option<String>,
    #[serde(default)]
    pub gpu: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub secret_ref: Option<String>,
    #[serde(default)]
    pub config_dir: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorize_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_code_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SdkConfig {
    #[serde(default)]
    pub strict_auth: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub default_profile: Option<String>,
    #[serde(default)]
    pub default_compute: Option<String>,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub sdk: SdkConfig,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
    #[serde(default)]
    pub compute: BTreeMap<String, ComputeProfile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub oauth: BTreeMap<String, OAuthClientConfig>,
}

pub fn resolve_home_dir() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("CBASH_HOME") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    dirs::home_dir()
}

/// Returns true when `config_dir` points to the user's default `~/.claude`
/// directory. Claude Code stores its default macOS Keychain credentials under
/// the unsuffixed service name (`Claude Code-credentials`) and `~/.claude.json`
/// only when `CLAUDE_CONFIG_DIR` is unset; explicitly setting
/// `CLAUDE_CONFIG_DIR=~/.claude` hashes the path into a different Keychain slot
/// and causes Claude Code to report the default account as logged out.
pub fn is_default_claude_dir(config_dir: &Path, home_dir: Option<&Path>) -> bool {
    let home = match home_dir {
        Some(h) => h.to_path_buf(),
        None => match resolve_home_dir() {
            Some(h) => h,
            None => return false,
        },
    };
    let default_dir = home.join(".claude");
    if config_dir == default_dir {
        return true;
    }
    match (fs::canonicalize(config_dir), fs::canonicalize(&default_dir)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

pub fn resolve_discover_config_dir(home_dir: &Path) -> Option<PathBuf> {
    if let Ok(explicit) = env::var("CBASH_HOME") {
        if !explicit.trim().is_empty() {
            return Some(home_dir.join(".config"));
        }
    }

    #[cfg(windows)]
    {
        if let Ok(appdata) = env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return Some(PathBuf::from(appdata.trim()));
            }
        }
        dirs::config_dir().or_else(|| Some(home_dir.join(".config")))
    }

    #[cfg(not(windows))]
    {
        if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return Some(expand_tilde(xdg.trim()));
            }
        }
        Some(home_dir.join(".config"))
    }
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~" {
        if let Some(home) = resolve_home_dir() {
            return home;
        }
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(home) = resolve_home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

pub fn resolve_config_path() -> PathBuf {
    if let Ok(explicit) = env::var("CBASH_CONFIG") {
        if !explicit.trim().is_empty() {
            return expand_tilde(explicit.trim());
        }
    }

    #[cfg(windows)]
    {
        if let Ok(appdata) = env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return PathBuf::from(appdata).join("cbash").join("config.toml");
            }
        }
        if let Some(cfg) = dirs::config_dir() {
            return cfg.join("cbash").join("config.toml");
        }
        PathBuf::from("cbash").join("config.toml")
    }

    #[cfg(not(windows))]
    {
        if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return expand_tilde(xdg.trim()).join("cbash").join("config.toml");
            }
        }
        if let Ok(home) = env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home)
                    .join(".config")
                    .join("cbash")
                    .join("config.toml");
            }
        }
        if let Some(home) = dirs::home_dir() {
            return home.join(".config").join("cbash").join("config.toml");
        }
        PathBuf::from(".config").join("cbash").join("config.toml")
    }
}

pub fn state_dir_for_config(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_profile_config_dir(config_path: &Path, profile_id: &str) -> String {
    state_dir_for_config(config_path)
        .join("profiles")
        .join(profile_id)
        .to_string_lossy()
        .into_owned()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, SpecError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path).map_err(|err| {
            SpecError::Config(format!("failed to read {}: {err}", path.display()))
        })?;
        toml::from_str(&raw)
            .map_err(|err| SpecError::Config(format!("failed to parse {}: {err}", path.display())))
    }

    pub fn save(&self, path: &Path) -> Result<(), SpecError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|err| {
            SpecError::Config(format!(
                "failed to create directory {}: {err}",
                parent.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }

        let body = toml::to_string_pretty(self)
            .map_err(|err| SpecError::Config(format!("failed to serialize config: {err}")))?;

        let tmp_path = parent.join(format!(".config.{}.tmp", Uuid::new_v4()));
        let write_res = (|| -> std::io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(body.as_bytes())?;
            file.sync_all()?;
            drop(file);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
            }
            #[cfg(windows)]
            {
                if path.exists() {
                    let _ = fs::remove_file(path);
                }
            }
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(SpecError::Config(format!(
                "failed to write {}: {err}",
                path.display()
            )));
        }
        Ok(())
    }
}

pub fn init_detected_config(
    config_path: &Path,
    base: Option<Config>,
) -> (Config, Vec<ProviderKind>) {
    let index = PathIndex::from_env();
    init_detected_config_with_index(config_path, base, &index)
}

pub fn init_detected_config_with_index(
    config_path: &Path,
    base: Option<Config>,
    index: &PathIndex,
) -> (Config, Vec<ProviderKind>) {
    let mut cfg = base.unwrap_or_default();
    let mut detected = Vec::new();
    let scan = [
        ProviderKind::Claude,
        ProviderKind::Codex,
        ProviderKind::Grok,
        ProviderKind::Gemini,
        ProviderKind::Opencode,
        ProviderKind::Ollama,
    ];

    for kind in scan {
        let desc = descriptor(kind);
        if index.contains(desc.default_binary) {
            detected.push(kind);
            if cfg.profiles.values().any(|p| p.provider == kind) {
                continue;
            }
            let id = format!("{}-default", kind.as_str());
            cfg.profiles.entry(id.clone()).or_insert_with(|| {
                let tier = if kind == ProviderKind::Ollama {
                    AccountTier::Local
                } else {
                    AccountTier::Personal
                };
                let config_dir = if matches!(
                    kind,
                    ProviderKind::Claude
                        | ProviderKind::Codex
                        | ProviderKind::Grok
                        | ProviderKind::Gemini
                        | ProviderKind::Opencode
                ) {
                    Some(default_profile_config_dir(config_path, &id))
                } else {
                    None
                };
                ProfileConfig {
                    provider: kind,
                    account_tier: tier,
                    model: None,
                    binary: None,
                    config_dir,
                    endpoint: None,
                    api_key_env: None,
                    secret_ref: None,
                    permission: None,
                    env: BTreeMap::new(),
                    extra_args: Vec::new(),
                    identity: None,
                }
            });
            if cfg.default_profile.is_none() {
                cfg.default_profile = Some(id);
            }
        }
    }

    let free_defaults = [
        (
            "free-open-research",
            ProviderKind::OpenResearch,
            "deepseek-ai/DeepSeek-R1",
            "https://api.freeinference.org/v1/chat/completions",
            "OPEN_RESEARCH_API_KEY",
        ),
        (
            "free-huggingface",
            ProviderKind::Huggingface,
            "Qwen/Qwen2.5-Coder-32B-Instruct",
            "https://router.huggingface.co/v1/chat/completions",
            "HF_TOKEN",
        ),
        (
            "free-openrouter",
            ProviderKind::Openrouter,
            "openrouter/free",
            "https://openrouter.ai/api/v1/chat/completions",
            "OPENROUTER_API_KEY",
        ),
    ];

    for (id, provider, model, endpoint, api_key_env) in free_defaults {
        cfg.profiles
            .entry(id.to_string())
            .or_insert_with(|| ProfileConfig {
                provider,
                account_tier: AccountTier::Free,
                model: Some(model.to_string()),
                binary: None,
                config_dir: None,
                endpoint: Some(endpoint.to_string()),
                api_key_env: Some(api_key_env.to_string()),
                secret_ref: None,
                permission: None,
                env: BTreeMap::new(),
                extra_args: Vec::new(),
                identity: None,
            });
    }

    if cfg.default_profile.is_none() {
        cfg.default_profile = Some("free-open-research".to_string());
    }

    (cfg, detected)
}
