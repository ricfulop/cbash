use crate::config::{expand_tilde, is_default_claude_dir, ProfileConfig};
use crate::domain::{
    AccountTier, FreeModelCapability, InvocationPlan, OutputFormat, PermissionMode,
    ProviderCapability, ProviderFeatures, ProviderKind, RunRequest, SpecError, TransportKind,
};
use crate::path_index::PathIndex;
use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy)]
pub struct ProviderDescriptor {
    pub kind: ProviderKind,
    pub default_binary: &'static str,
    pub isolation_env: Option<&'static str>,
    pub features: ProviderFeatures,
}

#[derive(Debug, Clone, Copy)]
pub struct FreeCatalogEntry {
    pub id: &'static str,
    pub provider: ProviderKind,
    pub model: &'static str,
    pub default_endpoint: &'static str,
    pub endpoint_env: Option<&'static str>,
    pub auth_env: Option<&'static str>,
    pub notes: &'static str,
}

const REGISTRY: [ProviderDescriptor; 11] = [
    ProviderDescriptor {
        kind: ProviderKind::Claude,
        default_binary: "claude",
        isolation_env: Some("CLAUDE_CONFIG_DIR"),
        features: ProviderFeatures {
            streaming: true,
            sessions: true,
            system_prompt: true,
            permission_modes: true,
            multi_account: true,
        },
    },
    ProviderDescriptor {
        kind: ProviderKind::Codex,
        default_binary: "codex",
        isolation_env: Some("CODEX_HOME"),
        features: ProviderFeatures {
            streaming: true,
            sessions: true,
            system_prompt: false,
            permission_modes: true,
            multi_account: true,
        },
    },
    ProviderDescriptor {
        kind: ProviderKind::Grok,
        default_binary: "grok",
        isolation_env: Some("GROK_HOME"),
        features: ProviderFeatures {
            streaming: true,
            sessions: false,
            system_prompt: true,
            permission_modes: false,
            multi_account: true,
        },
    },
    ProviderDescriptor {
        kind: ProviderKind::Gemini,
        default_binary: "gemini",
        isolation_env: Some("GEMINI_CLI_HOME"),
        features: ProviderFeatures {
            streaming: true,
            sessions: true,
            system_prompt: false,
            permission_modes: true,
            multi_account: true,
        },
    },
    ProviderDescriptor {
        kind: ProviderKind::Opencode,
        default_binary: "opencode",
        isolation_env: Some("XDG_CONFIG_HOME"),
        features: ProviderFeatures {
            streaming: true,
            sessions: true,
            system_prompt: false,
            permission_modes: false,
            multi_account: true,
        },
    },
    ProviderDescriptor {
        kind: ProviderKind::Ollama,
        default_binary: "ollama",
        isolation_env: Some("OLLAMA_HOST"),
        features: ProviderFeatures {
            streaming: true,
            sessions: false,
            system_prompt: false,
            permission_modes: false,
            multi_account: false,
        },
    },
    ProviderDescriptor {
        kind: ProviderKind::Local,
        default_binary: "http",
        isolation_env: None,
        features: ProviderFeatures {
            streaming: false,
            sessions: false,
            system_prompt: true,
            permission_modes: false,
            multi_account: true,
        },
    },
    ProviderDescriptor {
        kind: ProviderKind::Huggingface,
        default_binary: "http",
        isolation_env: Some("HF_TOKEN"),
        features: ProviderFeatures {
            streaming: false,
            sessions: false,
            system_prompt: true,
            permission_modes: false,
            multi_account: true,
        },
    },
    ProviderDescriptor {
        kind: ProviderKind::Openrouter,
        default_binary: "http",
        isolation_env: Some("OPENROUTER_API_KEY"),
        features: ProviderFeatures {
            streaming: false,
            sessions: false,
            system_prompt: true,
            permission_modes: false,
            multi_account: true,
        },
    },
    ProviderDescriptor {
        kind: ProviderKind::OpenResearch,
        default_binary: "http",
        isolation_env: Some("OPEN_RESEARCH_API_KEY"),
        features: ProviderFeatures {
            streaming: false,
            sessions: false,
            system_prompt: true,
            permission_modes: false,
            multi_account: true,
        },
    },
    ProviderDescriptor {
        kind: ProviderKind::Posix,
        default_binary: "cbash",
        isolation_env: None,
        features: ProviderFeatures {
            streaming: true,
            sessions: true,
            system_prompt: true,
            permission_modes: true,
            multi_account: true,
        },
    },
];

pub const FREE_CATALOG: [FreeCatalogEntry; 4] = [
    FreeCatalogEntry {
        id: "open-research-deepseek",
        provider: ProviderKind::OpenResearch,
        model: "deepseek-ai/DeepSeek-R1",
        default_endpoint: "https://api.freeinference.org/v1/chat/completions",
        endpoint_env: Some("OPEN_RESEARCH_BASE_URL"),
        auth_env: Some("OPEN_RESEARCH_API_KEY"),
        notes: "Open Research / FreeInference open-weight academic endpoint",
    },
    FreeCatalogEntry {
        id: "hf-qwen-coder",
        provider: ProviderKind::Huggingface,
        model: "Qwen/Qwen2.5-Coder-32B-Instruct",
        default_endpoint: "https://router.huggingface.co/v1/chat/completions",
        endpoint_env: None,
        auth_env: Some("HF_TOKEN"),
        notes: "Hugging Face Inference Router free tier",
    },
    FreeCatalogEntry {
        id: "openrouter-free",
        provider: ProviderKind::Openrouter,
        model: "openrouter/free",
        default_endpoint: "https://openrouter.ai/api/v1/chat/completions",
        endpoint_env: None,
        auth_env: Some("OPENROUTER_API_KEY"),
        notes: "OpenRouter :free models and openrouter/free auto-router",
    },
    FreeCatalogEntry {
        id: "ollama-local",
        provider: ProviderKind::Ollama,
        model: "llama3.2",
        default_endpoint: "http://127.0.0.1:11434",
        endpoint_env: Some("OLLAMA_HOST"),
        auth_env: None,
        notes: "Local zero-cost Ollama inference",
    },
];

pub fn registry() -> &'static [ProviderDescriptor] {
    &REGISTRY
}

pub fn descriptor(kind: ProviderKind) -> ProviderDescriptor {
    REGISTRY
        .iter()
        .copied()
        .find(|d| d.kind == kind)
        .expect("all ProviderKind variants are registered")
}

pub fn supports_directory_isolation(kind: ProviderKind) -> bool {
    matches!(
        kind,
        ProviderKind::Claude
            | ProviderKind::Codex
            | ProviderKind::Grok
            | ProviderKind::Gemini
            | ProviderKind::Opencode
    )
}

pub fn find_in_path(binary: &str) -> Option<PathBuf> {
    PathIndex::from_env().resolve(binary)
}

pub fn provider_installed_with_index(
    kind: ProviderKind,
    custom_binary: Option<&str>,
    index: &PathIndex,
) -> bool {
    match kind {
        ProviderKind::Local
        | ProviderKind::Huggingface
        | ProviderKind::Openrouter
        | ProviderKind::OpenResearch => true,
        ProviderKind::Posix => {
            if let Some(bin) = custom_binary {
                index.contains(bin)
            } else {
                index.contains("cbash") || env::current_exe().is_ok()
            }
        }
        _ => {
            let bin = custom_binary.unwrap_or_else(|| descriptor(kind).default_binary);
            index.contains(bin)
        }
    }
}

pub fn provider_installed(kind: ProviderKind, custom_binary: Option<&str>) -> bool {
    let index = PathIndex::from_env();
    provider_installed_with_index(kind, custom_binary, &index)
}

pub fn profile_available_with_index(profile: &ProfileConfig, index: &PathIndex) -> bool {
    match profile.provider {
        ProviderKind::Local
        | ProviderKind::Huggingface
        | ProviderKind::Openrouter
        | ProviderKind::OpenResearch => profile
            .endpoint
            .as_deref()
            .map(|e| !e.trim().is_empty())
            .unwrap_or(true),
        other => provider_installed_with_index(other, profile.binary.as_deref(), index),
    }
}

pub fn profile_available(profile: &ProfileConfig) -> bool {
    let index = PathIndex::from_env();
    profile_available_with_index(profile, &index)
}

pub fn provider_capabilities_with_index(index: &PathIndex) -> Vec<ProviderCapability> {
    REGISTRY
        .iter()
        .map(|desc| ProviderCapability {
            id: desc.kind,
            binary: desc.default_binary.to_string(),
            installed: provider_installed_with_index(desc.kind, None, index),
            isolation_env: desc.isolation_env.map(str::to_string),
            features: desc.features,
        })
        .collect()
}

pub fn provider_capabilities() -> Vec<ProviderCapability> {
    let index = PathIndex::from_env();
    provider_capabilities_with_index(&index)
}

pub fn free_catalog_capabilities(index: &PathIndex) -> Vec<FreeModelCapability> {
    FREE_CATALOG
        .iter()
        .map(|entry| {
            let endpoint = entry
                .endpoint_env
                .and_then(|var| env::var(var).ok())
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| entry.default_endpoint.to_string());
            let ready = if entry.provider == ProviderKind::Ollama {
                index.contains("ollama")
            } else if let Some(var) = entry.auth_env {
                env::var(var).map(|v| !v.trim().is_empty()).unwrap_or(false)
            } else {
                true
            };
            FreeModelCapability {
                id: entry.id.to_string(),
                provider: entry.provider,
                model: entry.model.to_string(),
                endpoint,
                auth_env: entry.auth_env.map(str::to_string),
                ready,
                notes: entry.notes.to_string(),
            }
        })
        .collect()
}

fn build_profile_env(
    kind: ProviderKind,
    profile: Option<&ProfileConfig>,
) -> BTreeMap<String, String> {
    let mut env_map = BTreeMap::new();
    let Some(prof) = profile else {
        return env_map;
    };

    for (k, v) in &prof.env {
        env_map.insert(k.clone(), v.clone());
    }

    if let Some(dir) = prof.config_dir.as_deref().filter(|d| !d.trim().is_empty()) {
        let expanded_path = expand_tilde(dir);
        let expanded = expanded_path.to_string_lossy().into_owned();
        match kind {
            ProviderKind::Claude => {
                if !is_default_claude_dir(&expanded_path, None) {
                    env_map.insert("CLAUDE_CONFIG_DIR".to_string(), expanded);
                }
            }
            ProviderKind::Codex => {
                env_map.insert("CODEX_HOME".to_string(), expanded);
            }
            ProviderKind::Grok => {
                env_map.insert("GROK_HOME".to_string(), expanded.clone());
                env_map.insert("XDG_CONFIG_HOME".to_string(), expanded);
            }
            ProviderKind::Gemini => {
                env_map.insert("GEMINI_CLI_HOME".to_string(), expanded.clone());
                env_map.insert("XDG_CONFIG_HOME".to_string(), expanded);
            }
            ProviderKind::Opencode => {
                let data_dir = expand_tilde(dir)
                    .join("data")
                    .to_string_lossy()
                    .into_owned();
                env_map.insert("XDG_CONFIG_HOME".to_string(), expanded);
                env_map.insert("XDG_DATA_HOME".to_string(), data_dir);
            }
            ProviderKind::Ollama
            | ProviderKind::Local
            | ProviderKind::Huggingface
            | ProviderKind::Openrouter
            | ProviderKind::OpenResearch
            | ProviderKind::Posix => {}
        }
    }

    if kind == ProviderKind::Ollama {
        if let Some(ep) = prof.endpoint.as_deref().filter(|s| !s.trim().is_empty()) {
            env_map.insert("OLLAMA_HOST".to_string(), ep.to_string());
        }
    }

    if let Some(key_env_name) = prof.api_key_env.as_deref().filter(|s| !s.trim().is_empty()) {
        if let Ok(secret) = env::var(key_env_name) {
            let target_key = match kind {
                ProviderKind::Claude => "ANTHROPIC_API_KEY",
                ProviderKind::Codex => "OPENAI_API_KEY",
                ProviderKind::Grok => "XAI_API_KEY",
                ProviderKind::Gemini => "GEMINI_API_KEY",
                ProviderKind::Local
                | ProviderKind::Huggingface
                | ProviderKind::Openrouter
                | ProviderKind::OpenResearch
                | ProviderKind::Opencode
                | ProviderKind::Ollama
                | ProviderKind::Posix => key_env_name,
            };
            env_map.insert(target_key.to_string(), secret);
        }
    }

    env_map
}

fn check_feature_support(
    desc: ProviderDescriptor,
    session: Option<&str>,
    continue_session: bool,
    system: Option<&str>,
    permission: Option<PermissionMode>,
    add_dirs: &[PathBuf],
) -> Result<(), SpecError> {
    let provider = desc.kind.as_str();
    if (session.is_some() || continue_session) && !desc.features.sessions {
        return Err(SpecError::Unsupported(format!(
            "provider '{provider}' does not support --session or --continue"
        )));
    }
    if system.is_some() && !desc.features.system_prompt {
        return Err(SpecError::Unsupported(format!(
            "provider '{provider}' does not support --system"
        )));
    }
    if permission.is_some() && !desc.features.permission_modes {
        return Err(SpecError::Unsupported(format!(
            "provider '{provider}' does not support --permission"
        )));
    }
    if !add_dirs.is_empty()
        && !matches!(
            desc.kind,
            ProviderKind::Claude | ProviderKind::Codex | ProviderKind::Gemini | ProviderKind::Posix
        )
    {
        return Err(SpecError::Unsupported(format!(
            "provider '{provider}' does not support --add-dir"
        )));
    }
    Ok(())
}

pub fn compile_plan(
    req: &RunRequest,
    profile: Option<&ProfileConfig>,
) -> Result<InvocationPlan, SpecError> {
    let desc = descriptor(req.provider);
    check_feature_support(
        desc,
        req.session.as_deref(),
        req.continue_session,
        req.system.as_deref(),
        req.permission,
        &req.add_dirs,
    )?;

    let mut env_map = build_profile_env(req.provider, profile);
    let model = req
        .model
        .clone()
        .or_else(|| profile.and_then(|p| p.model.clone()));
    let program = profile.and_then(|p| p.binary.clone()).unwrap_or_else(|| {
        if req.provider == ProviderKind::Posix {
            env::var("CBASH_POSIX_BIN")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| desc.default_binary.to_string())
        } else {
            desc.default_binary.to_string()
        }
    });
    let extra_args = profile.map(|p| p.extra_args.clone()).unwrap_or_default();

    let transport = match req.provider {
        ProviderKind::Claude => {
            let mut args = vec!["-p".to_string(), req.prompt.clone()];
            if let Some(m) = &model {
                args.push("--model".to_string());
                args.push(m.clone());
            }
            match req.format {
                OutputFormat::Text => {}
                OutputFormat::Json => {
                    args.push("--output-format".to_string());
                    args.push("json".to_string());
                }
                OutputFormat::Ndjson => {
                    args.push("--output-format".to_string());
                    args.push("stream-json".to_string());
                    args.push("--verbose".to_string());
                }
            }
            if let Some(perm) = req.permission {
                match perm {
                    PermissionMode::Ask => {
                        args.push("--permission-mode".to_string());
                        args.push("default".to_string());
                    }
                    PermissionMode::Auto => {
                        args.push("--permission-mode".to_string());
                        args.push("acceptEdits".to_string());
                    }
                    PermissionMode::Readonly => {
                        args.push("--permission-mode".to_string());
                        args.push("plan".to_string());
                    }
                    PermissionMode::Yolo => {
                        args.push("--dangerously-skip-permissions".to_string());
                    }
                }
            }
            if let Some(sess) = &req.session {
                args.push("--resume".to_string());
                args.push(sess.clone());
            }
            if req.continue_session {
                args.push("--continue".to_string());
            }
            if let Some(sys) = &req.system {
                args.push("--append-system-prompt".to_string());
                args.push(sys.clone());
            }
            for dir in &req.add_dirs {
                args.push("--add-dir".to_string());
                args.push(dir.to_string_lossy().into_owned());
            }
            args.extend(extra_args);
            TransportKind::Subprocess { program, args }
        }
        ProviderKind::Codex => {
            let mut args = vec!["exec".to_string()];
            if let Some(sess) = &req.session {
                args.push("resume".to_string());
                args.push(sess.clone());
            } else if req.continue_session {
                args.push("resume".to_string());
                args.push("--last".to_string());
            }
            if let Some(m) = &model {
                args.push("-m".to_string());
                args.push(m.clone());
            }
            if matches!(req.format, OutputFormat::Json | OutputFormat::Ndjson) {
                args.push("--json".to_string());
            }
            if let Some(perm) = req.permission {
                match perm {
                    PermissionMode::Ask => {
                        args.push("--sandbox".to_string());
                        args.push("workspace-write".to_string());
                    }
                    PermissionMode::Auto => {
                        args.push("--full-auto".to_string());
                    }
                    PermissionMode::Readonly => {
                        args.push("--sandbox".to_string());
                        args.push("read-only".to_string());
                    }
                    PermissionMode::Yolo => {
                        args.push("--dangerously-bypass-approvals-and-sandbox".to_string());
                    }
                }
            }
            if let Some(cwd) = &req.cwd {
                args.push("-C".to_string());
                args.push(cwd.to_string_lossy().into_owned());
            }
            for dir in &req.add_dirs {
                args.push("--add-dir".to_string());
                args.push(dir.to_string_lossy().into_owned());
            }
            args.extend(extra_args);
            args.push("--".to_string());
            args.push(req.prompt.clone());
            TransportKind::Subprocess { program, args }
        }
        ProviderKind::Grok => {
            let mut args = Vec::new();
            if let Some(m) = &model {
                args.push("-m".to_string());
                args.push(m.clone());
            }
            if let Some(sys) = &req.system {
                args.push("--system".to_string());
                args.push(sys.clone());
            }
            args.extend(extra_args);
            args.push("-p".to_string());
            args.push(req.prompt.clone());
            TransportKind::Subprocess { program, args }
        }
        ProviderKind::Gemini => {
            let mut args = Vec::new();
            if let Some(m) = &model {
                args.push("-m".to_string());
                args.push(m.clone());
            }
            match req.format {
                OutputFormat::Text => {}
                OutputFormat::Json => {
                    args.push("--output-format".to_string());
                    args.push("json".to_string());
                }
                OutputFormat::Ndjson => {
                    args.push("--output-format".to_string());
                    args.push("stream-json".to_string());
                }
            }
            if let Some(perm) = req.permission {
                match perm {
                    PermissionMode::Ask | PermissionMode::Readonly => {
                        args.push("--approval-mode".to_string());
                        args.push("default".to_string());
                    }
                    PermissionMode::Auto => {
                        args.push("--approval-mode".to_string());
                        args.push("auto_edit".to_string());
                    }
                    PermissionMode::Yolo => {
                        args.push("--yolo".to_string());
                    }
                }
            }
            if let Some(sess) = &req.session {
                args.push("--resume".to_string());
                args.push(sess.clone());
            } else if req.continue_session {
                args.push("--resume".to_string());
                args.push("latest".to_string());
            }
            for dir in &req.add_dirs {
                args.push("--include-directories".to_string());
                args.push(dir.to_string_lossy().into_owned());
            }
            args.extend(extra_args);
            args.push("-p".to_string());
            args.push(req.prompt.clone());
            TransportKind::Subprocess { program, args }
        }
        ProviderKind::Opencode => {
            let mut args = vec!["run".to_string()];
            if let Some(m) = &model {
                args.push("-m".to_string());
                args.push(m.clone());
            }
            if matches!(req.format, OutputFormat::Json | OutputFormat::Ndjson) {
                args.push("--format".to_string());
                args.push("json".to_string());
            }
            if let Some(sess) = &req.session {
                args.push("-s".to_string());
                args.push(sess.clone());
            }
            if req.continue_session {
                args.push("-c".to_string());
            }
            args.extend(extra_args);
            args.push(req.prompt.clone());
            TransportKind::Subprocess { program, args }
        }
        ProviderKind::Ollama => {
            let resolved_model = model.clone().unwrap_or_else(|| "llama3.2".to_string());
            let mut args = vec!["run".to_string(), resolved_model];
            args.extend(extra_args);
            args.push(req.prompt.clone());
            TransportKind::Subprocess { program, args }
        }
        ProviderKind::Local => {
            let endpoint = profile
                .and_then(|p| p.endpoint.clone())
                .or_else(|| env::var("CBASH_LOCAL_ENDPOINT").ok())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "http://127.0.0.1:11434/v1/chat/completions".to_string());
            let resolved_model = model.clone().unwrap_or_else(|| "default".to_string());
            let api_key_env = profile.and_then(|p| p.api_key_env.clone());
            let secret_ref = profile.and_then(|p| p.secret_ref.clone());
            TransportKind::OpenAiHttp {
                endpoint,
                model: resolved_model,
                system: req.system.clone(),
                prompt: req.prompt.clone(),
                api_key_env,
                secret_ref,
            }
        }
        ProviderKind::Huggingface => {
            let endpoint = profile
                .and_then(|p| p.endpoint.clone())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "https://router.huggingface.co/v1/chat/completions".to_string());
            let resolved_model = model
                .clone()
                .unwrap_or_else(|| "Qwen/Qwen2.5-Coder-32B-Instruct".to_string());
            let api_key_env = profile
                .and_then(|p| p.api_key_env.clone())
                .or_else(|| Some("HF_TOKEN".to_string()));
            let secret_ref = profile.and_then(|p| p.secret_ref.clone());
            TransportKind::OpenAiHttp {
                endpoint,
                model: resolved_model,
                system: req.system.clone(),
                prompt: req.prompt.clone(),
                api_key_env,
                secret_ref,
            }
        }
        ProviderKind::Openrouter => {
            let endpoint = profile
                .and_then(|p| p.endpoint.clone())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "https://openrouter.ai/api/v1/chat/completions".to_string());
            let resolved_model = model
                .clone()
                .unwrap_or_else(|| "openrouter/free".to_string());
            let api_key_env = profile
                .and_then(|p| p.api_key_env.clone())
                .or_else(|| Some("OPENROUTER_API_KEY".to_string()));
            let secret_ref = profile.and_then(|p| p.secret_ref.clone());
            TransportKind::OpenAiHttp {
                endpoint,
                model: resolved_model,
                system: req.system.clone(),
                prompt: req.prompt.clone(),
                api_key_env,
                secret_ref,
            }
        }
        ProviderKind::OpenResearch => {
            let endpoint = profile
                .and_then(|p| p.endpoint.clone())
                .or_else(|| env::var("OPEN_RESEARCH_BASE_URL").ok())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "https://api.freeinference.org/v1/chat/completions".to_string());
            let resolved_model = model
                .clone()
                .unwrap_or_else(|| "deepseek-ai/DeepSeek-R1".to_string());
            let api_key_env = profile
                .and_then(|p| p.api_key_env.clone())
                .or_else(|| Some("OPEN_RESEARCH_API_KEY".to_string()));
            let secret_ref = profile.and_then(|p| p.secret_ref.clone());
            TransportKind::OpenAiHttp {
                endpoint,
                model: resolved_model,
                system: req.system.clone(),
                prompt: req.prompt.clone(),
                api_key_env,
                secret_ref,
            }
        }
        ProviderKind::Posix => {
            env_map.insert("CBASH_FORMAT".to_string(), req.format.as_str().to_string());
            if let Some(m) = &model {
                env_map.insert("CBASH_MODEL".to_string(), m.clone());
            }
            if let Some(client) = &req.client_tool {
                env_map.insert("CBASH_CLIENT".to_string(), client.clone());
            }
            let mut args = vec![
                "run".to_string(),
                "-f".to_string(),
                req.format.as_str().to_string(),
            ];
            if let Some(m) = &model {
                args.push("-m".to_string());
                args.push(m.clone());
            }
            if let Some(sess) = &req.session {
                args.push("-s".to_string());
                args.push(sess.clone());
            }
            if req.continue_session {
                args.push("-c".to_string());
            }
            if let Some(cwd) = &req.cwd {
                args.push("-C".to_string());
                args.push(cwd.to_string_lossy().into_owned());
            }
            for dir in &req.add_dirs {
                args.push("--add-dir".to_string());
                args.push(dir.to_string_lossy().into_owned());
            }
            if let Some(sys) = &req.system {
                args.push("--system".to_string());
                args.push(sys.clone());
            }
            if let Some(perm) = req.permission {
                args.push("--permission".to_string());
                args.push(perm.as_str().to_string());
            }
            if let Some(timeout) = req.timeout_secs {
                args.push("--timeout".to_string());
                args.push(timeout.to_string());
            }
            if let Some(client) = &req.client_tool {
                args.push("--client".to_string());
                args.push(client.clone());
            }
            args.extend(extra_args);
            args.push("--".to_string());
            args.push(req.prompt.clone());
            TransportKind::Subprocess { program, args }
        }
    };

    Ok(InvocationPlan {
        profile: req.profile_name.clone(),
        provider: req.provider,
        account_tier: req.account_tier,
        model,
        transport,
        env: env_map,
        cwd: req.cwd.clone(),
        timeout_secs: req.timeout_secs,
    })
}

#[derive(Debug, Clone)]
pub struct ChatRequest {
    pub profile_name: Option<String>,
    pub provider: ProviderKind,
    pub account_tier: AccountTier,
    pub model: Option<String>,
    pub session: Option<String>,
    pub continue_session: bool,
    pub cwd: Option<PathBuf>,
    pub permission: Option<PermissionMode>,
}

pub fn compile_chat_plan(
    req: &ChatRequest,
    profile: Option<&ProfileConfig>,
) -> Result<InvocationPlan, SpecError> {
    if matches!(
        req.provider,
        ProviderKind::Local
            | ProviderKind::Huggingface
            | ProviderKind::Openrouter
            | ProviderKind::OpenResearch
    ) {
        return Err(SpecError::Unsupported(format!(
            "interactive chat is not supported for HTTP-only '{}' provider",
            req.provider.as_str()
        )));
    }
    let desc = descriptor(req.provider);
    check_feature_support(
        desc,
        req.session.as_deref(),
        req.continue_session,
        None,
        req.permission,
        &[],
    )?;

    let env_map = build_profile_env(req.provider, profile);
    let model = req
        .model
        .clone()
        .or_else(|| profile.and_then(|p| p.model.clone()));
    let program = profile
        .and_then(|p| p.binary.clone())
        .unwrap_or_else(|| desc.default_binary.to_string());
    let extra_args = profile.map(|p| p.extra_args.clone()).unwrap_or_default();

    let mut args = Vec::new();
    match req.provider {
        ProviderKind::Claude => {
            if let Some(m) = &model {
                args.push("--model".to_string());
                args.push(m.clone());
            }
            if let Some(sess) = &req.session {
                args.push("--resume".to_string());
                args.push(sess.clone());
            }
            if req.continue_session {
                args.push("--continue".to_string());
            }
            if let Some(perm) = req.permission {
                match perm {
                    PermissionMode::Ask => {
                        args.push("--permission-mode".to_string());
                        args.push("default".to_string());
                    }
                    PermissionMode::Auto => {
                        args.push("--permission-mode".to_string());
                        args.push("acceptEdits".to_string());
                    }
                    PermissionMode::Readonly => {
                        args.push("--permission-mode".to_string());
                        args.push("plan".to_string());
                    }
                    PermissionMode::Yolo => {
                        args.push("--dangerously-skip-permissions".to_string());
                    }
                }
            }
        }
        ProviderKind::Codex => {
            if let Some(m) = &model {
                args.push("-m".to_string());
                args.push(m.clone());
            }
            if let Some(cwd) = &req.cwd {
                args.push("-C".to_string());
                args.push(cwd.to_string_lossy().into_owned());
            }
            if let Some(perm) = req.permission {
                match perm {
                    PermissionMode::Ask => {
                        args.push("--sandbox".to_string());
                        args.push("workspace-write".to_string());
                    }
                    PermissionMode::Auto => args.push("--full-auto".to_string()),
                    PermissionMode::Readonly => {
                        args.push("--sandbox".to_string());
                        args.push("read-only".to_string());
                    }
                    PermissionMode::Yolo => {
                        args.push("--dangerously-bypass-approvals-and-sandbox".to_string());
                    }
                }
            }
        }
        ProviderKind::Grok => {
            if let Some(m) = &model {
                args.push("-m".to_string());
                args.push(m.clone());
            }
        }
        ProviderKind::Gemini => {
            if let Some(m) = &model {
                args.push("-m".to_string());
                args.push(m.clone());
            }
            if let Some(sess) = &req.session {
                args.push("--resume".to_string());
                args.push(sess.clone());
            } else if req.continue_session {
                args.push("--resume".to_string());
                args.push("latest".to_string());
            }
            if let Some(perm) = req.permission {
                match perm {
                    PermissionMode::Ask | PermissionMode::Readonly => {
                        args.push("--approval-mode".to_string());
                        args.push("default".to_string());
                    }
                    PermissionMode::Auto => {
                        args.push("--approval-mode".to_string());
                        args.push("auto_edit".to_string());
                    }
                    PermissionMode::Yolo => args.push("--yolo".to_string()),
                }
            }
        }
        ProviderKind::Opencode => {
            if let Some(m) = &model {
                args.push("-m".to_string());
                args.push(m.clone());
            }
            if let Some(sess) = &req.session {
                args.push("-s".to_string());
                args.push(sess.clone());
            }
            if req.continue_session {
                args.push("-c".to_string());
            }
        }
        ProviderKind::Ollama => {
            args.push("run".to_string());
            args.push(model.clone().unwrap_or_else(|| "llama3.2".to_string()));
        }
        ProviderKind::Posix => {
            args.push("chat".to_string());
            if let Some(m) = &model {
                args.push("-m".to_string());
                args.push(m.clone());
            }
        }
        ProviderKind::Local
        | ProviderKind::Huggingface
        | ProviderKind::Openrouter
        | ProviderKind::OpenResearch => unreachable!(),
    }
    args.extend(extra_args);

    Ok(InvocationPlan {
        profile: req.profile_name.clone(),
        provider: req.provider,
        account_tier: req.account_tier,
        model,
        transport: TransportKind::Subprocess { program, args },
        env: env_map,
        cwd: req.cwd.clone(),
        timeout_secs: None,
    })
}
