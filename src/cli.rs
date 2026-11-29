use crate::brand;
use crate::compute::{
    compile_compute_plan, compute_profile_available, compute_provider_capabilities,
    execute_compute_plan, ComputeOutputFormat, ComputeRunRequest,
};
use crate::config::{
    default_profile_config_dir, init_detected_config_with_index, resolve_config_path,
    state_dir_for_config, ComputeProfile, Config, ProfileConfig,
};
use crate::conformance::run_conformance;
use crate::domain::{
    redact_env, AccountTier, CapabilitiesDoc, ComputeKind, ComputeProfileCapability,
    ComputeProviderCapability, ExitCode, FreeModelCapability, OutputFormat, PermissionMode,
    PlatformInfo, ProfileCapability, ProviderKind, RunErrorDetail, RunRequest, RunResult,
    SpecError, StreamEvent, ToolInfo, VaultCapability, SPEC_VERSION, TOOL_NAME, TOOL_VERSION,
};
use crate::path_index::PathIndex;
use crate::providers::{
    compile_chat_plan, compile_plan, free_catalog_capabilities, profile_available_with_index,
    provider_capabilities_with_index, supports_directory_isolation, ChatRequest,
};
use crate::runner::{execute_and_emit, run_interactive_chat};
use crate::telemetry::{build_record, record_run, remote_enabled, sample_payload, summarize_stats};
use crate::vault;
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use std::collections::BTreeMap;
use std::env;
use std::io::{self, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(
    name = "cbash",
    version,
    about = "POSIX CLI contract, multi-account AI & compute hub, free inference catalog, encrypted vault, and conformance suite"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Execute one prompt and exit with a semantic CBASH-1 status code
    Run(RunArgs),
    /// Launch an interactive session using a profile's isolated environment
    Chat(ChatArgs),
    /// Manage isolated multi-account provider profiles
    Profile(ProfileArgs),
    /// List built-in free open-model inference endpoints and check readiness
    Free(FreeArgs),
    /// Manage and invoke isolated compute and sandbox accounts
    Compute(ComputeArgs),
    /// Initialize and manage locally encrypted inference keys and secrets
    Vault(VaultArgs),
    /// Emit spec version, supported providers, free models, compute backends, and vault status
    Capabilities(CapabilitiesArgs),
    /// Inspect installed provider CLIs, compute CLIs, vault status, and terminal readiness
    Doctor(DoctorArgs),
    /// Auto-detect installed AI CLIs and free endpoints to generate config.toml
    Init(InitArgs),
    /// Show local usage counters or inspect opt-in anonymized telemetry payloads
    Stats(StatsArgs),
    /// Run black-box CBASH-1 conformance checks against any target executable
    Conformance(ConformanceArgs),
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(short = 'P', long = "profile", env = "CBASH_PROFILE")]
    pub profile: Option<String>,
    #[arg(short = 'p', long = "provider", env = "CBASH_PROVIDER")]
    pub provider: Option<ProviderKind>,
    #[arg(short = 'm', long = "model", env = "CBASH_MODEL")]
    pub model: Option<String>,
    #[arg(short = 'f', long = "format", env = "CBASH_FORMAT")]
    pub format: Option<OutputFormat>,
    #[arg(short = 's', long = "session", env = "CBASH_SESSION")]
    pub session: Option<String>,
    #[arg(short = 'c', long = "continue")]
    pub continue_session: bool,
    #[arg(short = 'C', long = "cwd")]
    pub cwd: Option<PathBuf>,
    #[arg(long = "add-dir")]
    pub add_dirs: Vec<PathBuf>,
    #[arg(long = "system")]
    pub system: Option<String>,
    #[arg(long = "permission", env = "CBASH_PERMISSION")]
    pub permission: Option<PermissionMode>,
    #[arg(long = "timeout", env = "CBASH_TIMEOUT")]
    pub timeout: Option<u64>,
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    #[arg(long = "client", env = "CBASH_CLIENT")]
    pub client: Option<String>,
    /// Prompt text (or `-` to read from stdin; use `--` before prompts starting with `-`)
    pub prompt: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ChatArgs {
    #[arg(short = 'P', long = "profile", env = "CBASH_PROFILE")]
    pub profile: Option<String>,
    #[arg(short = 'p', long = "provider", env = "CBASH_PROVIDER")]
    pub provider: Option<ProviderKind>,
    #[arg(short = 'm', long = "model", env = "CBASH_MODEL")]
    pub model: Option<String>,
    #[arg(short = 's', long = "session", env = "CBASH_SESSION")]
    pub session: Option<String>,
    #[arg(short = 'c', long = "continue")]
    pub continue_session: bool,
    #[arg(short = 'C', long = "cwd")]
    pub cwd: Option<PathBuf>,
    #[arg(long = "permission", env = "CBASH_PERMISSION")]
    pub permission: Option<PermissionMode>,
    #[arg(long = "dry-run")]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct ProfileArgs {
    #[command(subcommand)]
    pub action: ProfileAction,
}

#[derive(Debug, Subcommand)]
pub enum ProfileAction {
    /// List configured profiles
    List {
        #[arg(long)]
        json: bool,
    },
    /// Add or update a named subscription profile
    Add {
        id: String,
        #[arg(short = 'p', long = "provider")]
        provider: ProviderKind,
        #[arg(long = "tier", default_value = "personal")]
        tier: AccountTier,
        #[arg(short = 'm', long = "model")]
        model: Option<String>,
        #[arg(long = "binary")]
        binary: Option<String>,
        #[arg(long = "config-dir")]
        config_dir: Option<String>,
        #[arg(long = "endpoint")]
        endpoint: Option<String>,
        #[arg(long = "api-key-env")]
        api_key_env: Option<String>,
        #[arg(long = "secret-ref")]
        secret_ref: Option<String>,
        #[arg(long = "permission")]
        permission: Option<PermissionMode>,
        #[arg(long = "env")]
        env_vars: Vec<String>,
        #[arg(long = "default")]
        set_default: bool,
    },
    /// Set the default profile
    Use { id: String },
    /// Show one profile's configuration
    Show {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Remove a configured profile
    Remove { id: String },
}

#[derive(Debug, Args)]
pub struct FreeArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ComputeArgs {
    #[command(subcommand)]
    pub action: ComputeAction,
}

#[derive(Debug, Subcommand)]
pub enum ComputeAction {
    /// List configured compute accounts and supported compute backends
    List {
        #[arg(long)]
        json: bool,
    },
    /// Add or update a named compute or sandbox account profile
    Add {
        id: String,
        #[arg(short = 'b', long = "backend")]
        backend: ComputeKind,
        #[arg(long = "tier", default_value = "personal")]
        tier: AccountTier,
        #[arg(long = "target")]
        target: Option<String>,
        #[arg(long = "namespace")]
        namespace: Option<String>,
        #[arg(long = "partition")]
        partition: Option<String>,
        #[arg(long = "gpu")]
        gpu: Option<String>,
        #[arg(long = "image")]
        image: Option<String>,
        #[arg(long = "endpoint")]
        endpoint: Option<String>,
        #[arg(long = "api-key-env")]
        api_key_env: Option<String>,
        #[arg(long = "secret-ref")]
        secret_ref: Option<String>,
        #[arg(long = "config-dir")]
        config_dir: Option<String>,
        #[arg(long = "env")]
        env_vars: Vec<String>,
        #[arg(long = "default")]
        set_default: bool,
    },
    /// Set the default compute account
    Use { id: String },
    /// Show one compute account's configuration
    Show {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Remove a configured compute account
    Remove { id: String },
    /// Compile and run a command on a configured compute account
    Run {
        #[arg(
            short = 'C',
            long = "compute",
            visible_alias = "profile",
            env = "CBASH_COMPUTE"
        )]
        profile: Option<String>,
        #[arg(long = "gpu")]
        gpu: Option<String>,
        #[arg(long = "image")]
        image: Option<String>,
        #[arg(long = "namespace")]
        namespace: Option<String>,
        #[arg(long = "partition")]
        partition: Option<String>,
        #[arg(long = "cwd")]
        cwd: Option<PathBuf>,
        #[arg(long = "timeout", env = "CBASH_TIMEOUT")]
        timeout: Option<u64>,
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(short = 'f', long = "format", default_value = "text")]
        format: ComputeOutputFormat,
        /// Command and arguments to execute (use `--` before backend command flags)
        command: Vec<String>,
    },
}

#[derive(Debug, Args)]
pub struct VaultArgs {
    #[command(subcommand)]
    pub action: VaultAction,
}

#[derive(Debug, Subcommand)]
pub enum VaultAction {
    /// Initialize a new encrypted local vault
    Init {
        #[arg(long = "passphrase-env", default_value = "CBASH_VAULT_PASSPHRASE")]
        passphrase_env: String,
        #[arg(long = "passphrase-stdin")]
        passphrase_stdin: bool,
        #[arg(long)]
        force: bool,
    },
    /// Store or update an encrypted secret in the vault
    Set {
        key: String,
        #[arg(long = "from-env")]
        from_env: Option<String>,
        #[arg(long = "value-stdin")]
        value_stdin: bool,
        #[arg(long = "passphrase-env", default_value = "CBASH_VAULT_PASSPHRASE")]
        passphrase_env: String,
    },
    /// List stored secret key names without revealing values
    List {
        #[arg(long)]
        json: bool,
        #[arg(long = "passphrase-env", default_value = "CBASH_VAULT_PASSPHRASE")]
        passphrase_env: String,
    },
    /// Remove a secret from the vault
    Remove {
        key: String,
        #[arg(long = "passphrase-env", default_value = "CBASH_VAULT_PASSPHRASE")]
        passphrase_env: String,
    },
    /// Show vault initialization and cryptographic metadata without unlocking
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct CapabilitiesArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    #[arg(long)]
    pub force: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct StatsArgs {
    #[arg(long)]
    pub json: bool,
    #[arg(long = "inspect-payload")]
    pub inspect_payload: bool,
}

#[derive(Debug, Args)]
pub struct ConformanceArgs {
    pub executable: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct ProfileListItem {
    id: String,
    provider: ProviderKind,
    account_tier: AccountTier,
    model: Option<String>,
    config_dir: Option<String>,
    endpoint: Option<String>,
    api_key_env: Option<String>,
    secret_ref: Option<String>,
    default: bool,
    available: bool,
}

#[derive(Debug, Serialize)]
struct ProfileListDoc {
    default_profile: Option<String>,
    profiles: Vec<ProfileListItem>,
}

#[derive(Debug, Serialize)]
struct ProfileShowDoc {
    id: String,
    default: bool,
    provider: ProviderKind,
    account_tier: AccountTier,
    model: Option<String>,
    binary: Option<String>,
    config_dir: Option<String>,
    endpoint: Option<String>,
    api_key_env: Option<String>,
    secret_ref: Option<String>,
    permission: Option<PermissionMode>,
    env: BTreeMap<String, String>,
    extra_args: Vec<String>,
    available: bool,
}

#[derive(Debug, Serialize)]
struct FreeListDoc {
    free_models: Vec<FreeModelCapability>,
}

#[derive(Debug, Serialize)]
struct ComputeListItem {
    id: String,
    backend: ComputeKind,
    account_tier: AccountTier,
    target: Option<String>,
    namespace: Option<String>,
    partition: Option<String>,
    gpu: Option<String>,
    image: Option<String>,
    endpoint: Option<String>,
    api_key_env: Option<String>,
    secret_ref: Option<String>,
    default: bool,
    available: bool,
}

#[derive(Debug, Serialize)]
struct ComputeListDoc {
    default_compute: Option<String>,
    profiles: Vec<ComputeListItem>,
    providers: Vec<ComputeProviderCapability>,
}

#[derive(Debug, Serialize)]
struct ComputeShowDoc {
    id: String,
    default: bool,
    backend: ComputeKind,
    account_tier: AccountTier,
    target: Option<String>,
    namespace: Option<String>,
    partition: Option<String>,
    gpu: Option<String>,
    image: Option<String>,
    endpoint: Option<String>,
    api_key_env: Option<String>,
    secret_ref: Option<String>,
    config_dir: Option<String>,
    env: BTreeMap<String, String>,
    available: bool,
}

#[derive(Debug, Serialize)]
struct VaultStatusDoc {
    initialized: bool,
    path: String,
    cipher: String,
    kdf: String,
}

#[derive(Debug, Serialize)]
struct VaultListDoc {
    keys: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    config_path: String,
    config_exists: bool,
    default_profile: Option<String>,
    default_compute: Option<String>,
    stdout_is_tty: bool,
    stderr_is_tty: bool,
    no_color: bool,
    remote_telemetry_enabled: bool,
    vault: VaultCapability,
    providers: Vec<crate::domain::ProviderCapability>,
    profiles: Vec<ProfileCapability>,
    free_models: Vec<FreeModelCapability>,
    compute_providers: Vec<ComputeProviderCapability>,
    compute_profiles: Vec<ComputeProfileCapability>,
}

#[derive(Debug, Serialize)]
struct InitReport {
    config_path: String,
    detected_providers: Vec<ProviderKind>,
    default_profile: Option<String>,
    profile_count: usize,
}

pub fn run_cli(cli: Cli) -> ExitCode {
    let config_path = resolve_config_path();
    let state_dir = state_dir_for_config(&config_path);

    match cli.command {
        Command::Run(args) => handle_run(args, &config_path, &state_dir),
        Command::Chat(args) => handle_chat(args, &config_path),
        Command::Profile(args) => handle_profile(args, &config_path),
        Command::Free(args) => handle_free(args),
        Command::Compute(args) => handle_compute(args, &config_path, &state_dir),
        Command::Vault(args) => handle_vault(args, &state_dir),
        Command::Capabilities(args) => handle_capabilities(args, &config_path, &state_dir),
        Command::Doctor(args) => handle_doctor(args, &config_path, &state_dir),
        Command::Init(args) => handle_init(args, &config_path),
        Command::Stats(args) => handle_stats(args, &config_path, &state_dir),
        Command::Conformance(args) => handle_conformance(args),
    }
}

fn resolve_prompt(positional: &[String]) -> Result<String, SpecError> {
    let stdin_is_tty = io::stdin().is_terminal();
    let explicit_stdin = positional.len() == 1 && positional[0] == "-";

    let read_stdin = || -> Result<String, SpecError> {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|err| SpecError::General(format!("failed to read stdin: {err}")))?;
        Ok(buf.replace("\r\n", "\n"))
    };

    let combined = if explicit_stdin {
        read_stdin()?
    } else if positional.is_empty() {
        if stdin_is_tty {
            return Err(SpecError::Usage(
                "missing prompt; pass a prompt argument or pipe stdin".to_string(),
            ));
        }
        read_stdin()?
    } else {
        let arg_prompt = positional.join(" ");
        if !stdin_is_tty {
            let stdin_raw = read_stdin()?;
            let stdin_trimmed = stdin_raw.trim_end_matches('\n');
            if !stdin_trimmed.is_empty() {
                format!("{stdin_trimmed}\n\n{arg_prompt}")
            } else {
                arg_prompt
            }
        } else {
            arg_prompt
        }
    };

    if combined.trim().is_empty() {
        return Err(SpecError::Usage(
            "empty prompt; pass a non-empty prompt or pipe stdin".to_string(),
        ));
    }
    Ok(combined)
}

fn select_profile_and_provider(
    config: &Config,
    profile_arg: Option<String>,
    provider_arg: Option<ProviderKind>,
) -> Result<
    (
        Option<String>,
        Option<ProfileConfig>,
        ProviderKind,
        AccountTier,
    ),
    SpecError,
> {
    if let Some(name) = profile_arg {
        let prof = config
            .profiles
            .get(&name)
            .cloned()
            .ok_or_else(|| SpecError::Config(format!("profile '{name}' not found")))?;
        let provider = provider_arg.unwrap_or(prof.provider);
        let tier = prof.account_tier;
        return Ok((Some(name), Some(prof), provider, tier));
    }

    if let Some(provider) = provider_arg {
        let tier = match provider {
            ProviderKind::Ollama | ProviderKind::Local => AccountTier::Local,
            ProviderKind::Huggingface | ProviderKind::Openrouter | ProviderKind::OpenResearch => {
                AccountTier::Free
            }
            _ => AccountTier::Other,
        };
        return Ok((None, None, provider, tier));
    }

    if let Some(default_name) = &config.default_profile {
        let prof = config.profiles.get(default_name).cloned().ok_or_else(|| {
            SpecError::Config(format!(
                "default_profile '{default_name}' does not exist in config"
            ))
        })?;
        let provider = prof.provider;
        let tier = prof.account_tier;
        return Ok((Some(default_name.clone()), Some(prof), provider, tier));
    }

    Err(SpecError::Usage(
        "specify --profile, --provider, or configure a default_profile (run `cbash init`)"
            .to_string(),
    ))
}

fn emit_preflight_error(
    format: OutputFormat,
    profile: Option<&str>,
    provider: Option<ProviderKind>,
    model: Option<&str>,
    err: &SpecError,
) -> ExitCode {
    let code = err.exit_code();
    let run_id = Uuid::new_v4().to_string();
    let mut stdout = BufWriter::new(io::stdout().lock());
    let mut stderr = io::stderr().lock();

    match format {
        OutputFormat::Text => {
            let _ = writeln!(stderr, "{}: {err}", code.name());
        }
        OutputFormat::Json => {
            let res = RunResult {
                spec: SPEC_VERSION.to_string(),
                run_id,
                profile: profile.map(str::to_string),
                provider: provider
                    .map(|p| p.as_str().to_string())
                    .unwrap_or_else(|| "unknown".to_string()),
                model: model.map(str::to_string),
                text: String::new(),
                exit_code: code.code(),
                duration_ms: 0,
                dry_run: None,
                plan: None,
                usage: None,
                error: Some(RunErrorDetail {
                    code: code.name().to_string(),
                    message: err.to_string(),
                }),
            };
            if let Ok(line) = serde_json::to_string(&res) {
                let _ = writeln!(stdout, "{line}");
            }
        }
        OutputFormat::Ndjson => {
            let prov = provider.unwrap_or(ProviderKind::Posix);
            let start = StreamEvent::start(&run_id, profile, prov, model);
            let err_ev =
                StreamEvent::error(&run_id, profile, prov, model, code.name(), err.to_string());
            let done = StreamEvent::done(&run_id, profile, prov, model, code, 0);
            let _ = writeln!(stdout, "{}", serde_json::to_string(&start).unwrap());
            let _ = writeln!(stdout, "{}", serde_json::to_string(&err_ev).unwrap());
            let _ = writeln!(stdout, "{}", serde_json::to_string(&done).unwrap());
        }
    }
    let _ = stdout.flush();
    let _ = stderr.flush();
    code
}

fn handle_run(
    args: RunArgs,
    config_path: &std::path::Path,
    state_dir: &std::path::Path,
) -> ExitCode {
    let format = args.format.unwrap_or(OutputFormat::Text);

    if args.timeout == Some(0) {
        let err = SpecError::Usage("--timeout must be a positive integer".to_string());
        return emit_preflight_error(
            format,
            args.profile.as_deref(),
            args.provider,
            args.model.as_deref(),
            &err,
        );
    }

    let config = match Config::load(config_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            return emit_preflight_error(
                format,
                args.profile.as_deref(),
                args.provider,
                args.model.as_deref(),
                &err,
            );
        }
    };

    let (profile_name, profile_cfg, provider, account_tier) =
        match select_profile_and_provider(&config, args.profile, args.provider) {
            Ok(v) => v,
            Err(err) => {
                return emit_preflight_error(format, None, None, args.model.as_deref(), &err);
            }
        };

    let prompt = match resolve_prompt(&args.prompt) {
        Ok(p) => p,
        Err(err) => {
            return emit_preflight_error(
                format,
                profile_name.as_deref(),
                Some(provider),
                args.model.as_deref(),
                &err,
            );
        }
    };

    let permission = args
        .permission
        .or_else(|| profile_cfg.as_ref().and_then(|p| p.permission));
    let model = args
        .model
        .or_else(|| profile_cfg.as_ref().and_then(|p| p.model.clone()));
    let client_tool = args.client.or_else(|| Some("cbash-cli".to_string()));

    let req = RunRequest {
        prompt,
        profile_name: profile_name.clone(),
        provider,
        account_tier,
        model: model.clone(),
        format,
        session: args.session,
        continue_session: args.continue_session,
        cwd: args.cwd,
        add_dirs: args.add_dirs,
        system: args.system,
        permission,
        timeout_secs: args.timeout,
        dry_run: args.dry_run,
        client_tool: client_tool.clone(),
    };

    let plan = match compile_plan(&req, profile_cfg.as_ref()) {
        Ok(p) => p,
        Err(err) => {
            return emit_preflight_error(
                format,
                profile_name.as_deref(),
                Some(provider),
                model.as_deref(),
                &err,
            );
        }
    };

    let mut stdout = BufWriter::new(io::stdout().lock());
    let mut stderr = io::stderr().lock();
    let outcome = match execute_and_emit(&req, &plan, state_dir, &mut stdout, &mut stderr) {
        Ok(o) => o,
        Err(err) => {
            let _ = writeln!(stderr, "I/O error: {err}");
            return ExitCode::GeneralError;
        }
    };

    if !outcome.dry_run {
        if let Ok(record) = build_record(
            state_dir,
            plan.provider,
            plan.model.as_deref(),
            plan.account_tier,
            outcome.exit_code,
            outcome.duration_ms,
            req.prompt.len() as u64,
            outcome.text.len() as u64,
            req.format,
            client_tool.as_deref(),
        ) {
            record_run(state_dir, &config.telemetry, &record);
        }
    }

    outcome.exit_code
}

fn handle_chat(args: ChatArgs, config_path: &std::path::Path) -> ExitCode {
    let config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    let (profile_name, profile_cfg, provider, account_tier) =
        match select_profile_and_provider(&config, args.profile, args.provider) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("{err}");
                return err.exit_code();
            }
        };

    let permission = args
        .permission
        .or_else(|| profile_cfg.as_ref().and_then(|p| p.permission));
    let model = args
        .model
        .or_else(|| profile_cfg.as_ref().and_then(|p| p.model.clone()));

    let req = ChatRequest {
        profile_name,
        provider,
        account_tier,
        model,
        session: args.session,
        continue_session: args.continue_session,
        cwd: args.cwd,
        permission,
    };

    let plan = match compile_chat_plan(&req, profile_cfg.as_ref()) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    if args.dry_run {
        let redacted = plan.redacted();
        if let Ok(text) = serde_json::to_string_pretty(&redacted) {
            println!("{text}");
        }
        return ExitCode::Ok;
    }

    run_interactive_chat(&plan)
}

fn parse_env_pairs(pairs: &[String]) -> Result<BTreeMap<String, String>, SpecError> {
    let mut map = BTreeMap::new();
    for item in pairs {
        let Some((k, v)) = item.split_once('=') else {
            return Err(SpecError::Usage(format!(
                "invalid --env value '{item}'; expected KEY=VALUE"
            )));
        };
        if k.trim().is_empty() {
            return Err(SpecError::Usage(format!(
                "invalid --env value '{item}'; key cannot be empty"
            )));
        }
        map.insert(k.trim().to_string(), v.to_string());
    }
    Ok(map)
}

fn validate_secret_ref_arg(secret_ref: Option<&str>) -> Result<(), SpecError> {
    if let Some(sref) = secret_ref {
        let Some(key) = sref.strip_prefix("vault:") else {
            return Err(SpecError::Usage(format!(
                "invalid --secret-ref '{sref}'; expected vault:<KEY>"
            )));
        };
        if key.trim().is_empty() || key.chars().any(char::is_whitespace) {
            return Err(SpecError::Usage(format!(
                "invalid --secret-ref '{sref}'; vault key must be non-empty with no whitespace"
            )));
        }
    }
    Ok(())
}

fn write_json_pretty<T: Serialize>(value: &T) {
    let mut out = BufWriter::new(io::stdout().lock());
    if let Ok(json) = serde_json::to_string_pretty(value) {
        let _ = writeln!(out, "{json}");
        let _ = out.flush();
    }
}

fn handle_profile(args: ProfileArgs, config_path: &Path) -> ExitCode {
    let mut config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    match args.action {
        ProfileAction::List { json } => {
            let index = PathIndex::from_env();
            let items: Vec<ProfileListItem> = config
                .profiles
                .iter()
                .map(|(id, p)| ProfileListItem {
                    id: id.clone(),
                    provider: p.provider,
                    account_tier: p.account_tier,
                    model: p.model.clone(),
                    config_dir: p.config_dir.clone(),
                    endpoint: p.endpoint.clone(),
                    api_key_env: p.api_key_env.clone(),
                    secret_ref: p.secret_ref.clone(),
                    default: config.default_profile.as_deref() == Some(id.as_str()),
                    available: profile_available_with_index(p, &index),
                })
                .collect();
            if json {
                let doc = ProfileListDoc {
                    default_profile: config.default_profile.clone(),
                    profiles: items,
                };
                write_json_pretty(&doc);
            } else if items.is_empty() {
                println!("No profiles configured. Run `cbash init` or `cbash profile add`.");
            } else {
                let mut out = BufWriter::new(io::stdout().lock());
                for item in &items {
                    let marker = if item.default { "*" } else { " " };
                    let model = item.model.as_deref().unwrap_or("-");
                    let status = if item.available { "ready" } else { "missing" };
                    let _ = writeln!(
                        out,
                        "{marker} {:<20} {:<14} {:<10} {:<28} [{status}]",
                        item.id,
                        item.provider.as_str(),
                        item.account_tier.as_str(),
                        model
                    );
                }
                let _ = out.flush();
            }
            ExitCode::Ok
        }
        ProfileAction::Add {
            id,
            provider,
            tier,
            model,
            binary,
            config_dir,
            endpoint,
            api_key_env,
            secret_ref,
            permission,
            env_vars,
            set_default,
        } => {
            if id.trim().is_empty() {
                eprintln!("profile id cannot be empty");
                return ExitCode::UsageError;
            }
            if let Err(err) = validate_secret_ref_arg(secret_ref.as_deref()) {
                eprintln!("{err}");
                return err.exit_code();
            }
            let env_map = match parse_env_pairs(&env_vars) {
                Ok(m) => m,
                Err(err) => {
                    eprintln!("{err}");
                    return err.exit_code();
                }
            };
            let resolved_config_dir = config_dir.or_else(|| {
                if supports_directory_isolation(provider)
                    && api_key_env.is_none()
                    && secret_ref.is_none()
                {
                    Some(default_profile_config_dir(config_path, &id))
                } else {
                    None
                }
            });

            config.profiles.insert(
                id.clone(),
                ProfileConfig {
                    provider,
                    account_tier: tier,
                    model,
                    binary,
                    config_dir: resolved_config_dir,
                    endpoint,
                    api_key_env,
                    secret_ref,
                    permission,
                    env: env_map,
                    extra_args: Vec::new(),
                },
            );
            if set_default || config.default_profile.is_none() {
                config.default_profile = Some(id.clone());
            }
            if let Err(err) = config.save(config_path) {
                eprintln!("{err}");
                return err.exit_code();
            }
            println!("Saved profile '{id}' to {}", config_path.display());
            ExitCode::Ok
        }
        ProfileAction::Use { id } => {
            if !config.profiles.contains_key(&id) {
                eprintln!("profile '{id}' not found");
                return ExitCode::UsageError;
            }
            config.default_profile = Some(id.clone());
            if let Err(err) = config.save(config_path) {
                eprintln!("{err}");
                return err.exit_code();
            }
            println!("Default profile set to '{id}'");
            ExitCode::Ok
        }
        ProfileAction::Show { id, json } => {
            let Some(prof) = config.profiles.get(&id) else {
                eprintln!("profile '{id}' not found");
                return ExitCode::UsageError;
            };
            let index = PathIndex::from_env();
            let doc = ProfileShowDoc {
                id: id.clone(),
                default: config.default_profile.as_deref() == Some(id.as_str()),
                provider: prof.provider,
                account_tier: prof.account_tier,
                model: prof.model.clone(),
                binary: prof.binary.clone(),
                config_dir: prof.config_dir.clone(),
                endpoint: prof.endpoint.clone(),
                api_key_env: prof.api_key_env.clone(),
                secret_ref: prof.secret_ref.clone(),
                permission: prof.permission,
                env: redact_env(&prof.env),
                extra_args: prof.extra_args.clone(),
                available: profile_available_with_index(prof, &index),
            };
            if json {
                write_json_pretty(&doc);
            } else {
                println!("profile: {}", doc.id);
                println!("default: {}", doc.default);
                println!("provider: {}", doc.provider);
                println!("account_tier: {}", doc.account_tier);
                if let Some(m) = &doc.model {
                    println!("model: {m}");
                }
                if let Some(d) = &doc.config_dir {
                    println!("config_dir: {d}");
                }
                if let Some(ep) = &doc.endpoint {
                    println!("endpoint: {ep}");
                }
                if let Some(key) = &doc.api_key_env {
                    println!("api_key_env: {key}");
                }
                if let Some(sref) = &doc.secret_ref {
                    println!("secret_ref: {sref}");
                }
                println!("available: {}", doc.available);
            }
            ExitCode::Ok
        }
        ProfileAction::Remove { id } => {
            if config.profiles.remove(&id).is_none() {
                eprintln!("profile '{id}' not found");
                return ExitCode::UsageError;
            }
            if config.default_profile.as_deref() == Some(id.as_str()) {
                config.default_profile = config.profiles.keys().next().cloned();
            }
            if let Err(err) = config.save(config_path) {
                eprintln!("{err}");
                return err.exit_code();
            }
            println!("Removed profile '{id}'");
            ExitCode::Ok
        }
    }
}

fn handle_free(args: FreeArgs) -> ExitCode {
    let index = PathIndex::from_env();
    let free_models = free_catalog_capabilities(&index);
    if args.json {
        write_json_pretty(&FreeListDoc { free_models });
    } else {
        let mut out = BufWriter::new(io::stdout().lock());
        let _ = writeln!(out, "{} free inference catalog", brand::name_for_stdout());
        for entry in &free_models {
            let status = if entry.ready {
                "ready".to_string()
            } else if let Some(var) = &entry.auth_env {
                format!("needs {var}")
            } else {
                "not installed".to_string()
            };
            let _ = writeln!(
                out,
                "  {:<24} {:<14} {:<32} [{}]",
                entry.id,
                entry.provider.as_str(),
                entry.model,
                status
            );
        }
        let _ = out.flush();
    }
    ExitCode::Ok
}

fn handle_compute(args: ComputeArgs, config_path: &Path, state_dir: &Path) -> ExitCode {
    let mut config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    match args.action {
        ComputeAction::List { json } => {
            let index = PathIndex::from_env();
            let profiles: Vec<ComputeListItem> = config
                .compute
                .iter()
                .map(|(id, c)| ComputeListItem {
                    id: id.clone(),
                    backend: c.backend,
                    account_tier: c.account_tier,
                    target: c.target.clone(),
                    namespace: c.namespace.clone(),
                    partition: c.partition.clone(),
                    gpu: c.gpu.clone(),
                    image: c.image.clone(),
                    endpoint: c.endpoint.clone(),
                    api_key_env: c.api_key_env.clone(),
                    secret_ref: c.secret_ref.clone(),
                    default: config.default_compute.as_deref() == Some(id.as_str()),
                    available: compute_profile_available(c, &index),
                })
                .collect();
            let providers = compute_provider_capabilities(&index);
            if json {
                write_json_pretty(&ComputeListDoc {
                    default_compute: config.default_compute.clone(),
                    profiles,
                    providers,
                });
            } else {
                let mut out = BufWriter::new(io::stdout().lock());
                if profiles.is_empty() {
                    let _ = writeln!(
                        out,
                        "No compute profiles configured. Run `cbash compute add <id> --backend <backend>`."
                    );
                } else {
                    let _ = writeln!(out, "Compute profiles:");
                    for item in &profiles {
                        let marker = if item.default { "*" } else { " " };
                        let target = item.target.as_deref().unwrap_or("-");
                        let status = if item.available { "ready" } else { "missing" };
                        let _ = writeln!(
                            out,
                            "{marker} {:<20} {:<16} {:<10} {:<20} [{status}]",
                            item.id,
                            item.backend.as_str(),
                            item.account_tier.as_str(),
                            target
                        );
                    }
                }
                let _ = writeln!(out, "Compute backends:");
                for prov in &providers {
                    let mark = if prov.installed { "ok" } else { "--" };
                    let _ = writeln!(
                        out,
                        "  [{mark}] {:<16} {:<11} binary={}",
                        prov.id.as_str(),
                        prov.category.as_str(),
                        prov.binary
                    );
                }
                let _ = out.flush();
            }
            ExitCode::Ok
        }
        ComputeAction::Add {
            id,
            backend,
            tier,
            target,
            namespace,
            partition,
            gpu,
            image,
            endpoint,
            api_key_env,
            secret_ref,
            config_dir,
            env_vars,
            set_default,
        } => {
            if id.trim().is_empty() {
                eprintln!("compute profile id cannot be empty");
                return ExitCode::UsageError;
            }
            if let Err(err) = validate_secret_ref_arg(secret_ref.as_deref()) {
                eprintln!("{err}");
                return err.exit_code();
            }
            let env_map = match parse_env_pairs(&env_vars) {
                Ok(m) => m,
                Err(err) => {
                    eprintln!("{err}");
                    return err.exit_code();
                }
            };
            config.compute.insert(
                id.clone(),
                ComputeProfile {
                    backend,
                    account_tier: tier,
                    target,
                    namespace,
                    partition,
                    gpu,
                    image,
                    endpoint,
                    api_key_env,
                    secret_ref,
                    config_dir,
                    env: env_map,
                },
            );
            if set_default || config.default_compute.is_none() {
                config.default_compute = Some(id.clone());
            }
            if let Err(err) = config.save(config_path) {
                eprintln!("{err}");
                return err.exit_code();
            }
            println!("Saved compute profile '{id}' to {}", config_path.display());
            ExitCode::Ok
        }
        ComputeAction::Use { id } => {
            if !config.compute.contains_key(&id) {
                eprintln!("compute profile '{id}' not found");
                return ExitCode::UsageError;
            }
            config.default_compute = Some(id.clone());
            if let Err(err) = config.save(config_path) {
                eprintln!("{err}");
                return err.exit_code();
            }
            println!("Default compute profile set to '{id}'");
            ExitCode::Ok
        }
        ComputeAction::Show { id, json } => {
            let Some(prof) = config.compute.get(&id) else {
                eprintln!("compute profile '{id}' not found");
                return ExitCode::UsageError;
            };
            let index = PathIndex::from_env();
            let doc = ComputeShowDoc {
                id: id.clone(),
                default: config.default_compute.as_deref() == Some(id.as_str()),
                backend: prof.backend,
                account_tier: prof.account_tier,
                target: prof.target.clone(),
                namespace: prof.namespace.clone(),
                partition: prof.partition.clone(),
                gpu: prof.gpu.clone(),
                image: prof.image.clone(),
                endpoint: prof.endpoint.clone(),
                api_key_env: prof.api_key_env.clone(),
                secret_ref: prof.secret_ref.clone(),
                config_dir: prof.config_dir.clone(),
                env: redact_env(&prof.env),
                available: compute_profile_available(prof, &index),
            };
            if json {
                write_json_pretty(&doc);
            } else {
                println!("compute: {}", doc.id);
                println!("default: {}", doc.default);
                println!("backend: {}", doc.backend);
                println!("account_tier: {}", doc.account_tier);
                if let Some(t) = &doc.target {
                    println!("target: {t}");
                }
                if let Some(ns) = &doc.namespace {
                    println!("namespace: {ns}");
                }
                if let Some(p) = &doc.partition {
                    println!("partition: {p}");
                }
                if let Some(g) = &doc.gpu {
                    println!("gpu: {g}");
                }
                if let Some(img) = &doc.image {
                    println!("image: {img}");
                }
                if let Some(ep) = &doc.endpoint {
                    println!("endpoint: {ep}");
                }
                if let Some(key) = &doc.api_key_env {
                    println!("api_key_env: {key}");
                }
                if let Some(sref) = &doc.secret_ref {
                    println!("secret_ref: {sref}");
                }
                println!("available: {}", doc.available);
            }
            ExitCode::Ok
        }
        ComputeAction::Remove { id } => {
            if config.compute.remove(&id).is_none() {
                eprintln!("compute profile '{id}' not found");
                return ExitCode::UsageError;
            }
            if config.default_compute.as_deref() == Some(id.as_str()) {
                config.default_compute = config.compute.keys().next().cloned();
            }
            if let Err(err) = config.save(config_path) {
                eprintln!("{err}");
                return err.exit_code();
            }
            println!("Removed compute profile '{id}'");
            ExitCode::Ok
        }
        ComputeAction::Run {
            profile,
            gpu,
            image,
            namespace,
            partition,
            cwd,
            timeout,
            dry_run,
            format,
            command,
        } => {
            if timeout == Some(0) {
                eprintln!("USAGE_ERROR: --timeout must be a positive integer");
                return ExitCode::UsageError;
            }
            let Some(profile_id) = profile.or_else(|| config.default_compute.clone()) else {
                eprintln!("USAGE_ERROR: specify -C <compute-profile> or configure default_compute");
                return ExitCode::UsageError;
            };
            let Some(compute_cfg) = config.compute.get(&profile_id) else {
                eprintln!("USAGE_ERROR: compute profile '{profile_id}' not found");
                return ExitCode::UsageError;
            };
            let req = ComputeRunRequest {
                command,
                gpu,
                image,
                namespace,
                partition,
                cwd,
                timeout_secs: timeout,
                dry_run,
                format,
            };
            let plan = match compile_compute_plan(&profile_id, compute_cfg, &req) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("{}: {err}", err.exit_code().name());
                    return err.exit_code();
                }
            };
            let mut stdout = BufWriter::new(io::stdout().lock());
            let mut stderr = io::stderr().lock();
            match execute_compute_plan(&plan, &req, state_dir, &mut stdout, &mut stderr) {
                Ok(code) => code,
                Err(err) => {
                    let _ = writeln!(stderr, "I/O error: {err}");
                    ExitCode::GeneralError
                }
            }
        }
    }
}

fn read_vault_passphrase(
    passphrase_env: &str,
    passphrase_stdin: bool,
) -> Result<Zeroizing<String>, SpecError> {
    if passphrase_stdin {
        let mut buf = Zeroizing::new(String::new());
        io::stdin().read_to_string(&mut buf).map_err(|err| {
            SpecError::General(format!("failed to read passphrase from stdin: {err}"))
        })?;
        let trimmed = Zeroizing::new(buf.trim_end_matches(['\r', '\n']).to_string());
        if trimmed.is_empty() {
            return Err(SpecError::Auth(
                "vault passphrase from stdin cannot be empty".to_string(),
            ));
        }
        return Ok(trimmed);
    }

    let raw = Zeroizing::new(env::var(passphrase_env).map_err(|_| {
        SpecError::Auth(format!(
            "vault passphrase not set in environment variable '{passphrase_env}'"
        ))
    })?);
    if raw.is_empty() {
        return Err(SpecError::Auth(format!(
            "vault passphrase environment variable '{passphrase_env}' is empty"
        )));
    }
    Ok(raw)
}

fn handle_vault(args: VaultArgs, state_dir: &Path) -> ExitCode {
    match args.action {
        VaultAction::Status { json } => {
            let status = vault::vault_status(state_dir);
            let doc = VaultStatusDoc {
                initialized: status.initialized,
                path: vault::vault_path(state_dir).display().to_string(),
                cipher: status.cipher,
                kdf: status.kdf,
            };
            if json {
                write_json_pretty(&doc);
            } else {
                println!(
                    "Vault: {} ({})",
                    doc.path,
                    if doc.initialized {
                        "initialized"
                    } else {
                        "not initialized"
                    }
                );
                println!("Cipher: {}  KDF: {}", doc.cipher, doc.kdf);
            }
            ExitCode::Ok
        }
        VaultAction::Init {
            passphrase_env,
            passphrase_stdin,
            force,
        } => {
            let pass = match read_vault_passphrase(&passphrase_env, passphrase_stdin) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("{err}");
                    return err.exit_code();
                }
            };
            match vault::init_vault_with_options(state_dir, &pass, force) {
                Ok(path) => {
                    println!("Initialized encrypted vault at {}", path.display());
                    ExitCode::Ok
                }
                Err(err) => {
                    eprintln!("{err}");
                    err.exit_code()
                }
            }
        }
        VaultAction::Set {
            key,
            from_env,
            value_stdin,
            passphrase_env,
        } => {
            let pass = match read_vault_passphrase(&passphrase_env, false) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("{err}");
                    return err.exit_code();
                }
            };
            let value = if let Some(var) = from_env {
                match env::var(&var) {
                    Ok(v) => Zeroizing::new(v),
                    Err(_) => {
                        eprintln!("environment variable '{var}' is not set");
                        return ExitCode::UsageError;
                    }
                }
            } else if value_stdin || !io::stdin().is_terminal() {
                let mut buf = Zeroizing::new(String::new());
                if let Err(err) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("failed to read secret value from stdin: {err}");
                    return ExitCode::GeneralError;
                }
                Zeroizing::new(buf.trim_end_matches(['\r', '\n']).to_string())
            } else {
                eprintln!("provide secret value via --value-stdin or --from-env <VAR>");
                return ExitCode::UsageError;
            };
            if value.is_empty() {
                eprintln!("secret value cannot be empty");
                return ExitCode::UsageError;
            }
            match vault::set_secret(state_dir, &pass, &key, &value) {
                Ok(()) => {
                    println!("Stored secret '{key}' in vault");
                    ExitCode::Ok
                }
                Err(err) => {
                    eprintln!("{err}");
                    err.exit_code()
                }
            }
        }
        VaultAction::List {
            json,
            passphrase_env,
        } => {
            let pass = match read_vault_passphrase(&passphrase_env, false) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("{err}");
                    return err.exit_code();
                }
            };
            match vault::list_secret_names(state_dir, &pass) {
                Ok(keys) => {
                    if json {
                        write_json_pretty(&VaultListDoc { keys });
                    } else if keys.is_empty() {
                        println!("Vault is empty.");
                    } else {
                        let mut out = BufWriter::new(io::stdout().lock());
                        for key in &keys {
                            let _ = writeln!(out, "{key}");
                        }
                        let _ = out.flush();
                    }
                    ExitCode::Ok
                }
                Err(err) => {
                    eprintln!("{err}");
                    err.exit_code()
                }
            }
        }
        VaultAction::Remove {
            key,
            passphrase_env,
        } => {
            let pass = match read_vault_passphrase(&passphrase_env, false) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("{err}");
                    return err.exit_code();
                }
            };
            match vault::remove_secret(state_dir, &pass, &key) {
                Ok(true) => {
                    println!("Removed secret '{key}' from vault");
                    ExitCode::Ok
                }
                Ok(false) => {
                    eprintln!("secret '{key}' not found in vault");
                    ExitCode::UsageError
                }
                Err(err) => {
                    eprintln!("{err}");
                    err.exit_code()
                }
            }
        }
    }
}

fn build_capabilities(config: &Config, state_dir: &Path, index: &PathIndex) -> CapabilitiesDoc {
    let profiles = config
        .profiles
        .iter()
        .map(|(id, p)| ProfileCapability {
            id: id.clone(),
            provider: p.provider,
            account_tier: p.account_tier,
            model: p.model.clone(),
            available: profile_available_with_index(p, index),
        })
        .collect();

    let compute_profiles = config
        .compute
        .iter()
        .map(|(id, c)| ComputeProfileCapability {
            id: id.clone(),
            backend: c.backend,
            account_tier: c.account_tier,
            target: c.target.clone(),
            available: compute_profile_available(c, index),
        })
        .collect();

    CapabilitiesDoc {
        spec_version: SPEC_VERSION.to_string(),
        tool: ToolInfo {
            name: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
        },
        platform: PlatformInfo {
            os: env::consts::OS.to_string(),
            arch: env::consts::ARCH.to_string(),
        },
        default_profile: config.default_profile.clone(),
        default_compute: config.default_compute.clone(),
        profiles,
        providers: provider_capabilities_with_index(index),
        free_models: free_catalog_capabilities(index),
        compute_profiles,
        compute_providers: compute_provider_capabilities(index),
        vault: vault::vault_status(state_dir),
    }
}

fn handle_capabilities(args: CapabilitiesArgs, config_path: &Path, state_dir: &Path) -> ExitCode {
    let config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };
    let index = PathIndex::from_env();
    let doc = build_capabilities(&config, state_dir, &index);
    if args.json {
        write_json_pretty(&doc);
    } else {
        let mut out = BufWriter::new(io::stdout().lock());
        let _ = writeln!(
            out,
            "{} {} ({}) on {}/{}",
            brand::name_for_stdout(),
            doc.tool.version,
            doc.spec_version,
            doc.platform.os,
            doc.platform.arch
        );
        let _ = writeln!(
            out,
            "Default profile: {}",
            doc.default_profile.as_deref().unwrap_or("none")
        );
        let _ = writeln!(
            out,
            "Default compute: {}",
            doc.default_compute.as_deref().unwrap_or("none")
        );
        let _ = writeln!(out, "Providers:");
        for prov in &doc.providers {
            let status = if prov.installed {
                "installed"
            } else {
                "not found"
            };
            let _ = writeln!(
                out,
                "  {:<14} ({:<8}) [{}]",
                prov.id.as_str(),
                prov.binary,
                status
            );
        }
        let _ = writeln!(out, "Free models: {}", doc.free_models.len());
        let _ = writeln!(out, "Compute backends: {}", doc.compute_providers.len());
        let _ = writeln!(
            out,
            "Vault: {} ({}/{})",
            if doc.vault.initialized {
                "initialized"
            } else {
                "not initialized"
            },
            doc.vault.cipher,
            doc.vault.kdf
        );
        let _ = writeln!(out, "Profiles: {}", doc.profiles.len());
        let _ = out.flush();
    }
    ExitCode::Ok
}

fn handle_doctor(args: DoctorArgs, config_path: &Path, state_dir: &Path) -> ExitCode {
    let config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };
    let index = PathIndex::from_env();
    let cap = build_capabilities(&config, state_dir, &index);
    let no_color = env::var_os("NO_COLOR")
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let report = DoctorReport {
        config_path: config_path.display().to_string(),
        config_exists: config_path.exists(),
        default_profile: config.default_profile.clone(),
        default_compute: config.default_compute.clone(),
        stdout_is_tty: io::stdout().is_terminal(),
        stderr_is_tty: io::stderr().is_terminal(),
        no_color,
        remote_telemetry_enabled: remote_enabled(&config.telemetry),
        vault: cap.vault,
        providers: cap.providers,
        profiles: cap.profiles,
        free_models: cap.free_models,
        compute_providers: cap.compute_providers,
        compute_profiles: cap.compute_profiles,
    };

    if args.json {
        write_json_pretty(&report);
    } else {
        let mut out = BufWriter::new(io::stdout().lock());
        let _ = writeln!(out, "{} doctor ({SPEC_VERSION})", brand::name_for_stdout());
        let _ = writeln!(
            out,
            "Config: {} ({})",
            report.config_path,
            if report.config_exists {
                "present"
            } else {
                "not created yet"
            }
        );
        let _ = writeln!(
            out,
            "Terminal: stdout_tty={} stderr_tty={} NO_COLOR={}",
            report.stdout_is_tty, report.stderr_is_tty, report.no_color
        );
        let _ = writeln!(
            out,
            "Telemetry remote upload: {}",
            if report.remote_telemetry_enabled {
                "enabled (opt-in)"
            } else {
                "disabled (default)"
            }
        );
        let _ = writeln!(
            out,
            "Vault: {} ({}/{})",
            if report.vault.initialized {
                "initialized"
            } else {
                "not initialized"
            },
            report.vault.cipher,
            report.vault.kdf
        );
        let _ = writeln!(out, "Providers:");
        for p in &report.providers {
            let mark = if p.installed { "ok" } else { "--" };
            let _ = writeln!(out, "  [{mark}] {:<14} binary={}", p.id.as_str(), p.binary);
        }
        let _ = writeln!(out, "Free inference:");
        for f in &report.free_models {
            let mark = if f.ready { "ok" } else { "--" };
            let _ = writeln!(
                out,
                "  [{mark}] {:<24} provider={} auth={}",
                f.id,
                f.provider.as_str(),
                f.auth_env.as_deref().unwrap_or("none")
            );
        }
        let _ = writeln!(out, "Compute CLIs:");
        for c in &report.compute_providers {
            let mark = if c.installed { "ok" } else { "--" };
            let _ = writeln!(
                out,
                "  [{mark}] {:<16} {:<11} binary={}",
                c.id.as_str(),
                c.category.as_str(),
                c.binary
            );
        }
        let _ = out.flush();
    }
    ExitCode::Ok
}

fn handle_init(args: InitArgs, config_path: &Path) -> ExitCode {
    let existing = if args.force {
        None
    } else {
        match Config::load(config_path) {
            Ok(c) => Some(c),
            Err(err) => {
                eprintln!("{err}");
                return err.exit_code();
            }
        }
    };

    let index = PathIndex::from_env();
    let (config, detected) = init_detected_config_with_index(config_path, existing, &index);
    if let Err(err) = config.save(config_path) {
        eprintln!("{err}");
        return err.exit_code();
    }

    let report = InitReport {
        config_path: config_path.display().to_string(),
        detected_providers: detected,
        default_profile: config.default_profile.clone(),
        profile_count: config.profiles.len(),
    };
    if args.json {
        write_json_pretty(&report);
    } else {
        println!(
            "Initialized {} config at {}",
            brand::name_for_stdout(),
            report.config_path
        );
        println!("Detected providers: {}", report.detected_providers.len());
        println!("Configured profiles: {}", report.profile_count);
    }
    ExitCode::Ok
}

fn handle_stats(args: StatsArgs, config_path: &Path, state_dir: &Path) -> ExitCode {
    if args.inspect_payload {
        match sample_payload(state_dir) {
            Ok(sample) => {
                write_json_pretty(&sample);
                return ExitCode::Ok;
            }
            Err(err) => {
                eprintln!("{err}");
                return err.exit_code();
            }
        }
    }

    let config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };
    let summary = match summarize_stats(state_dir, &config.telemetry) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    if args.json {
        write_json_pretty(&summary);
    } else {
        println!("{} local usage stats", brand::name_for_stdout());
        println!("Total runs: {}", summary.total_runs);
        println!(
            "Succeeded: {}  Failed: {}  Rate-limited: {}",
            summary.succeeded, summary.failed, summary.rate_limited
        );
        println!("Avg duration: {} ms", summary.avg_duration_ms);
        println!(
            "Remote telemetry: {}",
            if summary.remote_enabled {
                "enabled (opt-in)"
            } else {
                "disabled"
            }
        );
        if !summary.by_provider.is_empty() {
            println!("By provider:");
            for (k, v) in &summary.by_provider {
                println!("  {:<14} {}", k, v);
            }
        }
    }
    ExitCode::Ok
}

fn handle_conformance(args: ConformanceArgs) -> ExitCode {
    let report = run_conformance(&args.executable);
    if args.json {
        write_json_pretty(&report);
    } else {
        let mut out = BufWriter::new(io::stdout().lock());
        let _ = writeln!(
            out,
            "{} conformance ({}) target={}",
            brand::name_for_stdout(),
            report.spec_version,
            report.executable
        );
        for item in &report.checks {
            let status = if item.passed { "PASS" } else { "FAIL" };
            let _ = writeln!(
                out,
                "  [L{}] {status:<4} {:<34} {}",
                item.level, item.id, item.detail
            );
        }
        let passed_count = report.checks.iter().filter(|c| c.passed).count();
        let _ = writeln!(
            out,
            "Result: {passed_count}/{} checks passed ({})",
            report.checks.len(),
            if report.passed {
                "CONFORMANT"
            } else {
                "FAILED"
            }
        );
        let _ = out.flush();
    }

    if report.passed {
        ExitCode::Ok
    } else {
        ExitCode::GeneralError
    }
}
