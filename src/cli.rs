use crate::brand;
use crate::config::{
    default_profile_config_dir, init_detected_config, resolve_config_path, state_dir_for_config,
    Config, ProfileConfig,
};
use crate::conformance::run_conformance;
use crate::domain::{
    redact_env, AccountTier, CapabilitiesDoc, ExitCode, OutputFormat, PermissionMode, PlatformInfo,
    ProfileCapability, ProviderKind, RunErrorDetail, RunRequest, RunResult, SpecError, StreamEvent,
    ToolInfo, SPEC_VERSION, TOOL_NAME, TOOL_VERSION,
};
use crate::providers::{
    compile_chat_plan, compile_plan, profile_available, provider_capabilities,
    supports_directory_isolation, ChatRequest,
};
use crate::runner::{execute_and_emit, run_interactive_chat};
use crate::telemetry::{build_record, record_run, remote_enabled, sample_payload, summarize_stats};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use std::collections::BTreeMap;
use std::env;
use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "cbash",
    version,
    about = "POSIX CLI contract, multi-account hub, conformance suite, and opt-in telemetry for AI CLIs"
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
    /// Emit spec version, supported providers, and configured profiles
    Capabilities(CapabilitiesArgs),
    /// Inspect installed provider CLIs, config directories, and terminal readiness
    Doctor(DoctorArgs),
    /// Auto-detect installed AI CLIs and generate an initial config.toml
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
    permission: Option<PermissionMode>,
    env: BTreeMap<String, String>,
    extra_args: Vec<String>,
    available: bool,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    config_path: String,
    config_exists: bool,
    default_profile: Option<String>,
    stdout_is_tty: bool,
    stderr_is_tty: bool,
    no_color: bool,
    remote_telemetry_enabled: bool,
    providers: Vec<crate::domain::ProviderCapability>,
    profiles: Vec<ProfileCapability>,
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
        Command::Capabilities(args) => handle_capabilities(args, &config_path),
        Command::Doctor(args) => handle_doctor(args, &config_path),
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
        let tier = if matches!(provider, ProviderKind::Ollama | ProviderKind::Local) {
            AccountTier::Local
        } else {
            AccountTier::Other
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
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();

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

    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let outcome = match execute_and_emit(&req, &plan, &mut stdout, &mut stderr) {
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

fn handle_profile(args: ProfileArgs, config_path: &std::path::Path) -> ExitCode {
    let mut config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    match args.action {
        ProfileAction::List { json } => {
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
                    default: config.default_profile.as_deref() == Some(id.as_str()),
                    available: profile_available(p),
                })
                .collect();
            if json {
                let doc = ProfileListDoc {
                    default_profile: config.default_profile.clone(),
                    profiles: items,
                };
                println!("{}", serde_json::to_string_pretty(&doc).unwrap());
            } else if items.is_empty() {
                println!("No profiles configured. Run `cbash init` or `cbash profile add`.");
            } else {
                for item in &items {
                    let marker = if item.default { "*" } else { " " };
                    let model = item.model.as_deref().unwrap_or("-");
                    let status = if item.available { "ready" } else { "missing" };
                    println!(
                        "{marker} {:<20} {:<10} {:<10} {:<24} [{status}]",
                        item.id,
                        item.provider.as_str(),
                        item.account_tier.as_str(),
                        model
                    );
                }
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
            permission,
            env_vars,
            set_default,
        } => {
            if id.trim().is_empty() {
                eprintln!("profile id cannot be empty");
                return ExitCode::UsageError;
            }
            let env_map = match parse_env_pairs(&env_vars) {
                Ok(m) => m,
                Err(err) => {
                    eprintln!("{err}");
                    return err.exit_code();
                }
            };
            let resolved_config_dir = config_dir.or_else(|| {
                if supports_directory_isolation(provider) && api_key_env.is_none() {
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
                permission: prof.permission,
                env: redact_env(&prof.env),
                extra_args: prof.extra_args.clone(),
                available: profile_available(prof),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&doc).unwrap());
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

fn build_capabilities(config: &Config) -> CapabilitiesDoc {
    let profiles = config
        .profiles
        .iter()
        .map(|(id, p)| ProfileCapability {
            id: id.clone(),
            provider: p.provider,
            account_tier: p.account_tier,
            model: p.model.clone(),
            available: profile_available(p),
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
        profiles,
        providers: provider_capabilities(),
    }
}

fn handle_capabilities(args: CapabilitiesArgs, config_path: &std::path::Path) -> ExitCode {
    let config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };
    let doc = build_capabilities(&config);
    if args.json {
        let json = serde_json::to_string_pretty(&doc).unwrap();
        let _ = writeln!(io::stdout(), "{json}");
    } else {
        println!(
            "{} {} ({}) on {}/{}",
            brand::name_for_stdout(),
            doc.tool.version,
            doc.spec_version,
            doc.platform.os,
            doc.platform.arch
        );
        println!(
            "Default profile: {}",
            doc.default_profile.as_deref().unwrap_or("none")
        );
        println!("Providers:");
        for prov in &doc.providers {
            let status = if prov.installed {
                "installed"
            } else {
                "not found"
            };
            println!(
                "  {:<10} ({:<8}) [{}]",
                prov.id.as_str(),
                prov.binary,
                status
            );
        }
        println!("Profiles: {}", doc.profiles.len());
    }
    ExitCode::Ok
}

fn handle_doctor(args: DoctorArgs, config_path: &std::path::Path) -> ExitCode {
    let config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };
    let cap = build_capabilities(&config);
    let no_color = env::var_os("NO_COLOR")
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let report = DoctorReport {
        config_path: config_path.display().to_string(),
        config_exists: config_path.exists(),
        default_profile: config.default_profile.clone(),
        stdout_is_tty: io::stdout().is_terminal(),
        stderr_is_tty: io::stderr().is_terminal(),
        no_color,
        remote_telemetry_enabled: remote_enabled(&config.telemetry),
        providers: cap.providers,
        profiles: cap.profiles,
    };

    if args.json {
        let json = serde_json::to_string_pretty(&report).unwrap();
        let _ = writeln!(io::stdout(), "{json}");
    } else {
        println!("{} doctor ({SPEC_VERSION})", brand::name_for_stdout());
        println!(
            "Config: {} ({})",
            report.config_path,
            if report.config_exists {
                "present"
            } else {
                "not created yet"
            }
        );
        println!(
            "Terminal: stdout_tty={} stderr_tty={} NO_COLOR={}",
            report.stdout_is_tty, report.stderr_is_tty, report.no_color
        );
        println!(
            "Telemetry remote upload: {}",
            if report.remote_telemetry_enabled {
                "enabled (opt-in)"
            } else {
                "disabled (default)"
            }
        );
        println!("Providers:");
        for p in &report.providers {
            let mark = if p.installed { "ok" } else { "--" };
            println!("  [{mark}] {:<10} binary={}", p.id.as_str(), p.binary);
        }
    }
    ExitCode::Ok
}

fn handle_init(args: InitArgs, config_path: &std::path::Path) -> ExitCode {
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

    let (config, detected) = init_detected_config(config_path, existing);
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
        let json = serde_json::to_string_pretty(&report).unwrap();
        let _ = writeln!(io::stdout(), "{json}");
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

fn handle_stats(
    args: StatsArgs,
    config_path: &std::path::Path,
    state_dir: &std::path::Path,
) -> ExitCode {
    if args.inspect_payload {
        match sample_payload(state_dir) {
            Ok(sample) => {
                let json = serde_json::to_string_pretty(&sample).unwrap();
                let _ = writeln!(io::stdout(), "{json}");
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
        let json = serde_json::to_string_pretty(&summary).unwrap();
        let _ = writeln!(io::stdout(), "{json}");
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
                println!("  {:<10} {}", k, v);
            }
        }
    }
    ExitCode::Ok
}

fn handle_conformance(args: ConformanceArgs) -> ExitCode {
    let report = run_conformance(&args.executable);
    if args.json {
        let json = serde_json::to_string_pretty(&report).unwrap();
        let _ = writeln!(io::stdout(), "{json}");
    } else {
        println!(
            "{} conformance ({}) target={}",
            brand::name_for_stdout(),
            report.spec_version,
            report.executable
        );
        for item in &report.checks {
            let status = if item.passed { "PASS" } else { "FAIL" };
            println!(
                "  [L{}] {status:<4} {:<30} {}",
                item.level, item.id, item.detail
            );
        }
        let passed_count = report.checks.iter().filter(|c| c.passed).count();
        println!(
            "Result: {passed_count}/{} checks passed ({})",
            report.checks.len(),
            if report.passed {
                "CONFORMANT"
            } else {
                "FAILED"
            }
        );
    }

    if report.passed {
        ExitCode::Ok
    } else {
        ExitCode::GeneralError
    }
}
