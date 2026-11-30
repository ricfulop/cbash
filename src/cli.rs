use crate::analytics::{
    collect_local_analytics_with_options, format_compact_tokens, AnalyticsReport,
    DEFAULT_LEADERBOARD_URL,
};
use crate::auth::{
    login_all_providers, login_provider, logout_profile, mask_email, LoginAllItemResult,
    LoginAllItemStatus, LoginAllOptions, LoginAllReport, LoginOptions,
};
use crate::brand;
use crate::compute::{
    compile_compute_plan, compute_profile_available, compute_provider_capabilities,
    execute_compute_plan, ComputeOutputFormat, ComputeRunRequest,
};
use crate::config::{
    default_profile_config_dir, init_detected_config_with_index, resolve_config_path,
    resolve_discover_config_dir, resolve_home_dir, state_dir_for_config, ComputeProfile, Config,
    ProfileConfig,
};
use crate::conformance::run_conformance;
use crate::discover::{
    discover_local_folders, discover_service_accounts, merge_discovered_profiles,
    DiscoveredProfile, ServiceAccount,
};
use crate::domain::{
    redact_env, AccountTier, AuthMethod, CapabilitiesDoc, ComputeKind, ComputeProfileCapability,
    ComputeProviderCapability, ExitCode, FreeModelCapability, OutputFormat, PermissionMode,
    PlatformInfo, ProfileCapability, ProviderKind, RunErrorDetail, RunRequest, RunResult,
    SpecError, StreamEvent, ToolInfo, VaultCapability, SPEC_VERSION, TOOL_NAME, TOOL_VERSION,
};
use crate::path_index::PathIndex;
use crate::providers::{
    compile_chat_plan, compile_plan, descriptor, free_catalog_capabilities,
    profile_available_with_index, provider_capabilities_with_index, supports_directory_isolation,
    ChatRequest,
};
use crate::runner::{execute_and_emit, run_interactive_chat};
use crate::sdk_grants::{self, APP_TOKEN_ENV};
use crate::telemetry::{build_record, record_run, remote_enabled, sample_payload, summarize_stats};
use crate::update::{normalize_tag, run_update, UpdateOptions, UpdateReport, UpdateStatus};
use crate::ux::{self, RigCard, VoiceMode};
use crate::vault;
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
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
    /// Discover existing local AI provider folders in $HOME in read-only mode
    Discover(DiscoverArgs),
    /// Guided onboarding wizard with auto-detection, OAuth sign-in, and shareable rig card
    Setup(SetupArgs),
    /// Authenticate a provider via OAuth 2.0 PKCE, Device Flow, or isolated vendor CLI login
    Login(LoginArgs),
    /// Show signed-in user name, email, and account tier for configured profiles
    Whoami(WhoamiArgs),
    /// Show all logged-in AI, compute, and platform accounts on this machine
    #[command(aliases = ["acct", "accts"])]
    Accounts(AccountsArgs),
    /// Clear saved OAuth identity and token metadata for a profile
    Logout(LogoutArgs),
    /// Render a shareable terminal, Markdown, SVG, or JSON summary card of your AI and compute rig
    #[command(alias = "flex")]
    Card(CardArgs),
    /// Show local usage counters or inspect opt-in anonymized telemetry payloads
    Stats(StatsArgs),
    /// Show local model analytics and manage Tokenmaxxing Leaderboard opt-in
    #[command(aliases = ["tokenmaxxing", "leaderboard"])]
    Analytics(AnalyticsArgs),
    /// Developer SDK contract and code snippets for agentic apps discovering user subscriptions
    Sdk(SdkArgs),
    /// Run black-box CBASH-1 conformance checks against any target executable
    Conformance(ConformanceArgs),
    /// Check for or install a SHA-256 verified cbash release update
    #[command(alias = "upgrade")]
    Update(UpdateArgs),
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
        /// Generate a high-entropy 6-word diceware passphrase via OsRng
        #[arg(long = "generate-passphrase")]
        generate_passphrase: bool,
        /// Enable 2-factor hardware/OS Keychain key wrapping (macOS Keychain / Linux Secret Service)
        #[arg(
            long = "hardware-key",
            alias = "two-factor",
            conflicts_with = "keyfile"
        )]
        hardware_key: bool,
        /// Enable 2-factor wrapping with a random 256-bit 0600 keyfile at <PATH>
        #[arg(long = "keyfile", conflicts_with = "hardware_key")]
        keyfile: Option<PathBuf>,
        /// Allow passphrases shorter than 12 characters
        #[arg(long = "allow-weak-passphrase")]
        allow_weak_passphrase: bool,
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
pub struct DiscoverArgs {
    /// Save discovered profiles into config.toml without modifying provider folders
    #[arg(long)]
    pub save: bool,
    /// Skip spawning provider CLIs (e.g. claude auth status) for instant folder listing
    #[arg(long = "no-sniff")]
    pub no_sniff: bool,
    #[arg(long)]
    pub json: bool,
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct SetupArgs {
    #[arg(long = "non-interactive")]
    pub non_interactive: bool,
    #[arg(long)]
    pub force: bool,
    #[arg(long = "oauth")]
    pub oauth: Option<ProviderKind>,
    #[arg(long = "show-identity")]
    pub show_identity: bool,
    #[arg(long = "no-discover")]
    pub no_discover: bool,
    #[arg(long = "no-sniff")]
    pub no_sniff: bool,
    #[arg(short = 'q', long)]
    pub quiet: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Provider name (e.g. open-research, huggingface, openrouter, claude) or `all`
    #[arg(value_name = "PROVIDER")]
    pub provider: Option<String>,
    /// Sign into all detected and ready AI services sequentially
    #[arg(long = "all")]
    pub all: bool,
    /// Re-authenticate even if a profile already has a saved identity
    #[arg(long = "force")]
    pub force: bool,
    /// Restrict --all to the named providers (repeatable or comma-delimited)
    #[arg(long = "only", value_delimiter = ',')]
    pub only: Vec<ProviderKind>,
    /// Exclude the named providers from --all (repeatable or comma-delimited)
    #[arg(long = "skip", value_delimiter = ',')]
    pub skip: Vec<ProviderKind>,
    #[arg(short = 'P', long = "profile")]
    pub profile: Option<String>,
    #[arg(long = "tier")]
    pub tier: Option<AccountTier>,
    #[arg(long = "client-id")]
    pub client_id: Option<String>,
    #[arg(long = "authorize-url")]
    pub authorize_url: Option<String>,
    #[arg(long = "device-code-url")]
    pub device_code_url: Option<String>,
    #[arg(long = "device-flow")]
    pub device_flow: bool,
    #[arg(long = "token-url")]
    pub token_url: Option<String>,
    #[arg(long = "userinfo-url")]
    pub userinfo_url: Option<String>,
    #[arg(long = "scope")]
    pub scope: Option<String>,
    #[arg(long = "redirect-port", default_value_t = 0)]
    pub redirect_port: u16,
    #[arg(long = "timeout", default_value_t = 180)]
    pub timeout: u64,
    #[arg(long = "no-browser")]
    pub no_browser: bool,
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    #[arg(short = 'q', long)]
    pub quiet: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct WhoamiArgs {
    #[arg(short = 'P', long = "profile")]
    pub profile: Option<String>,
    #[arg(long)]
    pub json: bool,
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct AccountsArgs {
    /// Include unsigned local folders and unauthenticated configured profiles
    #[arg(long)]
    pub all: bool,
    /// Skip live CLI auth probes and read only saved config.toml + local credential files
    #[arg(long)]
    pub cached: bool,
    #[arg(long)]
    pub json: bool,
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct LogoutArgs {
    pub profile: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CardArgs {
    #[arg(long)]
    pub markdown: bool,
    #[arg(long = "svg")]
    pub svg: Option<PathBuf>,
    #[arg(long = "show-identity")]
    pub show_identity: bool,
    #[arg(long)]
    pub json: bool,
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct StatsArgs {
    #[arg(long)]
    pub json: bool,
    #[arg(long = "inspect-payload")]
    pub inspect_payload: bool,
}

#[derive(Debug, Args)]
pub struct AnalyticsArgs {
    /// Opt in to contributing anonymized model/token counts to the Tokenmaxxing Leaderboard
    #[arg(long = "opt-in", conflicts_with = "opt_out")]
    pub opt_in: bool,
    /// Opt out of contributing anonymized stats to the Tokenmaxxing Leaderboard
    #[arg(long = "opt-out", conflicts_with = "opt_in")]
    pub opt_out: bool,
    /// Export the anonymized tokenmaxxing/v1 JSON snapshot to a file
    #[arg(long)]
    pub export: Option<PathBuf>,
    /// Show unredacted local model names in this terminal (never applies to --export)
    #[arg(long = "raw-models")]
    pub raw_models: bool,
    /// Emit machine-readable tokenmaxxing/v1 JSON
    #[arg(long)]
    pub json: bool,
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct SdkArgs {
    #[command(subcommand)]
    pub action: SdkAction,
}

#[derive(Debug, Subcommand)]
pub enum SdkAction {
    /// Emit cbash-sdk/v1 subscription discovery JSON for agentic apps (secrets never exposed)
    Discover {
        /// Skip live CLI auth probes and read saved config + local metadata only
        #[arg(long)]
        cached: bool,
        /// Reveal full account emails instead of masked emails
        #[arg(long = "show-identity")]
        show_identity: bool,
        /// Include unsigned profiles/folders alongside ready subscriptions
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Print a zero-dependency integration snippet for an app language or agent harness
    Snippet {
        /// Target language or runtime: ts, python, rust, go, mcp
        #[arg(default_value = "ts")]
        lang: String,
    },
    /// Issue a scoped per-app capability token (cbash_app_...) restricting profiles, permissions, and daily turns
    Grant {
        /// Unique app identifier (e.g. cursor, t3-code, my-agent)
        app: String,
        /// Comma-separated profile IDs this app is allowed to discover and invoke
        #[arg(long = "profiles", value_delimiter = ',')]
        profiles: Vec<String>,
        /// Optional comma-separated compute/platform services this app may see
        #[arg(long = "compute", value_delimiter = ',')]
        compute: Vec<String>,
        /// Maximum permission level allowed for this app (default: readonly)
        #[arg(long = "max-permission", default_value = "readonly")]
        max_permission: PermissionMode,
        /// Optional maximum runs per UTC day for this app
        #[arg(long = "daily-limit")]
        daily_limit: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// List active per-app SDK capability grants
    Grants {
        #[arg(long)]
        json: bool,
    },
    /// Immediately revoke an app's SDK capability token
    Revoke {
        app: String,
        #[arg(long)]
        json: bool,
    },
    /// View or toggle strict SDK auth policy (require CBASH_APP_TOKEN for non-interactive SDK/run calls)
    Policy {
        /// Require CBASH_APP_TOKEN for non-interactive calls (true/false)
        #[arg(long = "strict-auth")]
        strict_auth: Option<bool>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct ConformanceArgs {
    pub executable: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Check whether a newer release is available without downloading or modifying the binary
    #[arg(long)]
    pub check: bool,
    /// Install or check a specific release version tag (e.g. 0.3.6 or v0.3.6)
    #[arg(long = "version")]
    pub version: Option<String>,
    /// Reinstall even if the current version is already up to date
    #[arg(long)]
    pub force: bool,
    /// Show the update plan without downloading or writing files
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Emit machine-readable JSON output
    #[arg(long)]
    pub json: bool,
    /// Suppress extra commentary
    #[arg(short = 'q', long)]
    pub quiet: bool,
    #[arg(long, hide = true)]
    pub target_path: Option<PathBuf>,
    #[arg(long = "allow-unsafe-update-url", hide = true)]
    pub allow_unsafe_url: bool,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    two_factor: Option<String>,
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

#[derive(Debug, Serialize)]
struct DiscoverReport {
    home_dir: String,
    config_path: String,
    saved: bool,
    imported_count: usize,
    total: usize,
    signed_in: usize,
    profiles: Vec<DiscoveredProfile>,
}

#[derive(Debug, Serialize)]
struct SetupReport {
    config_path: String,
    detected_providers: Vec<ProviderKind>,
    discovered_profiles: Vec<DiscoveredProfile>,
    default_profile: Option<String>,
    profile_count: usize,
    card: RigCard,
    next_steps: Vec<String>,
}

#[derive(Debug, Serialize)]
struct WhoamiEntry {
    profile: String,
    provider: ProviderKind,
    account_tier: AccountTier,
    default: bool,
    signed_in: bool,
    user_name: Option<String>,
    user_email: Option<String>,
    subject: Option<String>,
    auth_method: Option<AuthMethod>,
    signed_in_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct WhoamiDoc {
    profiles: Vec<WhoamiEntry>,
}

#[derive(Debug, Serialize)]
struct AccountEntry {
    account: String,
    provider: ProviderKind,
    account_tier: AccountTier,
    signed_in: bool,
    default: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_method: Option<AuthMethod>,
    source: String,
}

#[derive(Debug, Serialize)]
struct AccountsReport {
    total: usize,
    inference_count: usize,
    service_count: usize,
    accounts: Vec<AccountEntry>,
    services: Vec<ServiceAccount>,
}

#[derive(Debug, Serialize)]
struct CardSvgDoc {
    svg_path: String,
    card: RigCard,
}

pub fn run_cli(cli: Cli) -> ExitCode {
    let config_path = resolve_config_path();
    let state_dir = state_dir_for_config(&config_path);

    match cli.command {
        Command::Run(args) => handle_run(args, &config_path, &state_dir),
        Command::Chat(args) => handle_chat(args, &config_path, &state_dir),
        Command::Profile(args) => handle_profile(args, &config_path),
        Command::Free(args) => handle_free(args),
        Command::Compute(args) => handle_compute(args, &config_path, &state_dir),
        Command::Vault(args) => handle_vault(args, &state_dir),
        Command::Capabilities(args) => handle_capabilities(args, &config_path, &state_dir),
        Command::Doctor(args) => handle_doctor(args, &config_path, &state_dir),
        Command::Init(args) => handle_init(args, &config_path),
        Command::Discover(args) => handle_discover(args, &config_path, &state_dir),
        Command::Setup(args) => handle_setup(args, &config_path, &state_dir),
        Command::Login(args) => handle_login(args, &config_path, &state_dir),
        Command::Whoami(args) => handle_whoami(args, &config_path),
        Command::Accounts(args) => handle_accounts(args, &config_path, &state_dir),
        Command::Logout(args) => handle_logout(args, &config_path, &state_dir),
        Command::Card(args) => handle_card(args, &config_path, &state_dir),
        Command::Stats(args) => handle_stats(args, &config_path, &state_dir),
        Command::Analytics(args) => handle_analytics(args, &config_path, &state_dir),
        Command::Sdk(args) => handle_sdk(args, &config_path, &state_dir),
        Command::Conformance(args) => handle_conformance(args),
        Command::Update(args) => handle_update(args),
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

    let requested_permission = args
        .permission
        .or_else(|| profile_cfg.as_ref().and_then(|p| p.permission));

    let app_token = env::var(APP_TOKEN_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty());
    let permission = if let Some(raw_token) = app_token {
        let Some(ref prof_id) = profile_name else {
            let err = SpecError::PermissionDenied(
                "CBASH_APP_TOKEN requires an explicit granted --profile <id>".to_string(),
            );
            return emit_preflight_error(format, None, Some(provider), args.model.as_deref(), &err);
        };
        match sdk_grants::enforce_and_record_run(
            state_dir,
            &raw_token,
            prof_id,
            requested_permission,
            !args.dry_run,
        ) {
            Ok(effective_perm) => Some(effective_perm),
            Err(err) => {
                return emit_preflight_error(
                    format,
                    profile_name.as_deref(),
                    Some(provider),
                    args.model.as_deref(),
                    &err,
                );
            }
        }
    } else if config.sdk.strict_auth && !io::stdin().is_terminal() && !io::stdout().is_terminal() {
        let err = SpecError::Auth(
            "strict SDK auth is enabled; non-interactive callers must provide CBASH_APP_TOKEN (issue via `cbash sdk grant <app> --profiles ...`)"
                .to_string(),
        );
        return emit_preflight_error(
            format,
            profile_name.as_deref(),
            Some(provider),
            args.model.as_deref(),
            &err,
        );
    } else {
        requested_permission
    };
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

fn handle_chat(
    args: ChatArgs,
    config_path: &std::path::Path,
    state_dir: &std::path::Path,
) -> ExitCode {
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

    let requested_permission = args
        .permission
        .or_else(|| profile_cfg.as_ref().and_then(|p| p.permission));

    let app_token = env::var(APP_TOKEN_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty());
    let permission = if let Some(raw_token) = app_token {
        let Some(ref prof_id) = profile_name else {
            let err = SpecError::PermissionDenied(
                "CBASH_APP_TOKEN requires an explicit granted --profile <id>".to_string(),
            );
            eprintln!("{err}");
            return err.exit_code();
        };
        match sdk_grants::enforce_and_record_run(
            state_dir,
            &raw_token,
            prof_id,
            requested_permission,
            true,
        ) {
            Ok(effective_perm) => Some(effective_perm),
            Err(err) => {
                eprintln!("{err}");
                return err.exit_code();
            }
        }
    } else if config.sdk.strict_auth && !io::stdin().is_terminal() && !io::stdout().is_terminal() {
        let err = SpecError::Auth(
            "strict SDK auth is enabled; non-interactive callers must provide CBASH_APP_TOKEN (issue via `cbash sdk grant <app> --profiles ...`)"
                .to_string(),
        );
        eprintln!("{err}");
        return err.exit_code();
    } else {
        requested_permission
    };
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
                    let acct = config
                        .profiles
                        .get(&item.id)
                        .and_then(|p| p.identity.as_ref())
                        .map(|id| match (&id.user_email, &id.user_name) {
                            (Some(email), _) => format!("  signed in: {email}"),
                            (None, Some(name)) => format!("  signed in: {name}"),
                            (None, None) => "  signed in".to_string(),
                        })
                        .unwrap_or_default();
                    let _ = writeln!(
                        out,
                        "{marker} {:<20} {:<14} {:<10} {:<28} [{status}]{acct}",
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
                    identity: None,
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
        let use_color = brand::color_enabled_stdout();
        let mut out = BufWriter::new(io::stdout().lock());
        let _ = writeln!(
            out,
            "{} free inference catalog",
            brand::styled_name(use_color)
        );
        for entry in &free_models {
            let badge = if entry.ready {
                brand::green("[ready]", use_color)
            } else if let Some(var) = &entry.auth_env {
                brand::amber(&format!("[needs {var}]"), use_color)
            } else {
                brand::muted("[not installed]", use_color)
            };
            let _ = writeln!(
                out,
                "  {:<24} {} {:<32} {}",
                entry.id,
                brand::muted(&format!("{:<14}", entry.provider.as_str()), use_color),
                entry.model,
                badge
            );
        }
        let voice = VoiceMode::from_flags(false, false);
        if voice.is_spicy() && io::stdout().is_terminal() {
            let ready = free_models.iter().filter(|m| m.ready).count();
            let _ = writeln!(out, "\n{}", brand::muted(ux::free_quip(ready), use_color));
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
            let two_factor = vault::vault_two_factor_mode(state_dir);
            let doc = VaultStatusDoc {
                initialized: status.initialized,
                path: vault::vault_path(state_dir).display().to_string(),
                cipher: status.cipher,
                kdf: status.kdf,
                two_factor,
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
                println!(
                    "Cipher: {}  KDF: {}  2FA: {}",
                    doc.cipher,
                    doc.kdf,
                    doc.two_factor.as_deref().unwrap_or("none")
                );
            }
            ExitCode::Ok
        }
        VaultAction::Init {
            passphrase_env,
            passphrase_stdin,
            generate_passphrase,
            hardware_key,
            keyfile,
            allow_weak_passphrase,
            force,
        } => {
            let pass = if generate_passphrase {
                let generated = vault::generate_diceware_passphrase();
                eprintln!(
                    "Generated vault passphrase (save it now; shown once): {}",
                    generated.as_str()
                );
                generated
            } else {
                match read_vault_passphrase(&passphrase_env, passphrase_stdin) {
                    Ok(p) => p,
                    Err(err) => {
                        eprintln!("{err}");
                        return err.exit_code();
                    }
                }
            };
            let two_factor = if hardware_key {
                vault::TwoFactorMode::Keychain
            } else if let Some(kf) = keyfile {
                vault::TwoFactorMode::Keyfile(kf)
            } else {
                vault::TwoFactorMode::None
            };
            let opts = vault::VaultInitOptions {
                force,
                two_factor: two_factor.clone(),
                allow_weak_passphrase,
            };
            match vault::init_vault_with_full_options(state_dir, &pass, &opts) {
                Ok(path) => {
                    let tf_label = match two_factor {
                        vault::TwoFactorMode::None => "passphrase-only".to_string(),
                        vault::TwoFactorMode::Keychain => {
                            "2FA (OS Keychain + Argon2id)".to_string()
                        }
                        vault::TwoFactorMode::Keyfile(p) => {
                            format!("2FA (keyfile {} + Argon2id)", p.display())
                        }
                    };
                    println!(
                        "Initialized encrypted vault at {} [{tf_label}]",
                        path.display()
                    );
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
            signed_in: p.identity.is_some(),
            user_name: p.identity.as_ref().and_then(|i| i.user_name.clone()),
            user_email: p.identity.as_ref().and_then(|i| i.user_email.clone()),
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
        let use_color = brand::color_enabled_stdout();
        let mut out = BufWriter::new(io::stdout().lock());
        let _ = writeln!(
            out,
            "{} doctor {}",
            brand::styled_name(use_color),
            brand::muted(&format!("({SPEC_VERSION})"), use_color)
        );
        let _ = writeln!(
            out,
            "{} {} {}",
            brand::muted("Config:", use_color),
            report.config_path,
            if report.config_exists {
                brand::green("(present)", use_color)
            } else {
                brand::amber("(not created yet)", use_color)
            }
        );
        let _ = writeln!(
            out,
            "{} stdout_tty={} stderr_tty={} NO_COLOR={}",
            brand::muted("Terminal:", use_color),
            report.stdout_is_tty,
            report.stderr_is_tty,
            report.no_color
        );
        let _ = writeln!(
            out,
            "{} {}",
            brand::muted("Telemetry remote upload:", use_color),
            if report.remote_telemetry_enabled {
                brand::amber("enabled (opt-in)", use_color)
            } else {
                brand::muted("disabled (default)", use_color)
            }
        );
        let _ = writeln!(
            out,
            "{} {} {}",
            brand::muted("Vault:", use_color),
            if report.vault.initialized {
                brand::green("initialized", use_color)
            } else {
                brand::amber("not initialized", use_color)
            },
            brand::muted(
                &format!("({}/{})", report.vault.cipher, report.vault.kdf),
                use_color
            )
        );
        let _ = writeln!(out, "{}", brand::bold("Providers:", use_color));
        for p in &report.providers {
            let mark = if p.installed {
                brand::green("[ok]", use_color)
            } else {
                brand::amber("[--]", use_color)
            };
            let _ = writeln!(
                out,
                "  {mark} {:<14} {}",
                p.id.as_str(),
                brand::muted(&format!("binary={}", p.binary), use_color)
            );
        }
        let _ = writeln!(out, "{}", brand::bold("Free inference:", use_color));
        for f in &report.free_models {
            let mark = if f.ready {
                brand::green("[ok]", use_color)
            } else {
                brand::amber("[--]", use_color)
            };
            let auth_tag = if f.ready {
                brand::muted(
                    &format!("auth={}", f.auth_env.as_deref().unwrap_or("none")),
                    use_color,
                )
            } else if let Some(var) = &f.auth_env {
                brand::amber(&format!("needs {var}"), use_color)
            } else {
                brand::muted("auth=none", use_color)
            };
            let _ = writeln!(
                out,
                "  {mark} {:<24} {} {auth_tag}",
                f.id,
                brand::muted(&format!("provider={}", f.provider.as_str()), use_color),
            );
        }
        let _ = writeln!(out, "{}", brand::bold("Compute CLIs:", use_color));
        for c in &report.compute_providers {
            let mark = if c.installed {
                brand::green("[ok]", use_color)
            } else {
                brand::amber("[--]", use_color)
            };
            let _ = writeln!(
                out,
                "  {mark} {:<16} {:<11} {}",
                c.id.as_str(),
                c.category.as_str(),
                brand::muted(&format!("binary={}", c.binary), use_color)
            );
        }
        let voice = VoiceMode::from_flags(false, false);
        if voice.is_spicy() && io::stdout().is_terminal() {
            let ai_count = report
                .providers
                .iter()
                .filter(|p| {
                    matches!(
                        p.id,
                        ProviderKind::Claude
                            | ProviderKind::Codex
                            | ProviderKind::Grok
                            | ProviderKind::Gemini
                            | ProviderKind::Opencode
                            | ProviderKind::Ollama
                    ) && p.installed
                })
                .count();
            let compute_count = report
                .compute_providers
                .iter()
                .filter(|c| c.installed)
                .count();
            let _ = writeln!(
                out,
                "\n{}",
                brand::muted(
                    ux::doctor_quip(ai_count, compute_count, report.vault.initialized),
                    use_color
                )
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

fn format_discovered_identity(item: &DiscoveredProfile) -> String {
    let base = match item.identity.as_ref() {
        Some(ident) => match (&ident.user_name, &ident.user_email) {
            (Some(name), Some(email)) => format!("{name} <{email}>"),
            (Some(name), None) => name.clone(),
            (None, Some(email)) => email.clone(),
            (None, None) => "signed in".to_string(),
        },
        None => String::new(),
    };
    match (base.is_empty(), item.plan.as_deref()) {
        (false, Some(plan)) => format!("{base} [{plan}]"),
        (false, None) => base,
        (true, Some(plan)) => format!("[{plan}]"),
        (true, None) => "-".to_string(),
    }
}

fn render_discover_report(
    report: &DiscoverReport,
    no_sniff: bool,
    use_color: bool,
    quiet: bool,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let mode_tag = match (report.saved, no_sniff) {
        (true, true) => " (saved, no-sniff)",
        (true, false) => " (saved)",
        (false, true) => " (preview, no-sniff)",
        (false, false) => " (read-only)",
    };
    let _ = writeln!(
        out,
        "{} {}{}  {}",
        brand::styled_name(use_color),
        brand::bold("discover", use_color),
        brand::muted(mode_tag, use_color),
        brand::amber("CBASH.AI", use_color)
    );
    let _ = writeln!(out, "{}", brand::hairline(72, use_color));

    if report.profiles.is_empty() {
        let _ = writeln!(
            out,
            "  {}",
            brand::muted(
                &format!(
                    "No existing local provider folders found under {}.",
                    report.home_dir
                ),
                use_color
            )
        );
    } else {
        let profile_w = report
            .profiles
            .iter()
            .map(|p| p.profile_id.len())
            .max()
            .unwrap_or(7)
            .max(7)
            + 2;
        let dir_w = report
            .profiles
            .iter()
            .map(|p| p.display_dir.len())
            .max()
            .unwrap_or(9)
            .max(9)
            + 2;

        let _ = writeln!(
            out,
            "  {} {} {} {} {} {}",
            brand::muted(&format!("{:<profile_w$}", "PROFILE"), use_color),
            brand::muted(&format!("{:<10}", "PROVIDER"), use_color),
            brand::muted(&format!("{:<10}", "TIER"), use_color),
            brand::muted(&format!("{:<12}", "STATUS"), use_color),
            brand::muted(&format!("{:<dir_w$}", "FOLDER"), use_color),
            brand::muted("IDENTITY", use_color),
        );

        for item in &report.profiles {
            let status_raw = if item.signed_in {
                format!("{:<12}", "signed in")
            } else if no_sniff {
                format!("{:<12}", "not sniffed")
            } else {
                format!("{:<12}", "unsigned")
            };
            let styled_status = if item.signed_in {
                brand::green(&status_raw, use_color)
            } else {
                brand::muted(&status_raw, use_color)
            };
            let ident_str = format_discovered_identity(item);
            let styled_ident = if item.signed_in {
                ident_str
            } else {
                brand::muted(&ident_str, use_color)
            };
            let _ = writeln!(
                out,
                "  {:<profile_w$} {} {} {} {} {}",
                item.profile_id,
                brand::muted(&format!("{:<10}", item.provider.as_str()), use_color),
                brand::amber(&format!("{:<10}", item.account_tier.as_str()), use_color),
                styled_status,
                brand::muted(&format!("{:<dir_w$}", item.display_dir), use_color),
                styled_ident,
            );
        }
    }

    let _ = writeln!(out, "{}", brand::hairline(72, use_color));
    let unsigned = report.total.saturating_sub(report.signed_in);
    let _ = writeln!(
        out,
        "{} {}  {}  {}",
        brand::bold("Summary:", use_color),
        brand::bold(&format!("{} discovered", report.total), use_color),
        brand::green(&format!("{} signed in", report.signed_in), use_color),
        brand::muted(&format!("{unsigned} unsigned"), use_color),
    );

    if report.saved {
        let saved_msg = format!(
            "Saved {} profile change(s) to {} (provider folders untouched).",
            report.imported_count, report.config_path
        );
        let _ = writeln!(
            out,
            "{}",
            if report.imported_count > 0 {
                brand::green(&saved_msg, use_color)
            } else {
                brand::muted(&saved_msg, use_color)
            }
        );
    } else if !quiet {
        let _ = writeln!(
            out,
            "{}",
            brand::muted(
                "Read-only preview. Nothing written to config.toml or any provider folder.",
                use_color
            )
        );
        let _ = writeln!(
            out,
            "  {} cbash discover --save",
            brand::amber(">", use_color)
        );
        let _ = writeln!(out, "  {} cbash setup", brand::amber(">", use_color));
    }

    out
}

fn handle_discover(args: DiscoverArgs, config_path: &Path, state_dir: &Path) -> ExitCode {
    let Some(home_dir) = resolve_home_dir() else {
        eprintln!("could not resolve home directory (set HOME or CBASH_HOME)");
        return ExitCode::GeneralError;
    };
    let xdg_dir = resolve_discover_config_dir(&home_dir);
    let index = PathIndex::from_env();
    let discovered = discover_local_folders(
        &home_dir,
        xdg_dir.as_deref(),
        state_dir,
        &index,
        !args.no_sniff,
    );

    let mut imported_count = 0usize;
    if args.save {
        let mut config = match Config::load(config_path) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("{err}");
                return err.exit_code();
            }
        };
        imported_count = merge_discovered_profiles(&mut config, &discovered);
        if let Err(err) = config.save(config_path) {
            eprintln!("{err}");
            return err.exit_code();
        }
    }

    let signed_in = discovered.iter().filter(|d| d.signed_in).count();
    let report = DiscoverReport {
        home_dir: home_dir.display().to_string(),
        config_path: config_path.display().to_string(),
        saved: args.save,
        imported_count,
        total: discovered.len(),
        signed_in,
        profiles: discovered,
    };

    if args.json {
        write_json_pretty(&report);
        return ExitCode::Ok;
    }

    let use_color = brand::color_enabled_stdout();
    let rendered = render_discover_report(&report, args.no_sniff, use_color, args.quiet);
    print!("{rendered}");
    ExitCode::Ok
}

fn handle_setup(args: SetupArgs, config_path: &Path, state_dir: &Path) -> ExitCode {
    let mut base_config = if args.force {
        Config::default()
    } else {
        match Config::load(config_path) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("{err}");
                return err.exit_code();
            }
        }
    };

    let index = PathIndex::from_env();
    let discovered = if args.no_discover {
        Vec::new()
    } else if let Some(home_dir) = resolve_home_dir() {
        let xdg_dir = resolve_discover_config_dir(&home_dir);
        discover_local_folders(
            &home_dir,
            xdg_dir.as_deref(),
            state_dir,
            &index,
            !args.no_sniff,
        )
    } else {
        Vec::new()
    };

    if !discovered.is_empty() {
        merge_discovered_profiles(&mut base_config, &discovered);
    }

    let (mut config, detected) =
        init_detected_config_with_index(config_path, Some(base_config), &index);
    if let Err(err) = config.save(config_path) {
        eprintln!("{err}");
        return err.exit_code();
    }

    if let Some(oauth_provider) = args.oauth {
        let profile_id = format!("{}-default", oauth_provider.as_str());
        let opts = LoginOptions {
            provider: oauth_provider,
            profile_id,
            explicit_tier: None,
            client_id: None,
            authorize_url: None,
            device_code_url: None,
            device_flow: false,
            token_url: None,
            userinfo_url: None,
            scope: None,
            redirect_port: 0,
            timeout_secs: 180,
            no_browser: args.non_interactive,
            dry_run: false,
            json_output: args.json,
        };
        if let Err(err) = login_provider(&mut config, config_path, state_dir, &opts) {
            eprintln!("{err}");
            return err.exit_code();
        }
    }

    let cap = build_capabilities(&config, state_dir, &index);
    let stats =
        summarize_stats(state_dir, &config.telemetry).unwrap_or(crate::telemetry::StatsSummary {
            total_runs: 0,
            succeeded: 0,
            failed: 0,
            rate_limited: 0,
            avg_duration_ms: 0,
            by_provider: BTreeMap::new(),
            by_tier: BTreeMap::new(),
            by_exit_code: BTreeMap::new(),
            remote_enabled: remote_enabled(&config.telemetry),
        });
    let card = RigCard::from_state(&cap, &stats, args.show_identity);
    let next_steps = vec![
        "cbash login --all".to_string(),
        "cbash login open-research".to_string(),
        "cbash login huggingface".to_string(),
        "cbash vault init".to_string(),
        "cbash card --svg rig.svg".to_string(),
    ];

    if args.json {
        let report = SetupReport {
            config_path: config_path.display().to_string(),
            detected_providers: detected,
            discovered_profiles: discovered,
            default_profile: config.default_profile.clone(),
            profile_count: config.profiles.len(),
            card,
            next_steps,
        };
        write_json_pretty(&report);
        return ExitCode::Ok;
    }

    let voice = VoiceMode::from_flags(args.quiet, args.json);
    let use_color = brand::color_enabled_stdout();
    let mut out = BufWriter::new(io::stdout().lock());
    let _ = writeln!(
        out,
        "{} setup complete  {}",
        brand::styled_name(use_color),
        brand::muted(&config_path.display().to_string(), use_color)
    );
    if !discovered.is_empty() && !args.quiet {
        let signed = discovered.iter().filter(|d| d.signed_in).count();
        let _ = writeln!(
            out,
            "{}",
            brand::green(
                &format!(
                    "Discovered {} local provider folder(s) ({signed} signed in, read-only).",
                    discovered.len()
                ),
                use_color
            )
        );
    }
    if voice.is_spicy() {
        let _ = writeln!(
            out,
            "{}",
            brand::muted(
                ux::setup_quip(card.ai_clis.len(), card.compute_clis.len()),
                use_color
            )
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        card.render_terminal(use_color, args.show_identity, voice)
    );
    let _ = writeln!(out, "\n{}", brand::bold("Next steps:", use_color));
    for step in &next_steps {
        let _ = writeln!(out, "  {} {step}", brand::amber(">", use_color));
    }
    let _ = out.flush();
    ExitCode::Ok
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginDispatch {
    All,
    Single(ProviderKind),
}

fn parse_login_dispatch(args: &LoginArgs) -> Result<LoginDispatch, String> {
    let raw = args
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let is_all_positional = raw.is_some_and(|s| s.eq_ignore_ascii_case("all"));
    let dispatch = if args.all {
        if let Some(p) = raw {
            if !is_all_positional {
                return Err(format!(
                    "cannot combine provider '{p}' with --all (use --only <provider> to filter)"
                ));
            }
        }
        LoginDispatch::All
    } else if is_all_positional {
        LoginDispatch::All
    } else if let Some(p) = raw {
        let kind = ProviderKind::from_str(p)
            .map_err(|err| format!("{err} (specify a valid <provider> or pass --all)"))?;
        LoginDispatch::Single(kind)
    } else {
        return Err("specify a <provider> or pass --all".to_string());
    };

    match dispatch {
        LoginDispatch::All => {
            if args.profile.is_some() {
                return Err("--profile cannot be combined with --all".to_string());
            }
        }
        LoginDispatch::Single(_) => {
            if !args.only.is_empty() || !args.skip.is_empty() {
                return Err("--only and --skip require --all".to_string());
            }
        }
    }

    Ok(dispatch)
}

fn format_login_all_detail(item: &LoginAllItemResult) -> String {
    if let Some(err) = &item.error {
        return err.clone();
    }
    match item.status {
        LoginAllItemStatus::SignedIn | LoginAllItemStatus::AlreadySignedIn => {
            let ident = match (&item.user_name, &item.user_email) {
                (Some(name), Some(email)) => format!("{name} <{email}>"),
                (Some(name), None) => name.clone(),
                (None, Some(email)) => email.clone(),
                (None, None) => String::new(),
            };
            if !ident.is_empty() {
                ident
            } else {
                item.reason.clone().unwrap_or_default()
            }
        }
        LoginAllItemStatus::DryRun | LoginAllItemStatus::Skipped | LoginAllItemStatus::Failed => {
            item.reason.clone().unwrap_or_default()
        }
    }
}

fn render_login_all_report(report: &LoginAllReport, use_color: bool, voice: VoiceMode) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let mode_tag = if report.dry_run { " (dry-run)" } else { "" };
    let _ = writeln!(
        out,
        "{} {}{}  {}",
        brand::styled_name(use_color),
        brand::bold("login --all", use_color),
        brand::muted(mode_tag, use_color),
        brand::amber("CBASH.AI", use_color)
    );
    let _ = writeln!(out, "{}", brand::hairline(72, use_color));

    if report.results.is_empty() {
        let _ = writeln!(
            out,
            "  {}",
            brand::muted("No matching providers selected.", use_color)
        );
    } else {
        let profile_w = report
            .results
            .iter()
            .map(|r| r.profile.len())
            .max()
            .unwrap_or(7)
            .max(7)
            + 2;
        let _ = writeln!(
            out,
            "  {} {} {} {} {}",
            brand::muted(&format!("{:<profile_w$}", "PROFILE"), use_color),
            brand::muted(&format!("{:<14}", "PROVIDER"), use_color),
            brand::muted(&format!("{:<12}", "METHOD"), use_color),
            brand::muted(&format!("{:<18}", "STATUS"), use_color),
            brand::muted("DETAIL", use_color),
        );

        for item in &report.results {
            let raw_status = format!("{:<18}", item.status.label());
            let styled_status = match item.status {
                LoginAllItemStatus::SignedIn => brand::green(&raw_status, use_color),
                LoginAllItemStatus::DryRun => brand::amber(&raw_status, use_color),
                LoginAllItemStatus::AlreadySignedIn | LoginAllItemStatus::Skipped => {
                    brand::muted(&raw_status, use_color)
                }
                LoginAllItemStatus::Failed => brand::amber(&raw_status, use_color),
            };
            let detail = format_login_all_detail(item);
            let styled_detail = match item.status {
                LoginAllItemStatus::Failed => brand::amber(&detail, use_color),
                LoginAllItemStatus::SignedIn => detail,
                _ => brand::muted(&detail, use_color),
            };
            let _ = writeln!(
                out,
                "  {:<profile_w$} {} {} {} {}",
                item.profile,
                brand::muted(&format!("{:<14}", item.provider.as_str()), use_color),
                brand::muted(&format!("{:<12}", item.auth_method.as_str()), use_color),
                styled_status,
                styled_detail,
            );
        }
    }

    let _ = writeln!(out, "{}", brand::hairline(72, use_color));
    let s = &report.summary;
    if report.dry_run {
        let _ = writeln!(
            out,
            "{} {}  {}  {}  {}",
            brand::bold("Summary:", use_color),
            brand::green(&format!("{} dry-run", s.dry_run), use_color),
            brand::muted(
                &format!("{} already signed in", s.already_signed_in),
                use_color
            ),
            brand::muted(&format!("{} skipped", s.skipped), use_color),
            brand::muted(&format!("{} failed", s.failed), use_color),
        );
    } else {
        let failed_label = format!("{} failed", s.failed);
        let styled_failed = if s.failed > 0 {
            brand::amber(&failed_label, use_color)
        } else {
            brand::muted(&failed_label, use_color)
        };
        let _ = writeln!(
            out,
            "{} {}  {}  {}  {}",
            brand::bold("Summary:", use_color),
            brand::green(&format!("{} signed in", s.signed_in), use_color),
            brand::muted(
                &format!("{} already signed in", s.already_signed_in),
                use_color
            ),
            brand::muted(&format!("{} skipped", s.skipped), use_color),
            styled_failed,
        );
        if voice.is_spicy() && s.failed == 0 && (s.signed_in > 0 || s.already_signed_in > 0) {
            let _ = writeln!(
                out,
                "{}",
                brand::muted(
                    "All ready services wired up in one pass. Run `cbash whoami` to inspect.",
                    use_color
                )
            );
        }
    }

    out
}

fn handle_login(args: LoginArgs, config_path: &Path, state_dir: &Path) -> ExitCode {
    if args.timeout == 0 {
        eprintln!("USAGE_ERROR: --timeout must be a positive integer");
        return ExitCode::UsageError;
    }

    let dispatch = match parse_login_dispatch(&args) {
        Ok(d) => d,
        Err(msg) => {
            eprintln!("USAGE_ERROR: {msg}");
            return ExitCode::UsageError;
        }
    };

    let mut config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    match dispatch {
        LoginDispatch::All => {
            let index = PathIndex::from_env();
            let opts = LoginAllOptions {
                force: args.force,
                only: args.only,
                skip: args.skip,
                explicit_tier: args.tier,
                timeout_secs: args.timeout,
                no_browser: args.no_browser,
                dry_run: args.dry_run,
                quiet: args.quiet,
                json_output: args.json,
            };
            let (report, exit_code) =
                login_all_providers(&mut config, config_path, state_dir, &index, &opts);
            if args.json {
                write_json_pretty(&report);
            } else {
                let voice = VoiceMode::from_flags(args.quiet, args.json);
                let use_color = brand::color_enabled_stdout();
                let rendered = render_login_all_report(&report, use_color, voice);
                let mut out = BufWriter::new(io::stdout().lock());
                let _ = write!(out, "{rendered}");
                let _ = out.flush();
            }
            exit_code
        }
        LoginDispatch::Single(provider) => {
            let profile_id = args
                .profile
                .unwrap_or_else(|| format!("{}-default", provider.as_str()));

            let opts = LoginOptions {
                provider,
                profile_id,
                explicit_tier: args.tier,
                client_id: args.client_id,
                authorize_url: args.authorize_url,
                device_code_url: args.device_code_url,
                device_flow: args.device_flow,
                token_url: args.token_url,
                userinfo_url: args.userinfo_url,
                scope: args.scope,
                redirect_port: args.redirect_port,
                timeout_secs: args.timeout,
                no_browser: args.no_browser,
                dry_run: args.dry_run,
                json_output: args.json,
            };

            let outcome = match login_provider(&mut config, config_path, state_dir, &opts) {
                Ok(res) => res,
                Err(err) => {
                    eprintln!("{}: {err}", err.exit_code().name());
                    return err.exit_code();
                }
            };

            if args.json {
                write_json_pretty(&outcome);
                return ExitCode::Ok;
            }

            let voice = VoiceMode::from_flags(args.quiet, args.json);
            let mut out = BufWriter::new(io::stdout().lock());
            if outcome.dry_run {
                let _ = writeln!(
                    out,
                    "{} login dry-run: profile={} provider={} method={}",
                    brand::name_for_stdout(),
                    outcome.profile,
                    outcome.provider,
                    outcome.auth_method
                );
                if let Some(plan) = &outcome.plan {
                    if let Some(cid) = &plan.client_id {
                        let _ = writeln!(out, "  client_id: {cid}");
                    }
                    if let Some(url) = &plan.authorize_url {
                        let _ = writeln!(out, "  authorize_url: {url}");
                    }
                    if let Some(url) = &plan.device_code_url {
                        let _ = writeln!(out, "  device_code_url: {url}");
                    }
                    if let Some(url) = &plan.token_url {
                        let _ = writeln!(out, "  token_url: {url}");
                    }
                    if let Some(url) = &plan.userinfo_url {
                        let _ = writeln!(out, "  userinfo_url: {url}");
                    }
                    if let Some(scope) = &plan.scope {
                        let _ = writeln!(out, "  scope: {scope}");
                    }
                    if let Some(redirect) = &plan.redirect_uri_pattern {
                        let _ = writeln!(out, "  redirect_uri: {redirect}");
                    }
                    if let Some(pkce) = &plan.pkce_method {
                        let _ = writeln!(out, "  pkce: {pkce}");
                    }
                    if let Some(cmd) = &plan.command {
                        let _ = writeln!(out, "  command: {}", cmd.join(" "));
                    }
                    for (k, v) in &plan.env {
                        let _ = writeln!(out, "  env: {k}={v}");
                    }
                }
            } else {
                let _ = writeln!(
                    out,
                    "Signed in to {} profile '{}' (tier={}, method={})",
                    outcome.provider, outcome.profile, outcome.account_tier, outcome.auth_method
                );
                if let Some(name) = &outcome.user_name {
                    let _ = writeln!(out, "  user_name: {name}");
                }
                if let Some(email) = &outcome.user_email {
                    let _ = writeln!(out, "  user_email: {email}");
                }
                if let Some(storage) = &outcome.token_storage {
                    let _ = writeln!(out, "  token_storage: {storage}");
                }
                if voice.is_spicy() {
                    let _ = writeln!(
                        out,
                        "{}",
                        ux::login_quip(outcome.auth_method, outcome.account_tier)
                    );
                }
            }
            let _ = out.flush();
            ExitCode::Ok
        }
    }
}

fn handle_whoami(args: WhoamiArgs, config_path: &Path) -> ExitCode {
    let config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    let entries: Vec<WhoamiEntry> = if let Some(profile_id) = &args.profile {
        let Some(prof) = config.profiles.get(profile_id) else {
            eprintln!("profile '{profile_id}' not found");
            return ExitCode::UsageError;
        };
        vec![WhoamiEntry {
            profile: profile_id.clone(),
            provider: prof.provider,
            account_tier: prof.account_tier,
            default: config.default_profile.as_deref() == Some(profile_id.as_str()),
            signed_in: prof.identity.is_some(),
            user_name: prof.identity.as_ref().and_then(|i| i.user_name.clone()),
            user_email: prof.identity.as_ref().and_then(|i| i.user_email.clone()),
            subject: prof.identity.as_ref().and_then(|i| i.subject.clone()),
            auth_method: prof.identity.as_ref().map(|i| i.auth_method),
            signed_in_at: prof.identity.as_ref().map(|i| i.signed_in_at.clone()),
        }]
    } else {
        config
            .profiles
            .iter()
            .filter(|(_, p)| p.identity.is_some())
            .map(|(id, prof)| WhoamiEntry {
                profile: id.clone(),
                provider: prof.provider,
                account_tier: prof.account_tier,
                default: config.default_profile.as_deref() == Some(id.as_str()),
                signed_in: true,
                user_name: prof.identity.as_ref().and_then(|i| i.user_name.clone()),
                user_email: prof.identity.as_ref().and_then(|i| i.user_email.clone()),
                subject: prof.identity.as_ref().and_then(|i| i.subject.clone()),
                auth_method: prof.identity.as_ref().map(|i| i.auth_method),
                signed_in_at: prof.identity.as_ref().map(|i| i.signed_in_at.clone()),
            })
            .collect()
    };

    if args.json {
        write_json_pretty(&WhoamiDoc { profiles: entries });
        return ExitCode::Ok;
    }

    let services = if args.profile.is_none() {
        resolve_home_dir()
            .map(|home| {
                let xdg = resolve_discover_config_dir(&home);
                discover_service_accounts(&home, xdg.as_deref())
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let use_color = brand::color_enabled_stdout();
    let mut out = BufWriter::new(io::stdout().lock());
    if entries.is_empty() && services.is_empty() {
        let _ = writeln!(out, "{}", brand::muted("No signed-in accounts.", use_color));
        let _ = writeln!(out, "  {} cbash setup", brand::amber(">", use_color));
        let _ = writeln!(out, "  {} cbash login --all", brand::amber(">", use_color));
    } else {
        for item in &entries {
            let marker = if item.default {
                brand::green("*", use_color)
            } else {
                " ".to_string()
            };
            let name = item.user_name.as_deref().unwrap_or("-");
            let email = item.user_email.as_deref().unwrap_or("-");
            let method = item.auth_method.map(|m| m.as_str()).unwrap_or("unsigned");
            let method_badge = if item.signed_in {
                brand::green(&format!("[{method}]"), use_color)
            } else {
                brand::amber(&format!("[{method}]"), use_color)
            };
            let _ = writeln!(
                out,
                "{marker} {:<18} {} {} {:<18} {:<24} {method_badge}",
                item.profile,
                brand::muted(&format!("{:<13}", item.provider.as_str()), use_color),
                brand::amber(&format!("{:<9}", item.account_tier.as_str()), use_color),
                name,
                email,
            );
        }
        for svc in &services {
            let name = svc.user_name.as_deref().unwrap_or("-");
            let email_or_detail = svc
                .user_email
                .as_deref()
                .or(svc.detail.as_deref())
                .unwrap_or("-");
            let _ = writeln!(
                out,
                "  {:<18} {} {} {:<18} {:<24} {}",
                svc.service,
                brand::muted(&format!("{:<13}", svc.category), use_color),
                brand::amber(&format!("{:<9}", svc.account_tier.as_str()), use_color),
                name,
                email_or_detail,
                brand::green("[local_cli]", use_color),
            );
        }
    }
    let _ = out.flush();
    ExitCode::Ok
}

fn format_account_identity(item: &AccountEntry) -> String {
    if !item.signed_in {
        return "-".to_string();
    }
    let mut base = match (&item.user_name, &item.user_email) {
        (Some(name), Some(email)) => format!("{name} <{email}>"),
        (Some(name), None) => name.clone(),
        (None, Some(email)) => email.clone(),
        (None, None) => "signed in".to_string(),
    };
    if let Some(plan) = &item.plan {
        base.push_str(&format!(" [{plan}]"));
    }
    base
}

fn format_service_identity(svc: &ServiceAccount) -> String {
    let mut base = match (&svc.user_name, &svc.user_email) {
        (Some(name), Some(email)) => format!("{name} <{email}>"),
        (Some(name), None) => name.clone(),
        (None, Some(email)) => email.clone(),
        (None, None) => "signed in".to_string(),
    };
    if let Some(detail) = &svc.detail {
        base.push_str(&format!(" ({detail})"));
    }
    base
}

fn render_accounts_report(report: &AccountsReport, use_color: bool, quiet: bool) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let rule = brand::muted(&"─".repeat(72), use_color);

    if !quiet {
        let _ = writeln!(
            out,
            "{} accounts  {}",
            brand::styled_name(use_color),
            brand::muted("CBASH.AI", use_color)
        );
        let _ = writeln!(out, "{rule}");
    }

    if report.accounts.is_empty() && report.services.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            brand::muted("No logged-in accounts detected.", use_color)
        );
        if !quiet {
            let _ = writeln!(out, "  {} cbash setup", brand::amber(">", use_color));
            let _ = writeln!(out, "  {} cbash login --all", brand::amber(">", use_color));
        }
        return out;
    }

    if !report.accounts.is_empty() {
        let signed = report.accounts.iter().filter(|a| a.signed_in).count();
        if !quiet {
            let _ = writeln!(
                out,
                "{}",
                brand::green(&format!("AI & INFERENCE ({signed} logged in)"), use_color)
            );
        }
        let acct_w = report
            .accounts
            .iter()
            .map(|a| a.account.len())
            .max()
            .unwrap_or(7)
            .max(7);
        let prov_w = report
            .accounts
            .iter()
            .map(|a| a.provider.as_str().len())
            .max()
            .unwrap_or(8)
            .max(8);
        let id_w = report
            .accounts
            .iter()
            .map(|a| format_account_identity(a).len())
            .max()
            .unwrap_or(8)
            .max(8);

        if !quiet {
            let _ = writeln!(
                out,
                "  {:<acct_w$}  {:<prov_w$}  {:<8}  {:<id_w$}  SOURCE",
                "ACCOUNT", "PROVIDER", "TIER", "IDENTITY"
            );
        }
        for item in &report.accounts {
            let marker = if item.default {
                brand::green("*", use_color)
            } else {
                " ".to_string()
            };
            let identity = format_account_identity(item);
            let id_col = if item.signed_in {
                format!("{identity:<id_w$}")
            } else {
                brand::muted(&format!("{:<id_w$}", "unsigned"), use_color)
            };
            let _ = writeln!(
                out,
                "{marker} {:<acct_w$}  {}  {}  {id_col}  {}",
                item.account,
                brand::muted(&format!("{:<prov_w$}", item.provider.as_str()), use_color),
                brand::amber(&format!("{:<8}", item.account_tier.as_str()), use_color),
                brand::muted(&item.source, use_color),
            );
        }
    }

    if !report.services.is_empty() {
        if !report.accounts.is_empty() {
            let _ = writeln!(out);
        }
        if !quiet {
            let _ = writeln!(
                out,
                "{}",
                brand::green(
                    &format!("COMPUTE & PLATFORMS ({} logged in)", report.services.len()),
                    use_color
                )
            );
        }
        let svc_w = report
            .services
            .iter()
            .map(|s| s.service.len())
            .max()
            .unwrap_or(7)
            .max(7);
        let cat_w = report
            .services
            .iter()
            .map(|s| s.category.len())
            .max()
            .unwrap_or(8)
            .max(8);
        let id_w = report
            .services
            .iter()
            .map(|s| format_service_identity(s).len())
            .max()
            .unwrap_or(8)
            .max(8);

        if !quiet {
            let _ = writeln!(
                out,
                "  {:<svc_w$}  {:<cat_w$}  {:<8}  {:<id_w$}  SOURCE",
                "SERVICE", "CATEGORY", "TIER", "IDENTITY"
            );
        }
        for svc in &report.services {
            let identity = format_service_identity(svc);
            let _ = writeln!(
                out,
                "  {:<svc_w$}  {}  {}  {:<id_w$}  {}",
                svc.service,
                brand::muted(&format!("{:<cat_w$}", svc.category), use_color),
                brand::amber(&format!("{:<8}", svc.account_tier.as_str()), use_color),
                identity,
                brand::muted(&svc.source, use_color),
            );
        }
    }

    if !quiet {
        let _ = writeln!(out, "{rule}");
        let _ = writeln!(
            out,
            "Total: {} logged-in account(s) ({} inference, {} compute/platform)",
            brand::green(&report.total.to_string(), use_color),
            report.inference_count,
            report.service_count
        );
    }

    out
}

fn handle_accounts(args: AccountsArgs, config_path: &Path, state_dir: &Path) -> ExitCode {
    let config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    let home_dir = resolve_home_dir();
    let xdg_dir = home_dir.as_deref().and_then(resolve_discover_config_dir);

    let discovered = if args.cached {
        Vec::new()
    } else if let Some(home) = home_dir.as_deref() {
        let index = PathIndex::from_env();
        discover_local_folders(home, xdg_dir.as_deref(), state_dir, &index, true)
    } else {
        Vec::new()
    };

    let mut merged: BTreeMap<String, AccountEntry> = BTreeMap::new();

    for (id, prof) in &config.profiles {
        let signed_in = prof.identity.is_some();
        if !args.all && !signed_in {
            continue;
        }
        let source = prof
            .config_dir
            .clone()
            .or_else(|| {
                prof.identity
                    .as_ref()
                    .map(|i| i.auth_method.as_str().to_string())
            })
            .unwrap_or_else(|| "config.toml".to_string());
        merged.insert(
            id.clone(),
            AccountEntry {
                account: id.clone(),
                provider: prof.provider,
                account_tier: prof.account_tier,
                signed_in,
                default: config.default_profile.as_deref() == Some(id.as_str()),
                user_name: prof.identity.as_ref().and_then(|i| i.user_name.clone()),
                user_email: prof.identity.as_ref().and_then(|i| i.user_email.clone()),
                plan: None,
                auth_method: prof.identity.as_ref().map(|i| i.auth_method),
                source,
            },
        );
    }

    for item in discovered {
        if !args.all && !item.signed_in {
            continue;
        }
        let default = config.default_profile.as_deref() == Some(item.profile_id.as_str());
        if let Some(existing) = merged.get_mut(&item.profile_id) {
            if item.signed_in {
                existing.signed_in = true;
                if let Some(id) = item.identity {
                    if id.user_name.is_some() {
                        existing.user_name = id.user_name;
                    }
                    if id.user_email.is_some() {
                        existing.user_email = id.user_email;
                    }
                    existing.auth_method = Some(id.auth_method);
                }
                if item.plan.is_some() {
                    existing.plan = item.plan;
                }
                if item.account_tier != AccountTier::Other {
                    existing.account_tier = item.account_tier;
                }
            }
            existing.source = item.display_dir;
        } else {
            merged.insert(
                item.profile_id.clone(),
                AccountEntry {
                    account: item.profile_id,
                    provider: item.provider,
                    account_tier: item.account_tier,
                    signed_in: item.signed_in,
                    default,
                    user_name: item.identity.as_ref().and_then(|i| i.user_name.clone()),
                    user_email: item.identity.as_ref().and_then(|i| i.user_email.clone()),
                    plan: item.plan,
                    auth_method: item.identity.as_ref().map(|i| i.auth_method),
                    source: item.display_dir,
                },
            );
        }
    }

    let accounts: Vec<AccountEntry> = merged.into_values().collect();
    let services = home_dir
        .as_deref()
        .map(|home| discover_service_accounts(home, xdg_dir.as_deref()))
        .unwrap_or_default();

    let inference_count = accounts.iter().filter(|a| a.signed_in).count();
    let service_count = services.len();
    let report = AccountsReport {
        total: inference_count + service_count,
        inference_count,
        service_count,
        accounts,
        services,
    };

    if args.json {
        write_json_pretty(&report);
        return ExitCode::Ok;
    }

    let use_color = brand::color_enabled_stdout();
    let rendered = render_accounts_report(&report, use_color, args.quiet);
    print!("{rendered}");
    ExitCode::Ok
}

fn handle_logout(args: LogoutArgs, config_path: &Path, state_dir: &Path) -> ExitCode {
    let mut config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    match logout_profile(&mut config, config_path, state_dir, &args.profile) {
        Ok(outcome) => {
            if args.json {
                write_json_pretty(&outcome);
            } else {
                println!("Logged out profile '{}'", outcome.profile);
            }
            ExitCode::Ok
        }
        Err(err) => {
            eprintln!("{err}");
            err.exit_code()
        }
    }
}

fn handle_card(args: CardArgs, config_path: &Path, state_dir: &Path) -> ExitCode {
    let config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    let index = PathIndex::from_env();
    let cap = build_capabilities(&config, state_dir, &index);
    let stats =
        summarize_stats(state_dir, &config.telemetry).unwrap_or(crate::telemetry::StatsSummary {
            total_runs: 0,
            succeeded: 0,
            failed: 0,
            rate_limited: 0,
            avg_duration_ms: 0,
            by_provider: BTreeMap::new(),
            by_tier: BTreeMap::new(),
            by_exit_code: BTreeMap::new(),
            remote_enabled: remote_enabled(&config.telemetry),
        });

    let card = RigCard::from_state(&cap, &stats, args.show_identity);

    if let Some(svg_path) = args.svg {
        if let Some(parent) = svg_path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Err(err) = fs::create_dir_all(parent) {
                    eprintln!("failed to create directory {}: {err}", parent.display());
                    return ExitCode::GeneralError;
                }
            }
        }
        let svg = card.render_svg(args.show_identity);
        if let Err(err) = fs::write(&svg_path, svg) {
            eprintln!("failed to write SVG {}: {err}", svg_path.display());
            return ExitCode::GeneralError;
        }
        if args.json {
            write_json_pretty(&CardSvgDoc {
                svg_path: svg_path.display().to_string(),
                card,
            });
        } else {
            println!("Wrote rig card SVG to {}", svg_path.display());
        }
        return ExitCode::Ok;
    }

    if args.json {
        write_json_pretty(&card);
        return ExitCode::Ok;
    }

    if args.markdown {
        print!("{}", card.render_markdown(args.show_identity));
        return ExitCode::Ok;
    }

    let voice = VoiceMode::from_flags(args.quiet, args.json);
    let use_color = brand::color_enabled_stdout();
    println!(
        "{}",
        card.render_terminal(use_color, args.show_identity, voice)
    );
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
        let use_color = brand::color_enabled_stdout();
        let succeeded = brand::green(&summary.succeeded.to_string(), use_color);
        let failed = if summary.failed > 0 {
            brand::amber(&summary.failed.to_string(), use_color)
        } else {
            summary.failed.to_string()
        };
        let rate_limited = if summary.rate_limited > 0 {
            brand::amber(&summary.rate_limited.to_string(), use_color)
        } else {
            summary.rate_limited.to_string()
        };
        println!("{} local usage stats", brand::styled_name(use_color));
        println!(
            "{} {}",
            brand::muted("Total runs:", use_color),
            summary.total_runs
        );
        println!(
            "{} {succeeded}  {} {failed}  {} {rate_limited}",
            brand::muted("Succeeded:", use_color),
            brand::muted("Failed:", use_color),
            brand::muted("Rate-limited:", use_color)
        );
        println!(
            "{} {} ms",
            brand::muted("Avg duration:", use_color),
            summary.avg_duration_ms
        );
        println!(
            "{} {}",
            brand::muted("Remote telemetry:", use_color),
            if summary.remote_enabled {
                brand::amber("enabled (opt-in)", use_color)
            } else {
                brand::muted("disabled", use_color)
            }
        );
        if !summary.by_provider.is_empty() {
            println!("{}", brand::bold("By provider:", use_color));
            for (k, v) in &summary.by_provider {
                println!("  {} {}", brand::green(&format!("{k:<14}"), use_color), v);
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
        let use_color = brand::color_enabled_stdout();
        let mut out = BufWriter::new(io::stdout().lock());
        let _ = writeln!(
            out,
            "{} conformance {} {}",
            brand::styled_name(use_color),
            brand::muted(&format!("({})", report.spec_version), use_color),
            brand::muted(&format!("target={}", report.executable), use_color)
        );
        for item in &report.checks {
            let status = if item.passed {
                brand::green("PASS", use_color)
            } else {
                brand::amber("FAIL", use_color)
            };
            let _ = writeln!(
                out,
                "  {} {status} {:<34} {}",
                brand::muted(&format!("[L{}]", item.level), use_color),
                item.id,
                brand::muted(&item.detail, use_color)
            );
        }
        let passed_count = report.checks.iter().filter(|c| c.passed).count();
        let verdict = if report.passed {
            brand::green("CONFORMANT", use_color)
        } else {
            brand::amber("FAILED", use_color)
        };
        let _ = writeln!(
            out,
            "{} {passed_count}/{} checks passed ({verdict})",
            brand::bold("Result:", use_color),
            report.checks.len(),
        );
        let _ = out.flush();
    }

    if report.passed {
        ExitCode::Ok
    } else {
        ExitCode::GeneralError
    }
}

fn render_update_report(report: &UpdateReport, use_color: bool, voice: VoiceMode) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let mode_tag = match report.status {
        UpdateStatus::DryRun => " (dry-run)",
        UpdateStatus::UpdateAvailable => " (check)",
        UpdateStatus::UpToDate | UpdateStatus::Updated => "",
    };
    let _ = writeln!(
        out,
        "{} {}{}  {}",
        brand::styled_name(use_color),
        brand::bold("update", use_color),
        brand::muted(mode_tag, use_color),
        brand::amber("CBASH.AI", use_color)
    );
    let _ = writeln!(out, "{}", brand::hairline(72, use_color));

    let status_badge = match report.status {
        UpdateStatus::Updated => brand::green("[updated]", use_color),
        UpdateStatus::UpToDate => brand::green("[up to date]", use_color),
        UpdateStatus::UpdateAvailable => brand::amber("[update available]", use_color),
        UpdateStatus::DryRun => brand::amber("[dry-run]", use_color),
    };
    let _ = writeln!(
        out,
        "  {} {}  {} -> {}",
        brand::muted("Status: ", use_color),
        status_badge,
        brand::muted(&normalize_tag(&report.current_version), use_color),
        brand::bold(&report.latest_version, use_color),
    );
    let _ = writeln!(
        out,
        "  {} {}",
        brand::muted("Target: ", use_color),
        report.target
    );
    let _ = writeln!(
        out,
        "  {} {}",
        brand::muted("Install:", use_color),
        report.install_path
    );
    if let Some(sha) = &report.sha256 {
        let verified_badge = if report.sha256_verified {
            brand::green("[verified]", use_color)
        } else {
            brand::amber("[unverified]", use_color)
        };
        let _ = writeln!(
            out,
            "  {} {} {verified_badge}",
            brand::muted("SHA-256:", use_color),
            brand::muted(sha, use_color)
        );
    } else if matches!(
        report.status,
        UpdateStatus::DryRun | UpdateStatus::UpdateAvailable
    ) {
        let _ = writeln!(
            out,
            "  {} {}",
            brand::muted("Archive:", use_color),
            brand::muted(&report.archive_url, use_color)
        );
    }

    let _ = writeln!(out, "{}", brand::hairline(72, use_color));
    let _ = writeln!(out, "{}", report.message);
    if voice.is_spicy() && report.status == UpdateStatus::UpdateAvailable {
        let _ = writeln!(out, "  {} cbash update", brand::amber(">", use_color));
    }
    out
}

fn handle_update(args: UpdateArgs) -> ExitCode {
    let opts = UpdateOptions {
        check_only: args.check,
        version: args.version,
        force: args.force,
        dry_run: args.dry_run,
        target_path: args.target_path,
        api_url: None,
        download_base: None,
        current_version_override: None,
        allow_unsafe_url: args.allow_unsafe_url,
    };

    match run_update(&opts) {
        Ok(report) => {
            if args.json {
                write_json_pretty(&report);
            } else {
                let use_color = brand::color_enabled_stdout();
                let voice = VoiceMode::from_flags(args.quiet, args.json);
                let rendered = render_update_report(&report, use_color, voice);
                let mut out = BufWriter::new(io::stdout().lock());
                let _ = write!(out, "{rendered}");
                let _ = out.flush();
            }
            ExitCode::Ok
        }
        Err(err) => {
            eprintln!("{}: {err}", err.exit_code().name());
            err.exit_code()
        }
    }
}

fn render_analytics_report(report: &AnalyticsReport, use_color: bool, quiet: bool) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let rule = brand::muted(&"─".repeat(78), use_color);
    if !quiet {
        let _ = writeln!(
            out,
            "{} analytics  {}",
            brand::styled_name(use_color),
            brand::amber("TOKENMAXXING LEADERBOARD", use_color)
        );
        let _ = writeln!(out, "{rule}");
    }

    if report.models.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            brand::muted(
                "No local model usage logs detected yet. Run prompts via cbash, Claude Code, Codex, Antigravity/Gemini, OpenResearch, Cursor, or OpenCode.",
                use_color
            )
        );
    } else {
        let model_w = report
            .models
            .iter()
            .map(|r| r.model.len())
            .max()
            .unwrap_or(5)
            .max(5);
        let harness_w = report
            .models
            .iter()
            .map(|r| r.harness.len())
            .max()
            .unwrap_or(7)
            .max(7);

        if !quiet {
            let _ = writeln!(
                out,
                "  {:<model_w$}  {:<harness_w$}  {:>7}  {:>9}  {:>9}  {:>6}  {:>10}",
                "MODEL", "HARNESS", "SESS", "CACHE RD", "OUTPUT", "CACHE%", "TOTAL"
            );
        }
        for row in &report.models {
            let total_str = if row.estimated {
                format!("~{}", format_compact_tokens(row.total_tokens))
            } else {
                format_compact_tokens(row.total_tokens)
            };
            let _ = writeln!(
                out,
                "  {:<model_w$}  {}  {:>7}  {:>9}  {}  {}  {:>10}",
                row.model,
                brand::muted(&format!("{:<harness_w$}", row.harness), use_color),
                row.sessions,
                format_compact_tokens(row.cache_read_tokens),
                brand::green(
                    &format!("{:>9}", format_compact_tokens(row.output_tokens)),
                    use_color
                ),
                brand::amber(&format!("{:>5}%", row.cache_hit_pct), use_color),
                total_str,
            );
        }
    }

    if !quiet {
        let _ = writeln!(out, "{rule}");
        let _ = writeln!(
            out,
            "Totals: {} tokens across {} model(s), {} sessions, {} turns, {} tool calls ({}% cache hit)",
            brand::green(
                &format_compact_tokens(report.totals.total_tokens),
                use_color
            ),
            report.totals.models,
            report.totals.sessions,
            report.totals.turns,
            report.totals.tool_calls,
            report.totals.cache_hit_pct,
        );
        let p50_s = report.totals.p50_response_ms as f64 / 1000.0;
        let p95_s = report.totals.p95_response_ms as f64 / 1000.0;
        let _ = writeln!(
            out,
            "Timing: p50 {:.1}s · p95 {:.1}s ({} timed)   Plan limits: {} readings, {} hits (peak {}%)",
            p50_s,
            p95_s,
            report.totals.timed_responses,
            report.totals.plan_limit_readings,
            report.totals.plan_limit_hits,
            report.plan_limits.max_used_percent,
        );
        let privacy_note = if report.privacy_scrubbed {
            brand::green(
                "private models -> private-model-xxxx; session IDs HMAC-scrambled (local key)",
                use_color,
            )
        } else {
            brand::amber(
                "raw local model names shown (--raw-models); exports always scrub",
                use_color,
            )
        };
        let _ = writeln!(out, "Privacy: {privacy_note}");
        let opt_badge = if report.leaderboard_opt_in {
            brand::green("opted-in (anonymized)", use_color)
        } else {
            brand::amber("local-only (opt-in available)", use_color)
        };
        let _ = writeln!(
            out,
            "Local analytics: {}   Tokenmaxxing leaderboard: {opt_badge}",
            if report.local_analytics_enabled {
                brand::green("enabled", use_color)
            } else {
                brand::muted("disabled", use_color)
            }
        );
        let _ = writeln!(
            out,
            "Leaderboard: {}   Toggle: cbash analytics --opt-in | --opt-out",
            brand::muted(&report.leaderboard_url, use_color)
        );
    }

    out
}

fn handle_analytics(args: AnalyticsArgs, config_path: &Path, state_dir: &Path) -> ExitCode {
    let mut config = match Config::load(config_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    if args.opt_in || args.opt_out {
        config.telemetry.local_log = true;
        config.telemetry.leaderboard_opt_in = args.opt_in;
        if config.telemetry.leaderboard_url.is_none() {
            config.telemetry.leaderboard_url = Some(DEFAULT_LEADERBOARD_URL.to_string());
        }
        if let Err(err) = config.save(config_path) {
            eprintln!("{err}");
            return err.exit_code();
        }
    }

    let Some(home_dir) = resolve_home_dir() else {
        eprintln!("could not resolve home directory");
        return ExitCode::GeneralError;
    };

    // Always scrub private/codename models on --export; scrub by default unless --raw-models is passed.
    let scrub_private = args.export.is_some() || !args.raw_models;
    let report = match collect_local_analytics_with_options(
        &home_dir,
        state_dir,
        &config.telemetry,
        scrub_private,
    ) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("{err}");
            return err.exit_code();
        }
    };

    if let Some(export_path) = &args.export {
        if let Some(parent) = export_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Err(err) = fs::create_dir_all(parent) {
                eprintln!("failed to create directory {}: {err}", parent.display());
                return ExitCode::GeneralError;
            }
        }
        let body = match serde_json::to_string_pretty(&report) {
            Ok(b) => b,
            Err(err) => {
                eprintln!("failed to serialize analytics report: {err}");
                return ExitCode::GeneralError;
            }
        };
        if let Err(err) = fs::write(export_path, body) {
            eprintln!("failed to write {}: {err}", export_path.display());
            return ExitCode::GeneralError;
        }
    }

    if args.json {
        write_json_pretty(&report);
        return ExitCode::Ok;
    }

    let use_color = brand::color_enabled_stdout();
    let rendered = render_analytics_report(&report, use_color, args.quiet);
    print!("{rendered}");
    ExitCode::Ok
}

#[derive(Debug, Serialize)]
struct SdkSubscriptionInvoke {
    argv: Vec<String>,
    chat_argv: Vec<String>,
}

#[derive(Debug, Serialize)]
struct SdkSubscriptionCaps {
    streaming_ndjson: bool,
    readonly_sandbox: bool,
    directory_isolation: bool,
}

#[derive(Debug, Serialize)]
struct SdkSubscription {
    id: String,
    provider: ProviderKind,
    tier: AccountTier,
    signed_in: bool,
    default: bool,
    display_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_hint: Option<String>,
    capabilities: SdkSubscriptionCaps,
    invoke: SdkSubscriptionInvoke,
}

#[derive(Debug, Serialize)]
struct SdkComputeService {
    service: String,
    category: String,
    tier: AccountTier,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

#[derive(Debug, Serialize)]
struct SdkDiscoverDoc {
    sdk_version: String,
    spec_version: String,
    cbash_version: String,
    subscriptions: Vec<SdkSubscription>,
    compute_services: Vec<SdkComputeService>,
    free_endpoints: Vec<FreeModelCapability>,
}

fn sdk_snippet_for(lang: &str) -> Option<&'static str> {
    match lang.to_ascii_lowercase().as_str() {
        "ts" | "typescript" | "js" | "node" => Some(
            r#"// Discover the user's existing AI subscriptions via cbash (zero API keys stored in your app)
import { execFileSync, spawn } from "node:child_process";

export interface CbashSubscription {
  id: string;
  provider: string;
  tier: "personal" | "edu" | "business" | "free" | "local" | "other";
  signed_in: boolean;
  display_label: string;
  invoke: { argv: string[]; chat_argv: string[] };
}

export function discoverSubscriptions(): CbashSubscription[] {
  const raw = execFileSync("cbash", ["sdk", "discover", "--json"], { encoding: "utf8" });
  return JSON.parse(raw).subscriptions;
}

export function runWithSubscription(sub: CbashSubscription, prompt: string) {
  const [bin, ...args] = sub.invoke.argv;
  return spawn(bin, [...args, prompt], { stdio: ["ignore", "pipe", "pipe"] });
}
"#,
        ),
        "py" | "python" => Some(
            r#"# Discover the user's existing AI subscriptions via cbash (zero API keys stored in your app)
import json, subprocess

def discover_subscriptions() -> list[dict]:
    out = subprocess.check_output(["cbash", "sdk", "discover", "--json"], text=True)
    return json.loads(out)["subscriptions"]

def run_prompt(sub: dict, prompt: str) -> str:
    cmd = [*sub["invoke"]["argv"], prompt]
    return subprocess.check_output(cmd, text=True)
"#,
        ),
        "rs" | "rust" => Some(
            r#"// Discover the user's existing AI subscriptions via cbash (zero API keys stored in your app)
use std::process::Command;

pub fn discover_subscriptions() -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let out = Command::new("cbash")
        .args(["sdk", "discover", "--json"])
        .output()?;
    Ok(serde_json::from_slice(&out.stdout)?)
}
"#,
        ),
        "go" | "golang" => Some(
            r#"// Discover the user's existing AI subscriptions via cbash (zero API keys stored in your app)
package cbashsdk

import (
	"encoding/json"
	"os/exec"
)

type DiscoverDoc struct {
	SDKVersion    string `json:"sdk_version"`
	Subscriptions []struct {
		ID           string `json:"id"`
		Provider     string `json:"provider"`
		Tier         string `json:"tier"`
		SignedIn     bool   `json:"signed_in"`
		DisplayLabel string `json:"display_label"`
		Invoke       struct {
			Argv []string `json:"argv"`
		} `json:"invoke"`
	} `json:"subscriptions"`
}

func Discover() (*DiscoverDoc, error) {
	out, err := exec.Command("cbash", "sdk", "discover", "--json").Output()
	if err != nil {
		return nil, err
	}
	var doc DiscoverDoc
	return &doc, json.Unmarshal(out, &doc)
}
"#,
        ),
        "mcp" | "agent" | "shell" => Some(
            r#"# Agentic tool / MCP discovery contract
# 1. Discover every ready AI & GPU subscription on the user's machine (zero secrets exposed):
cbash sdk discover --json

# 2. Run a prompt through a discovered subscription with streaming NDJSON + read-only guard:
cbash run -P <subscription.id> --permission readonly -f ndjson "Summarize git diff"

# 3. Handle semantic POSIX exit codes for automatic failover:
#    0  = ok
#    11 = auth expired -> prompt user to run `cbash login -P <id>`
#    12 = rate limited -> fail over to next subscription in `subscriptions[]`
#    13 = unsupported flag/mode
"#,
        ),
        _ => None,
    }
}

fn handle_sdk(args: SdkArgs, config_path: &Path, state_dir: &Path) -> ExitCode {
    match args.action {
        SdkAction::Grant {
            app,
            profiles,
            compute,
            max_permission,
            daily_limit,
            json,
        } => {
            match sdk_grants::grant_app(
                state_dir,
                &app,
                profiles,
                compute,
                max_permission,
                daily_limit,
            ) {
                Ok((grant, token)) => {
                    if json {
                        let out = serde_json::json!({
                            "app": grant.app,
                            "token": token.as_str(),
                            "token_prefix": grant.token_prefix,
                            "profiles": grant.profiles,
                            "compute_services": grant.compute_services,
                            "max_permission": grant.max_permission,
                            "daily_limit": grant.daily_limit,
                            "created_at": grant.created_at,
                        });
                        write_json_pretty(&out);
                    } else {
                        let use_color = brand::color_enabled_stdout();
                        println!(
                            "{} sdk grant  {}",
                            brand::styled_name(use_color),
                            brand::amber("SCOPED APP CAPABILITY", use_color)
                        );
                        println!("  App:            {}", grant.app);
                        println!(
                            "  Profiles:       {}",
                            if grant.profiles.is_empty() {
                                "-".to_string()
                            } else {
                                grant.profiles.join(", ")
                            }
                        );
                        println!(
                            "  Compute:        {}",
                            if grant.compute_services.is_empty() {
                                "none".to_string()
                            } else {
                                grant.compute_services.join(", ")
                            }
                        );
                        println!("  Max permission: {}", grant.max_permission.as_str());
                        if let Some(lim) = grant.daily_limit {
                            println!("  Daily limit:    {lim} turn(s)/day");
                        }
                        println!(
                            "  Token (shown once): {}",
                            brand::green(token.as_str(), use_color)
                        );
                        println!(
                            "Pass via CBASH_APP_TOKEN=<token>. Revoke anytime: `cbash sdk revoke {}`",
                            grant.app
                        );
                    }
                    ExitCode::Ok
                }
                Err(err) => {
                    eprintln!("{err}");
                    err.exit_code()
                }
            }
        }
        SdkAction::Grants { json } => match sdk_grants::list_grants(state_dir) {
            Ok(grants) => {
                if json {
                    write_json_pretty(&serde_json::json!({ "grants": grants }));
                } else if grants.is_empty() {
                    println!("No active SDK app grants. Create one with `cbash sdk grant <app> --profiles <p1,p2>`.");
                } else {
                    let use_color = brand::color_enabled_stdout();
                    println!(
                        "{} sdk grants  {}",
                        brand::styled_name(use_color),
                        brand::amber("CBASH.AI", use_color)
                    );
                    for g in &grants {
                        let limit_str = g
                            .daily_limit
                            .map(|l| format!("{}/{l} today", g.used_today))
                            .unwrap_or_else(|| format!("{} today", g.used_today));
                        println!(
                            "  {:<18} {}  profiles=[{}]  max={}  {}",
                            g.app,
                            brand::muted(&g.token_prefix, use_color),
                            g.profiles.join(","),
                            brand::amber(g.max_permission.as_str(), use_color),
                            limit_str
                        );
                    }
                }
                ExitCode::Ok
            }
            Err(err) => {
                eprintln!("{err}");
                err.exit_code()
            }
        },
        SdkAction::Revoke { app, json } => match sdk_grants::revoke_app(state_dir, &app) {
            Ok(existed) => {
                if json {
                    write_json_pretty(&serde_json::json!({ "app": app, "revoked": existed }));
                } else if existed {
                    println!("Revoked SDK grant for '{app}'.");
                } else {
                    println!("No SDK grant found for '{app}'.");
                }
                ExitCode::Ok
            }
            Err(err) => {
                eprintln!("{err}");
                err.exit_code()
            }
        },
        SdkAction::Policy { strict_auth, json } => {
            let mut config = match Config::load(config_path) {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("{err}");
                    return err.exit_code();
                }
            };
            if let Some(enabled) = strict_auth {
                config.sdk.strict_auth = enabled;
                if let Err(err) = config.save(config_path) {
                    eprintln!("{err}");
                    return err.exit_code();
                }
            }
            if json {
                write_json_pretty(&serde_json::json!({ "strict_auth": config.sdk.strict_auth }));
            } else {
                println!(
                    "SDK strict_auth: {} (non-interactive apps {} CBASH_APP_TOKEN)",
                    config.sdk.strict_auth,
                    if config.sdk.strict_auth {
                        "require"
                    } else {
                        "do not require"
                    }
                );
            }
            ExitCode::Ok
        }
        SdkAction::Snippet { lang } => match sdk_snippet_for(&lang) {
            Some(code) => {
                print!("{code}");
                ExitCode::Ok
            }
            None => {
                eprintln!(
                    "unsupported snippet language '{lang}'. Supported: ts, python, rust, go, mcp"
                );
                ExitCode::UsageError
            }
        },
        SdkAction::Discover {
            cached,
            show_identity,
            all,
            json,
        } => {
            let config = match Config::load(config_path) {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("{err}");
                    return err.exit_code();
                }
            };

            let active_grant = match env::var(APP_TOKEN_ENV)
                .ok()
                .filter(|v| !v.trim().is_empty())
            {
                Some(raw_token) => match sdk_grants::authenticate_token(state_dir, &raw_token) {
                    Ok(g) => Some(g),
                    Err(err) => {
                        eprintln!("{err}");
                        return err.exit_code();
                    }
                },
                None => {
                    if config.sdk.strict_auth
                        && !io::stdin().is_terminal()
                        && !io::stdout().is_terminal()
                    {
                        eprintln!(
                            "AUTH_ERROR: strict SDK auth is enabled; pass CBASH_APP_TOKEN (issue via `cbash sdk grant <app> --profiles ...`)"
                        );
                        return ExitCode::AuthError;
                    }
                    None
                }
            };
            let home_dir = resolve_home_dir();
            let xdg_dir = home_dir.as_deref().and_then(resolve_discover_config_dir);
            let index = PathIndex::from_env();

            let discovered = if cached {
                Vec::new()
            } else if let Some(home) = home_dir.as_deref() {
                discover_local_folders(home, xdg_dir.as_deref(), state_dir, &index, true)
            } else {
                Vec::new()
            };

            let mut by_id: BTreeMap<String, SdkSubscription> = BTreeMap::new();

            let make_hint = |email: Option<&str>, name: Option<&str>| -> Option<String> {
                if let Some(mail) = email {
                    if show_identity {
                        Some(mail.to_string())
                    } else {
                        Some(mask_email(mail))
                    }
                } else {
                    name.map(str::to_string)
                }
            };

            for (id, prof) in &config.profiles {
                let signed_in = prof.identity.is_some();
                if !all && !signed_in {
                    continue;
                }
                let desc = descriptor(prof.provider);
                let hint = prof
                    .identity
                    .as_ref()
                    .and_then(|i| make_hint(i.user_email.as_deref(), i.user_name.as_deref()));
                let display_label = format!("{} ({})", id, prof.account_tier.as_str());
                by_id.insert(
                    id.clone(),
                    SdkSubscription {
                        id: id.clone(),
                        provider: prof.provider,
                        tier: prof.account_tier,
                        signed_in,
                        default: config.default_profile.as_deref() == Some(id.as_str()),
                        display_label,
                        plan: None,
                        account_hint: hint,
                        capabilities: SdkSubscriptionCaps {
                            streaming_ndjson: desc.features.streaming,
                            readonly_sandbox: desc.features.permission_modes,
                            directory_isolation: supports_directory_isolation(prof.provider),
                        },
                        invoke: SdkSubscriptionInvoke {
                            argv: vec![
                                "cbash".to_string(),
                                "run".to_string(),
                                "-P".to_string(),
                                id.clone(),
                                "-f".to_string(),
                                "ndjson".to_string(),
                            ],
                            chat_argv: vec![
                                "cbash".to_string(),
                                "chat".to_string(),
                                "-P".to_string(),
                                id.clone(),
                            ],
                        },
                    },
                );
            }

            for item in discovered {
                if !all && !item.signed_in {
                    continue;
                }
                let desc = descriptor(item.provider);
                let hint = item
                    .identity
                    .as_ref()
                    .and_then(|i| make_hint(i.user_email.as_deref(), i.user_name.as_deref()));
                let display_label = match &item.plan {
                    Some(plan) => {
                        format!(
                            "{} ({} · {})",
                            item.profile_id,
                            item.account_tier.as_str(),
                            plan
                        )
                    }
                    None => format!("{} ({})", item.profile_id, item.account_tier.as_str()),
                };
                by_id.insert(
                    item.profile_id.clone(),
                    SdkSubscription {
                        id: item.profile_id.clone(),
                        provider: item.provider,
                        tier: item.account_tier,
                        signed_in: item.signed_in,
                        default: config.default_profile.as_deref()
                            == Some(item.profile_id.as_str()),
                        display_label,
                        plan: item.plan,
                        account_hint: hint,
                        capabilities: SdkSubscriptionCaps {
                            streaming_ndjson: desc.features.streaming,
                            readonly_sandbox: desc.features.permission_modes,
                            directory_isolation: supports_directory_isolation(item.provider),
                        },
                        invoke: SdkSubscriptionInvoke {
                            argv: vec![
                                "cbash".to_string(),
                                "run".to_string(),
                                "-P".to_string(),
                                item.profile_id.clone(),
                                "-f".to_string(),
                                "ndjson".to_string(),
                            ],
                            chat_argv: vec![
                                "cbash".to_string(),
                                "chat".to_string(),
                                "-P".to_string(),
                                item.profile_id,
                            ],
                        },
                    },
                );
            }

            let mut subscriptions: Vec<SdkSubscription> = by_id.into_values().collect();
            let mut compute_services: Vec<SdkComputeService> = home_dir
                .as_deref()
                .map(|home| discover_service_accounts(home, xdg_dir.as_deref()))
                .unwrap_or_default()
                .into_iter()
                .map(|svc| SdkComputeService {
                    service: svc.service,
                    category: svc.category,
                    tier: svc.account_tier,
                    account_hint: make_hint(svc.user_email.as_deref(), svc.user_name.as_deref()),
                    detail: svc.detail,
                })
                .collect();

            if let Some(ref grant) = active_grant {
                subscriptions.retain(|sub| grant.profiles.iter().any(|p| p == &sub.id));
                compute_services
                    .retain(|svc| grant.compute_services.iter().any(|c| c == &svc.service));
            }

            let doc = SdkDiscoverDoc {
                sdk_version: "cbash-sdk/v1".to_string(),
                spec_version: SPEC_VERSION.to_string(),
                cbash_version: TOOL_VERSION.to_string(),
                subscriptions,
                compute_services,
                free_endpoints: free_catalog_capabilities(&index),
            };

            if json || !io::stdout().is_terminal() {
                write_json_pretty(&doc);
                return ExitCode::Ok;
            }

            let use_color = brand::color_enabled_stdout();
            println!(
                "{} sdk discover ({})  {}",
                brand::styled_name(use_color),
                doc.sdk_version,
                brand::amber("CBASH.AI", use_color)
            );
            println!(
                "Subscriptions: {}   Compute/Platform: {}   Free Endpoints: {}",
                brand::green(&doc.subscriptions.len().to_string(), use_color),
                doc.compute_services.len(),
                doc.free_endpoints.len()
            );
            for sub in &doc.subscriptions {
                println!(
                    "  {:<18} {}  ->  {}",
                    sub.id,
                    brand::amber(&format!("{:<10}", sub.tier.as_str()), use_color),
                    brand::muted(&sub.invoke.argv.join(" "), use_color)
                );
            }
            println!(
                "Machine JSON: {}   Snippets: {}",
                brand::muted("cbash sdk discover --json", use_color),
                brand::muted("cbash sdk snippet ts|python|rust|go|mcp", use_color)
            );
            ExitCode::Ok
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::LoginAllSummary;

    #[test]
    fn render_login_all_report_uses_cbash_palette_and_plain_mode() {
        let report = LoginAllReport {
            dry_run: false,
            force: false,
            summary: LoginAllSummary {
                total: 4,
                signed_in: 1,
                dry_run: 0,
                already_signed_in: 1,
                skipped: 1,
                failed: 1,
            },
            results: vec![
                LoginAllItemResult {
                    profile: "openrouter-default".to_string(),
                    provider: ProviderKind::Openrouter,
                    auth_method: AuthMethod::OAuthPkce,
                    status: LoginAllItemStatus::SignedIn,
                    account_tier: Some(AccountTier::Personal),
                    user_name: Some("Ada".to_string()),
                    user_email: Some("ada@mit.edu".to_string()),
                    token_storage: Some("token_file".to_string()),
                    reason: None,
                    error: None,
                    exit_code: Some(0),
                },
                LoginAllItemResult {
                    profile: "open-research-default".to_string(),
                    provider: ProviderKind::OpenResearch,
                    auth_method: AuthMethod::DeviceFlow,
                    status: LoginAllItemStatus::AlreadySignedIn,
                    account_tier: Some(AccountTier::Edu),
                    user_name: Some("Ric".to_string()),
                    user_email: Some("ric@mit.edu".to_string()),
                    token_storage: None,
                    reason: Some("already signed in".to_string()),
                    error: None,
                    exit_code: None,
                },
                LoginAllItemResult {
                    profile: "grok-default".to_string(),
                    provider: ProviderKind::Grok,
                    auth_method: AuthMethod::VendorCli,
                    status: LoginAllItemStatus::Skipped,
                    account_tier: None,
                    user_name: None,
                    user_email: None,
                    token_storage: None,
                    reason: Some("'grok' CLI not found on PATH".to_string()),
                    error: None,
                    exit_code: None,
                },
                LoginAllItemResult {
                    profile: "claude-default".to_string(),
                    provider: ProviderKind::Claude,
                    auth_method: AuthMethod::VendorCli,
                    status: LoginAllItemStatus::Failed,
                    account_tier: None,
                    user_name: None,
                    user_email: None,
                    token_storage: None,
                    reason: None,
                    error: Some("vendor CLI login failed".to_string()),
                    exit_code: Some(11),
                },
            ],
        };

        let plain = render_login_all_report(&report, false, VoiceMode::Quiet);
        assert!(!plain.contains('\x1b'));
        assert!(plain.contains("cbash login --all"));
        assert!(plain.contains("CBASH.AI"));
        assert!(plain.contains("1 signed in"));
        assert!(plain.contains("1 already signed in"));
        assert!(plain.contains("1 skipped"));
        assert!(plain.contains("1 failed"));

        let colored = render_login_all_report(&report, true, VoiceMode::Quiet);
        assert!(colored.contains("38;2;0;230;118m"));
        assert!(colored.contains("38;2;255;176;0m"));
        assert!(!colored.contains("37;99;235"), "found legacy blue");
        assert!(!colored.contains("200;16;46"), "found legacy red");
    }

    #[test]
    fn render_update_report_uses_cbash_palette_and_plain_mode() {
        let report = UpdateReport {
            current_version: "0.3.6".to_string(),
            latest_version: "v0.4.0".to_string(),
            target: "aarch64-apple-darwin".to_string(),
            archive_url:
                "https://github.com/ricfulop/cbash/releases/download/v0.4.0/cbash-v0.4.0-aarch64-apple-darwin.tar.gz"
                    .to_string(),
            checksums_url:
                "https://github.com/ricfulop/cbash/releases/download/v0.4.0/checksums.txt"
                    .to_string(),
            install_path: "/usr/local/bin/cbash".to_string(),
            sha256_verified: true,
            sha256: Some("a".repeat(64)),
            status: UpdateStatus::Updated,
            message: "Updated cbash v0.3.6 -> v0.4.0 at /usr/local/bin/cbash".to_string(),
        };

        let plain = render_update_report(&report, false, VoiceMode::Quiet);
        assert!(!plain.contains('\x1b'));
        assert!(plain.contains("cbash update"));
        assert!(plain.contains("CBASH.AI"));
        assert!(plain.contains("[updated]"));
        assert!(plain.contains("[verified]"));

        let colored = render_update_report(&report, true, VoiceMode::Quiet);
        assert!(colored.contains("38;2;0;230;118m"));
        assert!(colored.contains("38;2;255;176;0m"));
        assert!(!colored.contains("37;99;235"), "found legacy blue");
        assert!(!colored.contains("200;16;46"), "found legacy red");
    }
}
