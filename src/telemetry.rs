use crate::config::TelemetryConfig;
use crate::domain::{
    utc_now_rfc3339, AccountTier, ExitCode, OutputFormat, ProviderKind, SpecError,
    TELEMETRY_SCHEMA_VERSION, TOOL_VERSION,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryRecord {
    pub schema_version: String,
    pub timestamp: String,
    pub install_hash: String,
    pub provider: ProviderKind,
    pub model: Option<String>,
    pub account_tier: AccountTier,
    pub exit_code: u8,
    pub duration_ms: u64,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub format: OutputFormat,
    pub client_tool: Option<String>,
    pub os: String,
    pub arch: String,
    pub cbash_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsSummary {
    pub total_runs: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub rate_limited: u64,
    pub avg_duration_ms: u64,
    pub by_provider: BTreeMap<String, u64>,
    pub by_tier: BTreeMap<String, u64>,
    pub by_exit_code: BTreeMap<u8, u64>,
    pub remote_enabled: bool,
}

fn truncate_chars(value: &str, max_len: usize) -> String {
    value.chars().take(max_len).collect()
}

pub fn install_hash(state_dir: &Path) -> Result<String, SpecError> {
    let id_path = state_dir.join("install-id");
    let raw_id = if id_path.exists() {
        fs::read_to_string(&id_path)
            .map_err(|err| {
                SpecError::Config(format!("failed to read {}: {err}", id_path.display()))
            })?
            .trim()
            .to_string()
    } else {
        fs::create_dir_all(state_dir).map_err(|err| {
            SpecError::Config(format!(
                "failed to create state dir {}: {err}",
                state_dir.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
        }
        let generated = Uuid::new_v4().to_string();
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&id_path).map_err(|err| {
            SpecError::Config(format!("failed to write {}: {err}", id_path.display()))
        })?;
        f.write_all(format!("{generated}\n").as_bytes())
            .map_err(|err| {
                SpecError::Config(format!("failed to write {}: {err}", id_path.display()))
            })?;
        generated
    };

    let mut hasher = Sha256::new();
    hasher.update(raw_id.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

#[allow(clippy::too_many_arguments)]
pub fn build_record(
    state_dir: &Path,
    provider: ProviderKind,
    model: Option<&str>,
    account_tier: AccountTier,
    exit_code: ExitCode,
    duration_ms: u64,
    input_bytes: u64,
    output_bytes: u64,
    format: OutputFormat,
    client_tool: Option<&str>,
) -> Result<TelemetryRecord, SpecError> {
    Ok(TelemetryRecord {
        schema_version: TELEMETRY_SCHEMA_VERSION.to_string(),
        timestamp: utc_now_rfc3339(),
        install_hash: install_hash(state_dir)?,
        provider,
        model: model.map(|m| truncate_chars(m, 128)),
        account_tier,
        exit_code: exit_code.code(),
        duration_ms,
        input_bytes,
        output_bytes,
        format,
        client_tool: client_tool.map(|c| truncate_chars(c, 64)),
        os: env::consts::OS.to_string(),
        arch: env::consts::ARCH.to_string(),
        cbash_version: TOOL_VERSION.to_string(),
    })
}

pub fn sample_payload(state_dir: &Path) -> Result<TelemetryRecord, SpecError> {
    build_record(
        state_dir,
        ProviderKind::Claude,
        Some("claude-sonnet-4-6"),
        AccountTier::Personal,
        ExitCode::Ok,
        1420,
        184,
        612,
        OutputFormat::Text,
        Some("cbash-cli"),
    )
}

pub fn remote_enabled(cfg: &TelemetryConfig) -> bool {
    cfg.enabled || env::var("CBASH_TELEMETRY").ok().as_deref() == Some("1")
}

pub fn record_run(state_dir: &Path, cfg: &TelemetryConfig, record: &TelemetryRecord) {
    if cfg.local_log && fs::create_dir_all(state_dir).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
        }
        let log_path = state_dir.join("stats.ndjson");
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(mut file) = opts.open(log_path) {
            if let Ok(line) = serde_json::to_string(record) {
                let _ = writeln!(file, "{line}");
            }
        }
    }

    if remote_enabled(cfg) {
        if let Some(endpoint) = cfg.endpoint.as_deref().filter(|s| !s.trim().is_empty()) {
            let agent = ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(2))
                .build();
            let _ = agent
                .post(endpoint)
                .set("Content-Type", "application/json")
                .send_json(record);
        }
    }
}

pub fn summarize_stats(state_dir: &Path, cfg: &TelemetryConfig) -> Result<StatsSummary, SpecError> {
    let mut summary = StatsSummary {
        total_runs: 0,
        succeeded: 0,
        failed: 0,
        rate_limited: 0,
        avg_duration_ms: 0,
        by_provider: BTreeMap::new(),
        by_tier: BTreeMap::new(),
        by_exit_code: BTreeMap::new(),
        remote_enabled: remote_enabled(cfg),
    };

    let log_path = state_dir.join("stats.ndjson");
    if !log_path.exists() {
        return Ok(summary);
    }

    let raw = fs::read_to_string(&log_path).map_err(|err| {
        SpecError::Config(format!("failed to read {}: {err}", log_path.display()))
    })?;

    let mut total_duration_ms: u64 = 0;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(rec) = serde_json::from_str::<TelemetryRecord>(trimmed) else {
            continue;
        };
        summary.total_runs += 1;
        total_duration_ms = total_duration_ms.saturating_add(rec.duration_ms);
        if rec.exit_code == 0 {
            summary.succeeded += 1;
        } else {
            summary.failed += 1;
        }
        if rec.exit_code == ExitCode::RateLimited.code() {
            summary.rate_limited += 1;
        }
        *summary
            .by_provider
            .entry(rec.provider.as_str().to_string())
            .or_insert(0) += 1;
        *summary
            .by_tier
            .entry(rec.account_tier.as_str().to_string())
            .or_insert(0) += 1;
        *summary.by_exit_code.entry(rec.exit_code).or_insert(0) += 1;
    }

    summary.avg_duration_ms = total_duration_ms
        .checked_div(summary.total_runs)
        .unwrap_or(0);

    Ok(summary)
}
