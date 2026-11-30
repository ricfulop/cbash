use crate::config::TelemetryConfig;
use crate::discover::match_home_entry;
use crate::domain::{utc_now_rfc3339, ProviderKind, SpecError, TOOL_VERSION};
use crate::telemetry::install_hash;
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const LEADERBOARD_SCHEMA_VERSION: &str = "tokenmaxxing/v1";
pub const DEFAULT_LEADERBOARD_URL: &str = "https://cbash.ai/tokenmaxxing/";
/// 2026-01-01T00:00:00Z in milliseconds (start of 2026 tracking window for Cursor IDE).
const CURSOR_2026_START_MS: i64 = 1_767_225_600_000;
/// Cap single response timing deltas at 15 minutes to exclude idle user think-time.
const MAX_RESPONSE_TIMING_MS: u64 = 900_000;
const SALT_KEY_FILE: &str = "analytics-salt.key";

fn is_false(v: &bool) -> bool {
    !*v
}

/// RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Load or create a machine-local 256-bit HMAC key (`0600`) that never leaves the machine.
pub fn load_or_create_local_salt_key(state_dir: &Path) -> Result<Zeroizing<[u8; 32]>, SpecError> {
    let path = state_dir.join(SALT_KEY_FILE);
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Some(key) = hex_decode_32(&raw) {
            return Ok(Zeroizing::new(key));
        }
    }
    fs::create_dir_all(state_dir)
        .map_err(|err| SpecError::Config(format!("failed creating analytics state dir: {err}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *key);
    let encoded = Zeroizing::new(format!("{}\n", hex_encode(&*key)));
    let tmp = state_dir.join(format!(".{SALT_KEY_FILE}.tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|err| SpecError::Config(format!("failed creating analytics salt key: {err}")))?;
    file.write_all(encoded.as_bytes())
        .map_err(|err| SpecError::Config(format!("failed writing analytics salt key: {err}")))?;
    let _ = file.sync_all();
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path)
        .map_err(|err| SpecError::Config(format!("failed saving analytics salt key: {err}")))?;
    Ok(key)
}

pub fn scramble_session_id(salt_key: &[u8; 32], harness: &str, raw_id: &str) -> String {
    let msg = format!("cbash/session/v1|{harness}|{raw_id}");
    let digest = hmac_sha256(salt_key, msg.as_bytes());
    format!("sess_{}", hex_encode(&digest[..8]))
}

pub fn scramble_install_id(salt_key: &[u8; 32], raw_install_hash: &str) -> String {
    let msg = format!("cbash/install/v1|{raw_install_hash}");
    let digest = hmac_sha256(salt_key, msg.as_bytes());
    format!("inst_{}", hex_encode(&digest[..8]))
}

/// Normalize effort strings into canonical buckets.
pub fn normalize_effort(raw: &str) -> Option<&'static str> {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        "none" | "minimal" | "off" => Some("low"),
        "low" => Some("low"),
        "med" | "medium" | "standard" | "default" => Some("medium"),
        "high" => Some("high"),
        "xhigh" | "extra-high" | "extra_high" | "very_high" => Some("xhigh"),
        "max" | "maximum" => Some("max"),
        _ => None,
    }
}

/// Extract trailing reasoning effort suffix from a model string, returning `(base_model, effort)`.
pub fn split_model_and_effort(raw_model: &str) -> (String, Option<&'static str>) {
    let mut cur = raw_model.trim().to_string();
    let mut found: Option<&'static str> = None;

    // Strip known wrapper suffixes repeatedly (order: longest first)
    let suffixes: &[(&str, Option<&'static str>)] = &[
        ("-extra-high-fast", Some("xhigh")),
        ("-thinking-xhigh-fast", Some("xhigh")),
        ("-thinking-max-fast", Some("max")),
        ("-thinking-high-fast", Some("high")),
        ("-thinking-medium-fast", Some("medium")),
        ("-thinking-low-fast", Some("low")),
        ("-thinking-xhigh", Some("xhigh")),
        ("-thinking-max", Some("max")),
        ("-thinking-high", Some("high")),
        ("-thinking-medium", Some("medium")),
        ("-thinking-low", Some("low")),
        ("-max-thinking-fast", Some("max")),
        ("-high-thinking-fast", Some("high")),
        ("-medium-thinking-fast", Some("medium")),
        ("-max-thinking", Some("max")),
        ("-high-thinking", Some("high")),
        ("-medium-thinking", Some("medium")),
        ("-extra-high", Some("xhigh")),
        ("-xhigh-fast", Some("xhigh")),
        ("-max-fast", Some("max")),
        ("-high-fast", Some("high")),
        ("-medium-fast", Some("medium")),
        ("-low-fast", Some("low")),
        ("-xhigh", Some("xhigh")),
        ("-thinking", Some("high")),
        ("-high", Some("high")),
        ("-medium", Some("medium")),
        ("-low", Some("low")),
        ("-max", Some("max")),
    ];

    for (suf, eff) in suffixes {
        if cur.to_ascii_lowercase().ends_with(suf) && cur.len() > suf.len() + 2 {
            cur.truncate(cur.len() - suf.len());
            if found.is_none() {
                found = *eff;
            }
            break;
        }
    }

    (cur, found)
}

/// Strict allowlist of publicly released model families.
/// Anything not matching a known public model (company deployments, internal codenames, unreleased
/// previews) is scrubbed to `private-model-xxxx`.
pub fn is_known_public_model(raw_model: &str) -> bool {
    let (base, _) = split_model_and_effort(raw_model);
    let lower = base.trim().to_ascii_lowercase();
    let stripped = lower
        .strip_prefix("anthropic/")
        .or_else(|| lower.strip_prefix("openai/"))
        .or_else(|| lower.strip_prefix("google/"))
        .or_else(|| lower.strip_prefix("xai/"))
        .or_else(|| lower.strip_prefix("x-ai/"))
        .or_else(|| lower.strip_prefix("deepseek/"))
        .or_else(|| lower.strip_prefix("meta-llama/"))
        .or_else(|| lower.strip_prefix("qwen/"))
        .or_else(|| lower.strip_prefix("mistralai/"))
        .or_else(|| lower.strip_prefix("openrouter/"))
        .unwrap_or(&lower);

    // Explicitly known public Anthropic models (Claude 3.x & 4.0–4.6)
    if stripped.starts_with("claude-3-")
        || stripped.starts_with("claude-3.5-")
        || stripped.starts_with("claude-3-5-")
        || stripped.starts_with("claude-3.7-")
        || stripped.starts_with("claude-3-7-")
        || stripped == "claude-sonnet-4"
        || stripped.starts_with("claude-sonnet-4-0")
        || stripped.starts_with("claude-sonnet-4-5")
        || stripped.starts_with("claude-sonnet-4-6")
        || stripped.starts_with("claude-sonnet-4-2025")
        || stripped.starts_with("claude-sonnet-4-2026")
        || stripped == "claude-opus-4"
        || stripped.starts_with("claude-opus-4-0")
        || stripped.starts_with("claude-opus-4-1")
        || stripped.starts_with("claude-opus-4-5")
        || stripped.starts_with("claude-opus-4-6")
        || stripped.starts_with("claude-opus-4-2025")
        || stripped.starts_with("claude-haiku-4-5")
        || stripped.starts_with("claude-4-sonnet")
        || stripped.starts_with("claude-4-opus")
        || stripped.starts_with("claude-4.5-")
        || stripped.starts_with("claude-4.6-")
    {
        return true;
    }

    // Explicitly known public OpenAI models (GPT-4o/4.1/4.5, GPT-5.0–5.4, o1/o3/o4-mini)
    if stripped.starts_with("gpt-4o")
        || stripped.starts_with("gpt-4.1")
        || stripped.starts_with("gpt-4.5")
        || stripped == "gpt-5"
        || stripped.starts_with("gpt-5-mini")
        || stripped.starts_with("gpt-5-nano")
        || stripped.starts_with("gpt-5-codex")
        || stripped.starts_with("gpt-5.1")
        || stripped.starts_with("gpt-5.2")
        || stripped.starts_with("gpt-5.3")
        || stripped.starts_with("gpt-5.4")
        || stripped == "o1"
        || stripped.starts_with("o1-")
        || stripped == "o3"
        || stripped.starts_with("o3-")
        || stripped.starts_with("o4-mini")
        || stripped.starts_with("codex-mini")
    {
        return true;
    }

    // Explicitly known public Google Gemini / Gemma models (2.0, 2.5, 3.0, 3.1)
    if stripped.starts_with("gemini-2.0-")
        || stripped.starts_with("gemini-2.5-")
        || stripped.starts_with("gemini-3-")
        || stripped.starts_with("gemini-3.0-")
        || stripped.starts_with("gemini-3.1-pro")
        || stripped.starts_with("gemini-3.1-flash")
        || stripped.starts_with("gemma-")
    {
        return true;
    }

    // Explicitly known public xAI Grok models (Grok 2, 3, 4, 4.1, 4.2)
    if stripped.starts_with("grok-2")
        || stripped.starts_with("grok-3")
        || stripped == "grok-4"
        || stripped.starts_with("grok-4-0")
        || stripped.starts_with("grok-4-fast")
        || stripped.starts_with("grok-4.1")
        || stripped.starts_with("grok-4.2")
        || stripped.starts_with("grok-code-fast")
    {
        return true;
    }

    // Public open-weight & Cursor router models
    if stripped.starts_with("deepseek-")
        || stripped.starts_with("qwen")
        || stripped.starts_with("llama-")
        || stripped.starts_with("mistral-")
        || stripped.starts_with("kimi-")
        || stripped.starts_with("glm-")
        || stripped.starts_with("minimax-")
        || stripped == "composer-1"
        || stripped == "composer-1.5"
        || stripped == "composer-2"
        || stripped == "composer-2-fast"
        || stripped == "auto-smart"
        || stripped == "cursor-auto"
    {
        return true;
    }

    false
}

/// Scrub non-public/codename/private-deployment model names into deterministic `private-model-xxxx`.
pub fn sanitize_model_for_export(
    raw_model: &str,
    salt_key: &[u8; 32],
    scrub_private: bool,
) -> (String, bool) {
    let (base, _) = split_model_and_effort(raw_model);
    if !scrub_private || is_known_public_model(raw_model) {
        (raw_model.trim().to_string(), false)
    } else {
        let msg = format!("cbash/private-model/v1|{}", base.to_ascii_lowercase());
        let digest = hmac_sha256(salt_key, msg.as_bytes());
        (format!("private-model-{}", hex_encode(&digest[..2])), true)
    }
}

pub fn infer_provider(model: &str, harness: &str, is_private: bool) -> &'static str {
    if is_private {
        return "Private";
    }
    let m = model.to_ascii_lowercase();
    if m.contains("claude") {
        "Anthropic"
    } else if m.contains("gemini") || m.contains("antigravity") {
        "Google"
    } else if m.contains("grok") {
        "xAI"
    } else if m.contains("gpt")
        || m.contains("codex")
        || m.starts_with("o1")
        || m.starts_with("o3")
        || m.starts_with("o4")
    {
        "OpenAI"
    } else if m.contains("composer") || m.contains("cursor") || m == "auto-smart" {
        "Cursor"
    } else if m.contains("deepseek") {
        "DeepSeek"
    } else if m.contains("qwen") {
        "Qwen"
    } else if m.contains("llama") {
        "Meta"
    } else if m.contains("muse-spark") || m.contains("big-pickle") || harness == "opencode" {
        "OpenCode"
    } else {
        "Other"
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelUsageRow {
    pub harness: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    pub sessions: u64,
    pub turns: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_pct: u64,
    pub avg_output_per_turn: u64,
    #[serde(default)]
    pub tool_calls: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reasoning_effort: BTreeMap<String, u64>,
    #[serde(default)]
    pub avg_response_ms: u64,
    #[serde(default)]
    pub p50_response_ms: u64,
    #[serde(default)]
    pub p95_response_ms: u64,
    #[serde(default)]
    pub timed_responses: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub private_model: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub estimated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyUsagePoint {
    pub date: String,
    pub harness: String,
    pub provider: String,
    pub sessions: u64,
    pub turns: u64,
    #[serde(default)]
    pub tool_calls: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffortSummaryRow {
    pub effort: String,
    pub turns: u64,
    pub total_tokens: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimingBucketRow {
    pub bucket: String,
    pub count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanLimitReading {
    pub date: String,
    pub harness: String,
    pub used_percent: u64,
    pub window_minutes: u64,
    pub hit: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanLimitsSummary {
    pub readings: u64,
    pub hits: u64,
    pub max_used_percent: u64,
    pub avg_used_percent: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub daily_readings: Vec<PlanLimitReading>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrambledSessionRow {
    pub session_id: String,
    pub date: String,
    pub harness: String,
    pub model: String,
    pub effort: String,
    pub turns: u64,
    pub tool_calls: u64,
    pub avg_response_ms: u64,
    pub total_tokens: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageTotals {
    pub models: usize,
    pub harnesses: usize,
    pub sessions: u64,
    pub turns: u64,
    #[serde(default)]
    pub tool_calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_pct: u64,
    #[serde(default)]
    pub timed_responses: u64,
    #[serde(default)]
    pub avg_response_ms: u64,
    #[serde(default)]
    pub p50_response_ms: u64,
    #[serde(default)]
    pub p95_response_ms: u64,
    #[serde(default)]
    pub plan_limit_readings: u64,
    #[serde(default)]
    pub plan_limit_hits: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsReport {
    pub schema_version: String,
    pub generated_at: String,
    pub install_hash: String,
    pub cbash_version: String,
    pub local_analytics_enabled: bool,
    pub leaderboard_opt_in: bool,
    pub leaderboard_url: String,
    pub privacy_scrubbed: bool,
    pub totals: UsageTotals,
    pub models: Vec<ModelUsageRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub daily: Vec<DailyUsagePoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effort_summary: Vec<EffortSummaryRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_timing_buckets: Vec<TimingBucketRow>,
    #[serde(default)]
    pub plan_limits: PlanLimitsSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_sessions: Vec<ScrambledSessionRow>,
}

#[derive(Default)]
struct Accumulator {
    sessions: u64,
    turns: u64,
    tool_calls: u64,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    reasoning_effort: BTreeMap<String, u64>,
    response_ms: Vec<u64>,
    private_model: bool,
    estimated: bool,
}

#[derive(Default)]
struct DailyAcc {
    sessions: u64,
    turns: u64,
    tool_calls: u64,
    output_tokens: u64,
    total_tokens: u64,
}

#[derive(Default)]
struct EffortAcc {
    turns: u64,
    total_tokens: u64,
}

#[derive(Default)]
struct PlanLimitDayAcc {
    max_used_pct: u64,
    window_minutes: u64,
    hits: u64,
}

struct AnalyticsCollector<'a> {
    salt_key: &'a [u8; 32],
    scrub_private: bool,
    models: BTreeMap<(String, String), Accumulator>,
    daily: BTreeMap<(String, String, String), DailyAcc>,
    effort: BTreeMap<String, EffortAcc>,
    all_response_ms: Vec<u64>,
    timing_buckets: [u64; 6],
    plan_readings: u64,
    plan_hits: u64,
    plan_used_pct_sum: u64,
    plan_max_used_pct: u64,
    plan_by_day: BTreeMap<(String, String), PlanLimitDayAcc>,
    sessions: Vec<ScrambledSessionRow>,
}

impl<'a> AnalyticsCollector<'a> {
    fn new(salt_key: &'a [u8; 32], scrub_private: bool) -> Self {
        Self {
            salt_key,
            scrub_private,
            models: BTreeMap::new(),
            daily: BTreeMap::new(),
            effort: BTreeMap::new(),
            all_response_ms: Vec::new(),
            timing_buckets: [0; 6],
            plan_readings: 0,
            plan_hits: 0,
            plan_used_pct_sum: 0,
            plan_max_used_pct: 0,
            plan_by_day: BTreeMap::new(),
            sessions: Vec::new(),
        }
    }

    fn resolve_model(
        &self,
        raw_model: &str,
        explicit_effort: Option<&str>,
    ) -> (String, bool, &'static str) {
        let (_, inferred_eff) = split_model_and_effort(raw_model);
        let eff = explicit_effort
            .and_then(normalize_effort)
            .or(inferred_eff)
            .unwrap_or("unspecified");
        let (display_model, is_priv) =
            sanitize_model_for_export(raw_model, self.salt_key, self.scrub_private);
        (display_model, is_priv, eff)
    }

    fn record_timing(&mut self, harness: &str, display_model: &str, ms: u64) {
        if ms == 0 || ms > MAX_RESPONSE_TIMING_MS {
            return;
        }
        let idx = if ms < 1_000 {
            0
        } else if ms < 3_000 {
            1
        } else if ms < 10_000 {
            2
        } else if ms < 30_000 {
            3
        } else if ms < 60_000 {
            4
        } else {
            5
        };
        self.timing_buckets[idx] += 1;
        // Cap in-memory quantile reservoir per model / overall to stay fast & bounded
        if self.all_response_ms.len() < 200_000 {
            self.all_response_ms.push(ms);
        }
        if let Some(acc) = self
            .models
            .get_mut(&(harness.to_string(), display_model.to_string()))
        {
            if acc.response_ms.len() < 50_000 {
                acc.response_ms.push(ms);
            }
        }
    }

    fn record_effort(
        &mut self,
        harness: &str,
        display_model: &str,
        effort: &str,
        turns: u64,
        tokens: u64,
    ) {
        if turns == 0 {
            return;
        }
        if let Some(acc) = self
            .models
            .get_mut(&(harness.to_string(), display_model.to_string()))
        {
            *acc.reasoning_effort.entry(effort.to_string()).or_default() += turns;
        }
        let e = self.effort.entry(effort.to_string()).or_default();
        e.turns += turns;
        e.total_tokens += tokens;
    }

    fn record_daily(&mut self, date: &str, harness: &str, provider: &str, inc: DailyAcc) {
        if date.len() < 10 {
            return;
        }
        let day = &date[..10];
        if !day.starts_with("202") || day.as_bytes()[4] != b'-' || day.as_bytes()[7] != b'-' {
            return;
        }
        let entry = self
            .daily
            .entry((day.to_string(), harness.to_string(), provider.to_string()))
            .or_default();
        entry.sessions += inc.sessions;
        entry.turns += inc.turns;
        entry.tool_calls += inc.tool_calls;
        entry.output_tokens += inc.output_tokens;
        entry.total_tokens += inc.total_tokens;
    }

    fn record_plan_limit(
        &mut self,
        date: &str,
        harness: &str,
        used_pct: u64,
        window_minutes: u64,
        hit: bool,
    ) {
        self.plan_readings += 1;
        let clamped = used_pct.min(100);
        self.plan_used_pct_sum += clamped;
        if clamped > self.plan_max_used_pct {
            self.plan_max_used_pct = clamped;
        }
        if hit {
            self.plan_hits += 1;
        }
        if date.len() >= 10 {
            let day = &date[..10];
            if day.starts_with("202") {
                let d = self
                    .plan_by_day
                    .entry((day.to_string(), harness.to_string()))
                    .or_default();
                if clamped > d.max_used_pct {
                    d.max_used_pct = clamped;
                }
                if window_minutes > 0 {
                    d.window_minutes = window_minutes;
                }
                if hit {
                    d.hits += 1;
                }
            }
        }
    }

    fn record_session(&mut self, row: ScrambledSessionRow) {
        if row.total_tokens == 0 || row.date.len() < 10 {
            return;
        }
        self.sessions.push(row);
    }
}

fn parse_rfc3339_ms(ts: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(ts.trim())
        .ok()
        .map(|dt| dt.timestamp_millis())
}

fn epoch_ms_to_iso_date(ms: i64) -> Option<String> {
    let dt = Utc.timestamp_millis_opt(ms).single()?;
    Some(dt.format("%Y-%m-%d").to_string())
}

fn compute_latency_stats(samples: &mut [u64]) -> (u64, u64, u64) {
    if samples.is_empty() {
        return (0, 0, 0);
    }
    samples.sort_unstable();
    let sum: u128 = samples.iter().map(|&v| v as u128).sum();
    let avg = (sum / samples.len() as u128) as u64;
    let p50 = samples[samples.len() / 2];
    let p95_idx = ((samples.len() as f64) * 0.95).floor() as usize;
    let p95 = samples[p95_idx.min(samples.len() - 1)];
    (avg, p50, p95)
}

fn collect_files_with_ext(root: &Path, ext: &str, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 6 {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() {
            collect_files_with_ext(&path, ext, out, depth + 1);
        } else if meta.file_type().is_file()
            && path.extension().and_then(|e| e.to_str()) == Some(ext)
        {
            out.push(path);
        }
    }
}

fn parse_iso_date_epoch_secs(date_str: &str) -> Option<u64> {
    let naive = NaiveDate::parse_from_str(date_str.trim(), "%Y-%m-%d").ok()?;
    let dt = naive.and_hms_opt(0, 0, 0)?;
    let utc = Utc.from_utc_datetime(&dt);
    u64::try_from(utc.timestamp()).ok()
}

fn extract_date_from_path(path: &Path) -> Option<String> {
    let parts: Vec<&str> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    for window in parts.windows(3) {
        if window[0].len() == 4
            && window[0].starts_with("202")
            && window[1].len() == 2
            && window[2].len() == 2
            && window[1].chars().all(|c| c.is_ascii_digit())
            && window[2].chars().all(|c| c.is_ascii_digit())
        {
            return Some(format!("{}-{}-{}", window[0], window[1], window[2]));
        }
    }
    None
}

fn count_claude_tool_uses(msg: &Value) -> u64 {
    msg.get("content")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_use"))
                .count() as u64
        })
        .unwrap_or(0)
}

fn ingest_claude_jsonl_dir(
    projects_dir: &Path,
    after_date: Option<&str>,
    c: &mut AnalyticsCollector<'_>,
) {
    if !projects_dir.is_dir() {
        return;
    }
    let min_mtime = after_date
        .and_then(parse_iso_date_epoch_secs)
        .map(|secs| UNIX_EPOCH + Duration::from_secs(secs.saturating_sub(86_400)));
    let ts_cutoff = after_date.map(|d| format!("{d}T23:59:59.999Z"));

    let mut files = Vec::new();
    collect_files_with_ext(projects_dir, "jsonl", &mut files, 0);
    for path in files {
        if let Some(cutoff_mtime) = min_mtime {
            if let Ok(meta) = fs::metadata(&path) {
                if let Ok(modified) = meta.modified() {
                    if modified < cutoff_mtime {
                        continue;
                    }
                }
            }
        }
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let reader = BufReader::new(file);
        let raw_sess_id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("claude-session");
        let mut seen_models: HashSet<String> = HashSet::new();
        let mut seen_day_models: HashSet<(String, String)> = HashSet::new();
        let mut current_effort: Option<String> = None;
        let mut last_event_ms: Option<i64> = None;
        let mut sess_date = String::new();
        let mut sess_primary_model = String::new();
        let mut sess_tokens = 0u64;
        let mut sess_turns = 0u64;
        let mut sess_tools = 0u64;
        let mut sess_lat_sum = 0u64;
        let mut sess_lat_cnt = 0u64;

        for line in reader.lines().map_while(Result::ok) {
            let has_usage = line.contains("\"usage\"");
            let has_effort = line.contains("\"effort\"");
            let has_rl = line.contains("rate_limit") || line.contains("\"429\"");
            let is_user_or_dur = line.contains("\"type\":\"user\"") || line.contains("durationMs");
            if !has_usage && !has_effort && !has_rl && !is_user_or_dur {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let ts = obj.get("timestamp").and_then(Value::as_str).unwrap_or("");
            let ts_ms = parse_rfc3339_ms(ts);

            if has_effort {
                if let Some(eff) = obj
                    .pointer("/message/output_config/effort")
                    .or_else(|| obj.pointer("/output_config/effort"))
                    .and_then(Value::as_str)
                {
                    current_effort = Some(eff.to_string());
                }
            }

            if let Some(cutoff) = ts_cutoff.as_deref() {
                if ts.is_empty() || ts <= cutoff {
                    if let Some(ms) = ts_ms {
                        last_event_ms = Some(ms);
                    }
                    continue;
                }
            }

            if obj.get("isApiErrorMessage").and_then(Value::as_bool) == Some(true)
                && obj
                    .get("error")
                    .and_then(Value::as_str)
                    .map(|e| e.contains("rate_limit") || e.contains("429"))
                    .unwrap_or(false)
            {
                c.record_plan_limit(ts, "claude-code", 100, 300, true);
            }

            if obj.get("type").and_then(Value::as_str) == Some("user") {
                if let Some(ms) = ts_ms {
                    last_event_ms = Some(ms);
                }
                continue;
            }

            if !has_usage {
                if let Some(ms) = ts_ms {
                    last_event_ms = Some(ms);
                }
                continue;
            }

            let msg = obj.get("message").filter(|m| m.is_object()).unwrap_or(&obj);
            let Some(usage) = msg.get("usage").and_then(Value::as_object) else {
                continue;
            };
            let Some(raw_model) = msg
                .get("model")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|m| !m.is_empty() && *m != "<synthetic>")
            else {
                continue;
            };
            let (display_model, is_priv, eff) =
                c.resolve_model(raw_model, current_effort.as_deref());
            let in_t = usage
                .get("input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let out_t = usage
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cr_t = usage
                .get("cache_read_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cw_t = usage
                .get("cache_creation_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let tools = count_claude_tool_uses(msg);
            let step_tot = in_t + out_t + cr_t + cw_t;

            {
                let acc = c
                    .models
                    .entry(("claude-code".to_string(), display_model.clone()))
                    .or_default();
                acc.turns += 1;
                acc.tool_calls += tools;
                acc.input_tokens += in_t;
                acc.output_tokens += out_t;
                acc.cache_read_tokens += cr_t;
                acc.cache_write_tokens += cw_t;
                acc.private_model = acc.private_model || is_priv;
            }
            c.record_effort("claude-code", &display_model, eff, 1, step_tot);

            if let (Some(prev), Some(curr)) = (last_event_ms, ts_ms) {
                if curr > prev {
                    let delta = (curr - prev) as u64;
                    if delta <= MAX_RESPONSE_TIMING_MS {
                        c.record_timing("claude-code", &display_model, delta);
                        sess_lat_sum += delta;
                        sess_lat_cnt += 1;
                    }
                }
            }
            if let Some(ms) = ts_ms {
                last_event_ms = Some(ms);
            }

            seen_models.insert(display_model.clone());
            sess_tokens += step_tot;
            sess_turns += 1;
            sess_tools += tools;
            sess_primary_model = display_model.clone();

            if ts.len() >= 10 {
                let day = &ts[..10];
                if sess_date.is_empty() {
                    sess_date = day.to_string();
                }
                let sess_inc = if seen_day_models.insert((day.to_string(), display_model.clone())) {
                    1
                } else {
                    0
                };
                let prov = infer_provider(&display_model, "claude-code", is_priv);
                c.record_daily(
                    day,
                    "claude-code",
                    prov,
                    DailyAcc {
                        sessions: sess_inc,
                        turns: 1,
                        tool_calls: tools,
                        output_tokens: out_t,
                        total_tokens: step_tot,
                    },
                );
            }
        }
        for model in seen_models {
            if let Some(acc) = c.models.get_mut(&("claude-code".to_string(), model)) {
                acc.sessions += 1;
            }
        }
        if sess_tokens > 0 && !sess_primary_model.is_empty() {
            c.record_session(ScrambledSessionRow {
                session_id: scramble_session_id(c.salt_key, "claude-code", raw_sess_id),
                date: sess_date,
                harness: "claude-code".to_string(),
                model: sess_primary_model,
                effort: current_effort
                    .as_deref()
                    .and_then(normalize_effort)
                    .unwrap_or("unspecified")
                    .to_string(),
                turns: sess_turns,
                tool_calls: sess_tools,
                avg_response_ms: sess_lat_sum.checked_div(sess_lat_cnt).unwrap_or(0),
                total_tokens: sess_tokens,
            });
        }
    }
}

fn ingest_claude_folder(dir: &Path, c: &mut AnalyticsCollector<'_>) {
    let stats_cache = dir.join("stats-cache.json");
    if let Ok(raw) = fs::read_to_string(&stats_cache) {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            if let Some(model_usage) = val.get("modelUsage").and_then(Value::as_object) {
                let total_sessions = val
                    .get("totalSessions")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let total_messages = val
                    .get("totalMessages")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let total_out: u64 = model_usage
                    .values()
                    .map(|v| v.get("outputTokens").and_then(Value::as_u64).unwrap_or(0))
                    .sum();
                let total_tool_calls: u64 = val
                    .get("dailyActivity")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .map(|d| d.get("toolCallCount").and_then(Value::as_u64).unwrap_or(0))
                            .sum()
                    })
                    .unwrap_or(0);
                let mut model_out_ratio: BTreeMap<String, f64> = BTreeMap::new();

                for (raw_model, entry) in model_usage {
                    if raw_model.trim().is_empty() || raw_model == "<synthetic>" {
                        continue;
                    }
                    let input_t = entry
                        .get("inputTokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let output_t = entry
                        .get("outputTokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let cache_rd = entry
                        .get("cacheReadInputTokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let cache_wr = entry
                        .get("cacheCreationInputTokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let m_tot = input_t + output_t + cache_rd + cache_wr;
                    if m_tot == 0 {
                        continue;
                    }
                    model_out_ratio.insert(raw_model.clone(), output_t as f64 / m_tot as f64);
                    let (display_model, is_priv, eff) = c.resolve_model(raw_model, None);
                    let ratio = if total_out > 0 && output_t > 0 {
                        output_t as f64 / total_out as f64
                    } else {
                        0.0
                    };
                    let est_turns = if ratio > 0.0 {
                        ((total_messages as f64 * ratio).round() as u64).max(1)
                    } else {
                        0
                    };
                    let est_tools = (total_tool_calls as f64 * ratio).round() as u64;
                    {
                        let acc = c
                            .models
                            .entry(("claude-code".to_string(), display_model.clone()))
                            .or_default();
                        if ratio > 0.0 {
                            acc.sessions += ((total_sessions as f64 * ratio).round() as u64).max(1);
                            acc.turns += est_turns;
                        }
                        acc.tool_calls += est_tools;
                        acc.input_tokens += input_t;
                        acc.output_tokens += output_t;
                        acc.cache_read_tokens += cache_rd;
                        acc.cache_write_tokens += cache_wr;
                        acc.private_model = acc.private_model || is_priv;
                    }
                    c.record_effort("claude-code", &display_model, eff, est_turns, m_tot);
                }

                let mut activity_by_day: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
                if let Some(arr) = val.get("dailyActivity").and_then(Value::as_array) {
                    for item in arr {
                        if let Some(d) = item.get("date").and_then(Value::as_str) {
                            let msgs = item
                                .get("messageCount")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                            let sess = item
                                .get("sessionCount")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                            let tools = item
                                .get("toolCallCount")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                            activity_by_day.insert(d.to_string(), (sess, msgs, tools));
                        }
                    }
                }
                if let Some(days) = val.get("dailyModelTokens").and_then(Value::as_array) {
                    for day_entry in days {
                        let Some(day) = day_entry.get("date").and_then(Value::as_str) else {
                            continue;
                        };
                        let Some(by_m) = day_entry.get("tokensByModel").and_then(Value::as_object)
                        else {
                            continue;
                        };
                        let day_total: u64 = by_m.values().filter_map(Value::as_u64).sum();
                        let (day_sess, day_msgs, day_tools) =
                            activity_by_day.get(day).copied().unwrap_or((1, 1, 0));
                        for (raw_model, v) in by_m {
                            if raw_model.trim().is_empty() || raw_model == "<synthetic>" {
                                continue;
                            }
                            let tok = v.as_u64().unwrap_or(0);
                            if tok == 0 {
                                continue;
                            }
                            let (display_model, is_priv, _) = c.resolve_model(raw_model, None);
                            let prov = infer_provider(&display_model, "claude-code", is_priv);
                            let share = if day_total > 0 {
                                tok as f64 / day_total as f64
                            } else {
                                0.0
                            };
                            let out_ratio =
                                model_out_ratio.get(raw_model).copied().unwrap_or(0.0035);
                            let est_out = ((tok as f64) * out_ratio).round() as u64;
                            let sess = ((day_sess as f64) * share).round() as u64;
                            let turns = ((day_msgs as f64) * share).round() as u64;
                            let tools = ((day_tools as f64) * share).round() as u64;
                            c.record_daily(
                                day,
                                "claude-code",
                                prov,
                                DailyAcc {
                                    sessions: sess.max(1),
                                    turns: turns.max(1),
                                    tool_calls: tools,
                                    output_tokens: est_out,
                                    total_tokens: tok,
                                },
                            );
                        }
                    }
                }

                if let Some(last_date) = val
                    .get("lastComputedDate")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    ingest_claude_jsonl_dir(&dir.join("projects"), Some(last_date), c);
                }
                return;
            }
        }
    }

    ingest_claude_jsonl_dir(&dir.join("projects"), None, c);
}

fn ingest_codex_folder(dir: &Path, harness: &str, c: &mut AnalyticsCollector<'_>) {
    let sessions_dir = dir.join("sessions");
    if !sessions_dir.is_dir() {
        return;
    }
    let mut files = Vec::new();
    collect_files_with_ext(&sessions_dir, "jsonl", &mut files, 0);
    for path in files {
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let reader = BufReader::new(file);
        let raw_sess_id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("codex-session");
        let mut current_model: Option<String> = None;
        let mut current_effort: Option<String> = None;
        let mut last_totals: Option<(u64, u64, u64)> = None;
        let mut session_date = extract_date_from_path(&path);
        let mut turns = 0u64;
        let mut tool_calls = 0u64;
        let mut last_turn_start_ms: Option<i64> = None;
        let mut sess_latencies: Vec<u64> = Vec::new();
        let mut last_rl_pct: Option<u64> = None;

        for line in reader.lines().map_while(Result::ok) {
            if !line.contains("token_count")
                && !line.contains("turn_context")
                && !line.contains("tool_call")
                && !line.contains("function_call")
            {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let ts = obj.get("timestamp").and_then(Value::as_str).unwrap_or("");
            let ts_ms = parse_rfc3339_ms(ts);
            if session_date.is_none() && ts.len() >= 10 {
                session_date = Some(ts[..10].to_string());
            }
            let ty = obj.get("type").and_then(Value::as_str).unwrap_or("");
            let Some(payload) = obj.get("payload").and_then(Value::as_object) else {
                continue;
            };
            if ty == "turn_context" {
                if let Some(m) = payload
                    .get("model")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    current_model = Some(m.to_string());
                }
                if let Some(eff) = payload
                    .get("effort")
                    .or_else(|| payload.get("reasoning_effort"))
                    .and_then(Value::as_str)
                {
                    current_effort = Some(eff.to_string());
                }
                if let Some(ms) = ts_ms {
                    last_turn_start_ms = Some(ms);
                }
            } else if ty == "response_item" {
                let pty = payload.get("type").and_then(Value::as_str).unwrap_or("");
                if pty == "function_call"
                    || pty == "custom_tool_call"
                    || pty == "local_shell_call"
                    || pty == "web_search_call"
                {
                    tool_calls += 1;
                }
            } else if ty == "event_msg"
                && payload.get("type").and_then(Value::as_str) == Some("token_count")
            {
                if let Some(tot) = payload
                    .get("info")
                    .and_then(|i| i.get("total_token_usage"))
                    .and_then(Value::as_object)
                {
                    let raw_input_t = tot.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
                    let cache_rd = tot
                        .get("cached_input_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let fresh_input_t = raw_input_t.saturating_sub(cache_rd);
                    let output_t = tot
                        .get("output_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        + tot
                            .get("reasoning_output_tokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                    last_totals = Some((fresh_input_t, output_t, cache_rd));
                    turns += 1;
                    if let (Some(start), Some(curr)) = (last_turn_start_ms, ts_ms) {
                        if curr > start {
                            let delta = (curr - start) as u64;
                            if delta <= MAX_RESPONSE_TIMING_MS {
                                sess_latencies.push(delta);
                            }
                        }
                        last_turn_start_ms = Some(curr);
                    }
                }
                if let Some(rl) = payload.get("rate_limits").and_then(Value::as_object) {
                    let prim = rl.get("primary").and_then(Value::as_object);
                    let used_pct = prim
                        .and_then(|p| p.get("used_percent"))
                        .and_then(Value::as_f64)
                        .map(|f| f.round().clamp(0.0, 100.0) as u64);
                    let win_min = prim
                        .and_then(|p| p.get("window_minutes"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let reached = rl
                        .get("rate_limit_reached_type")
                        .map(|v| !v.is_null())
                        .unwrap_or(false)
                        || rl
                            .get("spend_control_reached")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                    if let Some(pct) = used_pct {
                        let hit = reached || pct >= 100;
                        // Deduplicate identical consecutive readings within one session so staying at
                        // 100% (spilling onto credits) records 1 limit hit per session, not one per turn.
                        if last_rl_pct != Some(pct) || (reached && last_rl_pct != Some(101)) {
                            let day = session_date.as_deref().unwrap_or(ts);
                            c.record_plan_limit(day, harness, pct, win_min, hit);
                            last_rl_pct = Some(if reached { 101 } else { pct });
                        }
                    }
                }
            }
        }

        if let Some((input_t, output_t, cache_rd)) = last_totals {
            let raw_model = current_model.unwrap_or_else(|| "codex".to_string());
            let (display_model, is_priv, eff) =
                c.resolve_model(&raw_model, current_effort.as_deref());
            let tot_tok = input_t + output_t + cache_rd;
            {
                let acc = c
                    .models
                    .entry((harness.to_string(), display_model.clone()))
                    .or_default();
                acc.sessions += 1;
                acc.turns += turns.max(1);
                acc.tool_calls += tool_calls;
                acc.input_tokens += input_t;
                acc.output_tokens += output_t;
                acc.cache_read_tokens += cache_rd;
                acc.private_model = acc.private_model || is_priv;
            }
            c.record_effort(harness, &display_model, eff, turns.max(1), tot_tok);
            let mut lat_sum = 0u64;
            for &ms in &sess_latencies {
                c.record_timing(harness, &display_model, ms);
                lat_sum += ms;
            }
            if let Some(day) = session_date.as_deref() {
                let prov = infer_provider(&display_model, harness, is_priv);
                c.record_daily(
                    day,
                    harness,
                    prov,
                    DailyAcc {
                        sessions: 1,
                        turns: turns.max(1),
                        tool_calls,
                        output_tokens: output_t,
                        total_tokens: tot_tok,
                    },
                );
                c.record_session(ScrambledSessionRow {
                    session_id: scramble_session_id(c.salt_key, harness, raw_sess_id),
                    date: day.to_string(),
                    harness: harness.to_string(),
                    model: display_model,
                    effort: eff.to_string(),
                    turns: turns.max(1),
                    tool_calls,
                    avg_response_ms: lat_sum
                        .checked_div(sess_latencies.len() as u64)
                        .unwrap_or(0),
                    total_tokens: tot_tok,
                });
            }
        }
    }
}

fn ingest_codex_quota_watch(home_dir: &Path, c: &mut AnalyticsCollector<'_>) {
    let path = home_dir
        .join(".local")
        .join("share")
        .join("codex-quota-watch")
        .join("events.jsonl");
    let Ok(file) = File::open(&path) else {
        return;
    };
    let reader = BufReader::new(file);
    let mut last_day_pct: Option<(String, u64)> = None;
    for line in reader.lines().map_while(Result::ok) {
        if !line.contains("remaining_percent") {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let ts = obj.get("utc").and_then(Value::as_str).unwrap_or("");
        if ts.len() < 10 {
            continue;
        }
        let day = ts[..10].to_string();
        let rem = obj
            .get("remaining_percent")
            .and_then(Value::as_u64)
            .unwrap_or(100)
            .min(100);
        let used = 100u64.saturating_sub(rem);
        let win_min = obj
            .pointer("/windows/primary/window_minutes")
            .and_then(Value::as_u64)
            .unwrap_or(10_080);
        let hit = rem == 0
            || obj
                .get("event")
                .and_then(Value::as_str)
                .map(|e| {
                    e.contains("exhaust") || e.contains("limit") || e.contains("reset_trigger")
                })
                .unwrap_or(false);
        if hit || last_day_pct.as_ref() != Some(&(day.clone(), used)) {
            c.record_plan_limit(&day, "codex-quota-watch", used, win_min, hit);
            last_day_pct = Some((day, used));
        }
    }
}

fn ingest_gemini_cli_folder(dir: &Path, c: &mut AnalyticsCollector<'_>) {
    let tmp_dir = dir.join("tmp");
    if !tmp_dir.is_dir() {
        return;
    }
    let mut files = Vec::new();
    collect_files_with_ext(&tmp_dir, "jsonl", &mut files, 0);
    for path in files {
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let reader = BufReader::new(file);
        let mut seen_models: HashSet<String> = HashSet::new();
        let mut seen_day_models: HashSet<(String, String)> = HashSet::new();
        for line in reader.lines().map_while(Result::ok) {
            if !line.contains("\"tokens\"") {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let Some(tokens) = obj.get("tokens").and_then(Value::as_object) else {
                continue;
            };
            let raw_in = tokens.get("input").and_then(Value::as_u64).unwrap_or(0);
            let cached = tokens.get("cached").and_then(Value::as_u64).unwrap_or(0);
            let out_t = tokens.get("output").and_then(Value::as_u64).unwrap_or(0)
                + tokens.get("thoughts").and_then(Value::as_u64).unwrap_or(0);
            if raw_in == 0 && cached == 0 && out_t == 0 {
                continue;
            }
            let fresh_in = raw_in.saturating_sub(cached);
            let raw_model = obj
                .get("model")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .unwrap_or("gemini");
            let (display_model, is_priv, eff) = c.resolve_model(raw_model, None);
            let tot_tok = fresh_in + out_t + cached;
            {
                let acc = c
                    .models
                    .entry(("gemini-cli".to_string(), display_model.clone()))
                    .or_default();
                acc.turns += 1;
                acc.input_tokens += fresh_in;
                acc.output_tokens += out_t;
                acc.cache_read_tokens += cached;
                acc.private_model = acc.private_model || is_priv;
            }
            c.record_effort("gemini-cli", &display_model, eff, 1, tot_tok);
            seen_models.insert(display_model.clone());

            if let Some(ts) = obj.get("timestamp").and_then(Value::as_str) {
                if ts.len() >= 10 {
                    let day = &ts[..10];
                    let sess_inc =
                        if seen_day_models.insert((day.to_string(), display_model.clone())) {
                            1
                        } else {
                            0
                        };
                    let prov = infer_provider(&display_model, "gemini-cli", is_priv);
                    c.record_daily(
                        day,
                        "gemini-cli",
                        prov,
                        DailyAcc {
                            sessions: sess_inc,
                            turns: 1,
                            tool_calls: 0,
                            output_tokens: out_t,
                            total_tokens: tot_tok,
                        },
                    );
                }
            }
        }
        for model in seen_models {
            if let Some(acc) = c.models.get_mut(&("gemini-cli".to_string(), model)) {
                acc.sessions += 1;
            }
        }
    }
}

fn sqlite3_query_tsv(db_path: &Path, immutable: bool, sql: &str) -> Option<String> {
    if !db_path.is_file() {
        return None;
    }
    let path_str = db_path.to_str()?;
    let uri = if immutable {
        format!("file:{path_str}?mode=ro&immutable=1")
    } else {
        format!("file:{path_str}?mode=ro")
    };
    let out = Command::new("sqlite3")
        .args([
            "-batch",
            "-list",
            "-noheader",
            "-separator",
            "\t",
            &uri,
            sql,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn load_openresearch_antigravity_session_ids(home_dir: &Path) -> HashSet<String> {
    let db_path = home_dir
        .join(".local")
        .join("share")
        .join("openresearch")
        .join("orx.db");
    let mut ids = HashSet::new();
    let Some(tsv) = sqlite3_query_tsv(
        &db_path,
        false,
        "SELECT native_session_id FROM chat_sessions WHERE harness = 'antigravity' AND native_session_id IS NOT NULL;",
    ) else {
        return ids;
    };
    for line in tsv.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            ids.insert(trimmed.to_string());
        }
    }
    ids
}

fn ingest_antigravity_brain_dir(
    brain_dir: &Path,
    default_harness: &str,
    openresearch_ids: &HashSet<String>,
    seen_conversations: &mut HashSet<String>,
    c: &mut AnalyticsCollector<'_>,
) {
    let Ok(entries) = fs::read_dir(brain_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let conv_dir = entry.path();
        if !conv_dir.is_dir() {
            continue;
        }
        let Some(conv_id) = conv_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let transcript = conv_dir
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        if !transcript.is_file() {
            continue;
        }
        if !seen_conversations.insert(conv_id.to_string()) {
            continue;
        }
        let harness = if openresearch_ids.contains(conv_id) {
            "openresearch-gemini"
        } else {
            default_harness
        };
        let Ok(file) = File::open(&transcript) else {
            continue;
        };
        let reader = BufReader::new(file);
        let mut last_raw_model: Option<String> = None;
        let mut seen_models: HashSet<String> = HashSet::new();
        let mut seen_day_models: HashSet<(String, String)> = HashSet::new();
        let mut prev_ts_ms: Option<i64> = None;
        let mut sess_date = String::new();
        let mut sess_model = String::new();
        let mut sess_effort = "unspecified".to_string();
        let mut sess_turns = 0u64;
        let mut sess_tools = 0u64;
        let mut sess_tokens = 0u64;
        let mut sess_lat_sum = 0u64;
        let mut sess_lat_cnt = 0u64;

        for line in reader.lines().map_while(Result::ok) {
            let Ok(obj) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let ts = obj.get("created_at").and_then(Value::as_str).unwrap_or("");
            let ts_ms = parse_rfc3339_ms(ts);

            let explicit_model = obj
                .get("model")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string);
            if let Some(ref m) = explicit_model {
                last_raw_model = Some(m.clone());
            }
            let input_t = obj.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
            let output_t = obj
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cache_rd = obj
                .get("cache_read_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let tools = obj
                .get("tool_calls")
                .and_then(Value::as_array)
                .map(|a| a.len() as u64)
                .unwrap_or(0);
            if input_t == 0 && output_t == 0 && cache_rd == 0 {
                if let Some(ms) = ts_ms {
                    prev_ts_ms = Some(ms);
                }
                continue;
            }
            let raw_model = explicit_model
                .or_else(|| last_raw_model.clone())
                .unwrap_or_else(|| "antigravity".to_string());
            let (display_model, is_priv, eff) = c.resolve_model(&raw_model, None);
            let step_tot = input_t + output_t + cache_rd;

            {
                let acc = c
                    .models
                    .entry((harness.to_string(), display_model.clone()))
                    .or_default();
                acc.turns += 1;
                acc.tool_calls += tools;
                acc.input_tokens += input_t;
                acc.output_tokens += output_t;
                acc.cache_read_tokens += cache_rd;
                acc.private_model = acc.private_model || is_priv;
            }
            c.record_effort(harness, &display_model, eff, 1, step_tot);

            if let (Some(prev), Some(curr)) = (prev_ts_ms, ts_ms) {
                if curr > prev {
                    let delta = (curr - prev) as u64;
                    if delta <= MAX_RESPONSE_TIMING_MS {
                        c.record_timing(harness, &display_model, delta);
                        sess_lat_sum += delta;
                        sess_lat_cnt += 1;
                    }
                }
            }
            if let Some(ms) = ts_ms {
                prev_ts_ms = Some(ms);
            }

            seen_models.insert(display_model.clone());
            sess_model = display_model.clone();
            sess_effort = eff.to_string();
            sess_turns += 1;
            sess_tools += tools;
            sess_tokens += step_tot;

            if ts.len() >= 10 {
                let day = &ts[..10];
                if sess_date.is_empty() {
                    sess_date = day.to_string();
                }
                let sess_inc = if seen_day_models.insert((day.to_string(), display_model.clone())) {
                    1
                } else {
                    0
                };
                let prov = infer_provider(&display_model, harness, is_priv);
                c.record_daily(
                    day,
                    harness,
                    prov,
                    DailyAcc {
                        sessions: sess_inc,
                        turns: 1,
                        tool_calls: tools,
                        output_tokens: output_t,
                        total_tokens: step_tot,
                    },
                );
            }
        }
        for model in seen_models {
            if let Some(acc) = c.models.get_mut(&(harness.to_string(), model)) {
                acc.sessions += 1;
            }
        }
        if sess_tokens > 0 && !sess_model.is_empty() {
            c.record_session(ScrambledSessionRow {
                session_id: scramble_session_id(c.salt_key, harness, conv_id),
                date: sess_date,
                harness: harness.to_string(),
                model: sess_model,
                effort: sess_effort,
                turns: sess_turns,
                tool_calls: sess_tools,
                avg_response_ms: sess_lat_sum.checked_div(sess_lat_cnt).unwrap_or(0),
                total_tokens: sess_tokens,
            });
        }
    }
}

fn ingest_antigravity_roots(home_dir: &Path, c: &mut AnalyticsCollector<'_>) {
    let openresearch_ids = load_openresearch_antigravity_session_ids(home_dir);
    let mut seen_conversations: HashSet<String> = HashSet::new();

    let agy_cli_brain = home_dir
        .join(".gemini")
        .join("antigravity-cli")
        .join("brain");
    if agy_cli_brain.is_dir() {
        ingest_antigravity_brain_dir(
            &agy_cli_brain,
            "antigravity-cli",
            &openresearch_ids,
            &mut seen_conversations,
            c,
        );
    }

    let t3_agy_root = home_dir
        .join(".t3")
        .join("userdata")
        .join("providers")
        .join("antigravity");
    if let Ok(entries) = fs::read_dir(&t3_agy_root) {
        for entry in entries.flatten() {
            let brain = entry.path().join("antigravity-acp").join("brain");
            if brain.is_dir() {
                ingest_antigravity_brain_dir(
                    &brain,
                    "t3-antigravity",
                    &openresearch_ids,
                    &mut seen_conversations,
                    c,
                );
            }
        }
    }
}

fn ingest_opencode_db(home_dir: &Path, c: &mut AnalyticsCollector<'_>) {
    let db_path = home_dir
        .join(".local")
        .join("share")
        .join("opencode")
        .join("opencode.db");
    let Some(tsv) = sqlite3_query_tsv(
        &db_path,
        false,
        "SELECT
           COALESCE(session_id, ''),
           COALESCE(json_extract(data, '$.model.id'), ''),
           COALESCE(json_extract(data, '$.model.variant'), ''),
           COALESCE(json_extract(data, '$.tokens.input'), 0),
           COALESCE(json_extract(data, '$.tokens.output'), 0),
           COALESCE(json_extract(data, '$.tokens.reasoning'), 0),
           COALESCE(json_extract(data, '$.tokens.cache.read'), 0),
           COALESCE(json_extract(data, '$.tokens.cache.write'), 0),
           CAST(COALESCE(json_extract(data, '$.time.created'), 0) AS INTEGER),
           CAST(COALESCE(json_extract(data, '$.time.completed'), 0) AS INTEGER)
         FROM session_message
         WHERE json_extract(data, '$.tokens') IS NOT NULL;",
    ) else {
        return;
    };
    let mut seen_sessions: BTreeMap<String, HashSet<String>> = BTreeMap::new();
    let mut seen_day_sessions: HashSet<(String, String)> = HashSet::new();
    for line in tsv.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 10 {
            continue;
        }
        let sid = cols[0].trim();
        let raw_model = cols[1].trim();
        let variant = cols[2].trim();
        if raw_model.is_empty() {
            continue;
        }
        let in_t: u64 = cols[3].trim().parse().unwrap_or(0);
        let out_t: u64 =
            cols[4].trim().parse::<u64>().unwrap_or(0) + cols[5].trim().parse::<u64>().unwrap_or(0);
        let cr_t: u64 = cols[6].trim().parse().unwrap_or(0);
        let cw_t: u64 = cols[7].trim().parse().unwrap_or(0);
        let created_ms: i64 = cols[8].trim().parse().unwrap_or(0);
        let completed_ms: i64 = cols[9].trim().parse().unwrap_or(0);
        if in_t == 0 && out_t == 0 && cr_t == 0 && cw_t == 0 {
            continue;
        }
        let (display_model, is_priv, eff) = c.resolve_model(
            raw_model,
            if variant.is_empty() {
                None
            } else {
                Some(variant)
            },
        );
        let step_tot = in_t + out_t + cr_t + cw_t;
        {
            let acc = c
                .models
                .entry(("opencode".to_string(), display_model.clone()))
                .or_default();
            acc.turns += 1;
            acc.input_tokens += in_t;
            acc.output_tokens += out_t;
            acc.cache_read_tokens += cr_t;
            acc.cache_write_tokens += cw_t;
            acc.private_model = acc.private_model || is_priv;
        }
        c.record_effort("opencode", &display_model, eff, 1, step_tot);
        if completed_ms > created_ms && created_ms > 0 {
            c.record_timing(
                "opencode",
                &display_model,
                (completed_ms - created_ms) as u64,
            );
        }
        if !sid.is_empty() {
            seen_sessions
                .entry(display_model.clone())
                .or_default()
                .insert(sid.to_string());
        }
        if created_ms > 0 {
            if let Some(day) = epoch_ms_to_iso_date(created_ms) {
                let sess_inc = if !sid.is_empty()
                    && seen_day_sessions.insert((day.clone(), sid.to_string()))
                {
                    1
                } else {
                    0
                };
                let prov = infer_provider(&display_model, "opencode", is_priv);
                c.record_daily(
                    &day,
                    "opencode",
                    prov,
                    DailyAcc {
                        sessions: sess_inc,
                        turns: 1,
                        tool_calls: 0,
                        output_tokens: out_t,
                        total_tokens: step_tot,
                    },
                );
            }
        }
    }
    for (model, sids) in seen_sessions {
        if let Some(acc) = c.models.get_mut(&("opencode".to_string(), model)) {
            acc.sessions += sids.len() as u64;
        }
    }
}

fn cursor_state_vscdb_path(home_dir: &Path) -> Option<PathBuf> {
    let candidates = [
        home_dir
            .join("Library")
            .join("Application Support")
            .join("Cursor")
            .join("User")
            .join("globalStorage")
            .join("state.vscdb"),
        home_dir
            .join(".config")
            .join("Cursor")
            .join("User")
            .join("globalStorage")
            .join("state.vscdb"),
        home_dir
            .join("AppData")
            .join("Roaming")
            .join("Cursor")
            .join("User")
            .join("globalStorage")
            .join("state.vscdb"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn ingest_cursor_agent_dbs(home_dir: &Path, c: &mut AnalyticsCollector<'_>) {
    let mut dbs = Vec::new();
    for root in [
        home_dir.join(".cursor").join("projects"),
        home_dir.join(".cursor").join("acp-sessions"),
    ] {
        if root.is_dir() {
            collect_files_with_ext(&root, "db", &mut dbs, 0);
        }
    }
    for db in dbs {
        let Some(tsv) = sqlite3_query_tsv(
            &db,
            false,
            "SELECT
               COALESCE(model, 'cursor-agent'),
               COALESCE(json_extract(usage_json, '$.inputTokens'), 0),
               COALESCE(json_extract(usage_json, '$.outputTokens'), 0),
               COALESCE(json_extract(usage_json, '$.cacheReadTokens'), 0),
               COALESCE(json_extract(usage_json, '$.cacheWriteTokens'), 0),
               COALESCE(created_at, ''),
               COALESCE(started_at, ''),
               COALESCE(finished_at, ''),
               COALESCE(agent_id, '')
             FROM runs
             WHERE usage_json IS NOT NULL;",
        ) else {
            continue;
        };
        let mut seen_models: HashSet<String> = HashSet::new();
        let mut seen_day_models: HashSet<(String, String)> = HashSet::new();
        for line in tsv.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 9 {
                continue;
            }
            let raw_model = cols[0].trim();
            if raw_model.is_empty() {
                continue;
            }
            let raw_in: u64 = cols[1].trim().parse().unwrap_or(0);
            let out_t: u64 = cols[2].trim().parse().unwrap_or(0);
            let cr_t: u64 = cols[3].trim().parse().unwrap_or(0);
            let cw_t: u64 = cols[4].trim().parse().unwrap_or(0);
            let created_at = cols[5].trim();
            let started_at = cols[6].trim();
            let finished_at = cols[7].trim();
            if raw_in == 0 && out_t == 0 && cr_t == 0 && cw_t == 0 {
                continue;
            }
            let fresh_in = if raw_in >= cr_t + cw_t {
                raw_in.saturating_sub(cr_t + cw_t)
            } else {
                raw_in.saturating_sub(cr_t)
            };
            let (display_model, is_priv, eff) = c.resolve_model(raw_model, None);
            let step_tot = fresh_in + out_t + cr_t + cw_t;
            {
                let acc = c
                    .models
                    .entry(("cursor-agent".to_string(), display_model.clone()))
                    .or_default();
                acc.turns += 1;
                acc.input_tokens += fresh_in;
                acc.output_tokens += out_t;
                acc.cache_read_tokens += cr_t;
                acc.cache_write_tokens += cw_t;
                acc.private_model = acc.private_model || is_priv;
            }
            c.record_effort("cursor-agent", &display_model, eff, 1, step_tot);
            if let (Some(s_ms), Some(f_ms)) =
                (parse_rfc3339_ms(started_at), parse_rfc3339_ms(finished_at))
            {
                if f_ms > s_ms {
                    c.record_timing("cursor-agent", &display_model, (f_ms - s_ms) as u64);
                }
            }
            seen_models.insert(display_model.clone());

            if created_at.len() >= 10 {
                let day = &created_at[..10];
                let sess_inc = if seen_day_models.insert((day.to_string(), display_model.clone())) {
                    1
                } else {
                    0
                };
                let prov = infer_provider(&display_model, "cursor-agent", is_priv);
                c.record_daily(
                    day,
                    "cursor-agent",
                    prov,
                    DailyAcc {
                        sessions: sess_inc,
                        turns: 1,
                        tool_calls: 0,
                        output_tokens: out_t,
                        total_tokens: step_tot,
                    },
                );
            }
        }
        for model in seen_models {
            if let Some(acc) = c.models.get_mut(&("cursor-agent".to_string(), model)) {
                acc.sessions += 1;
            }
        }
    }
}

fn ingest_cursor_ide_vscdb(home_dir: &Path, c: &mut AnalyticsCollector<'_>) {
    let Some(vscdb) = cursor_state_vscdb_path(home_dir) else {
        return;
    };
    let sql = format!(
        "SELECT
           substr(key, 14),
           COALESCE(
             NULLIF(json_extract(value, '$.modelConfig.modelName'), ''),
             NULLIF(json_extract(value, '$.modelConfig.selectedModels[0].modelId'), ''),
             'cursor-auto'
           ),
           COALESCE(json_extract(value, '$.modelConfig.selectedModels[0].parameters'), ''),
           CAST(COALESCE(json_extract(value, '$.contextTokensUsed'), 0) AS INTEGER),
           CAST(COALESCE(json_array_length(json_extract(value, '$.fullConversationHeadersOnly')), 0) AS INTEGER),
           CAST(COALESCE(json_extract(value, '$.createdAt'), 0) AS INTEGER)
         FROM cursorDiskKV
         WHERE key >= 'composerData:' AND key < 'composerData;'
           AND CAST(COALESCE(json_extract(value, '$.createdAt'), 0) AS INTEGER) >= {CURSOR_2026_START_MS};"
    );
    let Some(tsv) = sqlite3_query_tsv(&vscdb, true, &sql) else {
        return;
    };
    for line in tsv.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 6 {
            continue;
        }
        let raw_cid = cols[0].trim();
        let raw_model = cols[1].trim();
        let params_json = cols[2].trim();
        let model_in = if raw_model.is_empty() || raw_model == "default" || raw_model == "premium" {
            "cursor-auto"
        } else {
            raw_model
        };
        let explicit_eff = serde_json::from_str::<Value>(params_json)
            .ok()
            .and_then(|v| {
                v.as_array().and_then(|arr| {
                    arr.iter().find_map(|p| {
                        let id = p.get("id").and_then(Value::as_str)?;
                        if id == "effort" || id == "reasoning_effort" {
                            p.get("value").and_then(Value::as_str).map(str::to_string)
                        } else {
                            None
                        }
                    })
                })
            });
        let ctx_tokens: u64 = cols[3].trim().parse().unwrap_or(0);
        let total_bubbles: u64 = cols[4].trim().parse().unwrap_or(0);
        let created_ms: i64 = cols[5].trim().parse().unwrap_or(0);
        if total_bubbles == 0 {
            continue;
        }
        let est_asst_bubbles = ((total_bubbles as f64) * 0.92).round().max(1.0);
        let llm_turns = (est_asst_bubbles / 3.43).round().max(1.0) as u64;
        // ~58% of assistant bubbles in Cursor Composer are tool calls (cap 15)
        let est_tools = (est_asst_bubbles * 0.58).round() as u64;
        let avg_prompt = if ctx_tokens > 0 {
            ((ctx_tokens.min(250_000) as f64) * 0.55).round() as u64
        } else {
            35_000
        };
        let total_in = avg_prompt.saturating_mul(llm_turns);
        let cache_rd = (total_in * 85) / 100;
        let fresh_in = total_in.saturating_sub(cache_rd);
        let out_t = llm_turns.saturating_mul(450);
        let tot_tok = fresh_in + out_t + cache_rd;

        let (display_model, is_priv, eff) = c.resolve_model(model_in, explicit_eff.as_deref());
        {
            let acc = c
                .models
                .entry(("cursor".to_string(), display_model.clone()))
                .or_default();
            acc.sessions += 1;
            acc.turns += llm_turns;
            acc.tool_calls += est_tools;
            acc.input_tokens += fresh_in;
            acc.output_tokens += out_t;
            acc.cache_read_tokens += cache_rd;
            acc.private_model = acc.private_model || is_priv;
            acc.estimated = true;
        }
        c.record_effort("cursor", &display_model, eff, llm_turns, tot_tok);

        if created_ms > 0 {
            if let Some(day) = epoch_ms_to_iso_date(created_ms) {
                let prov = infer_provider(&display_model, "cursor", is_priv);
                c.record_daily(
                    &day,
                    "cursor",
                    prov,
                    DailyAcc {
                        sessions: 1,
                        turns: llm_turns,
                        tool_calls: est_tools,
                        output_tokens: out_t,
                        total_tokens: tot_tok,
                    },
                );
                c.record_session(ScrambledSessionRow {
                    session_id: scramble_session_id(c.salt_key, "cursor", raw_cid),
                    date: day,
                    harness: "cursor".to_string(),
                    model: display_model,
                    effort: eff.to_string(),
                    turns: llm_turns,
                    tool_calls: est_tools,
                    avg_response_ms: 0,
                    total_tokens: tot_tok,
                });
            }
        }
    }
}

fn ingest_cbash_local_stats(state_dir: &Path, c: &mut AnalyticsCollector<'_>) {
    let log_path = state_dir.join("stats.ndjson");
    let Ok(file) = File::open(&log_path) else {
        return;
    };
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok) {
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let provider = obj
            .get("provider")
            .and_then(Value::as_str)
            .unwrap_or("cbash");
        let raw_model = obj
            .get("model")
            .and_then(Value::as_str)
            .filter(|m| !m.trim().is_empty())
            .unwrap_or(provider);
        let in_bytes = obj.get("input_bytes").and_then(Value::as_u64).unwrap_or(0);
        let out_bytes = obj.get("output_bytes").and_then(Value::as_u64).unwrap_or(0);
        let dur_ms = obj.get("duration_ms").and_then(Value::as_u64).unwrap_or(0);
        let exit_code = obj.get("exit_code").and_then(Value::as_i64).unwrap_or(0);
        let ts = obj.get("ts").and_then(Value::as_str).unwrap_or("");
        if exit_code == 12 {
            c.record_plan_limit(ts, "cbash", 100, 60, true);
        }
        let (display_model, is_priv, eff) = c.resolve_model(raw_model, None);
        let in_t = in_bytes / 4;
        let out_t = out_bytes / 4;
        {
            let acc = c
                .models
                .entry(("cbash".to_string(), display_model.clone()))
                .or_default();
            acc.sessions += 1;
            acc.turns += 1;
            acc.input_tokens += in_t;
            acc.output_tokens += out_t;
            acc.private_model = acc.private_model || is_priv;
        }
        c.record_effort("cbash", &display_model, eff, 1, in_t + out_t);
        if dur_ms > 0 {
            c.record_timing("cbash", &display_model, dur_ms);
        }
        if ts.len() >= 10 {
            let prov = infer_provider(&display_model, "cbash", is_priv);
            c.record_daily(
                &ts[..10],
                "cbash",
                prov,
                DailyAcc {
                    sessions: 1,
                    turns: 1,
                    tool_calls: 0,
                    output_tokens: out_t,
                    total_tokens: in_t + out_t,
                },
            );
        }
    }
}

pub fn collect_local_analytics(
    home_dir: &Path,
    state_dir: &Path,
    telemetry_cfg: &TelemetryConfig,
) -> Result<AnalyticsReport, SpecError> {
    collect_local_analytics_with_options(home_dir, state_dir, telemetry_cfg, true)
}

pub fn collect_local_analytics_with_options(
    home_dir: &Path,
    state_dir: &Path,
    telemetry_cfg: &TelemetryConfig,
    scrub_private_models: bool,
) -> Result<AnalyticsReport, SpecError> {
    let salt_key = load_or_create_local_salt_key(state_dir)?;
    let mut c = AnalyticsCollector::new(&salt_key, scrub_private_models);

    if let Ok(entries) = fs::read_dir(home_dir) {
        let mut dirs: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_string();
                let path = e.path();
                if path.is_dir() {
                    Some((name, path))
                } else {
                    None
                }
            })
            .collect();
        dirs.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in dirs {
            let Some((provider, _)) = match_home_entry(&name) else {
                continue;
            };
            match provider {
                ProviderKind::Claude => ingest_claude_folder(&path, &mut c),
                ProviderKind::Codex => ingest_codex_folder(&path, "codex", &mut c),
                ProviderKind::Gemini => ingest_gemini_cli_folder(&path, &mut c),
                _ => {}
            }
        }
    }

    let openresearch_codex = home_dir
        .join(".local")
        .join("share")
        .join("openresearch")
        .join("agents")
        .join("codex");
    if openresearch_codex.is_dir() {
        ingest_codex_folder(&openresearch_codex, "openresearch-codex", &mut c);
    }

    ingest_codex_quota_watch(home_dir, &mut c);
    ingest_antigravity_roots(home_dir, &mut c);
    ingest_opencode_db(home_dir, &mut c);
    ingest_cursor_agent_dbs(home_dir, &mut c);
    ingest_cursor_ide_vscdb(home_dir, &mut c);
    ingest_cbash_local_stats(state_dir, &mut c);

    let mut rows: Vec<ModelUsageRow> = c
        .models
        .into_iter()
        .map(|((harness, model), mut acc)| {
            let total_in = acc.input_tokens + acc.cache_read_tokens + acc.cache_write_tokens;
            let total_tokens = total_in + acc.output_tokens;
            let cache_hit_pct = if total_in > 0 {
                ((acc.cache_read_tokens as f64 / total_in as f64) * 100.0).round() as u64
            } else {
                0
            };
            let avg_output_per_turn = acc.output_tokens.checked_div(acc.turns).unwrap_or(0);
            let provider = infer_provider(&model, &harness, acc.private_model).to_string();
            let timed_responses = acc.response_ms.len() as u64;
            let (avg_response_ms, p50_response_ms, p95_response_ms) =
                compute_latency_stats(&mut acc.response_ms);
            ModelUsageRow {
                harness,
                model,
                provider,
                sessions: acc.sessions,
                turns: acc.turns,
                input_tokens: acc.input_tokens,
                output_tokens: acc.output_tokens,
                cache_read_tokens: acc.cache_read_tokens,
                cache_write_tokens: acc.cache_write_tokens,
                total_tokens,
                cache_hit_pct,
                avg_output_per_turn,
                tool_calls: acc.tool_calls,
                reasoning_effort: acc.reasoning_effort,
                avg_response_ms,
                p50_response_ms,
                p95_response_ms,
                timed_responses,
                private_model: acc.private_model,
                estimated: acc.estimated,
            }
        })
        .collect();

    rows.sort_by(|a, b| {
        b.total_tokens
            .cmp(&a.total_tokens)
            .then_with(|| b.output_tokens.cmp(&a.output_tokens))
            .then_with(|| a.model.cmp(&b.model))
    });

    let daily: Vec<DailyUsagePoint> = c
        .daily
        .into_iter()
        .map(|((date, harness, provider), acc)| DailyUsagePoint {
            date,
            harness,
            provider,
            sessions: acc.sessions,
            turns: acc.turns,
            tool_calls: acc.tool_calls,
            output_tokens: acc.output_tokens,
            total_tokens: acc.total_tokens,
        })
        .collect();

    let effort_order = ["low", "medium", "high", "xhigh", "max", "unspecified"];
    let mut effort_summary: Vec<EffortSummaryRow> = effort_order
        .iter()
        .filter_map(|&k| {
            let acc = c.effort.get(k)?;
            if acc.turns == 0 {
                return None;
            }
            Some(EffortSummaryRow {
                effort: k.to_string(),
                turns: acc.turns,
                total_tokens: acc.total_tokens,
            })
        })
        .collect();
    for (k, acc) in &c.effort {
        if !effort_order.contains(&k.as_str()) && acc.turns > 0 {
            effort_summary.push(EffortSummaryRow {
                effort: k.clone(),
                turns: acc.turns,
                total_tokens: acc.total_tokens,
            });
        }
    }

    let bucket_labels = ["<1s", "1-3s", "3-10s", "10-30s", "30-60s", "60s+"];
    let response_timing_buckets: Vec<TimingBucketRow> = bucket_labels
        .iter()
        .enumerate()
        .map(|(i, &label)| TimingBucketRow {
            bucket: label.to_string(),
            count: c.timing_buckets[i],
        })
        .collect();

    let daily_plan_readings: Vec<PlanLimitReading> = c
        .plan_by_day
        .into_iter()
        .map(|((date, harness), acc)| PlanLimitReading {
            date,
            harness,
            used_percent: acc.max_used_pct,
            window_minutes: acc.window_minutes,
            hit: acc.hits > 0 || acc.max_used_pct >= 100,
        })
        .collect();

    let plan_limits = PlanLimitsSummary {
        readings: c.plan_readings,
        hits: c.plan_hits,
        max_used_percent: c.plan_max_used_pct,
        avg_used_percent: c
            .plan_used_pct_sum
            .checked_div(c.plan_readings)
            .unwrap_or(0),
        daily_readings: daily_plan_readings,
    };

    c.sessions.sort_by(|a, b| {
        b.date
            .cmp(&a.date)
            .then_with(|| b.total_tokens.cmp(&a.total_tokens))
    });
    c.sessions.truncate(50);

    let timed_responses = c.all_response_ms.len() as u64;
    let (avg_response_ms, p50_response_ms, p95_response_ms) =
        compute_latency_stats(&mut c.all_response_ms);

    let harnesses: HashSet<&str> = rows.iter().map(|r| r.harness.as_str()).collect();
    let total_sessions: u64 = rows.iter().map(|r| r.sessions).sum();
    let total_turns: u64 = rows.iter().map(|r| r.turns).sum();
    let total_tools: u64 = rows.iter().map(|r| r.tool_calls).sum();
    let total_in_raw: u64 = rows.iter().map(|r| r.input_tokens).sum();
    let total_out: u64 = rows.iter().map(|r| r.output_tokens).sum();
    let total_cache_rd: u64 = rows.iter().map(|r| r.cache_read_tokens).sum();
    let total_cache_wr: u64 = rows.iter().map(|r| r.cache_write_tokens).sum();
    let total_in_all = total_in_raw + total_cache_rd + total_cache_wr;
    let total_tokens = total_in_all + total_out;
    let cache_hit_pct = if total_in_all > 0 {
        ((total_cache_rd as f64 / total_in_all as f64) * 100.0).round() as u64
    } else {
        0
    };

    let raw_install = install_hash(state_dir)?;
    let scrambled_install = scramble_install_id(&salt_key, &raw_install);

    Ok(AnalyticsReport {
        schema_version: LEADERBOARD_SCHEMA_VERSION.to_string(),
        generated_at: utc_now_rfc3339(),
        install_hash: scrambled_install,
        cbash_version: TOOL_VERSION.to_string(),
        local_analytics_enabled: telemetry_cfg.local_log,
        leaderboard_opt_in: telemetry_cfg.leaderboard_opt_in,
        leaderboard_url: telemetry_cfg
            .leaderboard_url
            .clone()
            .unwrap_or_else(|| DEFAULT_LEADERBOARD_URL.to_string()),
        privacy_scrubbed: scrub_private_models,
        totals: UsageTotals {
            models: rows.len(),
            harnesses: harnesses.len(),
            sessions: total_sessions,
            turns: total_turns,
            tool_calls: total_tools,
            input_tokens: total_in_raw,
            output_tokens: total_out,
            cache_read_tokens: total_cache_rd,
            cache_write_tokens: total_cache_wr,
            total_tokens,
            cache_hit_pct,
            timed_responses,
            avg_response_ms,
            p50_response_ms,
            p95_response_ms,
            plan_limit_readings: plan_limits.readings,
            plan_limit_hits: plan_limits.hits,
        },
        models: rows,
        daily,
        effort_summary,
        response_timing_buckets,
        plan_limits,
        recent_sessions: c.sessions,
    })
}

pub fn format_compact_tokens(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2}B", n as f64 / 1_000_000_000.0)
    } else if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vector() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn public_model_allowlist_scrubs_codenames_and_private_deployments() {
        let key = [0x42u8; 32];
        assert!(is_known_public_model("claude-opus-4-6"));
        assert!(is_known_public_model("claude-sonnet-4-5-20250929"));
        assert!(is_known_public_model("gpt-5.4-high"));
        assert!(is_known_public_model("google/gemini-3.1-pro-preview"));
        assert!(is_known_public_model("grok-4.2"));
        assert!(is_known_public_model("composer-2-fast"));

        assert!(!is_known_public_model("claude-opus-5-5"));
        assert!(!is_known_public_model("gpt-rosalind-astra"));
        assert!(!is_known_public_model("gemini-4-neon-xhigh"));
        assert!(!is_known_public_model("acme-internal/fin-llm-v3"));

        let (pub_name, pub_priv) = sanitize_model_for_export("gpt-5.4-high", &key, true);
        assert_eq!(pub_name, "gpt-5.4-high");
        assert!(!pub_priv);

        let (priv_a, is_priv_a) = sanitize_model_for_export("gemini-4-neon-xhigh", &key, true);
        let (priv_b, is_priv_b) = sanitize_model_for_export("gemini-4-neon-high", &key, true);
        assert!(is_priv_a && is_priv_b);
        assert!(priv_a.starts_with("private-model-"));
        assert_eq!(priv_a.len(), "private-model-".len() + 4);
        // Same base model with different effort hashes to the same deterministic private-model-xxxx
        assert_eq!(priv_a, priv_b);
    }

    #[test]
    fn collect_local_analytics_scrambles_ids_scrubs_codenames_and_captures_all_six_metrics() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state = tmp.path().join("state");
        fs::create_dir_all(home.join(".claude").join("projects").join("p1")).unwrap();
        fs::create_dir_all(home.join(".codex").join("sessions").join("2026/11/25")).unwrap();
        fs::create_dir_all(
            home.join(".gemini")
                .join("antigravity-cli")
                .join("brain")
                .join("raw-secret-uuid-9999")
                .join(".system_generated")
                .join("logs"),
        )
        .unwrap();
        fs::create_dir_all(&state).unwrap();

        fs::write(
            home.join(".claude")
                .join("projects")
                .join("p1")
                .join("raw-claude-sess-1234.jsonl"),
            concat!(
                "{\"type\":\"user\",\"timestamp\":\"2026-11-25T10:00:00Z\"}\n",
                "{\"type\":\"api-request-blob\",\"timestamp\":\"2026-11-25T10:00:01Z\",\"message\":{\"output_config\":{\"effort\":\"high\"}}}\n",
                "{\"type\":\"assistant\",\"timestamp\":\"2026-11-25T10:00:05Z\",\"message\":{\"model\":\"claude-opus-5-5\",\"content\":[{\"type\":\"tool_use\",\"name\":\"bash\"},{\"type\":\"tool_use\",\"name\":\"read\"}],\"usage\":{\"input_tokens\":500,\"output_tokens\":2000,\"cache_read_input_tokens\":9500,\"cache_creation_input_tokens\":1000}}}\n"
            ),
        )
        .unwrap();

        fs::write(
            home.join(".codex")
                .join("sessions")
                .join("2026/11/25")
                .join("s1.jsonl"),
            concat!(
                "{\"timestamp\":\"2026-11-25T11:00:00Z\",\"type\":\"turn_context\",\"payload\":{\"model\":\"gpt-5.4\",\"effort\":\"high\",\"prompt\":\"SUPER_SECRET_PROMPT_TEXT\"}}\n",
                "{\"timestamp\":\"2026-11-25T11:00:03Z\",\"type\":\"response_item\",\"payload\":{\"type\":\"custom_tool_call\",\"name\":\"exec\"}}\n",
                "{\"timestamp\":\"2026-11-25T11:00:08Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":10000,\"cached_input_tokens\":9000,\"output_tokens\":800,\"reasoning_output_tokens\":200}},\"rate_limits\":{\"primary\":{\"used_percent\":42.0,\"window_minutes\":10080},\"rate_limit_reached_type\":null}}}\n",
                "{\"timestamp\":\"2026-11-25T11:01:00Z\",\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":12000,\"cached_input_tokens\":10000,\"output_tokens\":1000,\"reasoning_output_tokens\":200}},\"rate_limits\":{\"primary\":{\"used_percent\":100.0,\"window_minutes\":10080},\"rate_limit_reached_type\":\"primary\"}}}\n"
            ),
        )
        .unwrap();

        fs::write(
            home.join(".gemini")
                .join("antigravity-cli")
                .join("brain")
                .join("raw-secret-uuid-9999")
                .join(".system_generated")
                .join("logs")
                .join("transcript.jsonl"),
            concat!(
                "{\"type\":\"USER_INPUT\",\"created_at\":\"2026-11-29T10:00:00Z\"}\n",
                "{\"type\":\"PLANNER_RESPONSE\",\"created_at\":\"2026-11-29T10:00:04Z\",\"model\":\"gemini-4-neon-xhigh\",\"input_tokens\":5000,\"output_tokens\":1000,\"cache_read_tokens\":45000,\"tool_calls\":[{\"name\":\"run\"},{\"name\":\"edit\"},{\"name\":\"read\"}]}\n"
            ),
        )
        .unwrap();

        let cfg = TelemetryConfig::default();
        let report = collect_local_analytics(&home, &state, &cfg).unwrap();
        assert!(report.privacy_scrubbed);
        assert!(report.install_hash.starts_with("inst_"));
        assert!(state.join(SALT_KEY_FILE).is_file());

        // Public model preserved; codenames scrubbed to private-model-xxxx
        assert!(report
            .models
            .iter()
            .any(|r| r.model == "gpt-5.4" && !r.private_model));
        assert!(report
            .models
            .iter()
            .filter(|r| r.private_model)
            .all(|r| r.model.starts_with("private-model-") && r.provider == "Private"));
        assert_eq!(report.totals.tool_calls, 6); // 2 claude + 1 codex + 3 antigravity
        assert_eq!(report.totals.plan_limit_readings, 2);
        assert_eq!(report.totals.plan_limit_hits, 1);
        assert_eq!(report.plan_limits.max_used_percent, 100);
        assert!(report.totals.timed_responses >= 3);
        assert!(report.totals.p50_response_ms > 0);
        assert!(report.effort_summary.iter().any(|e| e.effort == "high"));
        assert!(report.effort_summary.iter().any(|e| e.effort == "xhigh"));
        assert!(report
            .recent_sessions
            .iter()
            .all(|s| s.session_id.starts_with("sess_")));

        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("SUPER_SECRET_PROMPT_TEXT"));
        assert!(!serialized.contains("claude-opus-5-5"));
        assert!(!serialized.contains("gemini-4-neon"));
        assert!(!serialized.contains("raw-secret-uuid-9999"));
        assert!(!serialized.contains("raw-claude-sess-1234"));
        assert!(!serialized.contains(home.to_str().unwrap()));
    }
}
