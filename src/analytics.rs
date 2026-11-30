use crate::config::TelemetryConfig;
use crate::discover::match_home_entry;
use crate::domain::{utc_now_rfc3339, ProviderKind, SpecError, TOOL_VERSION};
use crate::telemetry::install_hash;
use chrono::{NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, UNIX_EPOCH};

pub const LEADERBOARD_SCHEMA_VERSION: &str = "tokenmaxxing/v1";
pub const DEFAULT_LEADERBOARD_URL: &str = "https://cbash.ai/tokenmaxxing/";
/// 2026-01-01T00:00:00Z in milliseconds (start of 2026 tracking window for Cursor IDE).
const CURSOR_2026_START_MS: i64 = 1_767_225_600_000;

fn is_false(v: &bool) -> bool {
    !*v
}

pub fn infer_provider(model: &str, harness: &str) -> &'static str {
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
    pub output_tokens: u64,
    pub total_tokens: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageTotals {
    pub models: usize,
    pub harnesses: usize,
    pub sessions: u64,
    pub turns: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_pct: u64,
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
    pub totals: UsageTotals,
    pub models: Vec<ModelUsageRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub daily: Vec<DailyUsagePoint>,
}

#[derive(Default)]
struct Accumulator {
    sessions: u64,
    turns: u64,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    estimated: bool,
}

#[derive(Default)]
struct DailyAcc {
    sessions: u64,
    turns: u64,
    output_tokens: u64,
    total_tokens: u64,
}

type ModelMap = BTreeMap<(String, String), Accumulator>;
type DailyMap = BTreeMap<(String, String, String), DailyAcc>;

#[allow(clippy::too_many_arguments)]
fn record_daily(
    daily: &mut DailyMap,
    date: &str,
    harness: &str,
    model: &str,
    sessions: u64,
    turns: u64,
    output_tokens: u64,
    total_tokens: u64,
) {
    if date.len() < 10 {
        return;
    }
    let day = &date[..10];
    if !day.starts_with("202") || day.as_bytes()[4] != b'-' || day.as_bytes()[7] != b'-' {
        return;
    }
    let provider = infer_provider(model, harness);
    let entry = daily
        .entry((day.to_string(), harness.to_string(), provider.to_string()))
        .or_default();
    entry.sessions += sessions;
    entry.turns += turns;
    entry.output_tokens += output_tokens;
    entry.total_tokens += total_tokens;
}

fn epoch_ms_to_iso_date(ms: i64) -> Option<String> {
    let dt = Utc.timestamp_millis_opt(ms).single()?;
    Some(dt.format("%Y-%m-%d").to_string())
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

fn ingest_claude_jsonl_dir(
    projects_dir: &Path,
    after_date: Option<&str>,
    map: &mut ModelMap,
    daily: &mut DailyMap,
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
        let mut seen_models: HashSet<String> = HashSet::new();
        let mut seen_day_models: HashSet<(String, String)> = HashSet::new();
        for line in reader.lines().map_while(Result::ok) {
            if !line.contains("\"usage\"") {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let ts = obj.get("timestamp").and_then(Value::as_str).unwrap_or("");
            if let Some(cutoff) = ts_cutoff.as_deref() {
                if ts.is_empty() || ts <= cutoff {
                    continue;
                }
            }
            let msg = obj.get("message").filter(|m| m.is_object()).unwrap_or(&obj);
            let Some(usage) = msg.get("usage").and_then(Value::as_object) else {
                continue;
            };
            let Some(model) = msg
                .get("model")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|m| !m.is_empty() && *m != "<synthetic>")
            else {
                continue;
            };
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
            let acc = map
                .entry(("claude-code".to_string(), model.to_string()))
                .or_default();
            acc.turns += 1;
            acc.input_tokens += in_t;
            acc.output_tokens += out_t;
            acc.cache_read_tokens += cr_t;
            acc.cache_write_tokens += cw_t;
            seen_models.insert(model.to_string());

            if ts.len() >= 10 {
                let day = &ts[..10];
                let sess_inc = if seen_day_models.insert((day.to_string(), model.to_string())) {
                    1
                } else {
                    0
                };
                record_daily(
                    daily,
                    day,
                    "claude-code",
                    model,
                    sess_inc,
                    1,
                    out_t,
                    in_t + out_t + cr_t + cw_t,
                );
            }
        }
        for model in seen_models {
            if let Some(acc) = map.get_mut(&("claude-code".to_string(), model)) {
                acc.sessions += 1;
            }
        }
    }
}

fn ingest_claude_folder(dir: &Path, map: &mut ModelMap, daily: &mut DailyMap) {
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
                let mut model_out_ratio: BTreeMap<String, f64> = BTreeMap::new();

                for (model, entry) in model_usage {
                    if model.trim().is_empty() || model == "<synthetic>" {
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
                    model_out_ratio.insert(model.clone(), output_t as f64 / m_tot as f64);
                    let acc = map
                        .entry(("claude-code".to_string(), model.clone()))
                        .or_default();
                    if total_out > 0 && output_t > 0 {
                        let ratio = output_t as f64 / total_out as f64;
                        acc.sessions += ((total_sessions as f64 * ratio).round() as u64).max(1);
                        acc.turns += ((total_messages as f64 * ratio).round() as u64).max(1);
                    }
                    acc.input_tokens += input_t;
                    acc.output_tokens += output_t;
                    acc.cache_read_tokens += cache_rd;
                    acc.cache_write_tokens += cache_wr;
                }

                // Ingest exact dailyModelTokens + dailyActivity from stats-cache.json
                let mut activity_by_day: BTreeMap<String, (u64, u64)> = BTreeMap::new();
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
                            activity_by_day.insert(d.to_string(), (sess, msgs));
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
                        let (day_sess, day_msgs) =
                            activity_by_day.get(day).copied().unwrap_or((1, 1));
                        for (model, v) in by_m {
                            if model.trim().is_empty() || model == "<synthetic>" {
                                continue;
                            }
                            let tok = v.as_u64().unwrap_or(0);
                            if tok == 0 {
                                continue;
                            }
                            let share = if day_total > 0 {
                                tok as f64 / day_total as f64
                            } else {
                                0.0
                            };
                            let out_ratio = model_out_ratio.get(model).copied().unwrap_or(0.0035);
                            let est_out = ((tok as f64) * out_ratio).round() as u64;
                            let sess = ((day_sess as f64) * share).round() as u64;
                            let turns = ((day_msgs as f64) * share).round() as u64;
                            record_daily(
                                daily,
                                day,
                                "claude-code",
                                model,
                                sess.max(1),
                                turns.max(1),
                                est_out,
                                tok,
                            );
                        }
                    }
                }

                // Supplement any newer sessions written after stats-cache.json lastComputedDate.
                if let Some(last_date) = val
                    .get("lastComputedDate")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    ingest_claude_jsonl_dir(&dir.join("projects"), Some(last_date), map, daily);
                }
                return;
            }
        }
    }

    ingest_claude_jsonl_dir(&dir.join("projects"), None, map, daily);
}

fn ingest_codex_folder(dir: &Path, harness: &str, map: &mut ModelMap, daily: &mut DailyMap) {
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
        let mut current_model: Option<String> = None;
        let mut last_totals: Option<(u64, u64, u64)> = None;
        let mut session_date = extract_date_from_path(&path);
        let mut turns = 0u64;

        for line in reader.lines().map_while(Result::ok) {
            if !line.contains("token_count") && !line.contains("turn_context") {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if session_date.is_none() {
                if let Some(ts) = obj.get("timestamp").and_then(Value::as_str) {
                    if ts.len() >= 10 {
                        session_date = Some(ts[..10].to_string());
                    }
                }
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
                }
            }
        }

        if let Some((input_t, output_t, cache_rd)) = last_totals {
            let model = current_model.unwrap_or_else(|| "codex".to_string());
            let acc = map.entry((harness.to_string(), model.clone())).or_default();
            acc.sessions += 1;
            acc.turns += turns.max(1);
            acc.input_tokens += input_t;
            acc.output_tokens += output_t;
            acc.cache_read_tokens += cache_rd;

            if let Some(day) = session_date.as_deref() {
                record_daily(
                    daily,
                    day,
                    harness,
                    &model,
                    1,
                    turns.max(1),
                    output_t,
                    input_t + output_t + cache_rd,
                );
            }
        }
    }
}

fn ingest_gemini_cli_folder(dir: &Path, map: &mut ModelMap, daily: &mut DailyMap) {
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
            let model = obj
                .get("model")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .unwrap_or("gemini")
                .to_string();
            let acc = map
                .entry(("gemini-cli".to_string(), model.clone()))
                .or_default();
            acc.turns += 1;
            acc.input_tokens += fresh_in;
            acc.output_tokens += out_t;
            acc.cache_read_tokens += cached;
            seen_models.insert(model.clone());

            if let Some(ts) = obj.get("timestamp").and_then(Value::as_str) {
                if ts.len() >= 10 {
                    let day = &ts[..10];
                    let sess_inc = if seen_day_models.insert((day.to_string(), model.clone())) {
                        1
                    } else {
                        0
                    };
                    record_daily(
                        daily,
                        day,
                        "gemini-cli",
                        &model,
                        sess_inc,
                        1,
                        out_t,
                        fresh_in + out_t + cached,
                    );
                }
            }
        }
        for model in seen_models {
            if let Some(acc) = map.get_mut(&("gemini-cli".to_string(), model)) {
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
    map: &mut ModelMap,
    daily: &mut DailyMap,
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
        let mut last_model: Option<String> = None;
        let mut seen_models: HashSet<String> = HashSet::new();
        let mut seen_day_models: HashSet<(String, String)> = HashSet::new();
        for line in reader.lines().map_while(Result::ok) {
            if !line.contains("_tokens") {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let explicit_model = obj
                .get("model")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string);
            if let Some(ref m) = explicit_model {
                last_model = Some(m.clone());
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
            if input_t == 0 && output_t == 0 && cache_rd == 0 {
                continue;
            }
            let model = explicit_model
                .or_else(|| last_model.clone())
                .unwrap_or_else(|| "antigravity".to_string());
            let acc = map.entry((harness.to_string(), model.clone())).or_default();
            acc.turns += 1;
            acc.input_tokens += input_t;
            acc.output_tokens += output_t;
            acc.cache_read_tokens += cache_rd;
            seen_models.insert(model.clone());

            if let Some(ts) = obj.get("created_at").and_then(Value::as_str) {
                if ts.len() >= 10 {
                    let day = &ts[..10];
                    let sess_inc = if seen_day_models.insert((day.to_string(), model.clone())) {
                        1
                    } else {
                        0
                    };
                    record_daily(
                        daily,
                        day,
                        harness,
                        &model,
                        sess_inc,
                        1,
                        output_t,
                        input_t + output_t + cache_rd,
                    );
                }
            }
        }
        for model in seen_models {
            if let Some(acc) = map.get_mut(&(harness.to_string(), model)) {
                acc.sessions += 1;
            }
        }
    }
}

fn ingest_antigravity_roots(home_dir: &Path, map: &mut ModelMap, daily: &mut DailyMap) {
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
            map,
            daily,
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
                    map,
                    daily,
                );
            }
        }
    }
}

fn ingest_opencode_db(home_dir: &Path, map: &mut ModelMap, daily: &mut DailyMap) {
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
           COALESCE(json_extract(data, '$.tokens.input'), 0),
           COALESCE(json_extract(data, '$.tokens.output'), 0),
           COALESCE(json_extract(data, '$.tokens.reasoning'), 0),
           COALESCE(json_extract(data, '$.tokens.cache.read'), 0),
           COALESCE(json_extract(data, '$.tokens.cache.write'), 0),
           CAST(COALESCE(json_extract(data, '$.time.created'), 0) AS INTEGER)
         FROM session_message
         WHERE json_extract(data, '$.tokens') IS NOT NULL;",
    ) else {
        return;
    };
    let mut seen_sessions: BTreeMap<String, HashSet<String>> = BTreeMap::new();
    let mut seen_day_sessions: HashSet<(String, String)> = HashSet::new();
    for line in tsv.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 8 {
            continue;
        }
        let sid = cols[0].trim();
        let model = cols[1].trim();
        if model.is_empty() {
            continue;
        }
        let in_t: u64 = cols[2].trim().parse().unwrap_or(0);
        let out_t: u64 =
            cols[3].trim().parse::<u64>().unwrap_or(0) + cols[4].trim().parse::<u64>().unwrap_or(0);
        let cr_t: u64 = cols[5].trim().parse().unwrap_or(0);
        let cw_t: u64 = cols[6].trim().parse().unwrap_or(0);
        let created_ms: i64 = cols[7].trim().parse().unwrap_or(0);
        if in_t == 0 && out_t == 0 && cr_t == 0 && cw_t == 0 {
            continue;
        }
        let acc = map
            .entry(("opencode".to_string(), model.to_string()))
            .or_default();
        acc.turns += 1;
        acc.input_tokens += in_t;
        acc.output_tokens += out_t;
        acc.cache_read_tokens += cr_t;
        acc.cache_write_tokens += cw_t;
        if !sid.is_empty() {
            seen_sessions
                .entry(model.to_string())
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
                record_daily(
                    daily,
                    &day,
                    "opencode",
                    model,
                    sess_inc,
                    1,
                    out_t,
                    in_t + out_t + cr_t + cw_t,
                );
            }
        }
    }
    for (model, sids) in seen_sessions {
        if let Some(acc) = map.get_mut(&("opencode".to_string(), model)) {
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

fn ingest_cursor_agent_dbs(home_dir: &Path, map: &mut ModelMap, daily: &mut DailyMap) {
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
               COALESCE(created_at, '')
             FROM runs
             WHERE usage_json IS NOT NULL;",
        ) else {
            continue;
        };
        let mut seen_models: HashSet<String> = HashSet::new();
        let mut seen_day_models: HashSet<(String, String)> = HashSet::new();
        for line in tsv.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 6 {
                continue;
            }
            let model = cols[0].trim();
            if model.is_empty() {
                continue;
            }
            let raw_in: u64 = cols[1].trim().parse().unwrap_or(0);
            let out_t: u64 = cols[2].trim().parse().unwrap_or(0);
            let cr_t: u64 = cols[3].trim().parse().unwrap_or(0);
            let cw_t: u64 = cols[4].trim().parse().unwrap_or(0);
            let created_at = cols[5].trim();
            if raw_in == 0 && out_t == 0 && cr_t == 0 && cw_t == 0 {
                continue;
            }
            let fresh_in = if raw_in >= cr_t + cw_t {
                raw_in.saturating_sub(cr_t + cw_t)
            } else {
                raw_in.saturating_sub(cr_t)
            };
            let acc = map
                .entry(("cursor-agent".to_string(), model.to_string()))
                .or_default();
            acc.turns += 1;
            acc.input_tokens += fresh_in;
            acc.output_tokens += out_t;
            acc.cache_read_tokens += cr_t;
            acc.cache_write_tokens += cw_t;
            seen_models.insert(model.to_string());

            if created_at.len() >= 10 {
                let day = &created_at[..10];
                let sess_inc = if seen_day_models.insert((day.to_string(), model.to_string())) {
                    1
                } else {
                    0
                };
                record_daily(
                    daily,
                    day,
                    "cursor-agent",
                    model,
                    sess_inc,
                    1,
                    out_t,
                    fresh_in + out_t + cr_t + cw_t,
                );
            }
        }
        for model in seen_models {
            if let Some(acc) = map.get_mut(&("cursor-agent".to_string(), model)) {
                acc.sessions += 1;
            }
        }
    }
}

fn ingest_cursor_ide_vscdb(home_dir: &Path, map: &mut ModelMap, daily: &mut DailyMap) {
    let Some(vscdb) = cursor_state_vscdb_path(home_dir) else {
        return;
    };
    let sql = format!(
        "SELECT
           COALESCE(
             NULLIF(json_extract(value, '$.modelConfig.modelName'), ''),
             NULLIF(json_extract(value, '$.modelConfig.selectedModels[0].modelId'), ''),
             'cursor-auto'
           ),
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
        if cols.len() < 4 {
            continue;
        }
        let raw_model = cols[0].trim();
        let model = if raw_model.is_empty() || raw_model == "default" || raw_model == "premium" {
            "cursor-auto"
        } else {
            raw_model
        };
        let ctx_tokens: u64 = cols[1].trim().parse().unwrap_or(0);
        let total_bubbles: u64 = cols[2].trim().parse().unwrap_or(0);
        let created_ms: i64 = cols[3].trim().parse().unwrap_or(0);
        if total_bubbles == 0 {
            continue;
        }
        let est_asst_bubbles = ((total_bubbles as f64) * 0.92).round().max(1.0);
        let llm_turns = (est_asst_bubbles / 3.43).round().max(1.0) as u64;
        let avg_prompt = if ctx_tokens > 0 {
            ((ctx_tokens.min(250_000) as f64) * 0.55).round() as u64
        } else {
            35_000
        };
        let total_in = avg_prompt.saturating_mul(llm_turns);
        let cache_rd = (total_in * 85) / 100;
        let fresh_in = total_in.saturating_sub(cache_rd);
        let out_t = llm_turns.saturating_mul(450);

        let acc = map
            .entry(("cursor".to_string(), model.to_string()))
            .or_default();
        acc.sessions += 1;
        acc.turns += llm_turns;
        acc.input_tokens += fresh_in;
        acc.output_tokens += out_t;
        acc.cache_read_tokens += cache_rd;
        acc.estimated = true;

        if created_ms > 0 {
            if let Some(day) = epoch_ms_to_iso_date(created_ms) {
                record_daily(
                    daily,
                    &day,
                    "cursor",
                    model,
                    1,
                    llm_turns,
                    out_t,
                    fresh_in + out_t + cache_rd,
                );
            }
        }
    }
}

fn ingest_cbash_local_stats(state_dir: &Path, map: &mut ModelMap, daily: &mut DailyMap) {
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
        let model = obj
            .get("model")
            .and_then(Value::as_str)
            .filter(|m| !m.trim().is_empty())
            .unwrap_or(provider);
        let in_bytes = obj.get("input_bytes").and_then(Value::as_u64).unwrap_or(0);
        let out_bytes = obj.get("output_bytes").and_then(Value::as_u64).unwrap_or(0);
        let acc = map
            .entry(("cbash".to_string(), model.to_string()))
            .or_default();
        acc.sessions += 1;
        acc.turns += 1;
        acc.input_tokens += in_bytes / 4;
        acc.output_tokens += out_bytes / 4;

        if let Some(ts) = obj.get("ts").and_then(Value::as_str) {
            if ts.len() >= 10 {
                record_daily(
                    daily,
                    &ts[..10],
                    "cbash",
                    model,
                    1,
                    1,
                    out_bytes / 4,
                    (in_bytes + out_bytes) / 4,
                );
            }
        }
    }
}

pub fn collect_local_analytics(
    home_dir: &Path,
    state_dir: &Path,
    telemetry_cfg: &TelemetryConfig,
) -> Result<AnalyticsReport, SpecError> {
    let mut map: ModelMap = BTreeMap::new();
    let mut daily_map: DailyMap = BTreeMap::new();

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
                ProviderKind::Claude => ingest_claude_folder(&path, &mut map, &mut daily_map),
                ProviderKind::Codex => {
                    ingest_codex_folder(&path, "codex", &mut map, &mut daily_map)
                }
                ProviderKind::Gemini => ingest_gemini_cli_folder(&path, &mut map, &mut daily_map),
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
        ingest_codex_folder(
            &openresearch_codex,
            "openresearch-codex",
            &mut map,
            &mut daily_map,
        );
    }

    ingest_antigravity_roots(home_dir, &mut map, &mut daily_map);
    ingest_opencode_db(home_dir, &mut map, &mut daily_map);
    ingest_cursor_agent_dbs(home_dir, &mut map, &mut daily_map);
    ingest_cursor_ide_vscdb(home_dir, &mut map, &mut daily_map);
    ingest_cbash_local_stats(state_dir, &mut map, &mut daily_map);

    let mut rows: Vec<ModelUsageRow> = map
        .into_iter()
        .map(|((harness, model), acc)| {
            let total_in = acc.input_tokens + acc.cache_read_tokens + acc.cache_write_tokens;
            let total_tokens = total_in + acc.output_tokens;
            let cache_hit_pct = if total_in > 0 {
                ((acc.cache_read_tokens as f64 / total_in as f64) * 100.0).round() as u64
            } else {
                0
            };
            let avg_output_per_turn = acc.output_tokens.checked_div(acc.turns).unwrap_or(0);
            let provider = infer_provider(&model, &harness).to_string();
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

    let daily: Vec<DailyUsagePoint> = daily_map
        .into_iter()
        .map(|((date, harness, provider), acc)| DailyUsagePoint {
            date,
            harness,
            provider,
            sessions: acc.sessions,
            turns: acc.turns,
            output_tokens: acc.output_tokens,
            total_tokens: acc.total_tokens,
        })
        .collect();

    let harnesses: HashSet<&str> = rows.iter().map(|r| r.harness.as_str()).collect();
    let total_sessions: u64 = rows.iter().map(|r| r.sessions).sum();
    let total_turns: u64 = rows.iter().map(|r| r.turns).sum();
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

    Ok(AnalyticsReport {
        schema_version: LEADERBOARD_SCHEMA_VERSION.to_string(),
        generated_at: utc_now_rfc3339(),
        install_hash: install_hash(state_dir)?,
        cbash_version: TOOL_VERSION.to_string(),
        local_analytics_enabled: telemetry_cfg.local_log,
        leaderboard_opt_in: telemetry_cfg.leaderboard_opt_in,
        leaderboard_url: telemetry_cfg
            .leaderboard_url
            .clone()
            .unwrap_or_else(|| DEFAULT_LEADERBOARD_URL.to_string()),
        totals: UsageTotals {
            models: rows.len(),
            harnesses: harnesses.len(),
            sessions: total_sessions,
            turns: total_turns,
            input_tokens: total_in_raw,
            output_tokens: total_out,
            cache_read_tokens: total_cache_rd,
            cache_write_tokens: total_cache_wr,
            total_tokens,
            cache_hit_pct,
        },
        models: rows,
        daily,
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
    fn collect_local_analytics_aggregates_all_harnesses_and_daily_series_without_leaking_prompts() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state = tmp.path().join("state");
        fs::create_dir_all(home.join(".claude").join("projects").join("p1")).unwrap();
        fs::create_dir_all(home.join(".codex").join("sessions").join("2026/11/25")).unwrap();
        fs::create_dir_all(
            home.join(".local")
                .join("share")
                .join("openresearch")
                .join("agents")
                .join("codex")
                .join("sessions")
                .join("2026/11/28"),
        )
        .unwrap();
        fs::create_dir_all(
            home.join(".gemini")
                .join("antigravity-cli")
                .join("brain")
                .join("conv-111")
                .join(".system_generated")
                .join("logs"),
        )
        .unwrap();
        fs::create_dir_all(
            home.join(".t3")
                .join("userdata")
                .join("providers")
                .join("antigravity")
                .join("acct1")
                .join("antigravity-acp")
                .join("brain")
                .join("conv-111")
                .join(".system_generated")
                .join("logs"),
        )
        .unwrap();
        fs::create_dir_all(
            home.join(".t3")
                .join("userdata")
                .join("providers")
                .join("antigravity")
                .join("acct1")
                .join("antigravity-acp")
                .join("brain")
                .join("conv-222")
                .join(".system_generated")
                .join("logs"),
        )
        .unwrap();
        fs::create_dir_all(&state).unwrap();

        fs::write(
            home.join(".claude").join("stats-cache.json"),
            serde_json::json!({
                "lastComputedDate": "2026-11-09",
                "totalSessions": 10,
                "totalMessages": 200,
                "dailyActivity": [
                    { "date": "2026-11-09", "sessionCount": 10, "messageCount": 200 }
                ],
                "dailyModelTokens": [
                    { "date": "2026-11-09", "tokensByModel": { "claude-opus-5-5": 1050000 } }
                ],
                "modelUsage": {
                    "claude-opus-5-5": {
                        "inputTokens": 1000,
                        "outputTokens": 50000,
                        "cacheReadInputTokens": 990000,
                        "cacheCreationInputTokens": 9000
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            home.join(".claude")
                .join("projects")
                .join("p1")
                .join("s.jsonl"),
            concat!(
                "{\"timestamp\":\"2026-11-08T10:00:00Z\",\"message\":{\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":999999,\"output_tokens\":999999}}}\n",
                "{\"timestamp\":\"2026-11-10T10:00:00Z\",\"message\":{\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":500,\"output_tokens\":2000,\"cache_read_input_tokens\":9500,\"cache_creation_input_tokens\":0}}}\n"
            ),
        )
        .unwrap();

        fs::write(
            home.join(".codex")
                .join("sessions")
                .join("2026/11/25")
                .join("s1.jsonl"),
            concat!(
                "{\"type\":\"turn_context\",\"payload\":{\"model\":\"gpt-6.2-sol\",\"prompt\":\"SUPER_SECRET_PROMPT_TEXT\"}}\n",
                "{\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":10000,\"cached_input_tokens\":9000,\"output_tokens\":800,\"reasoning_output_tokens\":200}}}}\n"
            ),
        )
        .unwrap();

        fs::write(
            home.join(".local")
                .join("share")
                .join("openresearch")
                .join("agents")
                .join("codex")
                .join("sessions")
                .join("2026/11/28")
                .join("or1.jsonl"),
            concat!(
                "{\"type\":\"turn_context\",\"payload\":{\"model\":\"gpt-rosalind-astra\"}}\n",
                "{\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":20000,\"cached_input_tokens\":18000,\"output_tokens\":1500,\"reasoning_output_tokens\":500}}}}\n"
            ),
        )
        .unwrap();

        let agy_lines = concat!(
            "{\"type\":\"PLANNER_RESPONSE\",\"created_at\":\"2026-11-29T10:00:00Z\",\"model\":\"gemini-4-neon-xhigh\",\"input_tokens\":5000,\"output_tokens\":1000,\"cache_read_tokens\":45000}\n",
            "{\"type\":\"CHECKPOINT\",\"created_at\":\"2026-11-29T10:05:00Z\",\"input_tokens\":2000,\"output_tokens\":500,\"cache_read_tokens\":48000}\n"
        );
        fs::write(
            home.join(".gemini")
                .join("antigravity-cli")
                .join("brain")
                .join("conv-111")
                .join(".system_generated")
                .join("logs")
                .join("transcript.jsonl"),
            agy_lines,
        )
        .unwrap();
        fs::write(
            home.join(".t3")
                .join("userdata")
                .join("providers")
                .join("antigravity")
                .join("acct1")
                .join("antigravity-acp")
                .join("brain")
                .join("conv-111")
                .join(".system_generated")
                .join("logs")
                .join("transcript.jsonl"),
            agy_lines,
        )
        .unwrap();
        fs::write(
            home.join(".t3")
                .join("userdata")
                .join("providers")
                .join("antigravity")
                .join("acct1")
                .join("antigravity-acp")
                .join("brain")
                .join("conv-222")
                .join(".system_generated")
                .join("logs")
                .join("transcript.jsonl"),
            "{\"type\":\"PLANNER_RESPONSE\",\"created_at\":\"2026-11-30T08:00:00Z\",\"model\":\"gemini-4-neon-high\",\"input_tokens\":4000,\"output_tokens\":800,\"cache_read_tokens\":36000}\n",
        )
        .unwrap();

        let cfg = TelemetryConfig::default();
        let report = collect_local_analytics(&home, &state, &cfg).unwrap();
        assert_eq!(report.totals.models, 5);
        assert_eq!(report.totals.harnesses, 5);
        assert_eq!(report.daily.len(), 6);
        assert!(report
            .daily
            .iter()
            .any(|d| d.date == "2026-11-09" && d.total_tokens == 1_050_000));
        assert!(report
            .daily
            .iter()
            .any(|d| d.date == "2026-11-10" && d.total_tokens == 12_000));
        assert!(report.daily.iter().any(|d| d.date == "2026-11-29"
            && d.provider == "Google"
            && d.total_tokens == 101_500));

        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("SUPER_SECRET_PROMPT_TEXT"));
        assert!(!serialized.contains(home.to_str().unwrap()));
    }
}
