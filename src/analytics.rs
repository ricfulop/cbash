use crate::config::TelemetryConfig;
use crate::discover::match_home_entry;
use crate::domain::{utc_now_rfc3339, ProviderKind, SpecError, TOOL_VERSION};
use crate::telemetry::install_hash;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

pub const LEADERBOARD_SCHEMA_VERSION: &str = "tokenmaxxing/v1";
pub const DEFAULT_LEADERBOARD_URL: &str = "https://cbash.ai/tokenmaxxing/";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelUsageRow {
    pub harness: String,
    pub model: String,
    pub sessions: u64,
    pub turns: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub total_tokens: u64,
    pub cache_hit_pct: u64,
    pub avg_output_per_turn: u64,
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
}

#[derive(Default)]
struct Accumulator {
    sessions: u64,
    turns: u64,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
}

fn collect_jsonl_files(root: &Path, out: &mut Vec<PathBuf>, depth: usize) {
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
            collect_jsonl_files(&path, out, depth + 1);
        } else if meta.file_type().is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("jsonl")
        {
            out.push(path);
        }
    }
}

fn ingest_claude_folder(dir: &Path, map: &mut BTreeMap<(String, String), Accumulator>) {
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
                    if input_t == 0 && output_t == 0 && cache_rd == 0 && cache_wr == 0 {
                        continue;
                    }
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
                return;
            }
        }
    }

    let projects_dir = dir.join("projects");
    if !projects_dir.is_dir() {
        return;
    }
    let mut files = Vec::new();
    collect_jsonl_files(&projects_dir, &mut files, 0);
    for path in files {
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let reader = BufReader::new(file);
        let mut seen_models: HashSet<String> = HashSet::new();
        for line in reader.lines().map_while(Result::ok) {
            if !line.contains("\"usage\"") {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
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
            let acc = map
                .entry(("claude-code".to_string(), model.to_string()))
                .or_default();
            acc.turns += 1;
            acc.input_tokens += usage
                .get("input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            acc.output_tokens += usage
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            acc.cache_read_tokens += usage
                .get("cache_read_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            acc.cache_write_tokens += usage
                .get("cache_creation_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            seen_models.insert(model.to_string());
        }
        for model in seen_models {
            if let Some(acc) = map.get_mut(&("claude-code".to_string(), model)) {
                acc.sessions += 1;
            }
        }
    }
}

fn ingest_codex_folder(dir: &Path, map: &mut BTreeMap<(String, String), Accumulator>) {
    let sessions_dir = dir.join("sessions");
    if !sessions_dir.is_dir() {
        return;
    }
    let mut files = Vec::new();
    collect_jsonl_files(&sessions_dir, &mut files, 0);
    for path in files {
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let reader = BufReader::new(file);
        let mut current_model: Option<String> = None;
        let mut last_totals: Option<(u64, u64, u64)> = None;
        let mut turns = 0u64;

        for line in reader.lines().map_while(Result::ok) {
            if !line.contains("token_count") && !line.contains("turn_context") {
                continue;
            }
            let Ok(obj) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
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
                    let input_t = tot.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
                    let output_t = tot
                        .get("output_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        + tot
                            .get("reasoning_output_tokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                    let cache_rd = tot
                        .get("cached_input_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    last_totals = Some((input_t, output_t, cache_rd));
                    turns += 1;
                }
            }
        }

        if let Some((input_t, output_t, cache_rd)) = last_totals {
            let model = current_model.unwrap_or_else(|| "codex".to_string());
            let acc = map.entry(("codex".to_string(), model)).or_default();
            acc.sessions += 1;
            acc.turns += turns.max(1);
            acc.input_tokens += input_t;
            acc.output_tokens += output_t;
            acc.cache_read_tokens += cache_rd;
        }
    }
}

fn ingest_cbash_local_stats(state_dir: &Path, map: &mut BTreeMap<(String, String), Accumulator>) {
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
    }
}

pub fn collect_local_analytics(
    home_dir: &Path,
    state_dir: &Path,
    telemetry_cfg: &TelemetryConfig,
) -> Result<AnalyticsReport, SpecError> {
    let mut map: BTreeMap<(String, String), Accumulator> = BTreeMap::new();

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
                ProviderKind::Claude => ingest_claude_folder(&path, &mut map),
                ProviderKind::Codex => ingest_codex_folder(&path, &mut map),
                _ => {}
            }
        }
    }

    ingest_cbash_local_stats(state_dir, &mut map);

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
            ModelUsageRow {
                harness,
                model,
                sessions: acc.sessions,
                turns: acc.turns,
                input_tokens: acc.input_tokens,
                output_tokens: acc.output_tokens,
                cache_read_tokens: acc.cache_read_tokens,
                cache_write_tokens: acc.cache_write_tokens,
                total_tokens,
                cache_hit_pct,
                avg_output_per_turn,
            }
        })
        .collect();

    rows.sort_by(|a, b| {
        b.total_tokens
            .cmp(&a.total_tokens)
            .then_with(|| b.output_tokens.cmp(&a.output_tokens))
            .then_with(|| a.model.cmp(&b.model))
    });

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
    fn collect_local_analytics_aggregates_claude_and_codex_without_leaking_prompts() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state = tmp.path().join("state");
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".codex").join("sessions")).unwrap();
        fs::create_dir_all(&state).unwrap();

        fs::write(
            home.join(".claude").join("stats-cache.json"),
            serde_json::json!({
                "totalSessions": 10,
                "totalMessages": 200,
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
            home.join(".codex").join("sessions").join("s1.jsonl"),
            concat!(
                "{\"type\":\"turn_context\",\"payload\":{\"model\":\"gpt-6.2-sol\",\"prompt\":\"SUPER_SECRET_PROMPT_TEXT\"}}\n",
                "{\"type\":\"event_msg\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":4000,\"cached_input_tokens\":6000,\"output_tokens\":800,\"reasoning_output_tokens\":200}}}}\n"
            ),
        )
        .unwrap();

        let cfg = TelemetryConfig::default();
        let report = collect_local_analytics(&home, &state, &cfg).unwrap();
        assert_eq!(report.schema_version, "tokenmaxxing/v1");
        assert!(report.local_analytics_enabled);
        assert!(!report.leaderboard_opt_in);
        assert_eq!(report.totals.models, 2);
        assert_eq!(report.totals.harnesses, 2);
        assert_eq!(report.models[0].model, "claude-opus-5-5");
        assert_eq!(report.models[0].cache_hit_pct, 99);
        assert_eq!(report.models[1].model, "gpt-6.2-sol");
        assert_eq!(report.models[1].output_tokens, 1000);

        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("SUPER_SECRET_PROMPT_TEXT"));
        assert!(!serialized.contains(home.to_str().unwrap()));
    }
}
