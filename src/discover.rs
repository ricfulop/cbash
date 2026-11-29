use crate::auth::infer_tier_from_email;
use crate::config::{expand_tilde, is_default_claude_dir, resolve_home_dir, Config, ProfileConfig};
use crate::domain::{utc_now_rfc3339, AccountTier, AuthMethod, ProviderIdentity, ProviderKind};
use crate::path_index::PathIndex;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

fn read_to_zeroizing(path: &Path) -> Option<Zeroizing<String>> {
    fs::read_to_string(path).ok().map(Zeroizing::new)
}

const CLAUDE_SNIFF_TIMEOUT: Duration = Duration::from_secs(8);

const IGNORED_SUFFIX_TOKENS: [&str; 7] =
    ["backup", "bak", "tmp", "temp", "old", "trash", "archive"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredProfile {
    pub profile_id: String,
    pub provider: ProviderKind,
    pub config_dir: PathBuf,
    pub display_dir: String,
    pub account_tier: AccountTier,
    pub signed_in: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<ProviderIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
}

#[derive(Debug, Clone)]
struct CandidateFolder {
    profile_id: String,
    provider: ProviderKind,
    config_dir: PathBuf,
    display_dir: String,
}

#[derive(Debug, Clone, Default)]
struct SniffOutcome {
    signed_in: bool,
    identity: Option<ProviderIdentity>,
    plan: Option<String>,
    account_tier: AccountTier,
}

fn normalize_suffix(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    if IGNORED_SUFFIX_TOKENS.iter().any(|tok| lower.contains(tok)) {
        return None;
    }
    if !lower.chars().any(|c| c.is_ascii_alphanumeric()) {
        return None;
    }

    let mut normalized = String::with_capacity(lower.len());
    let mut prev_dash = false;
    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() {
            normalized.push(ch);
            prev_dash = false;
        } else if ch == '-' || ch == '_' {
            if !prev_dash {
                normalized.push('-');
                prev_dash = true;
            }
        } else if !prev_dash {
            normalized.push('-');
            prev_dash = true;
        }
    }

    let trimmed = normalized.trim_matches('-');
    if trimmed.is_empty() || !trimmed.chars().any(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(trimmed.to_string())
}

fn match_root_with_suffix(
    dir_name: &str,
    root: &str,
    provider: ProviderKind,
) -> Option<(ProviderKind, String)> {
    let base_id = provider.as_str();
    if dir_name == root {
        return Some((provider, base_id.to_string()));
    }
    let rest = dir_name.strip_prefix(root)?;
    let suffix = rest.strip_prefix('-').or_else(|| rest.strip_prefix('_'))?;
    let normalized = normalize_suffix(suffix)?;
    Some((provider, format!("{base_id}-{normalized}")))
}

pub fn match_home_entry(dir_name: &str) -> Option<(ProviderKind, String)> {
    const HOME_ROOTS: [(&str, ProviderKind); 4] = [
        (".claude", ProviderKind::Claude),
        (".codex", ProviderKind::Codex),
        (".gemini", ProviderKind::Gemini),
        (".grok", ProviderKind::Grok),
    ];

    for (root, provider) in HOME_ROOTS {
        if let Some(matched) = match_root_with_suffix(dir_name, root, provider) {
            return Some(matched);
        }
    }
    None
}

pub fn match_config_entry(dir_name: &str) -> Option<(ProviderKind, String)> {
    match_root_with_suffix(dir_name, "opencode", ProviderKind::Opencode)
}

pub fn format_display_dir(home_dir: &Path, path: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home_dir) {
        if rel.as_os_str().is_empty() {
            return "~".to_string();
        }
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        return format!("~/{rel_str}");
    }
    path.to_string_lossy().into_owned()
}

fn is_non_claude_code_app_dir(path: &Path) -> bool {
    let has_operon = path.join("operon-cli.db").exists();
    if !has_operon {
        return false;
    }
    let has_claude_code_markers = path.join("settings.json").exists()
        || path.join("projects").is_dir()
        || path.join("sessions").is_dir();
    !has_claude_code_markers
}

fn directory_has_entries(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    fs::read_dir(path)
        .ok()
        .and_then(|mut entries| entries.next())
        .is_some()
}

fn is_inside_cbash_managed_dir(path: &Path, cbash_state_dir: &Path) -> bool {
    let homes_dir = cbash_state_dir.join("homes");
    let profiles_dir = cbash_state_dir.join("profiles");

    if path.starts_with(&homes_dir) || path.starts_with(&profiles_dir) {
        return true;
    }

    if let Ok(canon_path) = fs::canonicalize(path) {
        for managed in [&homes_dir, &profiles_dir] {
            if let Ok(canon_managed) = fs::canonicalize(managed) {
                if canon_path.starts_with(&canon_managed) {
                    return true;
                }
            }
        }
    }

    false
}

fn provider_sort_rank(provider: ProviderKind) -> u8 {
    match provider {
        ProviderKind::Claude => 0,
        ProviderKind::Codex => 1,
        ProviderKind::Gemini => 2,
        ProviderKind::Grok => 3,
        ProviderKind::Opencode => 4,
        ProviderKind::Ollama => 5,
        ProviderKind::Local => 6,
        ProviderKind::Huggingface => 7,
        ProviderKind::Openrouter => 8,
        ProviderKind::OpenResearch => 9,
        ProviderKind::Posix => 10,
    }
}

fn infer_tier_from_profile_id(profile_id: &str, provider: ProviderKind) -> AccountTier {
    let prefix = format!("{}-", provider.as_str());
    let suffix = profile_id
        .strip_prefix(&prefix)
        .unwrap_or("")
        .to_ascii_lowercase();

    if suffix.contains("science") || suffix.contains("edu") {
        AccountTier::Edu
    } else if suffix.contains("work") || suffix.contains("corp") || suffix.contains("biz") {
        AccountTier::Business
    } else {
        AccountTier::Personal
    }
}

fn resolve_account_tier(
    email: Option<&str>,
    plan: Option<&str>,
    profile_id: &str,
    provider: ProviderKind,
) -> AccountTier {
    if let Some(mail) = email {
        let from_email = infer_tier_from_email(mail);
        if from_email != AccountTier::Other {
            return from_email;
        }
    }

    let from_suffix = infer_tier_from_profile_id(profile_id, provider);
    if from_suffix != AccountTier::Personal {
        return from_suffix;
    }

    if let Some(p) = plan {
        let lower = p.to_ascii_lowercase();
        if lower.contains("edu") {
            return AccountTier::Edu;
        }
        if lower.contains("team") || lower.contains("enterprise") || lower.contains("business") {
            return AccountTier::Business;
        }
    }

    AccountTier::Personal
}

fn non_empty_str(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn value_as_id(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn decode_jwt_payload(jwt: &str) -> Option<Value> {
    let mut parts = jwt.trim().split('.');
    let _header = parts.next()?;
    let payload_seg = parts.next()?;
    let trimmed = payload_seg.trim().trim_end_matches('=');
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed.as_bytes())
        .or_else(|_| URL_SAFE.decode(payload_seg.trim().as_bytes()))
        .ok()?;
    serde_json::from_slice::<Value>(&bytes).ok()
}

fn extract_fields_from_jwt_value(
    val: &Value,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let name = non_empty_str(val.get("name"))
        .or_else(|| non_empty_str(val.get("preferred_username")))
        .or_else(|| non_empty_str(val.get("nickname")));
    let email = non_empty_str(val.get("email"));
    let sub = value_as_id(val.get("sub"));
    let plan = val
        .get("https://api.openai.com/auth")
        .and_then(|auth| non_empty_str(auth.get("chatgpt_plan_type")));
    (name, email, sub, plan)
}

fn sniff_codex_folder(config_dir: &Path, profile_id: &str) -> SniffOutcome {
    let default_tier = infer_tier_from_profile_id(profile_id, ProviderKind::Codex);
    let auth_path = config_dir.join("auth.json");
    let Some(raw) = read_to_zeroizing(&auth_path) else {
        return SniffOutcome {
            account_tier: default_tier,
            ..SniffOutcome::default()
        };
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return SniffOutcome {
            account_tier: default_tier,
            ..SniffOutcome::default()
        };
    };

    let id_token = val
        .pointer("/tokens/id_token")
        .and_then(Value::as_str)
        .or_else(|| val.get("id_token").and_then(Value::as_str));

    let (name, email, sub, plan) = id_token
        .and_then(decode_jwt_payload)
        .map(|payload| extract_fields_from_jwt_value(&payload))
        .unwrap_or((None, None, None, None));

    let has_tokens = val
        .get("tokens")
        .and_then(Value::as_object)
        .is_some_and(|obj| {
            obj.values().any(|v| match v {
                Value::String(s) => !s.trim().is_empty(),
                Value::Null => false,
                _ => true,
            })
        });
    let has_api_key = non_empty_str(val.get("OPENAI_API_KEY")).is_some();

    let signed_in = name.is_some() || email.is_some() || sub.is_some() || has_tokens || has_api_key;
    let account_tier = resolve_account_tier(
        email.as_deref(),
        plan.as_deref(),
        profile_id,
        ProviderKind::Codex,
    );

    let identity = if signed_in {
        let signed_in_at = non_empty_str(val.get("last_refresh")).unwrap_or_else(utc_now_rfc3339);
        Some(ProviderIdentity {
            user_name: name,
            user_email: email,
            subject: sub,
            auth_method: AuthMethod::VendorCli,
            signed_in_at,
        })
    } else {
        None
    };

    SniffOutcome {
        signed_in,
        identity,
        plan,
        account_tier,
    }
}

fn run_command_with_timeout(
    program: &Path,
    args: &[&str],
    env_set: Option<(&str, &Path)>,
    env_remove: Option<&str>,
    home_override: Option<&Path>,
    timeout: Duration,
) -> Option<Vec<u8>> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(key) = env_remove {
        cmd.env_remove(key);
    }
    if let Some((key, val)) = env_set {
        cmd.env(key, val);
    }
    if let Some(home) = home_override {
        cmd.env("HOME", home);
    }
    let mut child = cmd.spawn().ok()?;

    let stdout_pipe = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let bytes = reader.join().unwrap_or_default();
    status.filter(|s| s.success()).map(|_| bytes)
}

fn parse_claude_auth_status(val: &Value, profile_id: &str) -> SniffOutcome {
    let logged_in = val.get("loggedIn").and_then(Value::as_bool);
    let email = non_empty_str(val.get("email"))
        .or_else(|| non_empty_str(val.pointer("/account/email")))
        .or_else(|| non_empty_str(val.pointer("/oauthAccount/emailAddress")));
    let org_name = non_empty_str(val.get("orgName")).filter(|org| {
        !email
            .as_deref()
            .is_some_and(|mail| org.starts_with(mail) && org.ends_with("Organization"))
    });
    let name = non_empty_str(val.get("name"))
        .or_else(|| non_empty_str(val.pointer("/account/name")))
        .or_else(|| non_empty_str(val.pointer("/account/displayName")))
        .or_else(|| non_empty_str(val.pointer("/oauthAccount/displayName")))
        .or(org_name);
    let subject = value_as_id(val.get("accountUuid"))
        .or_else(|| value_as_id(val.pointer("/account/uuid")))
        .or_else(|| value_as_id(val.get("sub")))
        .or_else(|| value_as_id(val.pointer("/account/sub")))
        .or_else(|| value_as_id(val.get("orgId")));
    let plan = non_empty_str(val.get("subscriptionType"))
        .or_else(|| non_empty_str(val.pointer("/account/subscriptionType")))
        .or_else(|| non_empty_str(val.get("billingType")))
        .or_else(|| non_empty_str(val.pointer("/account/billingType")))
        .map(|s| s.to_ascii_lowercase());

    let signed_in = logged_in == Some(true)
        || (logged_in != Some(false) && (email.is_some() || name.is_some()));
    let account_tier = resolve_account_tier(
        email.as_deref(),
        plan.as_deref(),
        profile_id,
        ProviderKind::Claude,
    );

    let identity = if signed_in {
        Some(ProviderIdentity {
            user_name: name,
            user_email: email,
            subject,
            auth_method: AuthMethod::VendorCli,
            signed_in_at: utc_now_rfc3339(),
        })
    } else {
        None
    };

    SniffOutcome {
        signed_in,
        identity,
        plan,
        account_tier,
    }
}

fn probe_claude_status_once(
    bin: &Path,
    profile_id: &str,
    env_set: Option<(&str, &Path)>,
    env_remove: Option<&str>,
    home_override: Option<&Path>,
) -> Option<SniffOutcome> {
    let stdout = run_command_with_timeout(
        bin,
        &["auth", "status", "--json"],
        env_set,
        env_remove,
        home_override,
        CLAUDE_SNIFF_TIMEOUT,
    )?;
    let val = serde_json::from_slice::<Value>(&stdout).ok()?;
    Some(parse_claude_auth_status(&val, profile_id))
}

fn sniff_claude_folder(
    config_dir: &Path,
    home_dir: Option<&Path>,
    profile_id: &str,
    claude_binary: Option<&Path>,
) -> SniffOutcome {
    let default_tier = infer_tier_from_profile_id(profile_id, ProviderKind::Claude);
    let Some(bin) = claude_binary else {
        return SniffOutcome {
            account_tier: default_tier,
            ..SniffOutcome::default()
        };
    };

    if is_default_claude_dir(config_dir, home_dir) {
        if let Some(outcome) =
            probe_claude_status_once(bin, profile_id, None, Some("CLAUDE_CONFIG_DIR"), home_dir)
        {
            if outcome.signed_in {
                return outcome;
            }
        }
    }

    if let Some(outcome) = probe_claude_status_once(
        bin,
        profile_id,
        Some(("CLAUDE_CONFIG_DIR", config_dir)),
        None,
        home_dir,
    ) {
        return outcome;
    }

    SniffOutcome {
        account_tier: default_tier,
        ..SniffOutcome::default()
    }
}

fn extract_non_secret_json_identity(
    val: &Value,
) -> (Option<String>, Option<String>, Option<String>, bool) {
    let mut name: Option<String> = None;
    let mut email: Option<String> = None;
    let mut subject: Option<String> = None;

    if let Some(jwt) = val
        .pointer("/tokens/id_token")
        .and_then(Value::as_str)
        .or_else(|| val.get("id_token").and_then(Value::as_str))
    {
        if let Some(payload) = decode_jwt_payload(jwt) {
            let (j_name, j_email, j_sub, _) = extract_fields_from_jwt_value(&payload);
            name = j_name;
            email = j_email;
            subject = j_sub;
        }
    }

    for source in [
        Some(val),
        val.get("account"),
        val.get("user"),
        val.get("profile"),
    ]
    .into_iter()
    .flatten()
    {
        if name.is_none() {
            name = non_empty_str(source.get("name"))
                .or_else(|| non_empty_str(source.get("displayName")))
                .or_else(|| non_empty_str(source.get("username")));
        }
        if email.is_none() {
            email = non_empty_str(source.get("email")).or_else(|| {
                non_empty_str(source.get("active")).filter(|candidate| candidate.contains('@'))
            });
        }
        if subject.is_none() {
            subject = value_as_id(source.get("sub")).or_else(|| value_as_id(source.get("id")));
        }
    }

    let has_auth_marker = has_non_empty_auth_indicator(val);
    (name, email, subject, has_auth_marker)
}

fn has_non_empty_auth_indicator(val: &Value) -> bool {
    const AUTH_KEYS: [&str; 10] = [
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "tokens",
        "api_key",
        "apiKey",
        "auth",
        "credentials",
        "oauth",
    ];

    let Some(obj) = val.as_object() else {
        return false;
    };

    for key in AUTH_KEYS {
        if let Some(v) = obj.get(key) {
            match v {
                Value::String(s) if !s.trim().is_empty() => return true,
                Value::Object(m) if !m.is_empty() => return true,
                Value::Array(a) if !a.is_empty() => return true,
                _ => {}
            }
        }
    }

    false
}

fn sniff_generic_folder(
    provider: ProviderKind,
    config_dir: &Path,
    profile_id: &str,
) -> SniffOutcome {
    const AUTH_FILES: [&str; 5] = [
        "oauth_creds.json",
        "auth.json",
        "credentials.json",
        "google_accounts.json",
        "config.json",
    ];

    let mut name: Option<String> = None;
    let mut email: Option<String> = None;
    let mut subject: Option<String> = None;
    let mut has_auth_signal = false;

    for filename in AUTH_FILES {
        let path = config_dir.join(filename);
        let Some(raw) = read_to_zeroizing(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };

        let (f_name, f_email, f_sub, f_auth) = extract_non_secret_json_identity(&val);
        if name.is_none() {
            name = f_name;
        }
        if email.is_none() {
            email = f_email;
        }
        if subject.is_none() {
            subject = f_sub;
        }

        let dedicated_auth_file = filename != "config.json";
        let non_empty_object = val.as_object().is_some_and(|m| !m.is_empty());
        if f_auth || (dedicated_auth_file && non_empty_object) {
            has_auth_signal = true;
        }
    }

    let signed_in = has_auth_signal || email.is_some() || name.is_some();
    let account_tier = resolve_account_tier(email.as_deref(), None, profile_id, provider);

    let identity = if signed_in {
        Some(ProviderIdentity {
            user_name: name,
            user_email: email,
            subject,
            auth_method: AuthMethod::VendorCli,
            signed_in_at: utc_now_rfc3339(),
        })
    } else {
        None
    };

    SniffOutcome {
        signed_in,
        identity,
        plan: None,
        account_tier,
    }
}

pub fn sniff_discovered_identity(
    provider: ProviderKind,
    config_dir: &Path,
    profile_id: &str,
    index: &PathIndex,
) -> (bool, Option<ProviderIdentity>, Option<String>, AccountTier) {
    let outcome = match provider {
        ProviderKind::Codex => sniff_codex_folder(config_dir, profile_id),
        ProviderKind::Claude => {
            let claude_bin = index.resolve("claude");
            let home_dir = resolve_home_dir();
            sniff_claude_folder(
                config_dir,
                home_dir.as_deref(),
                profile_id,
                claude_bin.as_deref(),
            )
        }
        ProviderKind::Gemini | ProviderKind::Grok | ProviderKind::Opencode => {
            sniff_generic_folder(provider, config_dir, profile_id)
        }
        _ => SniffOutcome {
            account_tier: infer_tier_from_profile_id(profile_id, provider),
            ..SniffOutcome::default()
        },
    };
    (
        outcome.signed_in,
        outcome.identity,
        outcome.plan,
        outcome.account_tier,
    )
}

fn scan_directory_entries<F>(
    root_dir: &Path,
    home_dir: &Path,
    cbash_state_dir: &Path,
    matcher: F,
    seen_ids: &mut HashSet<String>,
    out: &mut Vec<CandidateFolder>,
) where
    F: Fn(&str) -> Option<(ProviderKind, String)>,
{
    let Ok(read_dir) = fs::read_dir(root_dir) else {
        return;
    };

    let mut named_entries: Vec<(String, PathBuf)> = read_dir
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().to_str()?.to_string();
            Some((name, entry.path()))
        })
        .collect();
    named_entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in named_entries {
        let Some((provider, profile_id)) = matcher(&name) else {
            continue;
        };
        if is_inside_cbash_managed_dir(&path, cbash_state_dir) {
            continue;
        }
        if !directory_has_entries(&path) {
            continue;
        }
        if provider == ProviderKind::Claude && is_non_claude_code_app_dir(&path) {
            continue;
        }
        if !seen_ids.insert(profile_id.clone()) {
            continue;
        }
        let display_dir = format_display_dir(home_dir, &path);
        out.push(CandidateFolder {
            profile_id,
            provider,
            config_dir: path,
            display_dir,
        });
    }
}

pub fn discover_local_folders(
    home_dir: &Path,
    xdg_config_dir: Option<&Path>,
    cbash_state_dir: &Path,
    index: &PathIndex,
    sniff: bool,
) -> Vec<DiscoveredProfile> {
    let mut candidates = Vec::new();
    let mut seen_ids = HashSet::new();

    scan_directory_entries(
        home_dir,
        home_dir,
        cbash_state_dir,
        match_home_entry,
        &mut seen_ids,
        &mut candidates,
    );

    if let Some(config_root) = xdg_config_dir {
        scan_directory_entries(
            config_root,
            home_dir,
            cbash_state_dir,
            match_config_entry,
            &mut seen_ids,
            &mut candidates,
        );
    }

    candidates.sort_by(|a, b| {
        (provider_sort_rank(a.provider), a.profile_id.as_str())
            .cmp(&(provider_sort_rank(b.provider), b.profile_id.as_str()))
    });

    if !sniff {
        return candidates
            .into_iter()
            .map(|cand| DiscoveredProfile {
                account_tier: infer_tier_from_profile_id(&cand.profile_id, cand.provider),
                profile_id: cand.profile_id,
                provider: cand.provider,
                config_dir: cand.config_dir,
                display_dir: cand.display_dir,
                signed_in: false,
                identity: None,
                plan: None,
            })
            .collect();
    }

    let claude_bin = index.resolve("claude");

    let outcomes: Vec<Option<SniffOutcome>> = std::thread::scope(|scope| {
        let mut claude_handles = Vec::new();
        let mut immediate = Vec::new();

        for (idx, cand) in candidates.iter().enumerate() {
            if cand.provider == ProviderKind::Claude && claude_bin.is_some() {
                let bin_ref = claude_bin.as_deref();
                let handle = scope.spawn(move || {
                    let outcome = sniff_claude_folder(
                        &cand.config_dir,
                        Some(home_dir),
                        &cand.profile_id,
                        bin_ref,
                    );
                    (idx, outcome)
                });
                claude_handles.push(handle);
            } else {
                let outcome = match cand.provider {
                    ProviderKind::Codex => sniff_codex_folder(&cand.config_dir, &cand.profile_id),
                    ProviderKind::Claude => SniffOutcome {
                        account_tier: infer_tier_from_profile_id(
                            &cand.profile_id,
                            ProviderKind::Claude,
                        ),
                        ..SniffOutcome::default()
                    },
                    ProviderKind::Gemini | ProviderKind::Grok | ProviderKind::Opencode => {
                        sniff_generic_folder(cand.provider, &cand.config_dir, &cand.profile_id)
                    }
                    _ => SniffOutcome {
                        account_tier: infer_tier_from_profile_id(&cand.profile_id, cand.provider),
                        ..SniffOutcome::default()
                    },
                };
                immediate.push((idx, outcome));
            }
        }

        let mut outcomes: Vec<Option<SniffOutcome>> = vec![None; candidates.len()];
        for (idx, outcome) in immediate {
            outcomes[idx] = Some(outcome);
        }
        for handle in claude_handles {
            if let Ok((idx, outcome)) = handle.join() {
                outcomes[idx] = Some(outcome);
            }
        }
        outcomes
    });

    let mut discovered: Vec<DiscoveredProfile> = candidates
        .into_iter()
        .zip(outcomes)
        .map(|(cand, outcome_opt)| {
            let outcome = outcome_opt.unwrap_or_else(|| SniffOutcome {
                account_tier: infer_tier_from_profile_id(&cand.profile_id, cand.provider),
                ..SniffOutcome::default()
            });
            DiscoveredProfile {
                profile_id: cand.profile_id,
                provider: cand.provider,
                config_dir: cand.config_dir,
                display_dir: cand.display_dir,
                account_tier: outcome.account_tier,
                signed_in: outcome.signed_in,
                identity: outcome.identity,
                plan: outcome.plan,
            }
        })
        .collect();

    discovered.sort_by(|a, b| {
        (provider_sort_rank(a.provider), a.profile_id.as_str())
            .cmp(&(provider_sort_rank(b.provider), b.profile_id.as_str()))
    });
    discovered
}

fn paths_match(existing_raw: &str, discovered_dir: &Path, discovered_display: &str) -> bool {
    if existing_raw.trim() == discovered_display {
        return true;
    }
    let expanded = expand_tilde(existing_raw.trim());
    if expanded == discovered_dir {
        return true;
    }
    match (
        fs::canonicalize(&expanded),
        fs::canonicalize(discovered_dir),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn find_matching_profile_key(config: &Config, item: &DiscoveredProfile) -> Option<String> {
    if let Some(existing) = config.profiles.get(&item.profile_id) {
        if existing.provider == item.provider {
            return Some(item.profile_id.clone());
        }
    }

    for (key, prof) in &config.profiles {
        if prof.provider != item.provider {
            continue;
        }
        if let Some(dir) = prof.config_dir.as_deref() {
            if paths_match(dir, &item.config_dir, &item.display_dir) {
                return Some(key.clone());
            }
        }
    }

    if config.profiles.contains_key(&item.profile_id) {
        return Some(item.profile_id.clone());
    }

    None
}

pub fn merge_discovered_profiles(config: &mut Config, discovered: &[DiscoveredProfile]) -> usize {
    let mut changed = 0usize;
    let mut resolved_keys: Vec<(String, bool)> = Vec::with_capacity(discovered.len());

    for item in discovered {
        if let Some(existing_key) = find_matching_profile_key(config, item) {
            if let Some(existing) = config.profiles.get_mut(&existing_key) {
                let tier_is_default = matches!(
                    existing.account_tier,
                    AccountTier::Other | AccountTier::Personal
                );
                if existing.identity.is_none() {
                    if let Some(identity) = &item.identity {
                        existing.identity = Some(identity.clone());
                        if tier_is_default && item.account_tier != AccountTier::Other {
                            existing.account_tier = item.account_tier;
                        }
                        changed += 1;
                    } else if existing.account_tier == AccountTier::Other
                        && item.account_tier != AccountTier::Other
                    {
                        existing.account_tier = item.account_tier;
                        changed += 1;
                    }
                }
            }
            resolved_keys.push((existing_key, item.signed_in));
            continue;
        }

        config.profiles.insert(
            item.profile_id.clone(),
            ProfileConfig {
                provider: item.provider,
                account_tier: item.account_tier,
                model: None,
                binary: None,
                config_dir: Some(item.display_dir.clone()),
                endpoint: None,
                api_key_env: None,
                secret_ref: None,
                permission: None,
                env: BTreeMap::new(),
                extra_args: Vec::new(),
                identity: item.identity.clone(),
            },
        );
        changed += 1;
        resolved_keys.push((item.profile_id.clone(), item.signed_in));
    }

    if config.default_profile.is_none() {
        let preferred = resolved_keys
            .iter()
            .find(|(_, signed_in)| *signed_in)
            .or_else(|| resolved_keys.first())
            .map(|(key, _)| key.clone());
        if preferred.is_some() {
            config.default_profile = preferred;
        }
    }

    changed
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAccount {
    pub service: String,
    pub category: String,
    pub account_tier: AccountTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub source: String,
}

fn sniff_github_service(home_dir: &Path, xdg_config_dir: Option<&Path>) -> Vec<ServiceAccount> {
    let mut candidates = Vec::new();
    if let Some(xdg) = xdg_config_dir {
        candidates.push(xdg.join("gh").join("hosts.yml"));
    }
    let fallback = home_dir.join(".config").join("gh").join("hosts.yml");
    if !candidates.contains(&fallback) {
        candidates.push(fallback);
    }

    let Some((path, raw)) = candidates
        .into_iter()
        .find_map(|p| read_to_zeroizing(&p).map(|s| (p, s)))
    else {
        return Vec::new();
    };

    let source = format_display_dir(home_dir, &path);
    let mut accounts = Vec::new();
    let mut current_host: Option<String> = None;
    let mut host_user: Option<String> = None;

    let flush_host = |host: Option<String>, user: Option<String>, out: &mut Vec<ServiceAccount>| {
        if let (Some(h), Some(u)) = (host, user) {
            out.push(ServiceAccount {
                service: "github".to_string(),
                category: "platform".to_string(),
                account_tier: AccountTier::Personal,
                user_name: Some(u),
                user_email: None,
                detail: Some(h),
                source: source.clone(),
            });
        }
    };

    for line in raw.lines() {
        let trimmed_end = line.trim_end();
        if trimmed_end.is_empty() || trimmed_end.trim_start().starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 && trimmed_end.ends_with(':') {
            flush_host(current_host.take(), host_user.take(), &mut accounts);
            let host = trimmed_end.trim_end_matches(':').trim();
            if !host.is_empty() {
                current_host = Some(host.to_string());
            }
        } else if current_host.is_some() {
            let t = trimmed_end.trim();
            if let Some(rest) = t.strip_prefix("user:") {
                let u = rest.trim().trim_matches('"').trim_matches('\'');
                if !u.is_empty() {
                    host_user = Some(u.to_string());
                }
            }
        }
    }
    flush_host(current_host, host_user, &mut accounts);
    accounts
}

fn sniff_modal_service(home_dir: &Path) -> Vec<ServiceAccount> {
    let path = home_dir.join(".modal.toml");
    let Some(raw) = read_to_zeroizing(&path) else {
        return Vec::new();
    };
    let Ok(val) = raw.parse::<toml::Value>() else {
        return Vec::new();
    };
    let Some(root) = val.as_table() else {
        return Vec::new();
    };

    let source = format_display_dir(home_dir, &path);
    let mut active = Vec::new();
    let mut fallback = Vec::new();

    for (name, entry) in root {
        let Some(tbl) = entry.as_table() else {
            continue;
        };
        let is_active = tbl
            .get("active")
            .and_then(toml::Value::as_bool)
            .unwrap_or(false);
        let has_token = tbl
            .get("token_id")
            .and_then(toml::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
            || tbl
                .get("token_secret")
                .and_then(toml::Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
        if is_active {
            active.push(ServiceAccount {
                service: "modal".to_string(),
                category: "compute".to_string(),
                account_tier: AccountTier::Personal,
                user_name: Some(name.clone()),
                user_email: None,
                detail: Some("active".to_string()),
                source: source.clone(),
            });
        } else if has_token {
            fallback.push(ServiceAccount {
                service: "modal".to_string(),
                category: "compute".to_string(),
                account_tier: AccountTier::Personal,
                user_name: Some(name.clone()),
                user_email: None,
                detail: None,
                source: source.clone(),
            });
        }
    }

    if !active.is_empty() {
        active
    } else {
        fallback
    }
}

fn sniff_prime_service(home_dir: &Path) -> Option<ServiceAccount> {
    let path = home_dir.join(".prime").join("config.json");
    let raw = read_to_zeroizing(&path)?;
    let val: Value = serde_json::from_str(&raw).ok()?;

    let has_key = non_empty_str(val.get("api_key")).is_some();
    let user_name = non_empty_str(val.get("user_name"));
    let user_email =
        non_empty_str(val.get("email")).or_else(|| non_empty_str(val.get("user_email")));
    let team_name = non_empty_str(val.get("team_name"));

    if !has_key && user_name.is_none() && user_email.is_none() {
        return None;
    }

    let account_tier = if let Some(mail) = user_email.as_deref() {
        let inferred = infer_tier_from_email(mail);
        if inferred != AccountTier::Other {
            inferred
        } else if team_name.is_some() {
            AccountTier::Business
        } else {
            AccountTier::Personal
        }
    } else if team_name.is_some() {
        AccountTier::Business
    } else {
        AccountTier::Personal
    };

    Some(ServiceAccount {
        service: "prime-intellect".to_string(),
        category: "compute".to_string(),
        account_tier,
        user_name,
        user_email,
        detail: team_name,
        source: format_display_dir(home_dir, &path),
    })
}

fn sniff_gcloud_service(home_dir: &Path, xdg_config_dir: Option<&Path>) -> Option<ServiceAccount> {
    let mut roots = Vec::new();
    if let Some(xdg) = xdg_config_dir {
        roots.push(xdg.join("gcloud"));
    }
    let fallback = home_dir.join(".config").join("gcloud");
    if !roots.contains(&fallback) {
        roots.push(fallback);
    }

    let gcloud_dir = roots.into_iter().find(|d| d.is_dir())?;
    let active_name = fs::read_to_string(gcloud_dir.join("active_config"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_string());
    let cfg_path = gcloud_dir
        .join("configurations")
        .join(format!("config_{active_name}"));
    let raw = fs::read_to_string(&cfg_path).ok()?;

    let mut in_core = false;
    let mut account: Option<String> = None;
    let mut project: Option<String> = None;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            in_core = t.eq_ignore_ascii_case("[core]");
            continue;
        }
        if !in_core {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            if key.eq_ignore_ascii_case("account") {
                account = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("project") {
                project = Some(val.to_string());
            }
        }
    }

    let email = account?;
    let tier = match infer_tier_from_email(&email) {
        AccountTier::Other => AccountTier::Personal,
        other => other,
    };

    Some(ServiceAccount {
        service: "gcloud".to_string(),
        category: "platform".to_string(),
        account_tier: tier,
        user_name: None,
        user_email: Some(email),
        detail: project,
        source: format_display_dir(home_dir, &gcloud_dir),
    })
}

fn sniff_huggingface_service(home_dir: &Path) -> Option<ServiceAccount> {
    let candidates = [
        home_dir.join(".cache").join("huggingface").join("token"),
        home_dir.join(".huggingface").join("token"),
    ];
    let path = candidates
        .into_iter()
        .find(|p| read_to_zeroizing(p).is_some_and(|s| !s.trim().is_empty()))?;
    Some(ServiceAccount {
        service: "huggingface".to_string(),
        category: "platform".to_string(),
        account_tier: AccountTier::Personal,
        user_name: None,
        user_email: None,
        detail: Some("token file".to_string()),
        source: format_display_dir(home_dir, &path),
    })
}

fn sniff_kubernetes_service(home_dir: &Path) -> Option<ServiceAccount> {
    let path = home_dir.join(".kube").join("config");
    let raw = fs::read_to_string(&path).ok()?;
    let ctx = raw.lines().find_map(|line| {
        let t = line.trim();
        let rest = t.strip_prefix("current-context:")?;
        let val = rest.trim().trim_matches('"').trim_matches('\'');
        if val.is_empty() || val == "null" || val == "~" {
            None
        } else {
            Some(val.to_string())
        }
    })?;
    Some(ServiceAccount {
        service: "kubernetes".to_string(),
        category: "compute".to_string(),
        account_tier: AccountTier::Business,
        user_name: Some(ctx),
        user_email: None,
        detail: Some("current-context".to_string()),
        source: format_display_dir(home_dir, &path),
    })
}

fn sniff_vercel_service(home_dir: &Path, xdg_config_dir: Option<&Path>) -> Option<ServiceAccount> {
    let mut candidates = vec![
        home_dir
            .join("Library")
            .join("Application Support")
            .join("com.vercel.cli")
            .join("auth.json"),
        home_dir
            .join(".local")
            .join("share")
            .join("com.vercel.cli")
            .join("auth.json"),
    ];
    if let Some(xdg) = xdg_config_dir {
        candidates.push(xdg.join("vercel").join("auth.json"));
    }
    let path = candidates.into_iter().find(|p| {
        read_to_zeroizing(p)
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .is_some_and(|v| non_empty_str(v.get("token")).is_some())
    })?;
    Some(ServiceAccount {
        service: "vercel".to_string(),
        category: "compute".to_string(),
        account_tier: AccountTier::Personal,
        user_name: None,
        user_email: None,
        detail: Some("cli token".to_string()),
        source: format_display_dir(home_dir, &path),
    })
}

pub fn discover_service_accounts(
    home_dir: &Path,
    xdg_config_dir: Option<&Path>,
) -> Vec<ServiceAccount> {
    let mut out = Vec::new();
    out.extend(sniff_github_service(home_dir, xdg_config_dir));
    out.extend(sniff_modal_service(home_dir));
    if let Some(prime) = sniff_prime_service(home_dir) {
        out.push(prime);
    }
    if let Some(gcloud) = sniff_gcloud_service(home_dir, xdg_config_dir) {
        out.push(gcloud);
    }
    if let Some(hf) = sniff_huggingface_service(home_dir) {
        out.push(hf);
    }
    if let Some(k8s) = sniff_kubernetes_service(home_dir) {
        out.push(k8s);
    }
    if let Some(vercel) = sniff_vercel_service(home_dir, xdg_config_dir) {
        out.push(vercel);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn make_jwt(payload: &Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        format!("{header}.{body}.sig")
    }

    fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(base: &Path, current: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            let Ok(entries) = fs::read_dir(current) else {
                return;
            };
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if path.is_dir() {
                    walk(base, &path, out);
                } else if path.is_file() {
                    let rel = path.strip_prefix(base).unwrap().to_path_buf();
                    out.insert(rel, fs::read(&path).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    #[test]
    fn match_home_entry_accepts_valid_and_rejects_backups_and_non_providers() {
        assert_eq!(
            match_home_entry(".claude"),
            Some((ProviderKind::Claude, "claude".to_string()))
        );
        assert_eq!(
            match_home_entry(".claude-2"),
            Some((ProviderKind::Claude, "claude-2".to_string()))
        );
        assert_eq!(
            match_home_entry(".claude-3"),
            Some((ProviderKind::Claude, "claude-3".to_string()))
        );
        assert_eq!(
            match_home_entry(".claude-science"),
            Some((ProviderKind::Claude, "claude-science".to_string()))
        );
        assert_eq!(
            match_home_entry(".claude_work__2"),
            Some((ProviderKind::Claude, "claude-work-2".to_string()))
        );
        assert_eq!(
            match_home_entry(".codex"),
            Some((ProviderKind::Codex, "codex".to_string()))
        );
        assert_eq!(
            match_home_entry(".gemini"),
            Some((ProviderKind::Gemini, "gemini".to_string()))
        );
        assert_eq!(
            match_home_entry(".grok"),
            Some((ProviderKind::Grok, "grok".to_string()))
        );

        for rejected in [
            ".codex-backup-20260913-132040",
            ".codex-BACKUP",
            ".claude.json",
            ".claude.json.backup",
            ".grokbot",
            ".claude-old",
            ".claude-tmp",
            ".claude-temp",
            ".claude-bak",
            ".claude-trash",
            ".claude-archive",
            ".claude-",
            ".claude-___",
            ".codex_---",
            "claude",
        ] {
            assert_eq!(
                match_home_entry(rejected),
                None,
                "expected '{rejected}' to be rejected"
            );
        }

        assert_eq!(
            match_config_entry("opencode"),
            Some((ProviderKind::Opencode, "opencode".to_string()))
        );
        assert_eq!(
            match_config_entry("opencode-work"),
            Some((ProviderKind::Opencode, "opencode-work".to_string()))
        );
        assert_eq!(match_config_entry("opencode-backup"), None);
        assert_eq!(match_config_entry("opencodebot"), None);
    }

    #[test]
    fn discover_local_folders_reads_mock_home_strictly_read_only() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let xdg = home.join(".config");
        let state_dir = xdg.join("cbash");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&xdg).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        for dir in [".claude", ".claude-2", ".claude-3", ".claude-science"] {
            let p = home.join(dir);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("settings.json"), r#"{"theme":"dark"}"#).unwrap();
        }

        let codex_dir = home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let jwt = make_jwt(&serde_json::json!({
            "name": "Ric Fulop",
            "email": "ricfulop@mit.edu",
            "sub": "auth0|ric-mit",
            "https://api.openai.com/auth": {
                "chatgpt_plan_type": "pro"
            }
        }));
        fs::write(
            codex_dir.join("auth.json"),
            serde_json::json!({
                "tokens": {
                    "id_token": jwt,
                    "access_token": "secret-access-token"
                },
                "last_refresh": "2026-11-29T00:00:00Z"
            })
            .to_string(),
        )
        .unwrap();

        let codex_backup = home.join(".codex-backup-20260913");
        fs::create_dir_all(&codex_backup).unwrap();
        fs::write(codex_backup.join("auth.json"), "{}").unwrap();

        let grok_dir = home.join(".grok");
        fs::create_dir_all(&grok_dir).unwrap();
        fs::write(grok_dir.join("config.json"), r#"{"model":"grok-3"}"#).unwrap();

        let grokbot_dir = home.join(".grokbot");
        fs::create_dir_all(&grokbot_dir).unwrap();
        fs::write(grokbot_dir.join("bot.json"), "{}").unwrap();

        let opencode_dir = xdg.join("opencode");
        fs::create_dir_all(&opencode_dir).unwrap();
        fs::write(opencode_dir.join("config.json"), r#"{"provider":"local"}"#).unwrap();

        let empty_gemini = home.join(".gemini");
        fs::create_dir_all(&empty_gemini).unwrap();

        let managed_claude = state_dir.join("homes").join(".claude-managed");
        fs::create_dir_all(&managed_claude).unwrap();
        fs::write(managed_claude.join("settings.json"), "{}").unwrap();

        let before = snapshot_tree(&home);

        let empty_index = PathIndex::from_dirs(Vec::new());
        let discovered = discover_local_folders(&home, Some(&xdg), &state_dir, &empty_index, true);

        let after = snapshot_tree(&home);
        assert_eq!(
            before, after,
            "discover_local_folders must NEVER modify or add files inside discovered folders"
        );

        let ids: Vec<&str> = discovered.iter().map(|d| d.profile_id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "claude",
                "claude-2",
                "claude-3",
                "claude-science",
                "codex",
                "grok",
                "opencode",
            ]
        );

        let science = discovered
            .iter()
            .find(|d| d.profile_id == "claude-science")
            .unwrap();
        assert_eq!(science.account_tier, AccountTier::Edu);
        assert_eq!(science.display_dir, "~/.claude-science");
        assert!(!science.signed_in);

        let codex = discovered.iter().find(|d| d.profile_id == "codex").unwrap();
        assert!(codex.signed_in);
        assert_eq!(codex.account_tier, AccountTier::Edu);
        assert_eq!(codex.plan.as_deref(), Some("pro"));
        assert_eq!(codex.display_dir, "~/.codex");
        let ident = codex.identity.as_ref().unwrap();
        assert_eq!(ident.user_name.as_deref(), Some("Ric Fulop"));
        assert_eq!(ident.user_email.as_deref(), Some("ricfulop@mit.edu"));
        assert_eq!(ident.subject.as_deref(), Some("auth0|ric-mit"));
        assert_eq!(ident.auth_method, AuthMethod::VendorCli);

        let opencode = discovered
            .iter()
            .find(|d| d.profile_id == "opencode")
            .unwrap();
        assert_eq!(opencode.display_dir, "~/.config/opencode");
        assert!(!opencode.signed_in);
    }

    #[test]
    fn merge_discovered_profiles_preserves_custom_fields_and_is_idempotent() {
        let mut cfg = Config::default();
        cfg.profiles.insert(
            "codex".to_string(),
            ProfileConfig {
                provider: ProviderKind::Codex,
                account_tier: AccountTier::Personal,
                model: Some("gpt-5.4".to_string()),
                binary: None,
                config_dir: Some("~/.codex".to_string()),
                endpoint: None,
                api_key_env: None,
                secret_ref: None,
                permission: None,
                env: BTreeMap::from([("CUSTOM_FLAG".to_string(), "1".to_string())]),
                extra_args: Vec::new(),
                identity: None,
            },
        );

        let discovered = vec![
            DiscoveredProfile {
                profile_id: "claude-2".to_string(),
                provider: ProviderKind::Claude,
                config_dir: PathBuf::from("/tmp/home/.claude-2"),
                display_dir: "~/.claude-2".to_string(),
                account_tier: AccountTier::Personal,
                signed_in: false,
                identity: None,
                plan: None,
            },
            DiscoveredProfile {
                profile_id: "codex".to_string(),
                provider: ProviderKind::Codex,
                config_dir: PathBuf::from("/tmp/home/.codex"),
                display_dir: "~/.codex".to_string(),
                account_tier: AccountTier::Edu,
                signed_in: true,
                identity: Some(ProviderIdentity {
                    user_name: Some("Ric Fulop".to_string()),
                    user_email: Some("ricfulop@mit.edu".to_string()),
                    subject: Some("sub-1".to_string()),
                    auth_method: AuthMethod::VendorCli,
                    signed_in_at: "2026-11-29T00:00:00Z".to_string(),
                }),
                plan: Some("pro".to_string()),
            },
        ];

        let first = merge_discovered_profiles(&mut cfg, &discovered);
        assert_eq!(first, 2);
        assert_eq!(cfg.default_profile.as_deref(), Some("codex"));

        let codex = cfg.profiles.get("codex").unwrap();
        assert_eq!(codex.model.as_deref(), Some("gpt-5.4"));
        assert_eq!(codex.env.get("CUSTOM_FLAG").map(String::as_str), Some("1"));
        assert_eq!(codex.account_tier, AccountTier::Edu);
        assert_eq!(
            codex
                .identity
                .as_ref()
                .and_then(|i| i.user_email.as_deref()),
            Some("ricfulop@mit.edu")
        );

        let second = merge_discovered_profiles(&mut cfg, &discovered);
        assert_eq!(second, 0);
    }

    #[cfg(unix)]
    #[test]
    fn parallel_claude_sniffing_parses_status_json_and_infers_tiers() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state_dir = home.join(".config").join("cbash");
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        for dir in [".claude", ".claude-2", ".claude-science", ".claude-work"] {
            let p = home.join(dir);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("settings.json"), "{}").unwrap();
        }

        let claude_script = bin_dir.join("claude");
        fs::write(
            &claude_script,
            r#"#!/bin/sh
case "$CLAUDE_CONFIG_DIR" in
  */.claude)
    echo '{"loggedIn":true,"email":"alice@gmail.com","name":"Alice","subscriptionType":"max"}'
    ;;
  */.claude-2)
    echo '{"loggedIn":true,"account":{"email":"bob@acme.io","name":"Bob"},"billingType":"team"}'
    ;;
  */.claude-science)
    echo '{"loggedIn":true,"email":"lab@mit.edu","orgName":"MIT Lab","subscriptionType":"edu"}'
    ;;
  */.claude-work)
    echo '{"loggedIn":false}'
    ;;
esac
exit 0
"#,
        )
        .unwrap();
        fs::set_permissions(&claude_script, fs::Permissions::from_mode(0o755)).unwrap();

        let index = PathIndex::from_dirs(vec![bin_dir]);
        let discovered = discover_local_folders(&home, None, &state_dir, &index, true);
        assert_eq!(discovered.len(), 4);

        let c1 = discovered
            .iter()
            .find(|d| d.profile_id == "claude")
            .unwrap();
        assert!(c1.signed_in);
        assert_eq!(c1.account_tier, AccountTier::Personal);
        assert_eq!(c1.plan.as_deref(), Some("max"));
        assert_eq!(
            c1.identity.as_ref().and_then(|i| i.user_email.as_deref()),
            Some("alice@gmail.com")
        );

        let c2 = discovered
            .iter()
            .find(|d| d.profile_id == "claude-2")
            .unwrap();
        assert!(c2.signed_in);
        assert_eq!(c2.account_tier, AccountTier::Business);
        assert_eq!(c2.plan.as_deref(), Some("team"));
        assert_eq!(
            c2.identity.as_ref().and_then(|i| i.user_name.as_deref()),
            Some("Bob")
        );

        let c3 = discovered
            .iter()
            .find(|d| d.profile_id == "claude-science")
            .unwrap();
        assert!(c3.signed_in);
        assert_eq!(c3.account_tier, AccountTier::Edu);
        assert_eq!(c3.plan.as_deref(), Some("edu"));
        assert_eq!(
            c3.identity.as_ref().and_then(|i| i.user_name.as_deref()),
            Some("MIT Lab")
        );

        let c4 = discovered
            .iter()
            .find(|d| d.profile_id == "claude-work")
            .unwrap();
        assert!(!c4.signed_in);
        assert_eq!(c4.account_tier, AccountTier::Business);
        assert!(c4.identity.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn sniff_claude_default_folder_probes_with_unset_env_and_skips_operon_dir() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let bin_dir = tmp.path().join("bin");
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        for dir in [".claude", ".claude-2", ".claude-3"] {
            let p = home.join(dir);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("settings.json"), "{}").unwrap();
        }
        // Operon / Claude-for-Science directory without Claude Code markers should be skipped.
        let operon = home.join(".claude-science");
        fs::create_dir_all(&operon).unwrap();
        fs::write(operon.join("operon-cli.db"), "sqlite").unwrap();

        // Mimic real Claude Code macOS Keychain behavior: default ~/.claude is only loggedIn
        // when CLAUDE_CONFIG_DIR is unset; setting CLAUDE_CONFIG_DIR=~/.claude reports loggedIn=false.
        let claude_script = bin_dir.join("claude");
        fs::write(
            &claude_script,
            r#"#!/bin/sh
if [ -z "${CLAUDE_CONFIG_DIR+x}" ]; then
  echo '{"loggedIn":true,"email":"personal@gmail.com","orgName":"personal@gmail.com'\''sOrganization","subscriptionType":"max"}'
  exit 0
fi
case "$CLAUDE_CONFIG_DIR" in
  */.claude)
    echo '{"loggedIn":false,"authMethod":"none"}'
    exit 1
    ;;
  */.claude-2)
    echo '{"loggedIn":true,"email":"work1@acme.com","orgName":"Acme","subscriptionType":"team"}'
    exit 0
    ;;
  */.claude-3)
    echo '{"loggedIn":true,"email":"work2@acme.com","orgName":"Acme","subscriptionType":"team"}'
    exit 0
    ;;
esac
echo '{"loggedIn":false}'
exit 1
"#,
        )
        .unwrap();
        fs::set_permissions(&claude_script, fs::Permissions::from_mode(0o755)).unwrap();

        let index = PathIndex::from_dirs(vec![bin_dir]);
        let discovered = discover_local_folders(&home, None, &state_dir, &index, true);
        let ids: Vec<&str> = discovered.iter().map(|d| d.profile_id.as_str()).collect();
        assert_eq!(ids, vec!["claude", "claude-2", "claude-3"]);

        let c1 = &discovered[0];
        assert!(
            c1.signed_in,
            "default ~/.claude must be detected via unset CLAUDE_CONFIG_DIR"
        );
        assert_eq!(c1.account_tier, AccountTier::Personal);
        assert_eq!(c1.plan.as_deref(), Some("max"));
        assert_eq!(
            c1.identity.as_ref().and_then(|i| i.user_email.as_deref()),
            Some("personal@gmail.com")
        );
        // Auto-generated "<email>'sOrganization" orgName is suppressed as display name.
        assert_eq!(
            c1.identity.as_ref().and_then(|i| i.user_name.as_deref()),
            None
        );

        assert!(discovered[1].signed_in);
        assert_eq!(
            discovered[1]
                .identity
                .as_ref()
                .and_then(|i| i.user_email.as_deref()),
            Some("work1@acme.com")
        );
        assert!(discovered[2].signed_in);
        assert_eq!(
            discovered[2]
                .identity
                .as_ref()
                .and_then(|i| i.user_email.as_deref()),
            Some("work2@acme.com")
        );
    }

    #[test]
    fn discover_service_accounts_reads_local_configs_without_leaking_secrets() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let xdg = home.join(".config");
        fs::create_dir_all(xdg.join("gh")).unwrap();
        fs::create_dir_all(home.join(".prime")).unwrap();
        fs::create_dir_all(xdg.join("gcloud").join("configurations")).unwrap();
        fs::create_dir_all(home.join(".cache").join("huggingface")).unwrap();
        fs::create_dir_all(home.join(".kube")).unwrap();
        fs::create_dir_all(xdg.join("vercel")).unwrap();

        let secret_gh = "gho_SUPERSECRETGITHUBTOKEN";
        let secret_modal = "ak-SUPERSECRETMODAL";
        let secret_prime = "prime_SUPERSECRETKEY";
        let secret_hf = "hf_SUPERSECRETHFTOKEN";
        let secret_vercel = "vercel_SUPERSECRETTOKEN";

        fs::write(
            xdg.join("gh").join("hosts.yml"),
            format!("github.com:\n    git_protocol: https\n    oauth_token: {secret_gh}\n    user: octodev\n"),
        )
        .unwrap();
        fs::write(
            home.join(".modal.toml"),
            format!(
                "[octodev]\ntoken_id = \"{secret_modal}\"\ntoken_secret = \"sec\"\nactive = true\n"
            ),
        )
        .unwrap();
        fs::write(
            home.join(".prime").join("config.json"),
            serde_json::json!({
                "api_key": secret_prime,
                "user_name": "Octo Dev",
                "team_name": "LabOrg"
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            xdg.join("gcloud")
                .join("configurations")
                .join("config_default"),
            "[core]\naccount = octo@lab.edu\nproject = lab-gpu\n",
        )
        .unwrap();
        fs::write(
            home.join(".cache").join("huggingface").join("token"),
            format!("{secret_hf}\n"),
        )
        .unwrap();
        fs::write(
            home.join(".kube").join("config"),
            "apiVersion: v1\ncurrent-context: prod-gpu-cluster\n",
        )
        .unwrap();
        fs::write(
            xdg.join("vercel").join("auth.json"),
            serde_json::json!({ "token": secret_vercel }).to_string(),
        )
        .unwrap();

        let services = discover_service_accounts(&home, Some(&xdg));
        let names: Vec<&str> = services.iter().map(|s| s.service.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "github",
                "modal",
                "prime-intellect",
                "gcloud",
                "huggingface",
                "kubernetes",
                "vercel",
            ]
        );

        let serialized = serde_json::to_string(&services).unwrap();
        for secret in [
            secret_gh,
            secret_modal,
            secret_prime,
            secret_hf,
            secret_vercel,
        ] {
            assert!(
                !serialized.contains(secret),
                "service account output must never leak secret '{secret}'"
            );
        }

        let gcloud = services.iter().find(|s| s.service == "gcloud").unwrap();
        assert_eq!(gcloud.user_email.as_deref(), Some("octo@lab.edu"));
        assert_eq!(gcloud.detail.as_deref(), Some("lab-gpu"));
        assert_eq!(gcloud.account_tier, AccountTier::Edu);

        let prime = services
            .iter()
            .find(|s| s.service == "prime-intellect")
            .unwrap();
        assert_eq!(prime.user_name.as_deref(), Some("Octo Dev"));
        assert_eq!(prime.detail.as_deref(), Some("LabOrg"));
        assert_eq!(prime.account_tier, AccountTier::Business);
    }
}
