use crate::config::{default_profile_config_dir, expand_tilde, Config, ProfileConfig};
use crate::domain::{
    utc_now_rfc3339, AccountTier, AuthMethod, ProviderIdentity, ProviderKind, SpecError,
    TOOL_VERSION,
};
use crate::path_index::PathIndex;
use crate::providers::descriptor;
use crate::vault;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

const CONSUMER_EMAIL_DOMAINS: [&str; 11] = [
    "gmail.com",
    "googlemail.com",
    "icloud.com",
    "me.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "proton.me",
    "protonmail.com",
    "fastmail.com",
];

pub fn infer_tier_from_email(email: &str) -> AccountTier {
    let trimmed = email.trim().to_ascii_lowercase();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return AccountTier::Other;
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || local.chars().any(char::is_whitespace)
        || domain.chars().any(char::is_whitespace)
    {
        return AccountTier::Other;
    }

    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return AccountTier::Other;
    }

    if labels.last() == Some(&"edu") || (labels.len() >= 3 && labels[labels.len() - 2] == "ac") {
        return AccountTier::Edu;
    }

    if CONSUMER_EMAIL_DOMAINS.contains(&domain) {
        return AccountTier::Personal;
    }

    AccountTier::Business
}

pub fn mask_email(email: &str) -> String {
    let trimmed = email.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return "***".to_string();
    };
    if local.is_empty() || domain.is_empty() {
        return "***".to_string();
    }
    let first = local.chars().next().unwrap_or('*');
    format!("{first}***@{domain}")
}

#[derive(Debug)]
pub struct PkcePair {
    pub verifier: Zeroizing<String>,
    pub challenge: String,
    pub state: String,
}

impl PkcePair {
    pub fn generate() -> Self {
        let mut verifier_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut verifier_bytes);
        let verifier = Zeroizing::new(URL_SAFE_NO_PAD.encode(verifier_bytes));
        let challenge = Self::challenge_for(&verifier);

        let mut state_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut state_bytes);
        let state = URL_SAFE_NO_PAD.encode(state_bytes);

        Self {
            verifier,
            challenge,
            state,
        }
    }

    pub fn challenge_for(verifier: &str) -> String {
        let digest = Sha256::digest(verifier.as_bytes());
        URL_SAFE_NO_PAD.encode(digest)
    }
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

fn decode_base64url(segment: &str) -> Option<Vec<u8>> {
    let trimmed = segment.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed.as_bytes())
        .or_else(|_| URL_SAFE.decode(segment.trim().as_bytes()))
        .ok()
}

pub fn extract_identity_from_jwt(jwt: &str) -> (Option<String>, Option<String>, Option<String>) {
    let mut parts = jwt.trim().split('.');
    let _header = parts.next();
    let Some(payload_seg) = parts.next() else {
        return (None, None, None);
    };
    let Some(bytes) = decode_base64url(payload_seg) else {
        return (None, None, None);
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return (None, None, None);
    };
    let name = non_empty_str(val.get("name"))
        .or_else(|| non_empty_str(val.get("preferred_username")))
        .or_else(|| non_empty_str(val.get("nickname")));
    let email = non_empty_str(val.get("email"));
    let sub = value_as_id(val.get("sub"));
    (name, email, sub)
}

pub fn extract_identity_from_userinfo(
    val: &Value,
) -> (Option<String>, Option<String>, Option<String>) {
    let name = non_empty_str(val.get("name"))
        .or_else(|| non_empty_str(val.get("preferred_username")))
        .or_else(|| non_empty_str(val.get("login")))
        .or_else(|| non_empty_str(val.get("nickname")))
        .or_else(|| non_empty_str(val.get("fullname")));
    let email = non_empty_str(val.get("email"));
    let sub = value_as_id(val.get("sub")).or_else(|| value_as_id(val.get("id")));
    (name, email, sub)
}

#[derive(Debug, Clone)]
pub struct OAuthEndpointSpec {
    pub provider: ProviderKind,
    pub authorize_url: String,
    pub token_url: String,
    pub userinfo_url: Option<String>,
    pub emails_url: Option<String>,
    pub scope: String,
    pub client_id_env: &'static str,
    pub openrouter_pkce: bool,
}

pub fn default_oauth_spec(provider: ProviderKind) -> Option<OAuthEndpointSpec> {
    match provider {
        ProviderKind::Gemini => Some(OAuthEndpointSpec {
            provider,
            authorize_url: "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
            token_url: "https://oauth2.googleapis.com/token".to_string(),
            userinfo_url: Some("https://openidconnect.googleapis.com/v1/userinfo".to_string()),
            emails_url: None,
            scope: "openid email profile".to_string(),
            client_id_env: "CBASH_GEMINI_CLIENT_ID",
            openrouter_pkce: false,
        }),
        ProviderKind::Huggingface => Some(OAuthEndpointSpec {
            provider,
            authorize_url: "https://huggingface.co/oauth/authorize".to_string(),
            token_url: "https://huggingface.co/oauth/token".to_string(),
            userinfo_url: Some("https://huggingface.co/oauth/userinfo".to_string()),
            emails_url: None,
            scope: "openid profile email".to_string(),
            client_id_env: "CBASH_HF_CLIENT_ID",
            openrouter_pkce: false,
        }),
        ProviderKind::OpenResearch => Some(OAuthEndpointSpec {
            provider,
            authorize_url: "https://github.com/login/oauth/authorize".to_string(),
            token_url: "https://github.com/login/oauth/access_token".to_string(),
            userinfo_url: Some("https://api.github.com/user".to_string()),
            emails_url: Some("https://api.github.com/user/emails".to_string()),
            scope: "read:user user:email".to_string(),
            client_id_env: "CBASH_OPEN_RESEARCH_CLIENT_ID",
            openrouter_pkce: false,
        }),
        ProviderKind::Openrouter => Some(OAuthEndpointSpec {
            provider,
            authorize_url: "https://openrouter.ai/auth".to_string(),
            token_url: "https://openrouter.ai/api/v1/auth/keys".to_string(),
            userinfo_url: None,
            emails_url: None,
            scope: String::new(),
            client_id_env: "CBASH_OPENROUTER_CLIENT_ID",
            openrouter_pkce: true,
        }),
        _ => None,
    }
}

pub fn supports_vendor_cli_login(provider: ProviderKind) -> bool {
    matches!(
        provider,
        ProviderKind::Claude | ProviderKind::Codex | ProviderKind::Opencode | ProviderKind::Grok
    )
}

#[derive(Debug, Clone)]
pub struct LoginOptions {
    pub provider: ProviderKind,
    pub profile_id: String,
    pub explicit_tier: Option<AccountTier>,
    pub client_id: Option<String>,
    pub authorize_url: Option<String>,
    pub token_url: Option<String>,
    pub userinfo_url: Option<String>,
    pub scope: Option<String>,
    pub redirect_port: u16,
    pub timeout_secs: u64,
    pub no_browser: bool,
    pub dry_run: bool,
    pub json_output: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoginOutcome {
    pub profile: String,
    pub provider: ProviderKind,
    pub account_tier: AccountTier,
    pub auth_method: AuthMethod,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_storage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<LoginDryRunPlan>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoginDryRunPlan {
    pub method: AuthMethod,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorize_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userinfo_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uri_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkce_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogoutOutcome {
    pub profile: String,
    pub logged_out: bool,
    pub token_file_removed: bool,
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        } else {
            map.insert(percent_decode(pair), String::new());
        }
    }
    map
}

fn build_authorize_url(
    spec: &OAuthEndpointSpec,
    client_id: Option<&str>,
    redirect_uri: &str,
    pkce: &PkcePair,
) -> String {
    let mut params: Vec<(&str, String)> = Vec::new();
    if spec.openrouter_pkce && spec.authorize_url.starts_with("https://openrouter.ai/") {
        params.push(("callback_url", redirect_uri.to_string()));
        params.push(("code_challenge", pkce.challenge.clone()));
        params.push(("code_challenge_method", "S256".to_string()));
        params.push(("state", pkce.state.clone()));
    } else {
        params.push(("response_type", "code".to_string()));
        if let Some(cid) = client_id {
            params.push(("client_id", cid.to_string()));
        }
        params.push(("redirect_uri", redirect_uri.to_string()));
        if !spec.scope.trim().is_empty() {
            params.push(("scope", spec.scope.clone()));
        }
        params.push(("state", pkce.state.clone()));
        params.push(("code_challenge", pkce.challenge.clone()));
        params.push(("code_challenge_method", "S256".to_string()));
    }

    let query: Vec<String> = params
        .into_iter()
        .map(|(k, v)| format!("{k}={}", percent_encode(&v)))
        .collect();
    let sep = if spec.authorize_url.contains('?') {
        '&'
    } else {
        '?'
    };
    format!("{}{sep}{}", spec.authorize_url, query.join("&"))
}

fn open_browser(url: &str) -> bool {
    #[cfg(target_os = "macos")]
    let status = Command::new("open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    #[cfg(target_os = "windows")]
    let status = Command::new("cmd")
        .args(["/C", "start", "", url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    let status = Command::new("xdg-open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    status.map(|s| s.success()).unwrap_or(false)
}

fn callback_html(ok: bool, title: &str, detail: &str) -> String {
    let badge_color = if ok { "#2563eb" } else { "#c8102e" };
    let badge_text = if ok { "SIGNED IN" } else { "AUTH ERROR" };
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>cbash OAuth</title>
<style>
body {{ margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: #0d1117; color: #e6edf3; display: grid; place-items: center; min-height: 100vh; }}
.card {{ background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 28px 32px; max-width: 460px; box-shadow: 0 12px 32px rgba(0,0,0,0.45); }}
.brand {{ font-size: 28px; font-weight: 800; letter-spacing: -0.02em; margin-bottom: 12px; }}
.c {{ color: #2563eb; }}
.b {{ color: #c8102e; }}
.ash {{ color: #2563eb; }}
.badge {{ display: inline-block; background: {badge_color}; color: #ffffff; font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 999px; margin-bottom: 12px; }}
h1 {{ font-size: 18px; margin: 0 0 8px 0; }}
p {{ font-size: 14px; color: #9da7b3; margin: 0; line-height: 1.5; }}
</style>
</head>
<body>
<div class="card">
  <div class="brand"><span class="c">c</span><span class="b">b</span><span class="ash">ash</span></div>
  <div class="badge">{badge_text}</div>
  <h1>{title}</h1>
  <p>{detail}</p>
</div>
</body>
</html>"#
    )
}

fn send_http_html(stream: &mut TcpStream, status_line: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

fn read_request_head(stream: &mut TcpStream) -> Option<String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 16_384 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if buf.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn wait_for_oauth_callback(
    listener: &TcpListener,
    expected_state: &str,
    require_state: bool,
    timeout_secs: u64,
) -> Result<String, SpecError> {
    listener.set_nonblocking(true).map_err(|err| {
        SpecError::Network(format!("failed to configure callback listener: {err}"))
    })?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let Some(head) = read_request_head(&mut stream) else {
                    continue;
                };
                let first_line = head.lines().next().unwrap_or("");
                let target = first_line.split_whitespace().nth(1).unwrap_or("");
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                if path != "/callback" {
                    let body = callback_html(false, "Not Found", "Waiting for OAuth /callback.");
                    send_http_html(&mut stream, "404 Not Found", &body);
                    continue;
                }

                let params = parse_query_params(query);
                if let Some(err_code) = params.get("error") {
                    let desc = params
                        .get("error_description")
                        .cloned()
                        .unwrap_or_else(|| err_code.clone());
                    let body = callback_html(
                        false,
                        "Authorization rejected",
                        "Provider returned an OAuth error. Return to your terminal for details.",
                    );
                    send_http_html(&mut stream, "400 Bad Request", &body);
                    return Err(SpecError::Auth(format!(
                        "OAuth provider returned error '{err_code}': {desc}"
                    )));
                }

                let received_state = params.get("state").map(String::as_str);
                let state_invalid = match received_state {
                    Some(st) => st != expected_state,
                    None => require_state,
                };
                if state_invalid {
                    let body = callback_html(
                        false,
                        "State verification failed",
                        "OAuth state parameter did not match this login session.",
                    );
                    send_http_html(&mut stream, "400 Bad Request", &body);
                    return Err(SpecError::Auth(
                        "OAuth callback state mismatch; aborting login".to_string(),
                    ));
                }

                let Some(code) = params.get("code").filter(|c| !c.trim().is_empty()).cloned()
                else {
                    let body = callback_html(
                        false,
                        "Missing authorization code",
                        "Callback did not include an authorization code.",
                    );
                    send_http_html(&mut stream, "400 Bad Request", &body);
                    return Err(SpecError::Auth(
                        "OAuth callback missing 'code' parameter".to_string(),
                    ));
                };

                let body = callback_html(
                    true,
                    "Signed in to cbash",
                    "Authentication succeeded. You can close this tab and return to your terminal.",
                );
                send_http_html(&mut stream, "200 OK", &body);
                return Ok(code);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(SpecError::Timeout(format!(
                        "timed out after {timeout_secs}s waiting for OAuth callback"
                    )));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                return Err(SpecError::Network(format!(
                    "OAuth callback listener error: {err}"
                )));
            }
        }
    }
}

struct TokenResponse {
    access_token: Zeroizing<String>,
    refresh_token: Option<Zeroizing<String>>,
    id_token: Option<String>,
    token_type: Option<String>,
}

fn exchange_code_for_token(
    spec: &OAuthEndpointSpec,
    client_id: Option<&str>,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> Result<TokenResponse, SpecError> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .build();
    let user_agent = format!("cbash/{TOOL_VERSION}");

    let resp = if spec.openrouter_pkce && spec.token_url.starts_with("https://openrouter.ai/") {
        let payload = serde_json::json!({
            "code": code,
            "code_verifier": verifier,
            "code_challenge_method": "S256",
        });
        agent
            .post(&spec.token_url)
            .set("Accept", "application/json")
            .set("User-Agent", &user_agent)
            .send_json(payload)
    } else {
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
        ];
        if let Some(cid) = client_id {
            form.push(("client_id", cid));
        }
        agent
            .post(&spec.token_url)
            .set("Accept", "application/json")
            .set("User-Agent", &user_agent)
            .send_form(&form)
    };

    let response = match resp {
        Ok(r) => r,
        Err(ureq::Error::Status(status, r)) => {
            let body = r.into_string().unwrap_or_default();
            return Err(SpecError::Auth(format!(
                "token exchange failed with HTTP {status}: {}",
                body.trim()
            )));
        }
        Err(ureq::Error::Transport(err)) => {
            return Err(SpecError::Network(format!(
                "token exchange transport error: {err}"
            )));
        }
    };

    let raw_body = response
        .into_string()
        .map_err(|err| SpecError::Network(format!("failed to read token response: {err}")))?;

    let val: Value = serde_json::from_str(&raw_body).unwrap_or_else(|_| {
        let parsed = parse_query_params(&raw_body);
        let mut map = serde_json::Map::new();
        for (k, v) in parsed {
            map.insert(k, Value::String(v));
        }
        Value::Object(map)
    });

    if let Some(err_code) = non_empty_str(val.get("error")) {
        let desc = non_empty_str(val.get("error_description")).unwrap_or_default();
        return Err(SpecError::Auth(format!(
            "OAuth token error '{err_code}': {desc}"
        )));
    }

    let access_token = non_empty_str(val.get("access_token"))
        .or_else(|| non_empty_str(val.get("key")))
        .ok_or_else(|| SpecError::Auth("OAuth token response missing access_token".to_string()))?;
    let refresh_token = non_empty_str(val.get("refresh_token")).map(Zeroizing::new);
    let id_token = non_empty_str(val.get("id_token"));
    let token_type = non_empty_str(val.get("token_type"));

    Ok(TokenResponse {
        access_token: Zeroizing::new(access_token),
        refresh_token,
        id_token,
        token_type,
    })
}

fn fetch_json_with_bearer(url: &str, access_token: &str) -> Result<Value, SpecError> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .build();
    let user_agent = format!("cbash/{TOOL_VERSION}");
    let auth_header = Zeroizing::new(format!("Bearer {access_token}"));
    let response = agent
        .get(url)
        .set("Authorization", &auth_header)
        .set("Accept", "application/json")
        .set("User-Agent", &user_agent)
        .call()
        .map_err(|err| match err {
            ureq::Error::Status(status, r) => {
                let body = r.into_string().unwrap_or_default();
                SpecError::Auth(format!(
                    "userinfo request to {url} failed with HTTP {status}: {}",
                    body.trim()
                ))
            }
            ureq::Error::Transport(t) => {
                SpecError::Network(format!("userinfo request to {url} failed: {t}"))
            }
        })?;

    response
        .into_json::<Value>()
        .map_err(|err| SpecError::Auth(format!("invalid JSON from {url}: {err}")))
}

fn extract_github_primary_email(val: &Value) -> Option<String> {
    let entries = val.as_array()?;
    let primary_verified = entries.iter().find(|e| {
        e.get("primary").and_then(Value::as_bool) == Some(true)
            && e.get("verified").and_then(Value::as_bool) == Some(true)
    });
    let any_verified = entries
        .iter()
        .find(|e| e.get("verified").and_then(Value::as_bool) == Some(true));
    let chosen = primary_verified
        .or(any_verified)
        .or_else(|| entries.first())?;
    non_empty_str(chosen.get("email"))
}

pub fn sanitize_profile_filename(profile_id: &str) -> String {
    let cleaned: String = profile_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "profile".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn sanitize_vault_key(profile_id: &str) -> String {
    let cleaned: String = profile_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "PROFILE".to_string()
    } else {
        cleaned
    }
}

pub fn token_file_path(state_dir: &Path, profile_id: &str) -> PathBuf {
    state_dir
        .join("tokens")
        .join(format!("{}.json", sanitize_profile_filename(profile_id)))
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredTokenFile {
    provider: ProviderKind,
    profile: String,
    access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_type: Option<String>,
    saved_at: String,
}

fn atomic_write_private_file(path: &Path, bytes: &[u8]) -> Result<(), SpecError> {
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

    let tmp_path = parent.join(format!(".token.{}.tmp", Uuid::new_v4()));
    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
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
            "failed to write token file {}: {err}",
            path.display()
        )));
    }
    Ok(())
}

fn save_oauth_token(
    state_dir: &Path,
    profile_id: &str,
    provider: ProviderKind,
    token: &TokenResponse,
) -> Result<(Option<String>, String), SpecError> {
    let vault_ready = vault::vault_status(state_dir).initialized;
    if vault_ready {
        if let Ok(pass) = env::var("CBASH_VAULT_PASSPHRASE") {
            let pass = Zeroizing::new(pass);
            if !pass.is_empty() {
                let vault_key = format!("OAUTH_{}", sanitize_vault_key(profile_id));
                vault::set_secret(state_dir, &pass, &vault_key, &token.access_token)?;
                return Ok((Some(format!("vault:{vault_key}")), "vault".to_string()));
            }
        }
    }

    let doc = StoredTokenFile {
        provider,
        profile: profile_id.to_string(),
        access_token: token.access_token.as_str().to_string(),
        refresh_token: token.refresh_token.as_ref().map(|r| r.as_str().to_string()),
        token_type: token.token_type.clone(),
        saved_at: utc_now_rfc3339(),
    };
    let serialized =
        Zeroizing::new(serde_json::to_vec_pretty(&doc).map_err(|err| {
            SpecError::Config(format!("failed to serialize token payload: {err}"))
        })?);
    let path = token_file_path(state_dir, profile_id);
    atomic_write_private_file(&path, &serialized)?;
    Ok((None, "token_file".to_string()))
}

fn resolve_oauth_spec(opts: &LoginOptions) -> Result<OAuthEndpointSpec, SpecError> {
    let base = default_oauth_spec(opts.provider);
    let authorize_url = opts
        .authorize_url
        .clone()
        .or_else(|| base.as_ref().map(|b| b.authorize_url.clone()))
        .ok_or_else(|| {
            SpecError::Unsupported(format!(
                "provider '{}' does not define a default OAuth authorize URL; pass --authorize-url and --token-url",
                opts.provider
            ))
        })?;
    let token_url = opts
        .token_url
        .clone()
        .or_else(|| base.as_ref().map(|b| b.token_url.clone()))
        .ok_or_else(|| {
            SpecError::Unsupported(format!(
                "provider '{}' does not define a default OAuth token URL; pass --token-url",
                opts.provider
            ))
        })?;
    let userinfo_url = opts
        .userinfo_url
        .clone()
        .or_else(|| base.as_ref().and_then(|b| b.userinfo_url.clone()));
    let emails_url = if opts.userinfo_url.is_some() {
        None
    } else {
        base.as_ref().and_then(|b| b.emails_url.clone())
    };
    let scope = opts
        .scope
        .clone()
        .or_else(|| base.as_ref().map(|b| b.scope.clone()))
        .unwrap_or_else(|| "openid email profile".to_string());
    let client_id_env = base
        .as_ref()
        .map(|b| b.client_id_env)
        .unwrap_or("CBASH_OAUTH_CLIENT_ID");
    let openrouter_pkce = base.as_ref().map(|b| b.openrouter_pkce).unwrap_or(false)
        && opts.authorize_url.is_none()
        && opts.token_url.is_none();

    Ok(OAuthEndpointSpec {
        provider: opts.provider,
        authorize_url,
        token_url,
        userinfo_url,
        emails_url,
        scope,
        client_id_env,
        openrouter_pkce,
    })
}

fn resolve_client_id(opts: &LoginOptions, spec: &OAuthEndpointSpec) -> Option<String> {
    opts.client_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env::var(spec.client_id_env)
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            env::var("CBASH_OAUTH_CLIENT_ID")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
}

fn run_oauth_pkce_login(
    config: &mut Config,
    config_path: &Path,
    state_dir: &Path,
    opts: &LoginOptions,
) -> Result<LoginOutcome, SpecError> {
    let spec = resolve_oauth_spec(opts)?;
    let client_id = resolve_client_id(opts, &spec);

    if opts.dry_run {
        let port_label = if opts.redirect_port == 0 {
            "<ephemeral-port>".to_string()
        } else {
            opts.redirect_port.to_string()
        };
        let redirect_pattern = format!("http://127.0.0.1:{port_label}/callback");
        let tier = opts
            .explicit_tier
            .or_else(|| {
                config
                    .profiles
                    .get(&opts.profile_id)
                    .map(|p| p.account_tier)
            })
            .unwrap_or(AccountTier::Personal);
        return Ok(LoginOutcome {
            profile: opts.profile_id.clone(),
            provider: opts.provider,
            account_tier: tier,
            auth_method: AuthMethod::OAuthPkce,
            dry_run: true,
            user_name: None,
            user_email: None,
            subject: None,
            token_storage: None,
            plan: Some(LoginDryRunPlan {
                method: AuthMethod::OAuthPkce,
                authorize_url: Some(spec.authorize_url),
                token_url: Some(spec.token_url),
                userinfo_url: spec.userinfo_url,
                scope: if spec.scope.is_empty() {
                    None
                } else {
                    Some(spec.scope)
                },
                redirect_uri_pattern: Some(redirect_pattern),
                pkce_method: Some("S256".to_string()),
                command: None,
                env: BTreeMap::new(),
            }),
        });
    }

    if !spec.openrouter_pkce && client_id.is_none() {
        return Err(SpecError::Usage(format!(
            "OAuth client ID required for '{}'; pass --client-id <id> or set {}",
            opts.provider, spec.client_id_env
        )));
    }

    let listener = TcpListener::bind(("127.0.0.1", opts.redirect_port)).map_err(|err| {
        SpecError::Network(format!(
            "failed to bind loopback OAuth callback on 127.0.0.1:{}: {err}",
            opts.redirect_port
        ))
    })?;
    let local_port = listener
        .local_addr()
        .map_err(|err| SpecError::Network(format!("failed to read callback port: {err}")))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{local_port}/callback");
    let pkce = PkcePair::generate();
    let auth_url = build_authorize_url(&spec, client_id.as_deref(), &redirect_uri, &pkce);

    {
        let mut stderr = io::stderr().lock();
        if opts.no_browser {
            let _ = writeln!(stderr, "CBASH_OAUTH_URL={auth_url}");
        } else {
            let opened = open_browser(&auth_url);
            if opened {
                let _ = writeln!(
                    stderr,
                    "Opened browser for {} OAuth sign-in. If it did not open, visit:\n  {auth_url}",
                    opts.provider
                );
            } else {
                let _ = writeln!(
                    stderr,
                    "Open this URL in your browser to sign in to {}:\n  {auth_url}",
                    opts.provider
                );
            }
        }
        let _ = stderr.flush();
    }

    let code = wait_for_oauth_callback(
        &listener,
        &pkce.state,
        !spec.openrouter_pkce,
        opts.timeout_secs,
    )?;

    let token = exchange_code_for_token(
        &spec,
        client_id.as_deref(),
        &redirect_uri,
        &code,
        &pkce.verifier,
    )?;

    let (mut user_name, mut user_email, mut subject) = token
        .id_token
        .as_deref()
        .map(extract_identity_from_jwt)
        .unwrap_or((None, None, None));

    if let Some(userinfo_url) = spec.userinfo_url.as_deref() {
        let info = fetch_json_with_bearer(userinfo_url, &token.access_token)?;
        let (u_name, u_email, u_sub) = extract_identity_from_userinfo(&info);
        if user_name.is_none() {
            user_name = u_name;
        }
        if user_email.is_none() {
            user_email = u_email;
        }
        if subject.is_none() {
            subject = u_sub;
        }
    }

    if user_email.is_none() {
        if let Some(emails_url) = spec.emails_url.as_deref() {
            if let Ok(emails_json) = fetch_json_with_bearer(emails_url, &token.access_token) {
                user_email = extract_github_primary_email(&emails_json);
            }
        }
    }

    let (secret_ref, token_storage) =
        save_oauth_token(state_dir, &opts.profile_id, opts.provider, &token)?;

    let inferred_tier = opts
        .explicit_tier
        .or_else(|| user_email.as_deref().map(infer_tier_from_email))
        .or_else(|| {
            config
                .profiles
                .get(&opts.profile_id)
                .map(|p| p.account_tier)
        })
        .unwrap_or(AccountTier::Personal);

    let identity = ProviderIdentity {
        user_name: user_name.clone(),
        user_email: user_email.clone(),
        subject: subject.clone(),
        auth_method: AuthMethod::OAuthPkce,
        signed_in_at: utc_now_rfc3339(),
    };

    let entry = config
        .profiles
        .entry(opts.profile_id.clone())
        .or_insert_with(|| ProfileConfig {
            provider: opts.provider,
            account_tier: inferred_tier,
            model: None,
            binary: None,
            config_dir: None,
            endpoint: None,
            api_key_env: None,
            secret_ref: None,
            permission: None,
            env: BTreeMap::new(),
            extra_args: Vec::new(),
            identity: None,
        });
    entry.provider = opts.provider;
    entry.account_tier = inferred_tier;
    if let Some(sref) = secret_ref {
        entry.secret_ref = Some(sref);
    }
    entry.identity = Some(identity);

    if config.default_profile.is_none() {
        config.default_profile = Some(opts.profile_id.clone());
    }
    config.save(config_path)?;

    Ok(LoginOutcome {
        profile: opts.profile_id.clone(),
        provider: opts.provider,
        account_tier: inferred_tier,
        auth_method: AuthMethod::OAuthPkce,
        dry_run: false,
        user_name,
        user_email,
        subject,
        token_storage: Some(token_storage),
        plan: None,
    })
}

fn vendor_cli_login_spec(
    provider: ProviderKind,
    config_dir: &Path,
    custom_binary: Option<&str>,
) -> Option<(String, Vec<String>, BTreeMap<String, String>)> {
    let dir_str = config_dir.to_string_lossy().into_owned();
    let bin = custom_binary
        .map(str::to_string)
        .unwrap_or_else(|| descriptor(provider).default_binary.to_string());
    let mut env_map = BTreeMap::new();
    match provider {
        ProviderKind::Claude => {
            env_map.insert("CLAUDE_CONFIG_DIR".to_string(), dir_str);
            Some((bin, vec!["auth".to_string(), "login".to_string()], env_map))
        }
        ProviderKind::Codex => {
            env_map.insert("CODEX_HOME".to_string(), dir_str);
            Some((bin, vec!["login".to_string()], env_map))
        }
        ProviderKind::Opencode => {
            let data_dir = config_dir.join("data").to_string_lossy().into_owned();
            env_map.insert("XDG_CONFIG_HOME".to_string(), dir_str);
            env_map.insert("XDG_DATA_HOME".to_string(), data_dir);
            Some((bin, vec!["auth".to_string(), "login".to_string()], env_map))
        }
        ProviderKind::Grok => {
            env_map.insert("GROK_HOME".to_string(), dir_str.clone());
            env_map.insert("XDG_CONFIG_HOME".to_string(), dir_str);
            Some((bin, vec!["login".to_string()], env_map))
        }
        _ => None,
    }
}

pub fn sniff_local_identity(
    provider: ProviderKind,
    config_dir: &Path,
) -> (Option<String>, Option<String>, Option<String>) {
    match provider {
        ProviderKind::Codex => {
            let auth_path = config_dir.join("auth.json");
            let Ok(raw) = fs::read_to_string(auth_path) else {
                return (None, None, None);
            };
            let Ok(val) = serde_json::from_str::<Value>(&raw) else {
                return (None, None, None);
            };
            let id_token = val
                .pointer("/tokens/id_token")
                .and_then(Value::as_str)
                .or_else(|| val.get("id_token").and_then(Value::as_str));
            id_token
                .map(extract_identity_from_jwt)
                .unwrap_or((None, None, None))
        }
        ProviderKind::Claude => {
            let output = Command::new("claude")
                .args(["auth", "status", "--json"])
                .env("CLAUDE_CONFIG_DIR", config_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output();
            let Ok(out) = output else {
                return (None, None, None);
            };
            if !out.status.success() {
                return (None, None, None);
            }
            let Ok(val) = serde_json::from_slice::<Value>(&out.stdout) else {
                return (None, None, None);
            };
            let account = val.get("account").unwrap_or(&val);
            extract_identity_from_userinfo(account)
        }
        _ => (None, None, None),
    }
}

fn run_vendor_cli_login(
    config: &mut Config,
    config_path: &Path,
    opts: &LoginOptions,
) -> Result<LoginOutcome, SpecError> {
    let existing = config.profiles.get(&opts.profile_id).cloned();
    let config_dir_raw = existing
        .as_ref()
        .and_then(|p| p.config_dir.clone())
        .unwrap_or_else(|| default_profile_config_dir(config_path, &opts.profile_id));
    let config_dir = expand_tilde(&config_dir_raw);
    let custom_bin = existing.as_ref().and_then(|p| p.binary.as_deref());

    let (program, args, env_map) = vendor_cli_login_spec(opts.provider, &config_dir, custom_bin)
        .ok_or_else(|| {
            SpecError::Unsupported(format!(
                "provider '{}' does not support isolated vendor CLI login",
                opts.provider
            ))
        })?;

    if opts.dry_run {
        let mut cmd_vec = Vec::with_capacity(args.len() + 1);
        cmd_vec.push(program);
        cmd_vec.extend(args);
        let tier = opts
            .explicit_tier
            .or_else(|| existing.as_ref().map(|p| p.account_tier))
            .unwrap_or(AccountTier::Personal);
        return Ok(LoginOutcome {
            profile: opts.profile_id.clone(),
            provider: opts.provider,
            account_tier: tier,
            auth_method: AuthMethod::VendorCli,
            dry_run: true,
            user_name: None,
            user_email: None,
            subject: None,
            token_storage: None,
            plan: Some(LoginDryRunPlan {
                method: AuthMethod::VendorCli,
                authorize_url: None,
                token_url: None,
                userinfo_url: None,
                scope: None,
                redirect_uri_pattern: None,
                pkce_method: None,
                command: Some(cmd_vec),
                env: env_map,
            }),
        });
    }

    let index = PathIndex::from_env();
    if !index.contains(&program) {
        return Err(SpecError::ProviderNotFound(format!(
            "vendor CLI '{program}' not found on PATH"
        )));
    }

    fs::create_dir_all(&config_dir).map_err(|err| {
        SpecError::Config(format!(
            "failed to create isolated profile directory {}: {err}",
            config_dir.display()
        ))
    })?;

    let mut cmd = Command::new(&program);
    cmd.args(&args);
    for (k, v) in &env_map {
        cmd.env(k, v);
    }
    let status = if opts.json_output {
        cmd.stdout(Stdio::piped());
        let mut child = cmd.spawn().map_err(|err| {
            SpecError::General(format!("failed to invoke vendor CLI '{program}': {err}"))
        })?;
        if let Some(mut child_out) = child.stdout.take() {
            let mut stderr = io::stderr();
            let _ = io::copy(&mut child_out, &mut stderr);
        }
        child.wait().map_err(|err| {
            SpecError::General(format!("failed waiting on vendor CLI '{program}': {err}"))
        })?
    } else {
        cmd.status().map_err(|err| {
            SpecError::General(format!("failed to invoke vendor CLI '{program}': {err}"))
        })?
    };

    if !status.success() {
        return Err(SpecError::Auth(format!(
            "vendor CLI login '{program}' exited with status {}",
            status.code().unwrap_or(1)
        )));
    }

    let (user_name, user_email, subject) = sniff_local_identity(opts.provider, &config_dir);
    let tier = opts
        .explicit_tier
        .or_else(|| user_email.as_deref().map(infer_tier_from_email))
        .or_else(|| existing.as_ref().map(|p| p.account_tier))
        .unwrap_or(AccountTier::Personal);

    let identity = ProviderIdentity {
        user_name: user_name.clone(),
        user_email: user_email.clone(),
        subject: subject.clone(),
        auth_method: AuthMethod::VendorCli,
        signed_in_at: utc_now_rfc3339(),
    };

    let entry = config
        .profiles
        .entry(opts.profile_id.clone())
        .or_insert_with(|| ProfileConfig {
            provider: opts.provider,
            account_tier: tier,
            model: None,
            binary: None,
            config_dir: Some(config_dir_raw.clone()),
            endpoint: None,
            api_key_env: None,
            secret_ref: None,
            permission: None,
            env: BTreeMap::new(),
            extra_args: Vec::new(),
            identity: None,
        });
    entry.provider = opts.provider;
    entry.account_tier = tier;
    if entry.config_dir.is_none() {
        entry.config_dir = Some(config_dir_raw);
    }
    entry.identity = Some(identity);

    if config.default_profile.is_none() {
        config.default_profile = Some(opts.profile_id.clone());
    }
    config.save(config_path)?;

    Ok(LoginOutcome {
        profile: opts.profile_id.clone(),
        provider: opts.provider,
        account_tier: tier,
        auth_method: AuthMethod::VendorCli,
        dry_run: false,
        user_name,
        user_email,
        subject,
        token_storage: Some("vendor_config_dir".to_string()),
        plan: None,
    })
}

pub fn login_provider(
    config: &mut Config,
    config_path: &Path,
    state_dir: &Path,
    opts: &LoginOptions,
) -> Result<LoginOutcome, SpecError> {
    let explicit_oauth = opts.authorize_url.is_some() || opts.token_url.is_some();
    if explicit_oauth || default_oauth_spec(opts.provider).is_some() {
        run_oauth_pkce_login(config, config_path, state_dir, opts)
    } else if supports_vendor_cli_login(opts.provider) {
        run_vendor_cli_login(config, config_path, opts)
    } else {
        Err(SpecError::Unsupported(format!(
            "provider '{}' does not support interactive login; configure an API key or pass --authorize-url and --token-url",
            opts.provider
        )))
    }
}

pub fn logout_profile(
    config: &mut Config,
    config_path: &Path,
    state_dir: &Path,
    profile_id: &str,
) -> Result<LogoutOutcome, SpecError> {
    let Some(profile) = config.profiles.get_mut(profile_id) else {
        return Err(SpecError::Usage(format!(
            "profile '{profile_id}' not found"
        )));
    };

    profile.identity = None;
    if let Some(sref) = profile.secret_ref.clone() {
        if let Some(key) = sref.strip_prefix("vault:") {
            if key.starts_with("OAUTH_") {
                if let Ok(pass) = env::var("CBASH_VAULT_PASSPHRASE") {
                    if !pass.is_empty() && vault::vault_status(state_dir).initialized {
                        let _ = vault::remove_secret(state_dir, &pass, key);
                    }
                }
                profile.secret_ref = None;
            }
        }
    }

    let tok_path = token_file_path(state_dir, profile_id);
    let token_file_removed = if tok_path.is_file() {
        fs::remove_file(&tok_path).map_err(|err| {
            SpecError::Config(format!(
                "failed to remove token file {}: {err}",
                tok_path.display()
            ))
        })?;
        true
    } else {
        false
    };

    config.save(config_path)?;
    Ok(LogoutOutcome {
        profile: profile_id.to_string(),
        logged_out: true,
        token_file_removed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pkce_s256_challenge_matches_rfc7636_and_generation() {
        let pair = PkcePair::generate();
        assert!(pair.verifier.len() >= 43);
        assert_eq!(pair.challenge, PkcePair::challenge_for(&pair.verifier));
        assert!(!pair.state.is_empty());

        let rfc_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let rfc_expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(PkcePair::challenge_for(rfc_verifier), rfc_expected);
    }

    #[test]
    fn infer_tier_from_email_covers_edu_personal_business_and_invalid() {
        assert_eq!(infer_tier_from_email("ricfulop@mit.edu"), AccountTier::Edu);
        assert_eq!(
            infer_tier_from_email("researcher@cs.ox.ac.uk"),
            AccountTier::Edu
        );
        assert_eq!(
            infer_tier_from_email("student@u-tokyo.ac.jp"),
            AccountTier::Edu
        );
        assert_eq!(
            infer_tier_from_email("dev@gmail.com"),
            AccountTier::Personal
        );
        assert_eq!(
            infer_tier_from_email("USER@Proton.ME"),
            AccountTier::Personal
        );
        assert_eq!(
            infer_tier_from_email("eng@company.com"),
            AccountTier::Business
        );
        assert_eq!(infer_tier_from_email("not-an-email"), AccountTier::Other);
        assert_eq!(infer_tier_from_email("bad@localhost"), AccountTier::Other);
    }

    #[test]
    fn mask_email_protects_local_part() {
        assert_eq!(mask_email("ricfulop@mit.edu"), "r***@mit.edu");
        assert_eq!(mask_email("a@example.org"), "a***@example.org");
        assert_eq!(mask_email("invalid"), "***");
    }

    #[test]
    fn extract_identity_from_jwt_decodes_unpadded_and_padded() {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD
            .encode(br#"{"sub":"sub-123","name":"Ada Lovelace","email":"ada@mit.edu"}"#);
        let jwt = format!("{header}.{payload}.sig");
        let (name, email, sub) = extract_identity_from_jwt(&jwt);
        assert_eq!(name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(email.as_deref(), Some("ada@mit.edu"));
        assert_eq!(sub.as_deref(), Some("sub-123"));

        let padded_payload = URL_SAFE
            .encode(br#"{"sub":"sub-456","preferred_username":"grace","email":"grace@navy.mil"}"#);
        let jwt_padded = format!("{header}.{padded_payload}.sig");
        let (name2, email2, sub2) = extract_identity_from_jwt(&jwt_padded);
        assert_eq!(name2.as_deref(), Some("grace"));
        assert_eq!(email2.as_deref(), Some("grace@navy.mil"));
        assert_eq!(sub2.as_deref(), Some("sub-456"));
    }

    #[test]
    fn extract_identity_from_userinfo_handles_google_hf_github() {
        let google = json!({
            "sub": "10987654321",
            "name": "Ric Fulop",
            "email": "ricfulop@mit.edu"
        });
        assert_eq!(
            extract_identity_from_userinfo(&google),
            (
                Some("Ric Fulop".to_string()),
                Some("ricfulop@mit.edu".to_string()),
                Some("10987654321".to_string())
            )
        );

        let hf = json!({
            "sub": "hf-user-9",
            "preferred_username": "openweights",
            "email": "open@gmail.com"
        });
        assert_eq!(
            extract_identity_from_userinfo(&hf),
            (
                Some("openweights".to_string()),
                Some("open@gmail.com".to_string()),
                Some("hf-user-9".to_string())
            )
        );

        let github = json!({
            "id": 4242,
            "login": "octocat",
            "name": "The Octocat",
            "email": "octo@github.com"
        });
        assert_eq!(
            extract_identity_from_userinfo(&github),
            (
                Some("The Octocat".to_string()),
                Some("octo@github.com".to_string()),
                Some("4242".to_string())
            )
        );
    }
}
