use crate::brand;
use crate::config::{
    default_profile_config_dir, expand_tilde, is_default_claude_dir, Config, ProfileConfig,
};
use crate::domain::{
    utc_now_rfc3339, AccountTier, AuthMethod, ExitCode, ProviderIdentity, ProviderKind, SpecError,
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
use std::collections::{BTreeMap, HashSet};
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

fn value_as_u64(val: Option<&Value>) -> Option<u64> {
    match val? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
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

fn non_empty_static(raw: Option<&'static str>) -> Option<&'static str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

#[derive(Debug, Clone)]
pub struct OAuthEndpointSpec {
    pub provider: ProviderKind,
    pub authorize_url: String,
    pub device_code_url: Option<String>,
    pub token_url: String,
    pub userinfo_url: Option<String>,
    pub emails_url: Option<String>,
    pub scope: String,
    pub client_id_env: &'static str,
    pub builtin_client_id: Option<&'static str>,
    pub openrouter_pkce: bool,
}

pub fn default_oauth_spec(provider: ProviderKind) -> Option<OAuthEndpointSpec> {
    match provider {
        ProviderKind::Gemini => Some(OAuthEndpointSpec {
            provider,
            authorize_url: "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
            device_code_url: None,
            token_url: "https://oauth2.googleapis.com/token".to_string(),
            userinfo_url: Some("https://openidconnect.googleapis.com/v1/userinfo".to_string()),
            emails_url: None,
            scope: "openid email profile".to_string(),
            client_id_env: "CBASH_GOOGLE_CLIENT_ID",
            builtin_client_id: non_empty_static(option_env!("CBASH_PUBLIC_GOOGLE_CLIENT_ID")),
            openrouter_pkce: false,
        }),
        ProviderKind::Huggingface => Some(OAuthEndpointSpec {
            provider,
            authorize_url: "https://huggingface.co/oauth/authorize".to_string(),
            device_code_url: None,
            token_url: "https://huggingface.co/oauth/token".to_string(),
            userinfo_url: Some("https://huggingface.co/oauth/userinfo".to_string()),
            emails_url: None,
            scope: "openid profile email inference-api".to_string(),
            client_id_env: "CBASH_HF_CLIENT_ID",
            builtin_client_id: non_empty_static(option_env!("CBASH_PUBLIC_HF_CLIENT_ID")),
            openrouter_pkce: false,
        }),
        ProviderKind::OpenResearch => Some(OAuthEndpointSpec {
            provider,
            authorize_url: "https://github.com/login/oauth/authorize".to_string(),
            device_code_url: Some("https://github.com/login/device/code".to_string()),
            token_url: "https://github.com/login/oauth/access_token".to_string(),
            userinfo_url: Some("https://api.github.com/user".to_string()),
            emails_url: Some("https://api.github.com/user/emails".to_string()),
            scope: "read:user user:email".to_string(),
            client_id_env: "CBASH_GITHUB_CLIENT_ID",
            builtin_client_id: non_empty_static(option_env!("CBASH_PUBLIC_GITHUB_CLIENT_ID")),
            openrouter_pkce: false,
        }),
        ProviderKind::Openrouter => Some(OAuthEndpointSpec {
            provider,
            authorize_url: "https://openrouter.ai/auth".to_string(),
            device_code_url: None,
            token_url: "https://openrouter.ai/api/v1/auth/keys".to_string(),
            userinfo_url: None,
            emails_url: None,
            scope: String::new(),
            client_id_env: "CBASH_OPENROUTER_CLIENT_ID",
            builtin_client_id: None,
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
    pub device_code_url: Option<String>,
    pub device_flow: bool,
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
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorize_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_code_url: Option<String>,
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
    let status_color = if ok { "#00e676" } else { "#ffb000" };
    let status_text = if ok { "SIGNED IN" } else { "AUTH ERROR" };
    let logo_path = crate::brand::LOGO_SVG_PATH;
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CBASH Auth</title>
<style>
body {{ margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; background: #000000; color: #f5f5f5; display: grid; place-items: center; min-height: 100vh; padding: 24px; box-sizing: border-box; }}
.card {{ background: #000000; border: 1.5px solid #222222; border-radius: 8px; padding: 28px 32px; width: 100%; max-width: 480px; box-sizing: border-box; }}
.bar {{ display: flex; align-items: center; justify-content: space-between; margin-bottom: 22px; font-size: 11px; letter-spacing: 0.1em; font-weight: 600; }}
.status {{ display: inline-flex; align-items: center; gap: 8px; color: {status_color}; }}
.dot {{ width: 8px; height: 8px; border-radius: 999px; background: {status_color}; display: inline-block; }}
.domain {{ color: #ffb000; }}
.logo {{ display: block; margin-bottom: 22px; }}
.rule {{ border: 0; border-top: 1px solid #222222; margin: 0 0 20px 0; }}
h1 {{ font-size: 18px; font-weight: 700; color: #ffffff; margin: 0 0 8px 0; }}
p {{ font-size: 13px; color: #a3a3a3; margin: 0; line-height: 1.6; }}
</style>
</head>
<body>
<div class="card">
  <div class="bar">
    <span class="status"><span class="dot"></span>{status_text}</span>
    <span class="domain">CBASH.AI</span>
  </div>
  <svg class="logo" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1302 348" width="168" height="45" role="img" aria-label="CBASH">
    <path fill="#ffffff" fill-rule="evenodd" d="{logo_path}" />
  </svg>
  <hr class="rule" />
  <h1>{title}</h1>
  <p>{detail}</p>
</div>
</body>
</html>"##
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

    let val = parse_oauth_response_body(&raw_body);

    if let Some(err_code) = non_empty_str(val.get("error")) {
        let desc = non_empty_str(val.get("error_description")).unwrap_or_default();
        return Err(SpecError::Auth(format!(
            "OAuth token error '{err_code}': {desc}"
        )));
    }

    parse_token_response(&val)
}

fn parse_oauth_response_body(raw_body: &str) -> Value {
    serde_json::from_str(raw_body).unwrap_or_else(|_| {
        let parsed = parse_query_params(raw_body);
        let mut map = serde_json::Map::new();
        for (k, v) in parsed {
            map.insert(k, Value::String(v));
        }
        Value::Object(map)
    })
}

fn parse_token_response(val: &Value) -> Result<TokenResponse, SpecError> {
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

struct DeviceCodeResponse {
    device_code: Zeroizing<String>,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: Duration,
}

fn device_poll_interval(raw_secs: Option<u64>) -> Duration {
    match raw_secs {
        Some(0) => Duration::from_millis(20),
        Some(secs) => Duration::from_secs(secs.max(1)),
        None => Duration::from_secs(5),
    }
}

fn next_slow_down_interval(current: Duration, server_secs: Option<u64>) -> Duration {
    match server_secs {
        Some(0) => Duration::from_millis(20),
        Some(secs) => Duration::from_secs(secs.max(1)),
        None => Duration::from_secs(current.as_secs().saturating_add(5)),
    }
}

fn request_device_code(
    device_code_url: &str,
    client_id: &str,
    scope: &str,
    timeout_secs: u64,
) -> Result<DeviceCodeResponse, SpecError> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_secs.clamp(1, 30)))
        .build();
    let user_agent = format!("cbash/{TOOL_VERSION}");

    let mut form: Vec<(&str, &str)> = vec![("client_id", client_id)];
    if !scope.trim().is_empty() {
        form.push(("scope", scope));
    }

    let response = match agent
        .post(device_code_url)
        .set("Accept", "application/json")
        .set("User-Agent", &user_agent)
        .send_form(&form)
    {
        Ok(r) => r,
        Err(ureq::Error::Status(status, r)) => {
            let body = r.into_string().unwrap_or_default();
            return Err(SpecError::Auth(format!(
                "device authorization request failed with HTTP {status}: {}",
                body.trim()
            )));
        }
        Err(ureq::Error::Transport(err)) => {
            return Err(SpecError::Network(format!(
                "device authorization transport error: {err}"
            )));
        }
    };

    let raw_body = response.into_string().map_err(|err| {
        SpecError::Network(format!(
            "failed to read device authorization response: {err}"
        ))
    })?;
    let val = parse_oauth_response_body(&raw_body);

    if let Some(err_code) = non_empty_str(val.get("error")) {
        let desc = non_empty_str(val.get("error_description")).unwrap_or_default();
        return Err(SpecError::Auth(format!(
            "OAuth device authorization error '{err_code}': {desc}"
        )));
    }

    let device_code = non_empty_str(val.get("device_code")).ok_or_else(|| {
        SpecError::Auth("device authorization response missing device_code".to_string())
    })?;
    let user_code = non_empty_str(val.get("user_code")).ok_or_else(|| {
        SpecError::Auth("device authorization response missing user_code".to_string())
    })?;
    let verification_uri = non_empty_str(val.get("verification_uri"))
        .or_else(|| non_empty_str(val.get("verification_url")))
        .ok_or_else(|| {
            SpecError::Auth("device authorization response missing verification_uri".to_string())
        })?;
    let verification_uri_complete = non_empty_str(val.get("verification_uri_complete"));
    let expires_in = value_as_u64(val.get("expires_in")).unwrap_or(900);
    let interval = device_poll_interval(value_as_u64(val.get("interval")));

    Ok(DeviceCodeResponse {
        device_code: Zeroizing::new(device_code),
        user_code,
        verification_uri,
        verification_uri_complete,
        expires_in,
        interval,
    })
}

fn poll_device_token(
    token_url: &str,
    client_id: &str,
    device_auth: &DeviceCodeResponse,
    timeout_secs: u64,
) -> Result<TokenResponse, SpecError> {
    let user_agent = format!("cbash/{TOOL_VERSION}");
    let started = Instant::now();
    let timeout_deadline = started + Duration::from_secs(timeout_secs.max(1));
    let expiry_deadline = started + Duration::from_secs(device_auth.expires_in.max(1));
    let mut poll_interval = device_auth.interval;

    let initial_remaining = timeout_deadline
        .min(expiry_deadline)
        .saturating_duration_since(Instant::now());
    if poll_interval < initial_remaining {
        thread::sleep(poll_interval);
    }

    loop {
        let now = Instant::now();
        if now >= timeout_deadline {
            return Err(SpecError::Timeout(format!(
                "timed out after {timeout_secs}s waiting for device authorization"
            )));
        }
        if now >= expiry_deadline {
            return Err(SpecError::Auth(
                "OAuth device flow error 'expired_token': device code expired before authorization completed"
                    .to_string(),
            ));
        }

        let req_timeout = timeout_deadline
            .saturating_duration_since(now)
            .min(Duration::from_secs(30))
            .max(Duration::from_millis(100));
        let agent = ureq::AgentBuilder::new().timeout(req_timeout).build();

        let form = [
            ("client_id", client_id),
            ("device_code", device_auth.device_code.as_str()),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ];

        let (status_err, raw_body) = match agent
            .post(token_url)
            .set("Accept", "application/json")
            .set("User-Agent", &user_agent)
            .send_form(&form)
        {
            Ok(r) => (
                None,
                r.into_string().map_err(|err| {
                    SpecError::Network(format!("failed to read device token response: {err}"))
                })?,
            ),
            Err(ureq::Error::Status(status, r)) => {
                (Some(status), r.into_string().unwrap_or_default())
            }
            Err(ureq::Error::Transport(err)) => {
                if Instant::now() >= timeout_deadline {
                    return Err(SpecError::Timeout(format!(
                        "timed out after {timeout_secs}s waiting for device authorization"
                    )));
                }
                return Err(SpecError::Network(format!(
                    "device token polling transport error: {err}"
                )));
            }
        };

        let val = parse_oauth_response_body(&raw_body);
        if let Some(err_code) = non_empty_str(val.get("error")) {
            match err_code.as_str() {
                "authorization_pending" => {}
                "slow_down" => {
                    poll_interval =
                        next_slow_down_interval(poll_interval, value_as_u64(val.get("interval")));
                }
                _ => {
                    let detail = match non_empty_str(val.get("error_description")) {
                        Some(desc) => format!("OAuth device flow error '{err_code}': {desc}"),
                        None => format!("OAuth device flow error '{err_code}'"),
                    };
                    return Err(SpecError::Auth(detail));
                }
            }

            let after = Instant::now();
            if after >= timeout_deadline {
                return Err(SpecError::Timeout(format!(
                    "timed out after {timeout_secs}s waiting for device authorization"
                )));
            }
            if after >= expiry_deadline {
                return Err(SpecError::Auth(
                    "OAuth device flow error 'expired_token': device code expired before authorization completed"
                        .to_string(),
                ));
            }
            let remaining = timeout_deadline
                .min(expiry_deadline)
                .saturating_duration_since(after);
            if !remaining.is_zero() {
                thread::sleep(poll_interval.min(remaining));
            }
            continue;
        }

        if let Some(status) = status_err {
            return Err(SpecError::Auth(format!(
                "device token polling failed with HTTP {status}: {}",
                raw_body.trim()
            )));
        }

        return parse_token_response(&val);
    }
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

fn try_save_to_os_keychain(profile_id: &str, payload: &str) -> bool {
    if env::var("CBASH_KEYCHAIN").ok().as_deref() != Some("1") {
        return false;
    }

    #[cfg(target_os = "macos")]
    {
        // Pass credentials via `/usr/bin/security -i` stdin so tokens never appear in process argv.
        let account = profile_id.replace(['"', '\\', '\n', '\r'], "");
        let encoded = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let cmd_line = format!(
            "add-generic-password -U -s \"cbash-oauth\" -a \"{account}\" -w \"{encoded}\"\n"
        );
        let Ok(mut child) = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(cmd_line.as_bytes());
        }
        child.wait().map(|s| s.success()).unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    {
        let Ok(mut child) = Command::new("secret-tool")
            .args([
                "store",
                "--label",
                &format!("cbash oauth ({profile_id})"),
                "service",
                "cbash-oauth",
                "account",
                profile_id,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload.as_bytes());
        }
        child.wait().map(|s| s.success()).unwrap_or(false)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (profile_id, payload);
        false
    }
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

    if let Ok(as_str) = std::str::from_utf8(&serialized) {
        if try_save_to_os_keychain(profile_id, as_str) {
            return Ok((None, "keychain".to_string()));
        }
    }

    let path = token_file_path(state_dir, profile_id);
    atomic_write_private_file(&path, &serialized)?;
    eprintln!(
        "warning: cbash vault is not initialized; saved OAuth token for '{profile_id}' as 0600 file at {}. Run `cbash vault init` (or set CBASH_KEYCHAIN=1) to encrypt at rest.",
        path.display()
    );
    Ok((None, "token_file".to_string()))
}

fn non_empty_trimmed(opt: Option<&String>) -> Option<String> {
    opt.map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OAuthFlowMode {
    DeviceFlow,
    Pkce,
}

fn wants_device_flow(
    opts: &LoginOptions,
    config: &Config,
    has_default_device_code_url: bool,
) -> bool {
    if opts.device_flow || non_empty_trimmed(opts.device_code_url.as_ref()).is_some() {
        return true;
    }
    if non_empty_trimmed(opts.authorize_url.as_ref()).is_some() {
        return false;
    }
    let cfg = config.oauth.get(opts.provider.as_str());
    if non_empty_trimmed(cfg.and_then(|c| c.device_code_url.as_ref())).is_some() {
        return true;
    }
    if non_empty_trimmed(cfg.and_then(|c| c.authorize_url.as_ref())).is_some() {
        return false;
    }
    has_default_device_code_url
}

fn resolve_oauth_spec_and_mode(
    opts: &LoginOptions,
    config: &Config,
) -> Result<(OAuthEndpointSpec, OAuthFlowMode), SpecError> {
    let base = default_oauth_spec(opts.provider);
    let cfg = config.oauth.get(opts.provider.as_str());

    let authorize_override = non_empty_trimmed(opts.authorize_url.as_ref())
        .or_else(|| non_empty_trimmed(cfg.and_then(|c| c.authorize_url.as_ref())));
    let device_code_override = non_empty_trimmed(opts.device_code_url.as_ref())
        .or_else(|| non_empty_trimmed(cfg.and_then(|c| c.device_code_url.as_ref())));
    let token_override = non_empty_trimmed(opts.token_url.as_ref())
        .or_else(|| non_empty_trimmed(cfg.and_then(|c| c.token_url.as_ref())));
    let userinfo_override = non_empty_trimmed(opts.userinfo_url.as_ref())
        .or_else(|| non_empty_trimmed(cfg.and_then(|c| c.userinfo_url.as_ref())));
    let scope_override = non_empty_trimmed(opts.scope.as_ref())
        .or_else(|| non_empty_trimmed(cfg.and_then(|c| c.scope.as_ref())));

    let has_default_device_url = base
        .as_ref()
        .and_then(|b| b.device_code_url.as_ref())
        .is_some();
    let mode = if wants_device_flow(opts, config, has_default_device_url) {
        OAuthFlowMode::DeviceFlow
    } else {
        OAuthFlowMode::Pkce
    };

    let has_custom_endpoints =
        authorize_override.is_some() || device_code_override.is_some() || token_override.is_some();

    let device_code_url =
        device_code_override.or_else(|| base.as_ref().and_then(|b| b.device_code_url.clone()));
    if mode == OAuthFlowMode::DeviceFlow && device_code_url.is_none() {
        return Err(SpecError::Unsupported(format!(
            "provider '{}' does not define a default OAuth device code URL; pass --device-code-url and --token-url",
            opts.provider
        )));
    }

    let authorize_url = match authorize_override
        .or_else(|| base.as_ref().map(|b| b.authorize_url.clone()))
    {
        Some(url) => url,
        None if mode == OAuthFlowMode::DeviceFlow => String::new(),
        None => {
            return Err(SpecError::Unsupported(format!(
                "provider '{}' does not define a default OAuth authorize URL; pass --authorize-url and --token-url",
                opts.provider
            )));
        }
    };
    let token_url = token_override
        .or_else(|| base.as_ref().map(|b| b.token_url.clone()))
        .ok_or_else(|| {
            SpecError::Unsupported(format!(
                "provider '{}' does not define a default OAuth token URL; pass --token-url",
                opts.provider
            ))
        })?;
    let userinfo_url = userinfo_override
        .clone()
        .or_else(|| base.as_ref().and_then(|b| b.userinfo_url.clone()));
    let emails_url = if let Some(ref custom_userinfo) = userinfo_override {
        if base.as_ref().and_then(|b| b.emails_url.as_ref()).is_some()
            && custom_userinfo.trim_end_matches('/').ends_with("/user")
        {
            Some(format!("{}/emails", custom_userinfo.trim_end_matches('/')))
        } else {
            None
        }
    } else {
        base.as_ref().and_then(|b| b.emails_url.clone())
    };
    let scope = scope_override
        .or_else(|| base.as_ref().map(|b| b.scope.clone()))
        .unwrap_or_else(|| "openid email profile".to_string());
    let client_id_env = base
        .as_ref()
        .map(|b| b.client_id_env)
        .unwrap_or("CBASH_OAUTH_CLIENT_ID");
    let builtin_client_id = base.as_ref().and_then(|b| b.builtin_client_id);
    let openrouter_pkce =
        base.as_ref().map(|b| b.openrouter_pkce).unwrap_or(false) && !has_custom_endpoints;

    Ok((
        OAuthEndpointSpec {
            provider: opts.provider,
            authorize_url,
            device_code_url,
            token_url,
            userinfo_url,
            emails_url,
            scope,
            client_id_env,
            builtin_client_id,
            openrouter_pkce,
        },
        mode,
    ))
}

#[cfg(test)]
fn resolve_oauth_spec(
    opts: &LoginOptions,
    config: &Config,
) -> Result<OAuthEndpointSpec, SpecError> {
    resolve_oauth_spec_and_mode(opts, config).map(|(spec, _)| spec)
}

fn resolve_client_id_from(
    cli_client_id: Option<&str>,
    env_client_id: Option<&str>,
    config_client_id: Option<&str>,
    builtin_client_id: Option<&str>,
) -> Option<String> {
    [
        cli_client_id,
        env_client_id,
        config_client_id,
        builtin_client_id,
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .find(|s| !s.is_empty())
    .map(str::to_string)
}

fn resolve_client_id(
    opts: &LoginOptions,
    spec: &OAuthEndpointSpec,
    config: &Config,
) -> Option<String> {
    let env_val = env::var(spec.client_id_env)
        .ok()
        .filter(|s| !s.trim().is_empty());
    let config_val = config
        .oauth
        .get(opts.provider.as_str())
        .and_then(|o| o.client_id.as_deref());
    resolve_client_id_from(
        opts.client_id.as_deref(),
        env_val.as_deref(),
        config_val,
        spec.builtin_client_id,
    )
}

fn sniff_gh_cli_identity() -> Option<(Option<String>, Option<String>, Option<String>)> {
    if !PathIndex::from_env().contains("gh") {
        return None;
    }
    let out = Command::new("gh")
        .args(["api", "user"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: Value = serde_json::from_slice(&out.stdout).ok()?;
    let (user_name, mut user_email, subject) = extract_identity_from_userinfo(&val);
    if user_name.is_none() && user_email.is_none() && subject.is_none() {
        return None;
    }
    if user_email.is_none() {
        if let Ok(emails_out) = Command::new("gh")
            .args(["api", "user/emails"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        {
            if emails_out.status.success() {
                if let Ok(emails_val) = serde_json::from_slice::<Value>(&emails_out.stdout) {
                    user_email = extract_github_primary_email(&emails_val);
                }
            }
        }
    }
    Some((user_name, user_email, subject))
}

fn parse_hf_whoami_output(raw: &str) -> Option<(Option<String>, Option<String>, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        let val: Value = serde_json::from_str(trimmed).ok()?;
        let (mut name, email, sub) = extract_identity_from_userinfo(&val);
        if name.is_none() {
            name = non_empty_str(val.get("username")).or_else(|| non_empty_str(val.get("user")));
        }
        return if name.is_some() || email.is_some() || sub.is_some() {
            Some((name, email, sub))
        } else {
            None
        };
    }

    let mut full_name: Option<String> = None;
    let mut username: Option<String> = None;
    let mut email: Option<String> = None;
    let mut sub: Option<String> = None;
    let mut bare_first: Option<String> = None;

    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if l.to_ascii_lowercase().contains("not logged in") {
            return None;
        }
        if let Some((k, v)) = l.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match key.as_str() {
                "name" | "fullname" => {
                    full_name.get_or_insert_with(|| val.to_string());
                }
                "user" | "username" => {
                    username.get_or_insert_with(|| val.to_string());
                }
                "email" => {
                    email.get_or_insert_with(|| val.to_string());
                }
                "id" | "sub" => {
                    sub.get_or_insert_with(|| val.to_string());
                }
                _ => {}
            }
        } else if bare_first.is_none() && !l.contains(char::is_whitespace) {
            bare_first = Some(l.to_string());
        }
    }

    let name = full_name.or(username).or(bare_first);
    if name.is_none() && email.is_none() && sub.is_none() {
        None
    } else {
        Some((name, email, sub))
    }
}

fn sniff_hf_cli_identity() -> Option<(Option<String>, Option<String>, Option<String>)> {
    if !PathIndex::from_env().contains("hf") {
        return None;
    }
    let out = Command::new("hf")
        .args(["auth", "whoami"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_hf_whoami_output(&stdout)
}

fn try_native_cli_identity(
    provider: ProviderKind,
) -> Option<(Option<String>, Option<String>, Option<String>)> {
    match provider {
        ProviderKind::OpenResearch => sniff_gh_cli_identity(),
        ProviderKind::Huggingface => sniff_hf_cli_identity(),
        _ => None,
    }
}

fn missing_client_id_error(provider: ProviderKind, env_var: &str) -> SpecError {
    let provider_id = provider.as_str();
    let cli_hint = match provider {
        ProviderKind::OpenResearch => {
            " Or authenticate with `gh auth login` to reuse your GitHub CLI session."
        }
        ProviderKind::Huggingface => {
            " Or authenticate with `hf auth login` to reuse your Hugging Face CLI session."
        }
        _ => "",
    };
    SpecError::Config(format!(
        "no OAuth client ID configured for '{provider_id}'. Pass --client-id <id>, set {env_var}, or add [oauth.{provider_id}] client_id = \"...\" in config.toml.{cli_hint} See docs/oauth-app-setup.md for setup instructions."
    ))
}

fn try_save_native_cli_identity(
    config: &mut Config,
    config_path: &Path,
    opts: &LoginOptions,
) -> Result<Option<LoginOutcome>, SpecError> {
    let Some((user_name, user_email, subject)) = try_native_cli_identity(opts.provider) else {
        return Ok(None);
    };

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
        auth_method: AuthMethod::VendorCli,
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
    entry.identity = Some(identity);

    if config.default_profile.is_none() {
        config.default_profile = Some(opts.profile_id.clone());
    }
    config.save(config_path)?;

    Ok(Some(LoginOutcome {
        profile: opts.profile_id.clone(),
        provider: opts.provider,
        account_tier: inferred_tier,
        auth_method: AuthMethod::VendorCli,
        dry_run: false,
        user_name,
        user_email,
        subject,
        token_storage: Some("vendor_cli".to_string()),
        plan: None,
    }))
}

fn complete_oauth_login(
    config: &mut Config,
    config_path: &Path,
    state_dir: &Path,
    opts: &LoginOptions,
    spec: &OAuthEndpointSpec,
    token: &TokenResponse,
    auth_method: AuthMethod,
) -> Result<LoginOutcome, SpecError> {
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
        save_oauth_token(state_dir, &opts.profile_id, opts.provider, token)?;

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
        auth_method,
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
        auth_method,
        dry_run: false,
        user_name,
        user_email,
        subject,
        token_storage: Some(token_storage),
        plan: None,
    })
}

fn run_device_flow(
    config: &mut Config,
    config_path: &Path,
    state_dir: &Path,
    opts: &LoginOptions,
    spec: OAuthEndpointSpec,
) -> Result<LoginOutcome, SpecError> {
    let device_code_url = spec.device_code_url.clone().ok_or_else(|| {
        SpecError::Unsupported(format!(
            "provider '{}' does not define a default OAuth device code URL; pass --device-code-url and --token-url",
            opts.provider
        ))
    })?;
    let client_id = resolve_client_id(opts, &spec, config);

    if opts.dry_run {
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
            auth_method: AuthMethod::DeviceFlow,
            dry_run: true,
            user_name: None,
            user_email: None,
            subject: None,
            token_storage: None,
            plan: Some(LoginDryRunPlan {
                method: AuthMethod::DeviceFlow,
                client_id,
                authorize_url: None,
                device_code_url: Some(device_code_url),
                token_url: Some(spec.token_url),
                userinfo_url: spec.userinfo_url,
                scope: if spec.scope.is_empty() {
                    None
                } else {
                    Some(spec.scope)
                },
                redirect_uri_pattern: None,
                pkce_method: None,
                command: None,
                env: BTreeMap::new(),
            }),
        });
    }

    let Some(client_id) = client_id else {
        let no_custom_urls = opts.authorize_url.is_none()
            && opts.device_code_url.is_none()
            && opts.token_url.is_none();
        if no_custom_urls && !opts.device_flow {
            if let Some(outcome) = try_save_native_cli_identity(config, config_path, opts)? {
                return Ok(outcome);
            }
        }
        return Err(missing_client_id_error(opts.provider, spec.client_id_env));
    };

    let device_auth =
        request_device_code(&device_code_url, &client_id, &spec.scope, opts.timeout_secs)?;

    let browser_url = device_auth
        .verification_uri_complete
        .as_deref()
        .unwrap_or(&device_auth.verification_uri);
    {
        let mut stderr = io::stderr().lock();
        if opts.no_browser {
            let _ = writeln!(stderr, "CBASH_DEVICE_CODE={}", device_auth.user_code);
            let _ = writeln!(
                stderr,
                "CBASH_VERIFICATION_URI={}",
                device_auth.verification_uri
            );
            let _ = writeln!(
                stderr,
                "Open {} and enter code: {}",
                device_auth.verification_uri, device_auth.user_code
            );
        } else {
            let opened = open_browser(browser_url);
            if opened {
                let _ = writeln!(
                    stderr,
                    "Opened browser for {} sign-in. Open {} and enter code: {}",
                    opts.provider, device_auth.verification_uri, device_auth.user_code
                );
            } else {
                let _ = writeln!(
                    stderr,
                    "Open {} and enter code: {}",
                    device_auth.verification_uri, device_auth.user_code
                );
            }
        }
        let _ = stderr.flush();
    }

    let token = poll_device_token(&spec.token_url, &client_id, &device_auth, opts.timeout_secs)?;

    complete_oauth_login(
        config,
        config_path,
        state_dir,
        opts,
        &spec,
        &token,
        AuthMethod::DeviceFlow,
    )
}

fn run_oauth_pkce_login(
    config: &mut Config,
    config_path: &Path,
    state_dir: &Path,
    opts: &LoginOptions,
    spec: OAuthEndpointSpec,
) -> Result<LoginOutcome, SpecError> {
    let client_id = resolve_client_id(opts, &spec, config);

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
                client_id,
                authorize_url: Some(spec.authorize_url),
                device_code_url: None,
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
        let no_custom_urls = opts.authorize_url.is_none()
            && opts.device_code_url.is_none()
            && opts.token_url.is_none();
        if no_custom_urls {
            if let Some(outcome) = try_save_native_cli_identity(config, config_path, opts)? {
                return Ok(outcome);
            }
        }
        return Err(missing_client_id_error(opts.provider, spec.client_id_env));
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

    complete_oauth_login(
        config,
        config_path,
        state_dir,
        opts,
        &spec,
        &token,
        AuthMethod::OAuthPkce,
    )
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
            if !is_default_claude_dir(config_dir, None) {
                env_map.insert("CLAUDE_CONFIG_DIR".to_string(), dir_str);
            }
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
            let probe =
                |use_env: bool| -> Option<(Option<String>, Option<String>, Option<String>)> {
                    let mut cmd = Command::new("claude");
                    cmd.args(["auth", "status", "--json"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null());
                    if use_env {
                        cmd.env("CLAUDE_CONFIG_DIR", config_dir);
                    } else {
                        cmd.env_remove("CLAUDE_CONFIG_DIR");
                    }
                    let out = cmd.output().ok()?;
                    if !out.status.success() {
                        return None;
                    }
                    let val = serde_json::from_slice::<Value>(&out.stdout).ok()?;
                    if val.get("loggedIn").and_then(Value::as_bool) == Some(false) {
                        return None;
                    }
                    let account = val.get("account").unwrap_or(&val);
                    Some(extract_identity_from_userinfo(account))
                };

            if is_default_claude_dir(config_dir, None) {
                if let Some(id) = probe(false) {
                    if id.0.is_some() || id.1.is_some() || id.2.is_some() {
                        return id;
                    }
                }
            }
            probe(true).unwrap_or((None, None, None))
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
                client_id: None,
                authorize_url: None,
                device_code_url: None,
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
    if opts.provider == ProviderKind::Claude && !env_map.contains_key("CLAUDE_CONFIG_DIR") {
        cmd.env_remove("CLAUDE_CONFIG_DIR");
    }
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
    let config_oauth = config.oauth.get(opts.provider.as_str()).is_some_and(|c| {
        non_empty_trimmed(c.authorize_url.as_ref()).is_some()
            || non_empty_trimmed(c.device_code_url.as_ref()).is_some()
            || non_empty_trimmed(c.token_url.as_ref()).is_some()
    });
    let explicit_oauth = opts.authorize_url.is_some()
        || opts.device_code_url.is_some()
        || opts.device_flow
        || opts.token_url.is_some()
        || config_oauth;
    if explicit_oauth || default_oauth_spec(opts.provider).is_some() {
        let (spec, mode) = resolve_oauth_spec_and_mode(opts, config)?;
        match mode {
            OAuthFlowMode::DeviceFlow => {
                run_device_flow(config, config_path, state_dir, opts, spec)
            }
            OAuthFlowMode::Pkce => run_oauth_pkce_login(config, config_path, state_dir, opts, spec),
        }
    } else if supports_vendor_cli_login(opts.provider) {
        run_vendor_cli_login(config, config_path, opts)
    } else {
        Err(SpecError::Unsupported(format!(
            "provider '{}' does not support interactive login; configure an API key or pass --authorize-url and --token-url",
            opts.provider
        )))
    }
}

const LOGIN_ALL_CANDIDATES: [ProviderKind; 8] = [
    ProviderKind::OpenResearch,
    ProviderKind::Huggingface,
    ProviderKind::Openrouter,
    ProviderKind::Gemini,
    ProviderKind::Claude,
    ProviderKind::Codex,
    ProviderKind::Opencode,
    ProviderKind::Grok,
];

#[derive(Debug, Clone)]
pub struct LoginAllOptions {
    pub force: bool,
    pub only: Vec<ProviderKind>,
    pub skip: Vec<ProviderKind>,
    pub explicit_tier: Option<AccountTier>,
    pub timeout_secs: u64,
    pub no_browser: bool,
    pub dry_run: bool,
    pub quiet: bool,
    pub json_output: bool,
}

impl Default for LoginAllOptions {
    fn default() -> Self {
        Self {
            force: false,
            only: Vec::new(),
            skip: Vec::new(),
            explicit_tier: None,
            timeout_secs: 180,
            no_browser: false,
            dry_run: false,
            quiet: false,
            json_output: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginAllAction {
    Ready,
    AlreadySignedIn,
    SkippedUnavailable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginAllTarget {
    pub profile: String,
    pub provider: ProviderKind,
    pub auth_method: AuthMethod,
    pub action: LoginAllAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginAllItemStatus {
    SignedIn,
    DryRun,
    AlreadySignedIn,
    Skipped,
    Failed,
}

impl LoginAllItemStatus {
    pub const fn label(self) -> &'static str {
        match self {
            LoginAllItemStatus::SignedIn => "signed in",
            LoginAllItemStatus::DryRun => "dry-run",
            LoginAllItemStatus::AlreadySignedIn => "already signed in",
            LoginAllItemStatus::Skipped => "skipped",
            LoginAllItemStatus::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LoginAllItemResult {
    pub profile: String,
    pub provider: ProviderKind,
    pub auth_method: AuthMethod,
    pub status: LoginAllItemStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_tier: Option<AccountTier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_storage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u8>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LoginAllSummary {
    pub total: usize,
    pub signed_in: usize,
    pub dry_run: usize,
    pub already_signed_in: usize,
    pub skipped: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoginAllReport {
    pub dry_run: bool,
    pub force: bool,
    pub summary: LoginAllSummary,
    pub results: Vec<LoginAllItemResult>,
}

fn planned_oauth_method(provider: ProviderKind, config: &Config) -> AuthMethod {
    let has_default_device_url = default_oauth_spec(provider)
        .and_then(|spec| spec.device_code_url)
        .is_some();
    let cfg = config.oauth.get(provider.as_str());
    let use_device_flow =
        if non_empty_trimmed(cfg.and_then(|c| c.device_code_url.as_ref())).is_some() {
            true
        } else if non_empty_trimmed(cfg.and_then(|c| c.authorize_url.as_ref())).is_some() {
            false
        } else {
            has_default_device_url
        };
    if use_device_flow {
        AuthMethod::DeviceFlow
    } else {
        AuthMethod::OAuthPkce
    }
}

fn resolve_provider_client_id<F>(
    provider: ProviderKind,
    config: &Config,
    env_lookup: &F,
) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    let spec = default_oauth_spec(provider)?;
    let env_val = env_lookup(spec.client_id_env);
    let config_val = config
        .oauth
        .get(provider.as_str())
        .and_then(|o| o.client_id.as_deref());
    resolve_client_id_from(None, env_val.as_deref(), config_val, spec.builtin_client_id)
}

fn evaluate_target_readiness<F>(
    provider: ProviderKind,
    existing: Option<&ProfileConfig>,
    config: &Config,
    index: &PathIndex,
    env_lookup: &F,
) -> (AuthMethod, LoginAllAction)
where
    F: Fn(&str) -> Option<String>,
{
    match provider {
        ProviderKind::OpenResearch => {
            let oauth_method = planned_oauth_method(provider, config);
            if resolve_provider_client_id(provider, config, env_lookup).is_some() {
                (oauth_method, LoginAllAction::Ready)
            } else if index.contains("gh") {
                (AuthMethod::VendorCli, LoginAllAction::Ready)
            } else {
                (
                    oauth_method,
                    LoginAllAction::SkippedUnavailable {
                        reason: "no OAuth client ID (set CBASH_GITHUB_CLIENT_ID) and 'gh' CLI not found on PATH".to_string(),
                    },
                )
            }
        }
        ProviderKind::Huggingface => {
            let oauth_method = planned_oauth_method(provider, config);
            if resolve_provider_client_id(provider, config, env_lookup).is_some() {
                (oauth_method, LoginAllAction::Ready)
            } else if index.contains("hf") {
                (AuthMethod::VendorCli, LoginAllAction::Ready)
            } else {
                (
                    oauth_method,
                    LoginAllAction::SkippedUnavailable {
                        reason: "no OAuth client ID (set CBASH_HF_CLIENT_ID) and 'hf' CLI not found on PATH".to_string(),
                    },
                )
            }
        }
        ProviderKind::Openrouter => (
            planned_oauth_method(provider, config),
            LoginAllAction::Ready,
        ),
        ProviderKind::Gemini => {
            let oauth_method = planned_oauth_method(provider, config);
            let bin = existing
                .and_then(|p| p.binary.as_deref())
                .unwrap_or(descriptor(ProviderKind::Gemini).default_binary);
            if resolve_provider_client_id(provider, config, env_lookup).is_some() {
                (oauth_method, LoginAllAction::Ready)
            } else if index.contains(bin) {
                (AuthMethod::VendorCli, LoginAllAction::Ready)
            } else {
                (
                    oauth_method,
                    LoginAllAction::SkippedUnavailable {
                        reason: format!(
                            "no OAuth client ID (set CBASH_GOOGLE_CLIENT_ID) and '{bin}' CLI not found on PATH"
                        ),
                    },
                )
            }
        }
        ProviderKind::Claude
        | ProviderKind::Codex
        | ProviderKind::Opencode
        | ProviderKind::Grok => {
            let bin = existing
                .and_then(|p| p.binary.as_deref())
                .unwrap_or(descriptor(provider).default_binary);
            if index.contains(bin) {
                (AuthMethod::VendorCli, LoginAllAction::Ready)
            } else {
                (
                    AuthMethod::VendorCli,
                    LoginAllAction::SkippedUnavailable {
                        reason: format!("'{bin}' CLI not found on PATH"),
                    },
                )
            }
        }
        _ => (
            AuthMethod::EnvToken,
            LoginAllAction::SkippedUnavailable {
                reason: format!("provider '{provider}' does not support interactive login"),
            },
        ),
    }
}

fn plan_login_all_with_env<F>(
    config: &Config,
    index: &PathIndex,
    opts: &LoginAllOptions,
    env_lookup: F,
) -> Vec<LoginAllTarget>
where
    F: Fn(&str) -> Option<String>,
{
    let mut targets = Vec::new();
    let mut seen_profiles: HashSet<String> = HashSet::new();

    for provider in LOGIN_ALL_CANDIDATES {
        if !opts.only.is_empty() && !opts.only.contains(&provider) {
            continue;
        }
        if opts.skip.contains(&provider) {
            continue;
        }

        let configured: Vec<(&String, &ProfileConfig)> = config
            .profiles
            .iter()
            .filter(|(_, prof)| prof.provider == provider)
            .collect();

        if configured.is_empty() {
            let profile_id = format!("{}-default", provider.as_str());
            if !seen_profiles.insert(profile_id.clone()) {
                continue;
            }
            let (auth_method, action) =
                evaluate_target_readiness(provider, None, config, index, &env_lookup);
            targets.push(LoginAllTarget {
                profile: profile_id,
                provider,
                auth_method,
                action,
            });
        } else {
            for (profile_id, profile_cfg) in configured {
                if !seen_profiles.insert(profile_id.clone()) {
                    continue;
                }
                let (auth_method, action) = if let Some(identity) = profile_cfg.identity.as_ref() {
                    if !opts.force {
                        (identity.auth_method, LoginAllAction::AlreadySignedIn)
                    } else {
                        evaluate_target_readiness(
                            provider,
                            Some(profile_cfg),
                            config,
                            index,
                            &env_lookup,
                        )
                    }
                } else {
                    evaluate_target_readiness(
                        provider,
                        Some(profile_cfg),
                        config,
                        index,
                        &env_lookup,
                    )
                };
                targets.push(LoginAllTarget {
                    profile: profile_id.clone(),
                    provider,
                    auth_method,
                    action,
                });
            }
        }
    }

    targets
}

pub fn plan_login_all(
    config: &Config,
    index: &PathIndex,
    opts: &LoginAllOptions,
) -> Vec<LoginAllTarget> {
    plan_login_all_with_env(config, index, opts, |key| env::var(key).ok())
}

pub fn login_all_providers(
    config: &mut Config,
    config_path: &Path,
    state_dir: &Path,
    index: &PathIndex,
    opts: &LoginAllOptions,
) -> (LoginAllReport, ExitCode) {
    let targets = plan_login_all(config, index, opts);
    let ready_total = targets
        .iter()
        .filter(|t| matches!(t.action, LoginAllAction::Ready))
        .count();
    let mut ready_index = 0usize;
    let mut results = Vec::with_capacity(targets.len());
    let mut summary = LoginAllSummary {
        total: targets.len(),
        ..LoginAllSummary::default()
    };
    let mut first_failure: Option<ExitCode> = None;
    let use_color_err = brand::color_enabled_stderr();

    for target in targets {
        match target.action {
            LoginAllAction::AlreadySignedIn => {
                summary.already_signed_in += 1;
                let existing = config.profiles.get(&target.profile);
                let identity = existing.and_then(|p| p.identity.as_ref());
                results.push(LoginAllItemResult {
                    profile: target.profile,
                    provider: target.provider,
                    auth_method: target.auth_method,
                    status: LoginAllItemStatus::AlreadySignedIn,
                    account_tier: existing.map(|p| p.account_tier),
                    user_name: identity.and_then(|i| i.user_name.clone()),
                    user_email: identity.and_then(|i| i.user_email.clone()),
                    token_storage: None,
                    reason: Some("already signed in (pass --force to re-authenticate)".to_string()),
                    error: None,
                    exit_code: None,
                });
            }
            LoginAllAction::SkippedUnavailable { reason } => {
                summary.skipped += 1;
                results.push(LoginAllItemResult {
                    profile: target.profile,
                    provider: target.provider,
                    auth_method: target.auth_method,
                    status: LoginAllItemStatus::Skipped,
                    account_tier: None,
                    user_name: None,
                    user_email: None,
                    token_storage: None,
                    reason: Some(reason),
                    error: None,
                    exit_code: None,
                });
            }
            LoginAllAction::Ready => {
                if opts.dry_run {
                    summary.dry_run += 1;
                    let account_tier = config
                        .profiles
                        .get(&target.profile)
                        .map(|p| p.account_tier)
                        .or(opts.explicit_tier);
                    results.push(LoginAllItemResult {
                        profile: target.profile,
                        provider: target.provider,
                        auth_method: target.auth_method,
                        status: LoginAllItemStatus::DryRun,
                        account_tier,
                        user_name: None,
                        user_email: None,
                        token_storage: None,
                        reason: Some(format!("ready via {}", target.auth_method)),
                        error: None,
                        exit_code: None,
                    });
                    continue;
                }

                ready_index += 1;
                if !opts.json_output {
                    let mut stderr = io::stderr().lock();
                    let _ = writeln!(
                        stderr,
                        "{} {} {}",
                        brand::amber(&format!("[{ready_index}/{ready_total}]"), use_color_err),
                        brand::bold(&target.profile, use_color_err),
                        brand::muted(
                            &format!("({} / {})", target.provider, target.auth_method),
                            use_color_err
                        )
                    );
                    let _ = stderr.flush();
                }

                let single_opts = LoginOptions {
                    provider: target.provider,
                    profile_id: target.profile.clone(),
                    explicit_tier: opts.explicit_tier,
                    client_id: None,
                    authorize_url: None,
                    device_code_url: None,
                    device_flow: false,
                    token_url: None,
                    userinfo_url: None,
                    scope: None,
                    redirect_port: 0,
                    timeout_secs: opts.timeout_secs,
                    no_browser: opts.no_browser,
                    dry_run: false,
                    json_output: opts.json_output,
                };

                match login_provider(config, config_path, state_dir, &single_opts) {
                    Ok(outcome) => {
                        summary.signed_in += 1;
                        results.push(LoginAllItemResult {
                            profile: outcome.profile,
                            provider: outcome.provider,
                            auth_method: outcome.auth_method,
                            status: LoginAllItemStatus::SignedIn,
                            account_tier: Some(outcome.account_tier),
                            user_name: outcome.user_name,
                            user_email: outcome.user_email,
                            token_storage: outcome.token_storage,
                            reason: None,
                            error: None,
                            exit_code: Some(ExitCode::Ok.code()),
                        });
                    }
                    Err(err) => {
                        summary.failed += 1;
                        let code = err.exit_code();
                        first_failure.get_or_insert(code);
                        results.push(LoginAllItemResult {
                            profile: target.profile,
                            provider: target.provider,
                            auth_method: target.auth_method,
                            status: LoginAllItemStatus::Failed,
                            account_tier: None,
                            user_name: None,
                            user_email: None,
                            token_storage: None,
                            reason: None,
                            error: Some(err.to_string()),
                            exit_code: Some(code.code()),
                        });
                    }
                }
            }
        }
    }

    let report = LoginAllReport {
        dry_run: opts.dry_run,
        force: opts.force,
        summary,
        results,
    };
    (report, first_failure.unwrap_or(ExitCode::Ok))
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

    #[test]
    fn client_id_four_tier_precedence_and_empty_filtering() {
        assert_eq!(
            resolve_client_id_from(
                Some("cli-id"),
                Some("env-id"),
                Some("cfg-id"),
                Some("builtin-id")
            ),
            Some("cli-id".to_string())
        );
        assert_eq!(
            resolve_client_id_from(
                Some("   "),
                Some("env-id"),
                Some("cfg-id"),
                Some("builtin-id")
            ),
            Some("env-id".to_string())
        );
        assert_eq!(
            resolve_client_id_from(None, Some(""), Some("cfg-id"), Some("builtin-id")),
            Some("cfg-id".to_string())
        );
        assert_eq!(
            resolve_client_id_from(None, None, Some("  "), Some("builtin-id")),
            Some("builtin-id".to_string())
        );
        assert_eq!(resolve_client_id_from(None, None, None, Some("  ")), None);
        assert_eq!(resolve_client_id_from(None, None, None, None), None);
    }

    #[test]
    fn oauth_config_overrides_endpoints_scope_and_client_id_below_cli_flags() {
        use crate::config::OAuthClientConfig;

        let mut cfg = Config::default();
        cfg.oauth.insert(
            "gemini".to_string(),
            OAuthClientConfig {
                client_id: Some("cfg-google-id".to_string()),
                authorize_url: Some("https://idp.example/auth".to_string()),
                device_code_url: None,
                token_url: Some("https://idp.example/token".to_string()),
                userinfo_url: Some("https://idp.example/userinfo".to_string()),
                scope: Some("openid email".to_string()),
            },
        );

        let base_opts = LoginOptions {
            provider: ProviderKind::Gemini,
            profile_id: "gemini-default".to_string(),
            explicit_tier: None,
            client_id: None,
            authorize_url: None,
            device_code_url: None,
            device_flow: false,
            token_url: None,
            userinfo_url: None,
            scope: None,
            redirect_port: 0,
            timeout_secs: 60,
            no_browser: true,
            dry_run: true,
            json_output: true,
        };

        let spec = resolve_oauth_spec(&base_opts, &cfg).expect("resolve from config");
        assert_eq!(spec.client_id_env, "CBASH_GOOGLE_CLIENT_ID");
        assert_eq!(spec.authorize_url, "https://idp.example/auth");
        assert_eq!(spec.token_url, "https://idp.example/token");
        assert_eq!(
            spec.userinfo_url.as_deref(),
            Some("https://idp.example/userinfo")
        );
        assert_eq!(spec.scope, "openid email");
        assert_eq!(
            resolve_client_id_from(
                base_opts.client_id.as_deref(),
                None,
                cfg.oauth.get("gemini").and_then(|o| o.client_id.as_deref()),
                spec.builtin_client_id,
            ),
            Some("cfg-google-id".to_string())
        );

        let mut cli_opts = base_opts;
        cli_opts.client_id = Some("cli-google-id".to_string());
        cli_opts.authorize_url = Some("https://cli.example/auth".to_string());
        cli_opts.token_url = Some("https://cli.example/token".to_string());
        cli_opts.userinfo_url = Some("https://cli.example/userinfo".to_string());
        cli_opts.scope = Some("openid".to_string());

        let cli_spec = resolve_oauth_spec(&cli_opts, &cfg).expect("cli overrides config");
        assert_eq!(cli_spec.authorize_url, "https://cli.example/auth");
        assert_eq!(cli_spec.token_url, "https://cli.example/token");
        assert_eq!(
            cli_spec.userinfo_url.as_deref(),
            Some("https://cli.example/userinfo")
        );
        assert_eq!(cli_spec.scope, "openid");
        assert_eq!(
            resolve_client_id(&cli_opts, &cli_spec, &cfg),
            Some("cli-google-id".to_string())
        );
    }

    #[test]
    fn default_oauth_specs_name_exact_env_vars_and_openrouter_requires_no_client_id() {
        let gemini = default_oauth_spec(ProviderKind::Gemini).unwrap();
        assert_eq!(gemini.client_id_env, "CBASH_GOOGLE_CLIENT_ID");
        assert!(gemini.device_code_url.is_none());
        assert!(!gemini.openrouter_pkce);

        let hf = default_oauth_spec(ProviderKind::Huggingface).unwrap();
        assert_eq!(hf.client_id_env, "CBASH_HF_CLIENT_ID");
        assert!(hf.device_code_url.is_none());
        assert!(!hf.openrouter_pkce);

        let or = default_oauth_spec(ProviderKind::OpenResearch).unwrap();
        assert_eq!(or.client_id_env, "CBASH_GITHUB_CLIENT_ID");
        assert_eq!(
            or.device_code_url.as_deref(),
            Some("https://github.com/login/device/code")
        );
        assert!(!or.openrouter_pkce);

        let openrouter = default_oauth_spec(ProviderKind::Openrouter).unwrap();
        assert!(openrouter.device_code_url.is_none());
        assert!(openrouter.openrouter_pkce);
    }

    #[test]
    fn open_research_resolves_to_device_flow_by_default_and_falls_back_to_pkce_with_authorize_url()
    {
        let mut cfg = Config::default();
        let dummy_path = PathBuf::from("/tmp/cbash-unit-unused.toml");
        let dummy_state = PathBuf::from("/tmp");

        let default_opts = LoginOptions {
            provider: ProviderKind::OpenResearch,
            profile_id: "open-research-default".to_string(),
            explicit_tier: None,
            client_id: Some("Iv1.testclientid".to_string()),
            authorize_url: None,
            device_code_url: None,
            device_flow: false,
            token_url: None,
            userinfo_url: None,
            scope: None,
            redirect_port: 0,
            timeout_secs: 60,
            no_browser: true,
            dry_run: true,
            json_output: true,
        };

        let device_outcome =
            login_provider(&mut cfg, &dummy_path, &dummy_state, &default_opts).unwrap();
        assert_eq!(device_outcome.auth_method, AuthMethod::DeviceFlow);
        assert_eq!(device_outcome.auth_method.as_str(), "device_flow");
        assert!(device_outcome.dry_run);
        let device_plan = device_outcome.plan.expect("device dry-run plan");
        assert_eq!(device_plan.method, AuthMethod::DeviceFlow);
        assert_eq!(
            device_plan.device_code_url.as_deref(),
            Some("https://github.com/login/device/code")
        );
        assert_eq!(
            device_plan.token_url.as_deref(),
            Some("https://github.com/login/oauth/access_token")
        );
        assert_eq!(
            device_plan.userinfo_url.as_deref(),
            Some("https://api.github.com/user")
        );
        assert_eq!(device_plan.client_id.as_deref(), Some("Iv1.testclientid"));
        assert!(device_plan.authorize_url.is_none());
        assert!(device_plan.pkce_method.is_none());
        assert!(device_plan.redirect_uri_pattern.is_none());

        let mut pkce_opts = default_opts;
        pkce_opts.authorize_url = Some("https://oidc.example/authorize".to_string());
        let pkce_outcome = login_provider(&mut cfg, &dummy_path, &dummy_state, &pkce_opts).unwrap();
        assert_eq!(pkce_outcome.auth_method, AuthMethod::OAuthPkce);
        let pkce_plan = pkce_outcome.plan.expect("pkce dry-run plan");
        assert_eq!(pkce_plan.method, AuthMethod::OAuthPkce);
        assert_eq!(
            pkce_plan.authorize_url.as_deref(),
            Some("https://oidc.example/authorize")
        );
        assert!(pkce_plan.device_code_url.is_none());
        assert_eq!(pkce_plan.pkce_method.as_deref(), Some("S256"));
        assert!(pkce_plan.redirect_uri_pattern.is_some());
    }

    #[test]
    fn device_flow_interval_and_slow_down_helpers() {
        assert_eq!(device_poll_interval(None), Duration::from_secs(5));
        assert_eq!(device_poll_interval(Some(0)), Duration::from_millis(20));
        assert_eq!(device_poll_interval(Some(1)), Duration::from_secs(1));
        assert_eq!(device_poll_interval(Some(7)), Duration::from_secs(7));

        assert_eq!(
            next_slow_down_interval(Duration::from_secs(5), None),
            Duration::from_secs(10)
        );
        assert_eq!(
            next_slow_down_interval(Duration::from_secs(5), Some(12)),
            Duration::from_secs(12)
        );
        assert_eq!(
            next_slow_down_interval(Duration::from_millis(20), None),
            Duration::from_secs(5)
        );
    }

    #[test]
    fn missing_client_id_error_is_config_error_with_actionable_guidance() {
        for (provider, env_var) in [
            (ProviderKind::Gemini, "CBASH_GOOGLE_CLIENT_ID"),
            (ProviderKind::Huggingface, "CBASH_HF_CLIENT_ID"),
            (ProviderKind::OpenResearch, "CBASH_GITHUB_CLIENT_ID"),
        ] {
            let err = missing_client_id_error(provider, env_var);
            match &err {
                SpecError::Config(msg) => {
                    assert!(msg.contains(env_var), "missing {env_var}: {msg}");
                    let section = format!("[oauth.{}]", provider.as_str());
                    assert!(msg.contains(&section), "missing {section}: {msg}");
                    assert!(
                        msg.contains("docs/oauth-app-setup.md"),
                        "missing docs link: {msg}"
                    );
                }
                other => panic!("expected SpecError::Config, got {other:?}"),
            }
        }
    }

    #[test]
    fn parse_hf_whoami_output_handles_json_kv_bare_and_logged_out() {
        let kv = "user:  ricfulop\nfullname: Ric Fulop\nemail: ricfulop@mit.edu\norgs:  mit\n";
        assert_eq!(
            parse_hf_whoami_output(kv),
            Some((
                Some("Ric Fulop".to_string()),
                Some("ricfulop@mit.edu".to_string()),
                None
            ))
        );

        let json_raw = r#"{"name":"openweights","fullname":"Open Weights","email":"ow@gmail.com","id":"hf-7"}"#;
        assert_eq!(
            parse_hf_whoami_output(json_raw),
            Some((
                Some("openweights".to_string()),
                Some("ow@gmail.com".to_string()),
                Some("hf-7".to_string())
            ))
        );

        assert_eq!(
            parse_hf_whoami_output("octocat\n"),
            Some((Some("octocat".to_string()), None, None))
        );

        assert_eq!(parse_hf_whoami_output("Not logged in\n"), None);
    }

    #[test]
    fn callback_html_uses_cbash_black_green_amber_palette_and_logo() {
        let ok_html = callback_html(true, "Signed in to cbash", "Done.");
        assert!(ok_html.contains("#000000"));
        assert!(ok_html.contains("#222222"));
        assert!(ok_html.contains("#00e676"));
        assert!(ok_html.contains("#ffb000"));
        assert!(ok_html.contains("SIGNED IN"));
        assert!(ok_html.contains("CBASH.AI"));
        assert!(ok_html.contains(crate::brand::LOGO_SVG_PATH));
        assert!(!ok_html.contains("#2563eb"));
        assert!(!ok_html.contains("#c8102e"));
        assert!(!ok_html.contains("#0d1117"));

        let err_html = callback_html(false, "Auth failed", "Denied.");
        assert!(err_html.contains("AUTH ERROR"));
        assert!(err_html.contains("#ffb000"));
        assert!(!err_html.contains("#2563eb"));
        assert!(!err_html.contains("#c8102e"));
    }

    fn make_profile(provider: ProviderKind, signed_in: bool) -> ProfileConfig {
        ProfileConfig {
            provider,
            account_tier: AccountTier::Personal,
            model: None,
            binary: None,
            config_dir: None,
            endpoint: None,
            api_key_env: None,
            secret_ref: None,
            permission: None,
            env: BTreeMap::new(),
            extra_args: Vec::new(),
            identity: signed_in.then(|| ProviderIdentity {
                user_name: Some("Ada Lovelace".to_string()),
                user_email: Some("ada@mit.edu".to_string()),
                subject: Some("sub-1".to_string()),
                auth_method: AuthMethod::OAuthPkce,
                signed_in_at: "2026-01-01T00:00:00Z".to_string(),
            }),
        }
    }

    fn create_mock_executable(dir: &Path, name: &str) {
        let path = dir.join(name);
        fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn plan_login_all_skips_already_signed_in_unless_force_is_set() {
        let mut cfg = Config::default();
        cfg.profiles.insert(
            "openrouter-default".to_string(),
            make_profile(ProviderKind::Openrouter, true),
        );

        let empty_index = PathIndex::default();
        let default_opts = LoginAllOptions::default();
        let targets = plan_login_all_with_env(&cfg, &empty_index, &default_opts, |_| None);
        let openrouter = targets
            .iter()
            .find(|t| t.profile == "openrouter-default")
            .expect("openrouter target");
        assert_eq!(openrouter.action, LoginAllAction::AlreadySignedIn);
        assert_eq!(openrouter.auth_method, AuthMethod::OAuthPkce);

        let force_opts = LoginAllOptions {
            force: true,
            ..LoginAllOptions::default()
        };
        let forced = plan_login_all_with_env(&cfg, &empty_index, &force_opts, |_| None);
        let openrouter_forced = forced
            .iter()
            .find(|t| t.profile == "openrouter-default")
            .expect("openrouter forced target");
        assert_eq!(openrouter_forced.action, LoginAllAction::Ready);
        assert_eq!(openrouter_forced.auth_method, AuthMethod::OAuthPkce);
    }

    #[test]
    fn plan_login_all_covers_multiple_isolated_profiles_for_same_provider() {
        let tmp = tempfile::TempDir::new().unwrap();
        create_mock_executable(tmp.path(), "claude");
        let index = PathIndex::from_dirs(vec![tmp.path().to_path_buf()]);

        let mut cfg = Config::default();
        cfg.profiles.insert(
            "claude-personal".to_string(),
            make_profile(ProviderKind::Claude, false),
        );
        cfg.profiles.insert(
            "claude-edu".to_string(),
            make_profile(ProviderKind::Claude, true),
        );
        cfg.profiles.insert(
            "ollama-default".to_string(),
            make_profile(ProviderKind::Ollama, false),
        );

        let opts = LoginAllOptions {
            only: vec![ProviderKind::Claude],
            ..LoginAllOptions::default()
        };
        let targets = plan_login_all_with_env(&cfg, &index, &opts, |_| None);
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].profile, "claude-edu");
        assert_eq!(targets[0].action, LoginAllAction::AlreadySignedIn);
        assert_eq!(targets[1].profile, "claude-personal");
        assert_eq!(targets[1].action, LoginAllAction::Ready);
        assert_eq!(targets[1].auth_method, AuthMethod::VendorCli);
    }

    #[test]
    fn plan_login_all_respects_only_and_skip_filters() {
        let cfg = Config::default();
        let empty_index = PathIndex::default();

        let only_opts = LoginAllOptions {
            only: vec![ProviderKind::Openrouter, ProviderKind::OpenResearch],
            ..LoginAllOptions::default()
        };
        let only_targets = plan_login_all_with_env(&cfg, &empty_index, &only_opts, |_| None);
        let only_providers: Vec<ProviderKind> = only_targets.iter().map(|t| t.provider).collect();
        assert_eq!(
            only_providers,
            vec![ProviderKind::OpenResearch, ProviderKind::Openrouter]
        );

        let combined_opts = LoginAllOptions {
            only: vec![ProviderKind::Openrouter, ProviderKind::OpenResearch],
            skip: vec![ProviderKind::Openrouter],
            ..LoginAllOptions::default()
        };
        let combined = plan_login_all_with_env(&cfg, &empty_index, &combined_opts, |_| None);
        assert_eq!(combined.len(), 1);
        assert_eq!(combined[0].provider, ProviderKind::OpenResearch);
    }

    #[test]
    fn plan_login_all_marks_uninstalled_clis_and_unconfigured_oauth_as_skipped_unavailable() {
        use crate::config::OAuthClientConfig;

        let tmp = tempfile::TempDir::new().unwrap();
        create_mock_executable(tmp.path(), "gh");
        create_mock_executable(tmp.path(), "codex");
        let index = PathIndex::from_dirs(vec![tmp.path().to_path_buf()]);

        let mut cfg = Config::default();
        cfg.oauth.insert(
            "huggingface".to_string(),
            OAuthClientConfig {
                client_id: Some("hf-client-id".to_string()),
                ..OAuthClientConfig::default()
            },
        );

        let targets = plan_login_all_with_env(&cfg, &index, &LoginAllOptions::default(), |_| None);
        let by_provider: BTreeMap<&str, &LoginAllTarget> =
            targets.iter().map(|t| (t.provider.as_str(), t)).collect();

        let open_research = by_provider["open-research"];
        assert_eq!(open_research.action, LoginAllAction::Ready);
        if option_env!("CBASH_PUBLIC_GITHUB_CLIENT_ID")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some()
        {
            assert_eq!(open_research.auth_method, AuthMethod::DeviceFlow);
        } else {
            assert_eq!(open_research.auth_method, AuthMethod::VendorCli);
        }

        let hf = by_provider["huggingface"];
        assert_eq!(hf.action, LoginAllAction::Ready);
        assert_eq!(hf.auth_method, AuthMethod::OAuthPkce);

        let openrouter = by_provider["openrouter"];
        assert_eq!(openrouter.action, LoginAllAction::Ready);
        assert_eq!(openrouter.auth_method, AuthMethod::OAuthPkce);

        let gemini = by_provider["gemini"];
        if option_env!("CBASH_PUBLIC_GOOGLE_CLIENT_ID")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            assert!(
                matches!(gemini.action, LoginAllAction::SkippedUnavailable { .. }),
                "expected gemini SkippedUnavailable, got {:?}",
                gemini.action
            );
        }

        assert_eq!(by_provider["codex"].action, LoginAllAction::Ready);
        assert_eq!(by_provider["codex"].auth_method, AuthMethod::VendorCli);

        for missing_cli in ["claude", "opencode", "grok"] {
            assert!(
                matches!(
                    by_provider[missing_cli].action,
                    LoginAllAction::SkippedUnavailable { .. }
                ),
                "expected {missing_cli} SkippedUnavailable, got {:?}",
                by_provider[missing_cli].action
            );
        }
    }
}
