use crate::domain::{utc_now_rfc3339, PermissionMode, SpecError};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const APP_TOKEN_PREFIX: &str = "cbash_app_";
pub const APP_TOKEN_ENV: &str = "CBASH_APP_TOKEN";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdkGrant {
    pub app: String,
    pub token_hash: String,
    pub token_prefix: String,
    pub profiles: Vec<String>,
    #[serde(default)]
    pub compute_services: Vec<String>,
    pub max_permission: PermissionMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_limit: Option<u64>,
    #[serde(default)]
    pub used_today: u64,
    #[serde(default)]
    pub usage_day: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct GrantsFile {
    version: u32,
    grants: BTreeMap<String, SdkGrant>,
}

pub fn grants_path(state_dir: &Path) -> PathBuf {
    state_dir.join("sdk-grants.json")
}

fn today_utc() -> String {
    utc_now_rfc3339().chars().take(10).collect()
}

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn permission_rank(mode: PermissionMode) -> u8 {
    match mode {
        PermissionMode::Readonly => 0,
        PermissionMode::Ask => 1,
        PermissionMode::Auto => 2,
        PermissionMode::Yolo => 3,
    }
}

fn load_grants_file(state_dir: &Path) -> Result<GrantsFile, SpecError> {
    let path = grants_path(state_dir);
    if !path.is_file() {
        return Ok(GrantsFile {
            version: 1,
            grants: BTreeMap::new(),
        });
    }
    let raw = fs::read_to_string(&path)
        .map_err(|err| SpecError::Config(format!("failed to read {}: {err}", path.display())))?;
    serde_json::from_str(&raw)
        .map_err(|err| SpecError::Config(format!("failed to parse {}: {err}", path.display())))
}

fn save_grants_file(state_dir: &Path, doc: &GrantsFile) -> Result<(), SpecError> {
    fs::create_dir_all(state_dir).map_err(|err| {
        SpecError::Config(format!(
            "failed to create directory {}: {err}",
            state_dir.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
    }

    let path = grants_path(state_dir);
    let body = serde_json::to_vec_pretty(doc)
        .map_err(|err| SpecError::Config(format!("failed to serialize sdk grants: {err}")))?;
    let tmp_path = state_dir.join(format!(".sdk-grants.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&body)?;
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
                let _ = fs::remove_file(&path);
            }
        }
        fs::rename(&tmp_path, &path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(SpecError::Config(format!(
            "failed to write {}: {err}",
            path.display()
        )));
    }
    Ok(())
}

fn validate_app_name(app: &str) -> Result<String, SpecError> {
    let trimmed = app.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(SpecError::Usage(
            "app name must be 1..64 ASCII letters, digits, '.', '-', or '_'".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn grant_app(
    state_dir: &Path,
    app: &str,
    profiles: Vec<String>,
    compute_services: Vec<String>,
    max_permission: PermissionMode,
    daily_limit: Option<u64>,
) -> Result<(SdkGrant, Zeroizing<String>), SpecError> {
    let app_name = validate_app_name(app)?;
    if profiles.is_empty() && compute_services.is_empty() {
        return Err(SpecError::Usage(
            "grant requires at least one --profiles or --compute entry".to_string(),
        ));
    }

    let mut entropy = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(entropy.as_mut());
    let raw_token = Zeroizing::new(format!(
        "{APP_TOKEN_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(entropy.as_ref())
    ));
    let token_hash = sha256_hex(&raw_token);
    let token_prefix: String = raw_token.chars().take(16).collect();

    let grant = SdkGrant {
        app: app_name.clone(),
        token_hash,
        token_prefix,
        profiles,
        compute_services,
        max_permission,
        daily_limit,
        used_today: 0,
        usage_day: today_utc(),
        created_at: utc_now_rfc3339(),
    };

    let mut doc = load_grants_file(state_dir)?;
    doc.version = 1;
    doc.grants.insert(app_name, grant.clone());
    save_grants_file(state_dir, &doc)?;

    Ok((grant, raw_token))
}

pub fn list_grants(state_dir: &Path) -> Result<Vec<SdkGrant>, SpecError> {
    let doc = load_grants_file(state_dir)?;
    let today = today_utc();
    Ok(doc
        .grants
        .into_values()
        .map(|mut g| {
            if g.usage_day != today {
                g.used_today = 0;
                g.usage_day = today.clone();
            }
            g
        })
        .collect())
}

pub fn revoke_app(state_dir: &Path, app: &str) -> Result<bool, SpecError> {
    let app_name = validate_app_name(app)?;
    let mut doc = load_grants_file(state_dir)?;
    let existed = doc.grants.remove(&app_name).is_some();
    if existed {
        save_grants_file(state_dir, &doc)?;
    }
    Ok(existed)
}

pub fn authenticate_token(state_dir: &Path, raw_token: &str) -> Result<SdkGrant, SpecError> {
    let trimmed = raw_token.trim();
    if !trimmed.starts_with(APP_TOKEN_PREFIX) {
        return Err(SpecError::Auth(
            "invalid CBASH_APP_TOKEN (expected cbash_app_... capability token)".to_string(),
        ));
    }
    let candidate_hash = sha256_hex(trimmed);
    let doc = load_grants_file(state_dir)?;
    let mut matched: Option<SdkGrant> = None;
    for grant in doc.grants.values() {
        if ct_eq(&grant.token_hash, &candidate_hash) {
            matched = Some(grant.clone());
        }
    }
    matched.ok_or_else(|| {
        SpecError::Auth(
            "CBASH_APP_TOKEN was revoked or not recognized (re-issue with `cbash sdk grant`)"
                .to_string(),
        )
    })
}

pub fn enforce_and_record_run(
    state_dir: &Path,
    raw_token: &str,
    profile_id: &str,
    requested_permission: Option<PermissionMode>,
    record_usage: bool,
) -> Result<PermissionMode, SpecError> {
    let grant = authenticate_token(state_dir, raw_token)?;
    if !grant.profiles.iter().any(|p| p == profile_id) {
        return Err(SpecError::PermissionDenied(format!(
            "app '{}' is not granted access to profile '{}' (allowed: {})",
            grant.app,
            profile_id,
            if grant.profiles.is_empty() {
                "none".to_string()
            } else {
                grant.profiles.join(", ")
            }
        )));
    }

    let effective_perm = match requested_permission {
        Some(req) => {
            if permission_rank(req) > permission_rank(grant.max_permission) {
                return Err(SpecError::PermissionDenied(format!(
                    "app '{}' requested permission '{}' which exceeds its grant cap '{}'",
                    grant.app,
                    req.as_str(),
                    grant.max_permission.as_str()
                )));
            }
            req
        }
        None => grant.max_permission,
    };

    let today = today_utc();
    let current_used = if grant.usage_day == today {
        grant.used_today
    } else {
        0
    };
    if let Some(limit) = grant.daily_limit {
        if current_used >= limit {
            return Err(SpecError::RateLimited(format!(
                "app '{}' reached its daily limit of {limit} turn(s)",
                grant.app
            )));
        }
    }

    if record_usage {
        let mut doc = load_grants_file(state_dir)?;
        if let Some(entry) = doc.grants.get_mut(&grant.app) {
            if entry.usage_day != today {
                entry.usage_day = today;
                entry.used_today = 0;
            }
            entry.used_today = entry.used_today.saturating_add(1);
            let _ = save_grants_file(state_dir, &doc);
        }
    }

    Ok(effective_perm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ExitCode;
    use tempfile::TempDir;

    #[test]
    fn grant_enforces_profile_scope_permission_cap_daily_limit_and_revocation() {
        let tmp = TempDir::new().unwrap();
        let (grant, token) = grant_app(
            tmp.path(),
            "cursor-agent",
            vec!["claude".to_string(), "free-openrouter".to_string()],
            vec![],
            PermissionMode::Readonly,
            Some(2),
        )
        .unwrap();

        assert!(token.starts_with(APP_TOKEN_PREFIX));
        // Raw token must never appear on disk.
        let on_disk = fs::read_to_string(grants_path(tmp.path())).unwrap();
        assert!(!on_disk.contains(token.as_str()));
        assert!(on_disk.contains(&grant.token_hash));

        // Disallowed profile rejected with PermissionDenied (15).
        let err = enforce_and_record_run(tmp.path(), &token, "claude-2", None, false).unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::PermissionDenied);

        // Escalated permission rejected with PermissionDenied (15).
        let err = enforce_and_record_run(
            tmp.path(),
            &token,
            "claude",
            Some(PermissionMode::Yolo),
            false,
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::PermissionDenied);

        // Allowed profile defaults to grant cap (readonly) and counts against daily limit.
        let p1 = enforce_and_record_run(tmp.path(), &token, "claude", None, true).unwrap();
        assert_eq!(p1, PermissionMode::Readonly);
        let p2 = enforce_and_record_run(tmp.path(), &token, "free-openrouter", None, true).unwrap();
        assert_eq!(p2, PermissionMode::Readonly);

        // 3rd call hits daily limit (exit 12 RateLimited).
        let err = enforce_and_record_run(tmp.path(), &token, "claude", None, true).unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::RateLimited);

        // Revoking immediately invalidates token (exit 11 AuthError).
        assert!(revoke_app(tmp.path(), "cursor-agent").unwrap());
        let err = authenticate_token(tmp.path(), &token).unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::AuthError);
    }
}
