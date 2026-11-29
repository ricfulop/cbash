use crate::domain::{SpecError, TOOL_VERSION};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use uuid::Uuid;

pub const DEFAULT_RELEASE_API_URL: &str =
    "https://api.github.com/repos/ricfulop/cbash/releases/latest";
pub const DEFAULT_DOWNLOAD_BASE: &str = "https://github.com/ricfulop/cbash/releases/download";

const API_TIMEOUT_SECS: u64 = 15;
const DOWNLOAD_TIMEOUT_SECS: u64 = 60;
const MAX_API_BYTES: usize = 2 * 1024 * 1024;
const MAX_CHECKSUMS_BYTES: usize = 1024 * 1024;
const MAX_ARCHIVE_BYTES: usize = 50 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct UpdateOptions {
    pub check_only: bool,
    pub version: Option<String>,
    pub force: bool,
    pub dry_run: bool,
    pub target_path: Option<PathBuf>,
    pub api_url: Option<String>,
    pub download_base: Option<String>,
    pub current_version_override: Option<String>,
    pub allow_unsafe_url: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    UpToDate,
    UpdateAvailable,
    Updated,
    DryRun,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateReport {
    pub current_version: String,
    pub latest_version: String,
    pub target: String,
    pub archive_url: String,
    pub checksums_url: String,
    pub install_path: String,
    pub sha256_verified: bool,
    pub sha256: Option<String>,
    pub status: UpdateStatus,
    pub message: String,
}

pub fn release_target_for(os: &str, arch: &str) -> Option<(&'static str, &'static str)> {
    match (os, arch) {
        ("macos", "aarch64") => Some(("aarch64-apple-darwin", "tar.gz")),
        ("macos", "x86_64") => Some(("x86_64-apple-darwin", "tar.gz")),
        ("linux", "x86_64") => Some(("x86_64-unknown-linux-gnu", "tar.gz")),
        ("linux", "aarch64") => Some(("aarch64-unknown-linux-gnu", "tar.gz")),
        ("windows", "x86_64") => Some(("x86_64-pc-windows-msvc", "zip")),
        _ => None,
    }
}

fn split_semver_parts(tag: &str) -> (&str, Option<&str>) {
    let trimmed = tag.trim();
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let without_build = without_v.split('+').next().unwrap_or(without_v);
    match without_build.split_once('-') {
        Some((base, pre)) if !pre.is_empty() => (base, Some(pre)),
        Some((base, _)) => (base, None),
        None => (without_build, None),
    }
}

pub fn parse_semver(tag: &str) -> Option<(u64, u64, u64)> {
    let (base, _) = split_semver_parts(tag);
    let mut parts = base.split('.');
    let major_str = parts.next()?;
    let minor_str = parts.next()?;
    let patch_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let parse_component = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u64>().ok()
    };
    Some((
        parse_component(major_str)?,
        parse_component(minor_str)?,
        parse_component(patch_str)?,
    ))
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    let (Some(cand_ver), Some(curr_ver)) = (parse_semver(candidate), parse_semver(current)) else {
        return false;
    };
    if cand_ver != curr_ver {
        return cand_ver > curr_ver;
    }
    let (_, cand_pre) = split_semver_parts(candidate);
    let (_, curr_pre) = split_semver_parts(current);
    curr_pre.is_some() && cand_pre.is_none()
}

pub fn normalize_tag(version: &str) -> String {
    let trimmed = version.trim();
    if let Some(rest) = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
    {
        format!("v{rest}")
    } else {
        format!("v{trimmed}")
    }
}

pub fn parse_checksum_for(checksums_text: &str, archive_name: &str) -> Option<String> {
    for raw_line in checksums_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace());
        let Some(hash) = parts.next().map(str::trim) else {
            continue;
        };
        let Some(rest) = parts.next().map(str::trim_start) else {
            continue;
        };
        let filename = rest.strip_prefix('*').unwrap_or(rest);
        let filename = filename.strip_prefix("./").unwrap_or(filename);
        if filename == archive_name
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn validate_tag(tag: &str) -> Result<(), SpecError> {
    let trimmed = tag.trim();
    if trimmed.is_empty()
        || trimmed == "v"
        || trimmed.contains("..")
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#'))
    {
        return Err(SpecError::Usage(format!(
            "invalid release version tag '{tag}'"
        )));
    }
    Ok(())
}

fn user_agent() -> String {
    format!("cbash/{TOOL_VERSION}")
}

fn http_get_bytes(
    url: &str,
    accept: Option<&str>,
    timeout_secs: u64,
    max_bytes: usize,
) -> Result<Vec<u8>, SpecError> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_secs))
        .build();
    let mut req = agent.get(url).set("User-Agent", &user_agent());
    if let Some(value) = accept {
        req = req.set("Accept", value);
    }

    let resp = match req.call() {
        Ok(resp) => resp,
        Err(ureq::Error::Status(status, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            let detail = body.trim();
            let msg = if detail.is_empty() {
                format!("HTTP {status} fetching {url}")
            } else {
                format!("HTTP {status} fetching {url}: {detail}")
            };
            if status == 429
                || (status == 403 && detail.to_ascii_lowercase().contains("rate limit"))
            {
                return Err(SpecError::RateLimited(msg));
            }
            return Err(SpecError::Network(msg));
        }
        Err(ureq::Error::Transport(transport)) => {
            let msg = format!("failed to fetch {url}: {transport}");
            let lower = msg.to_ascii_lowercase();
            if lower.contains("timed out") || lower.contains("timeout") {
                return Err(SpecError::Timeout(msg));
            }
            return Err(SpecError::Network(msg));
        }
    };

    let mut bytes = Vec::new();
    let mut reader = resp.into_reader().take((max_bytes + 1) as u64);
    reader
        .read_to_end(&mut bytes)
        .map_err(|err| SpecError::Network(format!("failed reading response from {url}: {err}")))?;
    if bytes.len() > max_bytes {
        return Err(SpecError::Network(format!(
            "response from {url} exceeded {max_bytes}-byte safety limit"
        )));
    }
    Ok(bytes)
}

fn fetch_latest_tag(api_url: &str) -> Result<String, SpecError> {
    let bytes = http_get_bytes(
        api_url,
        Some("application/vnd.github+json"),
        API_TIMEOUT_SECS,
        MAX_API_BYTES,
    )?;
    let doc: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|err| SpecError::Network(format!("invalid release JSON from {api_url}: {err}")))?;
    let raw_tag = doc
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            SpecError::Network(format!(
                "release JSON from {api_url} is missing string field 'tag_name'"
            ))
        })?;
    let tag = normalize_tag(raw_tag);
    validate_tag(&tag)?;
    Ok(tag)
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new() -> Result<Self, SpecError> {
        let path = env::temp_dir().join(format!("cbash-update-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).map_err(|err| {
            SpecError::General(format!(
                "failed to create temporary update directory {}: {err}",
                path.display()
            ))
        })?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn extract_archive(archive_path: &Path, extract_dir: &Path, ext: &str) -> Result<(), SpecError> {
    fs::create_dir_all(extract_dir).map_err(|err| {
        SpecError::General(format!(
            "failed to create extraction directory {}: {err}",
            extract_dir.display()
        ))
    })?;

    let output = match ext {
        "tar.gz" => Command::new("tar")
            .arg("-xzf")
            .arg(archive_path)
            .arg("-C")
            .arg(extract_dir)
            .output()
            .map_err(|err| SpecError::General(format!("failed to invoke tar: {err}")))?,
        "zip" => {
            #[cfg(windows)]
            {
                let archive_esc = archive_path.display().to_string().replace('\'', "''");
                let dest_esc = extract_dir.display().to_string().replace('\'', "''");
                let script = format!(
                    "$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.IO.Compression.FileSystem; if (Test-Path -LiteralPath '{dest_esc}') {{ Remove-Item -LiteralPath '{dest_esc}' -Recurse -Force }}; [System.IO.Compression.ZipFile]::ExtractToDirectory('{archive_esc}', '{dest_esc}')"
                );
                Command::new("powershell")
                    .args(["-NoProfile", "-Command", &script])
                    .output()
                    .map_err(|err| {
                        SpecError::General(format!(
                            "failed to invoke powershell ZipFile extraction: {err}"
                        ))
                    })?
            }
            #[cfg(not(windows))]
            {
                Command::new("unzip")
                    .arg("-oq")
                    .arg(archive_path)
                    .arg("-d")
                    .arg(extract_dir)
                    .output()
                    .map_err(|err| SpecError::General(format!("failed to invoke unzip: {err}")))?
            }
        }
        other => {
            return Err(SpecError::Unsupported(format!(
                "unsupported archive extension '{other}'"
            )));
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SpecError::General(format!(
            "failed to extract {}: {}",
            archive_path.display(),
            stderr.trim()
        )));
    }
    Ok(())
}

fn find_extracted_binary(dir: &Path, binary_name: &str, max_depth: usize) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_file()
            && path.file_name().and_then(|n| n.to_str()) == Some(binary_name)
        {
            return Some(path);
        }
        if meta.file_type().is_dir() && max_depth > 0 {
            subdirs.push(path);
        }
    }
    subdirs.sort();
    for sub in subdirs {
        if let Some(found) = find_extracted_binary(&sub, binary_name, max_depth - 1) {
            return Some(found);
        }
    }
    None
}

fn map_fs_error(action: &str, path: &Path, err: io::Error) -> SpecError {
    if err.kind() == io::ErrorKind::PermissionDenied {
        SpecError::PermissionDenied(format!("{action} {}: {err}", path.display()))
    } else {
        SpecError::General(format!("{action} {}: {err}", path.display()))
    }
}

fn atomic_install_binary(install_path: &Path, binary_bytes: &[u8]) -> Result<(), SpecError> {
    let parent = match install_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|err| map_fs_error("failed to prepare directory", parent, err))?;

    let tmp_path = parent.join(format!(".cbash.update.{}.tmp", Uuid::new_v4()));
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

    {
        let mut file = File::create(&tmp_path)
            .map_err(|err| map_fs_error("failed to create staged binary", &tmp_path, err))?;
        file.write_all(binary_bytes)
            .map_err(|err| map_fs_error("failed to write staged binary", &tmp_path, err))?;
        file.sync_all()
            .map_err(|err| map_fs_error("failed to sync staged binary", &tmp_path, err))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))
            .map_err(|err| map_fs_error("failed to chmod staged binary", &tmp_path, err))?;
        fs::rename(&tmp_path, install_path)
            .map_err(|err| map_fs_error("failed to replace binary", install_path, err))?;
        tmp_guard.disarm();
    }

    #[cfg(windows)]
    {
        if install_path.exists() {
            let mut old_os = install_path.as_os_str().to_os_string();
            old_os.push(".old");
            let old_path = PathBuf::from(old_os);
            if old_path.exists() {
                let _ = fs::remove_file(&old_path);
            }
            fs::rename(install_path, &old_path)
                .map_err(|err| map_fs_error("failed to move existing binary", install_path, err))?;
            if let Err(err) = fs::rename(&tmp_path, install_path) {
                let _ = fs::rename(&old_path, install_path);
                return Err(map_fs_error("failed to replace binary", install_path, err));
            }
            tmp_guard.disarm();
        } else {
            fs::rename(&tmp_path, install_path)
                .map_err(|err| map_fs_error("failed to install binary", install_path, err))?;
            tmp_guard.disarm();
        }
    }

    Ok(())
}

fn is_loopback_http_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host_port = rest.split('/').next().unwrap_or("");
    host_port == "127.0.0.1"
        || host_port.starts_with("127.0.0.1:")
        || host_port == "localhost"
        || host_port.starts_with("localhost:")
        || host_port == "[::1]"
        || host_port.starts_with("[::1]:")
}

fn validate_custom_update_url(label: &str, url: &str, allow_unsafe: bool) -> Result<(), SpecError> {
    if !allow_unsafe {
        return Err(SpecError::Auth(format!(
            "refusing custom {label} '{url}' without --allow-unsafe-update-url (unset CBASH_UPDATE_* env vars to use official GitHub Releases)"
        )));
    }
    if url.starts_with("https://") || is_loopback_http_url(url) {
        return Ok(());
    }
    Err(SpecError::Auth(format!(
        "refusing insecure non-HTTPS {label} '{url}' (only https:// or loopback http:// is allowed)"
    )))
}

pub fn run_update(opts: &UpdateOptions) -> Result<UpdateReport, SpecError> {
    let Some((target, ext)) = release_target_for(env::consts::OS, env::consts::ARCH) else {
        return Err(SpecError::Unsupported(format!(
            "self-update is not supported for {}/{}",
            env::consts::OS,
            env::consts::ARCH
        )));
    };

    let current_version = opts
        .current_version_override
        .clone()
        .unwrap_or_else(|| TOOL_VERSION.to_string());

    let custom_api = opts.api_url.clone().or_else(|| {
        env::var("CBASH_UPDATE_API_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    if let Some(ref url) = custom_api {
        validate_custom_update_url("update API URL", url, opts.allow_unsafe_url)?;
    }
    let api_url = custom_api.unwrap_or_else(|| DEFAULT_RELEASE_API_URL.to_string());

    let custom_download = opts.download_base.clone().or_else(|| {
        env::var("CBASH_UPDATE_DOWNLOAD_BASE")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    if let Some(ref url) = custom_download {
        validate_custom_update_url("update download base", url, opts.allow_unsafe_url)?;
    }
    let download_base = custom_download.unwrap_or_else(|| DEFAULT_DOWNLOAD_BASE.to_string());
    let download_base = download_base.trim_end_matches('/');

    let tag = match &opts.version {
        Some(requested) => {
            let normalized = normalize_tag(requested);
            validate_tag(&normalized)?;
            normalized
        }
        None => fetch_latest_tag(&api_url)?,
    };

    let archive_name = format!("cbash-{tag}-{target}.{ext}");
    let archive_url = format!("{download_base}/{tag}/{archive_name}");
    let checksums_url = format!("{download_base}/{tag}/checksums.txt");

    let install_path = match &opts.target_path {
        Some(path) => path.clone(),
        None => env::current_exe().map_err(|err| {
            SpecError::General(format!("failed to resolve current executable path: {err}"))
        })?,
    };
    let install_path_str = install_path.display().to_string();

    let newer = is_newer(&tag, &current_version);

    if opts.check_only {
        let status = if newer {
            UpdateStatus::UpdateAvailable
        } else {
            UpdateStatus::UpToDate
        };
        let message = if newer {
            format!(
                "Update available: {} -> {}",
                normalize_tag(&current_version),
                tag
            )
        } else {
            format!(
                "cbash {} is up to date (latest: {tag})",
                normalize_tag(&current_version)
            )
        };
        return Ok(UpdateReport {
            current_version,
            latest_version: tag,
            target: target.to_string(),
            archive_url,
            checksums_url,
            install_path: install_path_str,
            sha256_verified: false,
            sha256: None,
            status,
            message,
        });
    }

    if opts.dry_run {
        return Ok(UpdateReport {
            current_version,
            latest_version: tag.clone(),
            target: target.to_string(),
            archive_url: archive_url.clone(),
            checksums_url: checksums_url.clone(),
            install_path: install_path_str.clone(),
            sha256_verified: false,
            sha256: None,
            status: UpdateStatus::DryRun,
            message: format!(
                "Dry run: would download {archive_name}, verify SHA-256, and update {install_path_str} to {tag}"
            ),
        });
    }

    if !newer && opts.version.is_none() && !opts.force {
        return Ok(UpdateReport {
            current_version: current_version.clone(),
            latest_version: tag.clone(),
            target: target.to_string(),
            archive_url,
            checksums_url,
            install_path: install_path_str,
            sha256_verified: false,
            sha256: None,
            status: UpdateStatus::UpToDate,
            message: format!(
                "cbash {} is already up to date (latest: {tag})",
                normalize_tag(&current_version)
            ),
        });
    }

    let checksums_bytes =
        http_get_bytes(&checksums_url, None, API_TIMEOUT_SECS, MAX_CHECKSUMS_BYTES)?;
    let checksums_text = String::from_utf8(checksums_bytes).map_err(|err| {
        SpecError::Auth(format!(
            "checksums.txt from {checksums_url} is not valid UTF-8: {err}"
        ))
    })?;
    let expected_sha256 = parse_checksum_for(&checksums_text, &archive_name).ok_or_else(|| {
        SpecError::Auth(format!(
            "checksums.txt from {checksums_url} has no SHA-256 entry for '{archive_name}'"
        ))
    })?;

    let archive_bytes =
        http_get_bytes(&archive_url, None, DOWNLOAD_TIMEOUT_SECS, MAX_ARCHIVE_BYTES)?;
    let actual_sha256 = sha256_hex(&archive_bytes);
    if actual_sha256 != expected_sha256 {
        return Err(SpecError::Auth(format!(
            "SHA-256 checksum mismatch for {archive_name}: expected {expected_sha256}, got {actual_sha256}"
        )));
    }

    let temp_dir = TempDirGuard::new()?;
    let archive_path = temp_dir.path.join(&archive_name);
    fs::write(&archive_path, &archive_bytes).map_err(|err| {
        SpecError::General(format!(
            "failed to write downloaded archive {}: {err}",
            archive_path.display()
        ))
    })?;

    let extract_dir = temp_dir.path.join("extract");
    extract_archive(&archive_path, &extract_dir, ext)?;

    let binary_name = if cfg!(windows) { "cbash.exe" } else { "cbash" };
    let extracted_bin = find_extracted_binary(&extract_dir, binary_name, 2).ok_or_else(|| {
        SpecError::General(format!(
            "extracted archive {archive_name} does not contain '{binary_name}'"
        ))
    })?;
    let binary_bytes = fs::read(&extracted_bin).map_err(|err| {
        SpecError::General(format!(
            "failed to read extracted binary {}: {err}",
            extracted_bin.display()
        ))
    })?;
    if binary_bytes.is_empty() {
        return Err(SpecError::General(format!(
            "extracted binary '{binary_name}' from {archive_name} is empty"
        )));
    }

    atomic_install_binary(&install_path, &binary_bytes)?;

    Ok(UpdateReport {
        current_version: current_version.clone(),
        latest_version: tag.clone(),
        target: target.to_string(),
        archive_url,
        checksums_url,
        install_path: install_path_str.clone(),
        sha256_verified: true,
        sha256: Some(actual_sha256),
        status: UpdateStatus::Updated,
        message: format!(
            "Updated cbash {} -> {} at {}",
            normalize_tag(&current_version),
            tag,
            install_path_str
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_target_maps_all_supported_platforms_and_rejects_others() {
        assert_eq!(
            release_target_for("macos", "aarch64"),
            Some(("aarch64-apple-darwin", "tar.gz"))
        );
        assert_eq!(
            release_target_for("macos", "x86_64"),
            Some(("x86_64-apple-darwin", "tar.gz"))
        );
        assert_eq!(
            release_target_for("linux", "x86_64"),
            Some(("x86_64-unknown-linux-gnu", "tar.gz"))
        );
        assert_eq!(
            release_target_for("linux", "aarch64"),
            Some(("aarch64-unknown-linux-gnu", "tar.gz"))
        );
        assert_eq!(
            release_target_for("windows", "x86_64"),
            Some(("x86_64-pc-windows-msvc", "zip"))
        );
        assert_eq!(release_target_for("freebsd", "x86_64"), None);
        assert_eq!(release_target_for("windows", "aarch64"), None);
    }

    #[test]
    fn parse_semver_handles_v_prefix_prerelease_and_invalid_inputs() {
        assert_eq!(parse_semver("0.3.6"), Some((0, 3, 6)));
        assert_eq!(parse_semver("v0.3.6"), Some((0, 3, 6)));
        assert_eq!(parse_semver("V1.20.300"), Some((1, 20, 300)));
        assert_eq!(parse_semver("v1.2.3-rc.1"), Some((1, 2, 3)));
        assert_eq!(parse_semver("1.2.3-beta+build.42"), Some((1, 2, 3)));
        assert_eq!(parse_semver("  v2.0.1  "), Some((2, 0, 1)));
        assert_eq!(parse_semver("1.2"), None);
        assert_eq!(parse_semver("1.2.3.4"), None);
        assert_eq!(parse_semver("v1.a.3"), None);
        assert_eq!(parse_semver("v+1.2.3"), None);
        assert_eq!(parse_semver(""), None);
    }

    #[test]
    fn is_newer_compares_versions_and_prereleases() {
        assert!(is_newer("v0.3.7", "0.3.6"));
        assert!(is_newer("v0.4.0", "v0.3.9"));
        assert!(is_newer("v1.0.0", "0.99.99"));
        assert!(!is_newer("v0.3.6", "0.3.6"));
        assert!(!is_newer("v0.3.5", "0.3.6"));
        assert!(is_newer("v0.3.6", "0.3.6-rc.1"));
        assert!(!is_newer("v0.3.6-rc.1", "0.3.6"));
        assert!(!is_newer("not-a-version", "0.3.6"));
        assert!(!is_newer("v0.3.7", "not-a-version"));
    }

    #[test]
    fn normalize_tag_ensures_single_lowercase_v_prefix() {
        assert_eq!(normalize_tag("0.3.6"), "v0.3.6");
        assert_eq!(normalize_tag("v0.3.6"), "v0.3.6");
        assert_eq!(normalize_tag("V0.3.6"), "v0.3.6");
        assert_eq!(normalize_tag("  1.0.0-rc.1  "), "v1.0.0-rc.1");
    }

    #[test]
    fn parse_checksum_for_supports_standard_and_binary_formats() {
        let upper_hash = "A".repeat(64);
        let lower_hash = "b".repeat(64);
        let other_hash = "0123456789abcdef".repeat(4);
        let text = format!(
            "# sha256 checksums\n\
             malformed-line-without-filename\n\
             {upper_hash}  cbash-v0.3.6-aarch64-apple-darwin.tar.gz\n\
             {lower_hash} *cbash-v0.3.6-x86_64-pc-windows-msvc.zip\n\
             {other_hash}  ./cbash-v0.3.6-x86_64-unknown-linux-gnu.tar.gz\n\
             deadbeef  cbash-v0.3.6-short-hash.tar.gz\n"
        );

        assert_eq!(
            parse_checksum_for(&text, "cbash-v0.3.6-aarch64-apple-darwin.tar.gz"),
            Some("a".repeat(64))
        );
        assert_eq!(
            parse_checksum_for(&text, "cbash-v0.3.6-x86_64-pc-windows-msvc.zip"),
            Some(lower_hash)
        );
        assert_eq!(
            parse_checksum_for(&text, "cbash-v0.3.6-x86_64-unknown-linux-gnu.tar.gz"),
            Some(other_hash)
        );
        assert_eq!(
            parse_checksum_for(&text, "cbash-v0.3.6-short-hash.tar.gz"),
            None
        );
        assert_eq!(
            parse_checksum_for(&text, "cbash-v0.3.6-missing.tar.gz"),
            None
        );
    }

    #[test]
    fn sha256_hex_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
