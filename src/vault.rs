use crate::domain::{SpecError, VaultCapability};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::{Command, Stdio};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

struct SecretMap(BTreeMap<String, String>);

impl Drop for SecretMap {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

pub const VAULT_VERSION: u32 = 1;
pub const VAULT_CIPHER: &str = "xchacha20-poly1305";
pub const VAULT_KDF: &str = "argon2id";
pub const DEFAULT_M_COST_KIB: u32 = 65_536;
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 4;
const MIN_M_COST_KIB: u32 = 8_192;
const MAX_M_COST_KIB: u32 = 1_048_576;
const MIN_T_COST: u32 = 1;
const MAX_T_COST: u32 = 32;
const MIN_P_COST: u32 = 1;
const MAX_P_COST: u32 = 16;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const SECOND_FACTOR_LEN: usize = 32;
pub const MIN_PASSPHRASE_LEN: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TwoFactorMode {
    None,
    Keychain,
    Keyfile(PathBuf),
}

#[derive(Debug, Clone)]
pub struct VaultInitOptions {
    pub force: bool,
    pub two_factor: TwoFactorMode,
    pub allow_weak_passphrase: bool,
}

impl Default for VaultInitOptions {
    fn default() -> Self {
        Self {
            force: false,
            two_factor: TwoFactorMode::None,
            allow_weak_passphrase: false,
        }
    }
}

const DICEWARE_WORDS: [&str; 128] = [
    "amber", "anchor", "anise", "anvil", "apex", "arbor", "argon", "aspen", "atlas", "aurora",
    "basalt", "beacon", "beryl", "bison", "bloom", "boulder", "briar", "bronze", "cairn", "canyon",
    "carbon", "cedar", "chalk", "cinder", "cipher", "citron", "cobalt", "comet", "copper", "coral",
    "crater", "crest", "cypress", "delta", "drift", "dune", "eclipse", "elder", "ember", "epoch",
    "falcon", "fathom", "fennel", "fern", "fjord", "flint", "forge", "fossil", "garnet", "glacier",
    "granite", "grove", "harbor", "hazel", "helium", "horizon", "indigo", "iron", "island",
    "ivory", "jasper", "juniper", "kelp", "kestrel", "kindle", "lagoon", "larch", "laurel",
    "lichen", "linden", "lotus", "lunar", "maple", "marble", "meadow", "mesa", "meteor", "mica",
    "mistral", "monolith", "moss", "nebula", "nectar", "nickel", "nimbus", "north", "obsidian",
    "ochre", "olive", "onyx", "opal", "orbit", "orchid", "osprey", "otter", "pebble", "pelican",
    "petal", "photon", "pine", "plasma", "pollen", "prairie", "prism", "pulsar", "quartz",
    "quasar", "quill", "radian", "raven", "redwood", "reef", "ridge", "river", "rowan", "saffron",
    "sage", "schooner", "sequoia", "shale", "sierra", "silica", "silver", "slate", "solstice",
    "spruce", "summit", "timber",
];

/// Generate a high-entropy passphrase using `OsRng` (~58 bits from 6 words + 4 hex digits).
pub fn generate_diceware_passphrase() -> Zeroizing<String> {
    let mut rand_bytes = [0u8; 8];
    OsRng.fill_bytes(&mut rand_bytes);
    let mut parts: Vec<String> = (0..6)
        .map(|i| DICEWARE_WORDS[(rand_bytes[i] as usize) % DICEWARE_WORDS.len()].to_string())
        .collect();
    let suffix = u16::from_be_bytes([rand_bytes[6], rand_bytes[7]]);
    parts.push(format!("{suffix:04x}"));
    Zeroizing::new(parts.join("-"))
}

fn store_keychain_secret(
    account_id: &str,
    secret: &[u8; SECOND_FACTOR_LEN],
) -> Result<(), SpecError> {
    let encoded = Zeroizing::new(BASE64.encode(secret));
    #[cfg(target_os = "macos")]
    {
        let clean_acct = account_id.replace(['"', '\\', '\n', '\r'], "");
        let cmd_line = Zeroizing::new(format!(
            "add-generic-password -U -s \"cbash-vault-2fa\" -a \"{clean_acct}\" -w \"{}\"\n",
            encoded.as_str()
        ));
        let mut child = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| {
                SpecError::Config(format!(
                    "failed to invoke macOS Keychain (/usr/bin/security): {err}"
                ))
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(cmd_line.as_bytes()).map_err(|err| {
                SpecError::Config(format!("failed writing 2FA secret to Keychain: {err}"))
            })?;
        }
        let status = child
            .wait()
            .map_err(|err| SpecError::Config(format!("failed waiting on macOS Keychain: {err}")))?;
        if !status.success() {
            return Err(SpecError::Config(
                "macOS Keychain refused to store vault 2FA key (use --keyfile <path> as fallback)"
                    .to_string(),
            ));
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label",
                &format!("cbash vault 2FA ({account_id})"),
                "service",
                "cbash-vault-2fa",
                "account",
                account_id,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| {
                SpecError::Config(format!(
                    "failed to invoke secret-tool for 2FA key (install libsecret-tools or use --keyfile <path>): {err}"
                ))
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(encoded.as_bytes()).map_err(|err| {
                SpecError::Config(format!("failed writing 2FA secret to secret-tool: {err}"))
            })?;
        }
        let status = child
            .wait()
            .map_err(|err| SpecError::Config(format!("failed waiting on secret-tool: {err}")))?;
        if !status.success() {
            return Err(SpecError::Config(
                "Linux secret-tool failed to store vault 2FA key (use --keyfile <path> as fallback)"
                    .to_string(),
            ));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (account_id, encoded);
        Err(SpecError::Unsupported(
            "OS Keychain 2FA wrapping is supported on macOS and Linux; use --keyfile <path> on Windows"
                .to_string(),
        ))
    }
}

fn load_keychain_secret(account_id: &str) -> Result<Zeroizing<[u8; SECOND_FACTOR_LEN]>, SpecError> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                "cbash-vault-2fa",
                "-a",
                account_id,
                "-w",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|err| {
                SpecError::Auth(format!("failed to read 2FA key from macOS Keychain: {err}"))
            })?;
        if !out.status.success() {
            return Err(SpecError::Auth(format!(
                "vault 2FA key '{account_id}' not found in macOS Keychain"
            )));
        }
        let raw = Zeroizing::new(String::from_utf8_lossy(&out.stdout).trim().to_string());
        let decoded = Zeroizing::new(BASE64.decode(raw.as_bytes()).map_err(|_| {
            SpecError::Auth("corrupted 2FA key encoding in macOS Keychain".to_string())
        })?);
        let arr: [u8; SECOND_FACTOR_LEN] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| SpecError::Auth("invalid 2FA key length in macOS Keychain".to_string()))?;
        Ok(Zeroizing::new(arr))
    }
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("secret-tool")
            .args([
                "lookup",
                "service",
                "cbash-vault-2fa",
                "account",
                account_id,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|err| {
                SpecError::Auth(format!("failed to read 2FA key from secret-tool: {err}"))
            })?;
        if !out.status.success() {
            return Err(SpecError::Auth(format!(
                "vault 2FA key '{account_id}' not found in Linux Secret Service"
            )));
        }
        let raw = Zeroizing::new(String::from_utf8_lossy(&out.stdout).trim().to_string());
        let decoded = Zeroizing::new(BASE64.decode(raw.as_bytes()).map_err(|_| {
            SpecError::Auth("corrupted 2FA key encoding in Linux Secret Service".to_string())
        })?);
        let arr: [u8; SECOND_FACTOR_LEN] = decoded.as_slice().try_into().map_err(|_| {
            SpecError::Auth("invalid 2FA key length in Linux Secret Service".to_string())
        })?;
        Ok(Zeroizing::new(arr))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = account_id;
        Err(SpecError::Unsupported(
            "OS Keychain 2FA wrapping is not supported on this platform".to_string(),
        ))
    }
}

fn load_keyfile_secret(path: &Path) -> Result<Zeroizing<[u8; SECOND_FACTOR_LEN]>, SpecError> {
    let raw = Zeroizing::new(fs::read_to_string(path).map_err(|err| {
        SpecError::Auth(format!(
            "vault requires 2FA keyfile at {} (or set CBASH_VAULT_KEYFILE): {err}",
            path.display()
        ))
    })?);
    let decoded = Zeroizing::new(BASE64.decode(raw.trim().as_bytes()).map_err(|_| {
        SpecError::Auth(format!("invalid base64 2FA keyfile at {}", path.display()))
    })?);
    let arr: [u8; SECOND_FACTOR_LEN] = decoded.as_slice().try_into().map_err(|_| {
        SpecError::Auth(format!(
            "invalid 2FA keyfile length at {} (expected 32 bytes)",
            path.display()
        ))
    })?;
    Ok(Zeroizing::new(arr))
}

fn mix_second_factor(
    kdf_key: &Zeroizing<[u8; 32]>,
    second_factor: &[u8; SECOND_FACTOR_LEN],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(b"cbash/vault/2fa/v1|");
    hasher.update(kdf_key.as_ref());
    hasher.update(second_factor);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

fn validate_kdf_params(m_cost: u32, t_cost: u32, p_cost: u32) -> Result<(), SpecError> {
    if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&m_cost)
        || !(MIN_T_COST..=MAX_T_COST).contains(&t_cost)
        || !(MIN_P_COST..=MAX_P_COST).contains(&p_cost)
    {
        return Err(SpecError::Auth(format!(
            "vault KDF parameters out of safe bounds (m={m_cost} KiB, t={t_cost}, p={p_cost})"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultFile {
    version: u32,
    kdf: String,
    cipher: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    two_factor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    two_factor_ref: Option<String>,
    salt: String,
    nonce: String,
    ciphertext: String,
}

pub fn vault_path(state_dir: &Path) -> PathBuf {
    state_dir.join("vault.json")
}

pub fn vault_two_factor_mode(state_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(vault_path(state_dir)).ok()?;
    let file: VaultFile = serde_json::from_str(&raw).ok()?;
    file.two_factor
}

pub fn vault_status(state_dir: &Path) -> VaultCapability {
    VaultCapability {
        initialized: vault_path(state_dir).is_file(),
        cipher: VAULT_CIPHER.to_string(),
        kdf: VAULT_KDF.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_aad(
    version: u32,
    kdf: &str,
    cipher: &str,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    two_factor: Option<&str>,
    two_factor_ref: Option<&str>,
    salt_b64: &str,
) -> String {
    let tf = two_factor.unwrap_or("none");
    let tf_ref = two_factor_ref.unwrap_or("");
    format!(
        "cbash/vault/v{version}|{kdf}|{cipher}|m={m_cost}|t={t_cost}|p={p_cost}|2fa={tf}|ref={tf_ref}|salt={salt_b64}"
    )
}

fn derive_key(
    passphrase: &str,
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, SpecError> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|err| SpecError::Config(format!("invalid Argon2id parameters: {err}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|err| SpecError::Auth(format!("vault key derivation failed: {err}")))?;
    Ok(key)
}

fn atomic_write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), SpecError> {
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

    let tmp_path = parent.join(format!(".vault.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> std::io::Result<()> {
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
            "failed to write vault {}: {err}",
            path.display()
        )));
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn encrypt_and_save(
    path: &Path,
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    two_factor: Option<(&str, &str, &[u8; SECOND_FACTOR_LEN])>,
    secrets: &BTreeMap<String, String>,
) -> Result<(), SpecError> {
    let kdf_key = derive_key(passphrase, salt, m_cost, t_cost, p_cost)?;
    let key = match two_factor {
        Some((_, _, second)) => mix_second_factor(&kdf_key, second),
        None => kdf_key,
    };
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let salt_b64 = BASE64.encode(salt);
    let tf_name = two_factor.map(|(name, _, _)| name);
    let tf_ref = two_factor.map(|(_, r, _)| r);
    let aad = build_aad(
        VAULT_VERSION,
        VAULT_KDF,
        VAULT_CIPHER,
        m_cost,
        t_cost,
        p_cost,
        tf_name,
        tf_ref,
        &salt_b64,
    );

    let plaintext =
        Zeroizing::new(serde_json::to_string(secrets).map_err(|err| {
            SpecError::Config(format!("failed to serialize vault payload: {err}"))
        })?);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| SpecError::Auth("vault encryption failed".to_string()))?;

    let doc = VaultFile {
        version: VAULT_VERSION,
        kdf: VAULT_KDF.to_string(),
        cipher: VAULT_CIPHER.to_string(),
        m_cost,
        t_cost,
        p_cost,
        two_factor: tf_name.map(str::to_string),
        two_factor_ref: tf_ref.map(str::to_string),
        salt: salt_b64,
        nonce: BASE64.encode(nonce_bytes),
        ciphertext: BASE64.encode(ciphertext),
    };

    let serialized = serde_json::to_vec_pretty(&doc)
        .map_err(|err| SpecError::Config(format!("failed to serialize vault header: {err}")))?;
    atomic_write_secret_file(path, &serialized)
}

fn resolve_second_factor_for_file(
    file: &VaultFile,
) -> Result<Option<Zeroizing<[u8; SECOND_FACTOR_LEN]>>, SpecError> {
    match file.two_factor.as_deref() {
        None | Some("none") => Ok(None),
        Some("keychain") => {
            let acct = file
                .two_factor_ref
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    SpecError::Auth("vault header missing keychain 2FA account ref".to_string())
                })?;
            Ok(Some(load_keychain_secret(acct)?))
        }
        Some("keyfile") => {
            let path = env::var("CBASH_VAULT_KEYFILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .or_else(|| file.two_factor_ref.as_deref().map(PathBuf::from))
                .ok_or_else(|| {
                    SpecError::Auth("vault header missing 2FA keyfile path".to_string())
                })?;
            Ok(Some(load_keyfile_secret(&path)?))
        }
        Some(other) => Err(SpecError::Auth(format!(
            "unsupported vault 2FA mode '{other}'"
        ))),
    }
}

type LoadedVault = (
    VaultFile,
    Option<Zeroizing<[u8; SECOND_FACTOR_LEN]>>,
    SecretMap,
);

fn load_and_decrypt(path: &Path, passphrase: &str) -> Result<LoadedVault, SpecError> {
    if !path.is_file() {
        return Err(SpecError::Config(format!(
            "vault not initialized at {} (run `cbash vault init`)",
            path.display()
        )));
    }
    let raw = fs::read_to_string(path).map_err(|err| {
        SpecError::Config(format!("failed to read vault {}: {err}", path.display()))
    })?;
    let file: VaultFile = serde_json::from_str(&raw).map_err(|err| {
        SpecError::Auth(format!("corrupted vault file {}: {err}", path.display()))
    })?;

    if file.version != VAULT_VERSION || file.kdf != VAULT_KDF || file.cipher != VAULT_CIPHER {
        return Err(SpecError::Auth(
            "vault header failed verification (unsupported version, kdf, or cipher)".to_string(),
        ));
    }
    validate_kdf_params(file.m_cost, file.t_cost, file.p_cost)?;

    let salt_vec = BASE64
        .decode(file.salt.as_bytes())
        .map_err(|_| SpecError::Auth("invalid base64 salt in vault".to_string()))?;
    let salt: [u8; SALT_LEN] = salt_vec
        .try_into()
        .map_err(|_| SpecError::Auth("invalid salt length in vault".to_string()))?;

    let nonce_vec = BASE64
        .decode(file.nonce.as_bytes())
        .map_err(|_| SpecError::Auth("invalid base64 nonce in vault".to_string()))?;
    let nonce_arr: [u8; NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| SpecError::Auth("invalid nonce length in vault".to_string()))?;

    let ciphertext = BASE64
        .decode(file.ciphertext.as_bytes())
        .map_err(|_| SpecError::Auth("invalid base64 ciphertext in vault".to_string()))?;

    let second_factor = resolve_second_factor_for_file(&file)?;
    let kdf_key = derive_key(passphrase, &salt, file.m_cost, file.t_cost, file.p_cost)?;
    let key = match second_factor.as_ref() {
        Some(sf) => mix_second_factor(&kdf_key, sf),
        None => kdf_key,
    };
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let aad = build_aad(
        file.version,
        &file.kdf,
        &file.cipher,
        file.m_cost,
        file.t_cost,
        file.p_cost,
        file.two_factor.as_deref(),
        file.two_factor_ref.as_deref(),
        &file.salt,
    );

    let plaintext_bytes = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce_arr),
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                SpecError::Auth(
                    "vault decryption failed: invalid passphrase, missing 2FA key, or tampered vault"
                        .to_string(),
                )
            })?,
    );

    let plaintext_str = Zeroizing::new(
        String::from_utf8(plaintext_bytes.to_vec())
            .map_err(|_| SpecError::Auth("vault plaintext is not valid UTF-8".to_string()))?,
    );
    let secrets: BTreeMap<String, String> = serde_json::from_str(&plaintext_str)
        .map_err(|_| SpecError::Auth("vault payload is not valid JSON".to_string()))?;

    Ok((file, second_factor, SecretMap(secrets)))
}

fn validate_secret_key(key: &str) -> Result<(), SpecError> {
    if key.trim().is_empty() || key.chars().any(char::is_whitespace) {
        return Err(SpecError::Usage(
            "secret key must be non-empty and contain no whitespace".to_string(),
        ));
    }
    Ok(())
}

pub fn init_vault(state_dir: &Path, passphrase: &str) -> Result<PathBuf, SpecError> {
    init_vault_with_full_options(
        state_dir,
        passphrase,
        &VaultInitOptions {
            force: false,
            two_factor: TwoFactorMode::None,
            allow_weak_passphrase: true,
        },
    )
}

pub fn init_vault_with_options(
    state_dir: &Path,
    passphrase: &str,
    force: bool,
) -> Result<PathBuf, SpecError> {
    init_vault_with_full_options(
        state_dir,
        passphrase,
        &VaultInitOptions {
            force,
            two_factor: TwoFactorMode::None,
            allow_weak_passphrase: true,
        },
    )
}

pub fn init_vault_with_full_options(
    state_dir: &Path,
    passphrase: &str,
    opts: &VaultInitOptions,
) -> Result<PathBuf, SpecError> {
    let pass = Zeroizing::new(passphrase.to_string());
    if pass.is_empty() {
        return Err(SpecError::Auth(
            "vault passphrase cannot be empty".to_string(),
        ));
    }
    if !opts.allow_weak_passphrase && pass.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(SpecError::Usage(format!(
            "vault passphrase must be at least {MIN_PASSPHRASE_LEN} characters (use --generate-passphrase for a strong diceware passphrase, or --allow-weak-passphrase to override)"
        )));
    }
    let path = vault_path(state_dir);
    if path.exists() && !opts.force {
        return Err(SpecError::Config(format!(
            "vault already exists at {} (pass --force to overwrite)",
            path.display()
        )));
    }

    let mut second_factor_holder: Option<(String, String, Zeroizing<[u8; SECOND_FACTOR_LEN]>)> =
        None;
    match &opts.two_factor {
        TwoFactorMode::None => {}
        TwoFactorMode::Keychain => {
            let mut key_bytes = Zeroizing::new([0u8; SECOND_FACTOR_LEN]);
            OsRng.fill_bytes(key_bytes.as_mut());
            let acct_id = format!("vault-{}", Uuid::new_v4());
            store_keychain_secret(&acct_id, &key_bytes)?;
            second_factor_holder = Some(("keychain".to_string(), acct_id, key_bytes));
        }
        TwoFactorMode::Keyfile(keyfile_path) => {
            let mut key_bytes = Zeroizing::new([0u8; SECOND_FACTOR_LEN]);
            OsRng.fill_bytes(key_bytes.as_mut());
            let encoded = Zeroizing::new(format!("{}\n", BASE64.encode(key_bytes.as_ref())));
            atomic_write_secret_file(keyfile_path, encoded.as_bytes())?;
            second_factor_holder = Some((
                "keyfile".to_string(),
                keyfile_path.display().to_string(),
                key_bytes,
            ));
        }
    }

    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let empty: BTreeMap<String, String> = BTreeMap::new();
    let tf_arg = second_factor_holder
        .as_ref()
        .map(|(n, r, b)| (n.as_str(), r.as_str(), &**b));
    encrypt_and_save(
        &path,
        &pass,
        &salt,
        DEFAULT_M_COST_KIB,
        DEFAULT_T_COST,
        DEFAULT_P_COST,
        tf_arg,
        &empty,
    )?;
    Ok(path)
}

pub fn set_secret(
    state_dir: &Path,
    passphrase: &str,
    key: &str,
    value: &str,
) -> Result<(), SpecError> {
    validate_secret_key(key)?;
    let pass = Zeroizing::new(passphrase.to_string());
    let val = Zeroizing::new(value.to_string());
    let path = vault_path(state_dir);
    let (file, second_factor, mut secrets) = load_and_decrypt(&path, &pass)?;
    secrets.0.insert(key.to_string(), val.as_str().to_string());
    let mut fresh_salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut fresh_salt);
    let tf_arg = match (
        file.two_factor.as_deref(),
        file.two_factor_ref.as_deref(),
        second_factor.as_ref(),
    ) {
        (Some(n), Some(r), Some(b)) => Some((n, r, &**b)),
        _ => None,
    };
    encrypt_and_save(
        &path,
        &pass,
        &fresh_salt,
        file.m_cost,
        file.t_cost,
        file.p_cost,
        tf_arg,
        &secrets.0,
    )
}

pub fn list_secret_names(state_dir: &Path, passphrase: &str) -> Result<Vec<String>, SpecError> {
    let pass = Zeroizing::new(passphrase.to_string());
    let path = vault_path(state_dir);
    let (_, _, secrets) = load_and_decrypt(&path, &pass)?;
    Ok(secrets.0.keys().cloned().collect())
}

pub fn get_secret(
    state_dir: &Path,
    passphrase: &str,
    key: &str,
) -> Result<Zeroizing<String>, SpecError> {
    validate_secret_key(key)?;
    let pass = Zeroizing::new(passphrase.to_string());
    let path = vault_path(state_dir);
    let (_, _, mut secrets) = load_and_decrypt(&path, &pass)?;
    let value = secrets
        .0
        .remove(key)
        .ok_or_else(|| SpecError::Auth(format!("secret '{key}' not found in vault")))?;
    Ok(Zeroizing::new(value))
}

pub fn remove_secret(state_dir: &Path, passphrase: &str, key: &str) -> Result<bool, SpecError> {
    validate_secret_key(key)?;
    let pass = Zeroizing::new(passphrase.to_string());
    let path = vault_path(state_dir);
    let (file, second_factor, mut secrets) = load_and_decrypt(&path, &pass)?;
    let existed = secrets.0.remove(key).is_some();
    if existed {
        let mut fresh_salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut fresh_salt);
        let tf_arg = match (
            file.two_factor.as_deref(),
            file.two_factor_ref.as_deref(),
            second_factor.as_ref(),
        ) {
            (Some(n), Some(r), Some(b)) => Some((n, r, &**b)),
            _ => None,
        };
        encrypt_and_save(
            &path,
            &pass,
            &fresh_salt,
            file.m_cost,
            file.t_cost,
            file.p_cost,
            tf_arg,
            &secrets.0,
        )?;
    }
    Ok(existed)
}

pub fn resolve_secret_ref(
    state_dir: &Path,
    secret_ref: &str,
) -> Result<Option<Zeroizing<String>>, SpecError> {
    let Some(key) = secret_ref.strip_prefix("vault:") else {
        return Ok(None);
    };
    validate_secret_key(key)?;
    let pass = Zeroizing::new(env::var("CBASH_VAULT_PASSPHRASE").map_err(|_| {
        SpecError::Auth(
            "secret_ref requires vault decryption but CBASH_VAULT_PASSPHRASE is not set"
                .to_string(),
        )
    })?);
    if pass.is_empty() {
        return Err(SpecError::Auth(
            "CBASH_VAULT_PASSPHRASE cannot be empty".to_string(),
        ));
    }
    let secret = get_secret(state_dir, &pass, key)?;
    Ok(Some(secret))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ExitCode;
    use tempfile::TempDir;

    #[test]
    fn vault_round_trip_and_permissions() {
        let tmp = TempDir::new().unwrap();
        assert!(!vault_status(tmp.path()).initialized);

        let path = init_vault(tmp.path(), "correct-horse-battery-staple").unwrap();
        assert!(path.is_file());
        assert!(vault_status(tmp.path()).initialized);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        set_secret(
            tmp.path(),
            "correct-horse-battery-staple",
            "HF_TOKEN",
            "hf_super_secret_123",
        )
        .unwrap();

        let names = list_secret_names(tmp.path(), "correct-horse-battery-staple").unwrap();
        assert_eq!(names, vec!["HF_TOKEN".to_string()]);

        let secret = get_secret(tmp.path(), "correct-horse-battery-staple", "HF_TOKEN").unwrap();
        assert_eq!(secret.as_str(), "hf_super_secret_123");

        let removed =
            remove_secret(tmp.path(), "correct-horse-battery-staple", "HF_TOKEN").unwrap();
        assert!(removed);
        assert!(
            list_secret_names(tmp.path(), "correct-horse-battery-staple")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn wrong_passphrase_rejected_with_auth_error() {
        let tmp = TempDir::new().unwrap();
        init_vault(tmp.path(), "right-passphrase").unwrap();
        set_secret(tmp.path(), "right-passphrase", "API_KEY", "secret-val").unwrap();

        let err = get_secret(tmp.path(), "wrong-passphrase", "API_KEY").unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::AuthError);
    }

    #[test]
    fn one_bit_ciphertext_tamper_fails() {
        let tmp = TempDir::new().unwrap();
        let path = init_vault(tmp.path(), "pass123").unwrap();
        set_secret(tmp.path(), "pass123", "K1", "value-1").unwrap();

        let raw = fs::read_to_string(&path).unwrap();
        let mut doc: VaultFile = serde_json::from_str(&raw).unwrap();
        let mut ct = BASE64.decode(doc.ciphertext.as_bytes()).unwrap();
        ct[0] ^= 0x01;
        doc.ciphertext = BASE64.encode(ct);
        fs::write(&path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();

        let err = get_secret(tmp.path(), "pass123", "K1").unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::AuthError);
    }

    #[test]
    fn one_bit_aad_header_tamper_fails() {
        let tmp = TempDir::new().unwrap();
        let path = init_vault(tmp.path(), "pass123").unwrap();
        set_secret(tmp.path(), "pass123", "K1", "value-1").unwrap();

        let raw = fs::read_to_string(&path).unwrap();
        let mut doc: VaultFile = serde_json::from_str(&raw).unwrap();
        doc.t_cost += 1;
        fs::write(&path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();

        let err = get_secret(tmp.path(), "pass123", "K1").unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::AuthError);
    }

    #[test]
    fn one_bit_nonce_tamper_fails() {
        let tmp = TempDir::new().unwrap();
        let path = init_vault(tmp.path(), "pass123").unwrap();
        set_secret(tmp.path(), "pass123", "K1", "value-1").unwrap();

        let raw = fs::read_to_string(&path).unwrap();
        let mut doc: VaultFile = serde_json::from_str(&raw).unwrap();
        let mut nonce = BASE64.decode(doc.nonce.as_bytes()).unwrap();
        nonce[0] ^= 0x01;
        doc.nonce = BASE64.encode(nonce);
        fs::write(&path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();

        let err = get_secret(tmp.path(), "pass123", "K1").unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::AuthError);
    }

    #[test]
    fn non_vault_secret_ref_skips_vault_completely() {
        let tmp = TempDir::new().unwrap();
        let res = resolve_secret_ref(tmp.path(), "env:FOO").unwrap();
        assert!(res.is_none());
    }

    #[test]
    fn vault_rotates_salt_and_nonce_on_update_and_rejects_dos_kdf_params() {
        let tmp = TempDir::new().unwrap();
        let path = init_vault(tmp.path(), "strong-passphrase-test").unwrap();
        let doc0: VaultFile = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();

        set_secret(tmp.path(), "strong-passphrase-test", "K1", "val-1").unwrap();
        let doc1: VaultFile = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_ne!(doc0.salt, doc1.salt, "salt must rotate on every write");
        assert_ne!(doc0.nonce, doc1.nonce, "nonce must rotate on every write");

        // Tampered huge m_cost must fail fast before Argon2id tries to allocate gigabytes.
        let mut dos_doc = doc1.clone();
        dos_doc.m_cost = 8_000_000;
        fs::write(&path, serde_json::to_vec_pretty(&dos_doc).unwrap()).unwrap();
        let err = get_secret(tmp.path(), "strong-passphrase-test", "K1").unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::AuthError);
    }

    #[test]
    fn two_factor_keyfile_vault_blocks_decryption_without_second_factor_and_rejects_downgrade() {
        let tmp = TempDir::new().unwrap();
        let keyfile = tmp.path().join("machine.key");
        let pass = generate_diceware_passphrase();
        assert!(pass.len() >= MIN_PASSPHRASE_LEN);

        let path = init_vault_with_full_options(
            tmp.path(),
            &pass,
            &VaultInitOptions {
                force: false,
                two_factor: TwoFactorMode::Keyfile(keyfile.clone()),
                allow_weak_passphrase: false,
            },
        )
        .unwrap();
        assert!(keyfile.is_file());
        assert_eq!(
            vault_two_factor_mode(tmp.path()).as_deref(),
            Some("keyfile")
        );

        set_secret(tmp.path(), &pass, "API_KEY", "top-secret-2fa").unwrap();
        assert_eq!(
            get_secret(tmp.path(), &pass, "API_KEY").unwrap().as_str(),
            "top-secret-2fa"
        );

        // Stripping two_factor from vault.json header must fail AAD authentication.
        let saved = fs::read_to_string(&path).unwrap();
        let mut downgraded: VaultFile = serde_json::from_str(&saved).unwrap();
        downgraded.two_factor = None;
        downgraded.two_factor_ref = None;
        fs::write(&path, serde_json::to_vec_pretty(&downgraded).unwrap()).unwrap();
        let err = get_secret(tmp.path(), &pass, "API_KEY").unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::AuthError);

        // Restoring vault.json but removing keyfile must fail even with the exact right passphrase.
        fs::write(&path, saved).unwrap();
        fs::remove_file(&keyfile).unwrap();
        let err = get_secret(tmp.path(), &pass, "API_KEY").unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::AuthError);
    }

    #[test]
    fn weak_passphrase_rejected_when_guard_enabled() {
        let tmp = TempDir::new().unwrap();
        let err = init_vault_with_full_options(
            tmp.path(),
            "123456",
            &VaultInitOptions {
                force: false,
                two_factor: TwoFactorMode::None,
                allow_weak_passphrase: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::UsageError);
    }
}
