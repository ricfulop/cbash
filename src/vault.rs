use crate::domain::{SpecError, VaultCapability};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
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
    salt: String,
    nonce: String,
    ciphertext: String,
}

pub fn vault_path(state_dir: &Path) -> PathBuf {
    state_dir.join("vault.json")
}

pub fn vault_status(state_dir: &Path) -> VaultCapability {
    VaultCapability {
        initialized: vault_path(state_dir).is_file(),
        cipher: VAULT_CIPHER.to_string(),
        kdf: VAULT_KDF.to_string(),
    }
}

fn build_aad(
    version: u32,
    kdf: &str,
    cipher: &str,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt_b64: &str,
) -> String {
    format!(
        "cbash/vault/v{version}|{kdf}|{cipher}|m={m_cost}|t={t_cost}|p={p_cost}|salt={salt_b64}"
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

fn encrypt_and_save(
    path: &Path,
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    secrets: &BTreeMap<String, String>,
) -> Result<(), SpecError> {
    let key = derive_key(passphrase, salt, m_cost, t_cost, p_cost)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let salt_b64 = BASE64.encode(salt);
    let aad = build_aad(
        VAULT_VERSION,
        VAULT_KDF,
        VAULT_CIPHER,
        m_cost,
        t_cost,
        p_cost,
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
        salt: salt_b64,
        nonce: BASE64.encode(nonce_bytes),
        ciphertext: BASE64.encode(ciphertext),
    };

    let serialized = serde_json::to_vec_pretty(&doc)
        .map_err(|err| SpecError::Config(format!("failed to serialize vault header: {err}")))?;
    atomic_write_secret_file(path, &serialized)
}

fn load_and_decrypt(
    path: &Path,
    passphrase: &str,
) -> Result<(VaultFile, [u8; SALT_LEN], SecretMap), SpecError> {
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

    let key = derive_key(passphrase, &salt, file.m_cost, file.t_cost, file.p_cost)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let aad = build_aad(
        file.version,
        &file.kdf,
        &file.cipher,
        file.m_cost,
        file.t_cost,
        file.p_cost,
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
                    "vault decryption failed: invalid passphrase or tampered vault".to_string(),
                )
            })?,
    );

    let plaintext_str = Zeroizing::new(
        String::from_utf8(plaintext_bytes.to_vec())
            .map_err(|_| SpecError::Auth("vault plaintext is not valid UTF-8".to_string()))?,
    );
    let secrets: BTreeMap<String, String> = serde_json::from_str(&plaintext_str)
        .map_err(|_| SpecError::Auth("vault payload is not valid JSON".to_string()))?;

    Ok((file, salt, SecretMap(secrets)))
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
    init_vault_with_options(state_dir, passphrase, false)
}

pub fn init_vault_with_options(
    state_dir: &Path,
    passphrase: &str,
    force: bool,
) -> Result<PathBuf, SpecError> {
    let pass = Zeroizing::new(passphrase.to_string());
    if pass.is_empty() {
        return Err(SpecError::Auth(
            "vault passphrase cannot be empty".to_string(),
        ));
    }
    let path = vault_path(state_dir);
    if path.exists() && !force {
        return Err(SpecError::Config(format!(
            "vault already exists at {} (pass --force to overwrite)",
            path.display()
        )));
    }
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let empty: BTreeMap<String, String> = BTreeMap::new();
    encrypt_and_save(
        &path,
        &pass,
        &salt,
        DEFAULT_M_COST_KIB,
        DEFAULT_T_COST,
        DEFAULT_P_COST,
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
    let (file, _old_salt, mut secrets) = load_and_decrypt(&path, &pass)?;
    secrets.0.insert(key.to_string(), val.as_str().to_string());
    let mut fresh_salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut fresh_salt);
    encrypt_and_save(
        &path,
        &pass,
        &fresh_salt,
        file.m_cost,
        file.t_cost,
        file.p_cost,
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
    let (file, _old_salt, mut secrets) = load_and_decrypt(&path, &pass)?;
    let existed = secrets.0.remove(key).is_some();
    if existed {
        let mut fresh_salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut fresh_salt);
        encrypt_and_save(
            &path,
            &pass,
            &fresh_salt,
            file.m_cost,
            file.t_cost,
            file.p_cost,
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
}
