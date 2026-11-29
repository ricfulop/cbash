# Encrypted local secret vault (`cbash vault`)

`cbash` includes a local encrypted vault (`vault.json` beside `config.toml`) so you can store inference API keys and compute tokens without leaving plaintext credentials in `config.toml` or shell startup scripts.

## Cryptographic design

1. **Key derivation:** Argon2id (`Algorithm::Argon2id`, version `0x13`) with OWASP high-security parameters (`64 MiB` memory, `3` iterations, `4` lanes) and a fresh 16-byte random salt from `OsRng` per vault.
2. **Authenticated encryption:** `XChaCha20-Poly1305` (256-bit derived key, 192-bit random nonce per save). Both the ciphertext and the vault header metadata (`schema`, `kdf`, parameters, and salt) are authenticated via Associated Data (AAD). Any 1-bit modification to the ciphertext, nonce, salt, or header causes decryption to fail with exit code `11` (`AUTH_ERROR`).
3. **Memory hygiene:** Passphrases, derived 32-byte keys, and decrypted secret buffers are wrapped in `zeroize::Zeroizing` so sensitive bytes are overwritten on drop.
4. **File safety:** Vault saves write to a temporary file in the same directory with owner-only permissions (`0600` on Unix) and atomically rename into place.
5. **Zero overhead on normal runs:** `cbash` never reads or decrypts `vault.json` unless you invoke `cbash vault` or execute a profile whose `secret_ref` uses `vault:<KEY>`. Normal CLI commands pay zero KDF cost.

## Usage

Initialize a vault and store secrets without placing secret values in shell command arguments:

```sh
export CBASH_VAULT_PASSPHRASE="use-a-strong-passphrase"

cbash vault init
cbash vault set ANTHROPIC_WORK_KEY --from-env ANTHROPIC_API_KEY
printf '%s' "$HF_TOKEN" | cbash vault set HF_TOKEN --value-stdin

# Inspect stored key names (never prints secret values)
cbash vault list
cbash vault status --json
```

Reference a vaulted secret from an inference or compute profile:

```sh
cbash profile add hf-vault --provider huggingface --tier free --secret-ref vault:HF_TOKEN
cbash compute add prime-vault --backend prime-intellect --tier personal --secret-ref vault:PRIME_API_KEY
```

When you run `cbash run -P hf-vault --dry-run`, `secret_ref` is shown as a reference only and no secret is decrypted or printed. During live execution, `cbash` decrypts the single referenced secret in memory and injects it into the request or child process environment.

## Threat model notes and roadmap

- The local vault protects secrets at rest on disk against accidental repo commits, dotfiles syncing, backup leaks, and casual file reads.
- On macOS, Linux, and Windows, passphrases should come from an interactive terminal or OS keychain wrapper rather than long-lived shell profiles.
- Future milestones include native OS keychain unlock (macOS Keychain, Linux Secret Service, Windows Credential Manager) and hardware-backed key wrapping (Touch ID / YubiKey / age recipients).
