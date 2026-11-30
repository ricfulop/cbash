# CBASH-1: POSIX CLI specification for AI tools

Status: Draft v0.4.0
Spec URI: `cbash/v1`
Copyright (c) 2026, written by [Ric Fulop](https://pub.cba.mit.edu/ric.fulop/home/), MIT Center for Bits and Atoms. MIT License.

This document defines a uniform command-line contract for AI CLIs, free open-model inference endpoints, compute and sandbox accounts, encrypted local secrets, and multi-agent orchestrators across macOS, Linux, and Windows terminals.

The key words `MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT`, and `MAY` in this document are to be interpreted as described in RFC 2119.

## 1. Goals and scope

A coding tool or orchestrator connects once to `cbash` and gains access to every configured AI backend, free inference endpoint, and compute or sandbox account.

This specification covers eight surfaces.

1. Command grammar and POSIX option conventions.
2. Standard subcommands and unified flags.
3. Environment variables and account isolation across personal, edu, business, free, and local profiles.
4. Built-in discovery of free open-model inference endpoints (Open Research, Hugging Face Inference, OpenRouter free tier, and local Ollama).
5. Compute and sandbox account bindings (Modal, Tinker, HF Jobs, Open Research, Kubernetes, Vercel Sandboxes, Prime Intellect, Slurm, and Ray).
6. Authenticated local secret storage (`vault`) using Argon2id and XChaCha20-Poly1305.
7. Machine-readable output streams in NDJSON (`cbash/v1`) and semantic exit codes for retries and failover.
8. Opt-in anonymized operational telemetry for backend analytics such as slopalitics.

This specification does not prescribe model wire protocols, interactive TUI keybindings, or provider authentication UX.

## 2. Terminal and stream conventions

A conforming tool `MUST` obey these POSIX stream rules on Unix shells and Windows terminals (PowerShell, CMD, Git Bash, WSL).

- Primary output `MUST` go to `stdout` in UTF-8 without a BOM.
- Diagnostics, warnings, progress indicators, and interactive prompts `MUST` go to `stderr`.
- When `stdout` is not a TTY, or when `NO_COLOR` is set to a non-empty value, the tool `MUST NOT` emit ANSI escape codes to `stdout`.
- When `-` is passed as the prompt argument, or when `stdin` is piped and no prompt argument is provided, the tool `MUST` read the prompt from `stdin`.
- When both piped `stdin` and a positional prompt argument are supplied, the tool `MUST` prepend `stdin` as input context separated by two newlines (`\n\n`) before the prompt argument.
- Option parsing `MUST` support `--` to terminate option processing so prompts starting with `-` pass safely.
- Line endings in structured `json` and `ndjson` modes `MUST` use LF (`\n`).

## 3. Standard subcommands

A conforming tool `MUST` implement `run`, `capabilities`, and `--version`. A full multi-account hub `SHOULD` also implement `chat`, `profile`, `doctor`, `stats`, `init`, and `conformance`.

| Subcommand | Purpose | Non-interactive |
| --- | --- | --- |
| `run` | Execute one prompt and exit with a semantic status code | Yes |
| `chat` | Launch an interactive session using a profile's isolated environment | No |
| `profile` | List, add, select, inspect, or remove named inference subscription profiles | Yes |
| `free` | List built-in free open-model inference endpoints and check token readiness | Yes |
| `compute` | List, connect, inspect, remove, or invoke compute and sandbox accounts | Yes |
| `vault` | Initialize and manage locally encrypted inference keys and secrets | Yes |
| `capabilities` | Emit JSON describing spec version, providers, profiles, free models, compute backends, and vault status | Yes |
| `doctor` | Inspect installed provider CLIs, compute CLIs, vault status, and terminal readiness | Yes |
| `init` | Auto-detect installed AI CLIs, compute CLIs, and free endpoints to generate `config.toml` | Yes |
| `discover` | Scan existing multi-account provider directories in `$HOME` in read-only mode and optionally save them as profiles | Yes |
| `setup` | Guided onboarding wizard with auto-detection, multi-folder discovery, OAuth sign-in, and shareable rig card | Optional |
| `login` | Authenticate one provider or all detected services (`login --all`) via OAuth 2.0 Device Flow, PKCE, or isolated vendor CLI login | Optional |
| `whoami` | Show signed-in user name, email, and account tier for configured profiles | Yes |
| `logout` | Clear saved OAuth identity and token metadata for a profile | Yes |
| `card` | Render a shareable terminal, Markdown, SVG, or JSON summary card of your AI and compute rig (`flex` alias) | Yes |
| `stats` | Show local usage summary or inspect opt-in anonymized telemetry payloads | Yes |
| `update` | Check GitHub Releases and perform a SHA-256 verified atomic binary self-update (`upgrade` alias) | Yes |
| `conformance` | Run black-box CBASH-1 checks against any conforming executable | Yes |

## 4. Unified options for `run`

Every conforming implementation `MUST` accept these flags on `run`. Unsupported flags for a given backend `MUST` fail with exit code `13` instead of being silently ignored.

| Short | Long | Env fallback | Values | Meaning |
| --- | --- | --- | --- | --- |
| `-P` | `--profile <name>` | `CBASH_PROFILE` | Profile ID | Select a configured provider and account profile |
| `-p` | `--provider <id>` | `CBASH_PROVIDER` | Provider ID | Select a provider directly without a saved profile |
| `-m` | `--model <id>` | `CBASH_MODEL` | String | Override the model identifier |
| `-f` | `--format <fmt>` | `CBASH_FORMAT` | `text`, `json`, `ndjson` | Output format (default `text`) |
| `-s` | `--session <id>` | `CBASH_SESSION` | String | Resume a named session |
| `-c` | `--continue` | None | Flag | Continue the most recent session in the working directory |
| `-C` | `--cwd <dir>` | None | Path | Set the working directory for the backend |
| None | `--add-dir <dir>` | None | Path (repeatable) | Grant access to additional directories |
| None | `--system <text>` | None | String | Set or append a system instruction |
| None | `--permission <lvl>` | `CBASH_PERMISSION` | `ask`, `auto`, `readonly`, `yolo` | Normalized approval and sandbox policy |
| None | `--timeout <secs>` | `CBASH_TIMEOUT` | Positive integer | Hard wall-clock timeout in seconds |
| None | `--dry-run` | None | Flag | Print the resolved invocation plan without executing |
| None | `--client <name>` | `CBASH_CLIENT` | String | Calling tool or orchestrator name for telemetry |

### 4.1 Option precedence

Settings `MUST` resolve in this exact order, highest priority first.

1. Command-line flags.
2. `CBASH_*` environment variables.
3. Selected profile values in `config.toml`.
4. Built-in provider defaults.

## 5. Multi-account profile isolation

Users and orchestrators often hold several accounts with the same provider (for example `claude-personal`, `claude-edu`, and `claude-work`).

A conforming hub `MUST` isolate profile state using explicit per-profile directories and environment variables rather than mutating global user credentials.

| Provider ID | Binary or transport | Isolation mechanism |
| --- | --- | --- |
| `claude` | `claude` CLI | `CLAUDE_CONFIG_DIR` or profile `ANTHROPIC_API_KEY` |
| `codex` | `codex` CLI | `CODEX_HOME` or profile `OPENAI_API_KEY` |
| `grok` | `grok` CLI | Isolated `XDG_CONFIG_HOME` / `GROK_HOME` or profile `XAI_API_KEY` |
| `gemini` | `gemini` CLI | `GEMINI_CLI_HOME` / `XDG_CONFIG_HOME` or profile `GEMINI_API_KEY` |
| `opencode` | `opencode` CLI | Isolated `XDG_CONFIG_HOME` and `XDG_DATA_HOME` |
| `ollama` | `ollama` CLI or local HTTP | `OLLAMA_HOST` |
| `local` | OpenAI-compatible HTTP | Profile `endpoint` URL and optional `api_key_env` or `secret_ref` |
| `huggingface` | Hugging Face Inference Router HTTP | `HF_TOKEN` or `vault:` secret |
| `openrouter` | OpenRouter OpenAI-compatible HTTP | `OPENROUTER_API_KEY` or `vault:` secret |
| `open-research` | Open Research / FreeInference HTTP | `OPEN_RESEARCH_API_KEY` and `OPEN_RESEARCH_BASE_URL` or `vault:` secret |
| `posix` | Any CBASH-1 binary | Passes standard `CBASH_*` flags and environment variables |

### 5.1 Configuration file location

The configuration path `MUST` resolve in this order.

1. `$CBASH_CONFIG` if set and non-empty.
2. On Unix: `$XDG_CONFIG_HOME/cbash/config.toml`, falling back to `$HOME/.config/cbash/config.toml`.
3. On Windows: `%APPDATA%\cbash\config.toml`.

Secrets `SHOULD NOT` be stored inline in `config.toml`. Profiles `SHOULD` reference environment variable names (`api_key_env = "OPENAI_API_KEY_WORK"`) or isolated provider config directories (`config_dir`).

## 6. Capabilities discovery (`capabilities --json`)

An orchestrator or coding tool connects once by running `cbash capabilities --json`.

The output `MUST` conform to [`spec/schemas/capabilities.v1.schema.json`](schemas/capabilities.v1.schema.json) and include:

- `spec_version`: `"cbash/v1"`
- `tool`: binary name and semver version
- `platform`: `os` and `arch`
- `default_profile`: active default profile name, or `null`
- `profiles`: configured profiles with `id`, `provider`, `account_tier`, `model`, and `available`
- `providers`: registered provider drivers with supported feature flags (`streaming`, `sessions`, `system_prompt`, `permission_modes`, `multi_account`)

## 7. Structured output (`json` and `ndjson`)

### 7.1 Streaming NDJSON (`--format ndjson`)

Each line written to `stdout` `MUST` be a valid JSON object matching [`spec/schemas/event.v1.schema.json`](schemas/event.v1.schema.json).

Required fields on every event:

- `spec`: `"cbash/v1"`
- `type`: one of `start`, `delta`, `message`, `tool_use`, `usage`, `error`, `done`
- `timestamp`: RFC 3339 UTC string
- `run_id`: unique opaque identifier for the invocation

Every invocation in `ndjson` mode `MUST` emit `start` first and `done` last, even when the backend fails.

### 7.2 Single-object JSON (`--format json`)

The tool `MUST` emit exactly one JSON object to `stdout` containing `spec`, `run_id`, `profile`, `provider`, `model`, `text`, `exit_code`, `duration_ms`, and optional `usage` and `error` fields.

## 8. Semantic exit codes

Orchestrators depend on stable exit codes to decide whether to retry, switch accounts, shorten context, or abort.

| Code | Name | Meaning | Typical orchestrator action |
| --- | --- | --- | --- |
| `0` | `OK` | Execution succeeded | Consume output |
| `1` | `GENERAL_ERROR` | Unclassified runtime failure | Log and inspect `stderr` |
| `2` | `USAGE_ERROR` | Invalid flags, missing prompt, or bad config | Fix invocation; do not retry |
| `10` | `PROVIDER_NOT_FOUND` | Provider binary or endpoint missing | Run `doctor` or pick another profile |
| `11` | `AUTH_ERROR` | Missing or expired credentials or subscription | Re-authenticate or switch profile |
| `12` | `RATE_LIMITED` | Quota or rate limit reached | Fail over to next account profile or back off |
| `13` | `UNSUPPORTED` | Model or flag unsupported by backend | Remove flag or choose another provider |
| `14` | `CONTEXT_EXCEEDED` | Input exceeds model context window | Compact prompt and retry |
| `15` | `PERMISSION_DENIED` | Action blocked by permission or sandbox policy | Escalate or adjust `--permission` |
| `16` | `TIMEOUT` | Execution exceeded `--timeout` | Retry or increase deadline |
| `17` | `NETWORK_ERROR` | Transport or upstream connection failure | Retry with backoff |
| `130` | `INTERRUPTED` | Terminated by `SIGINT` | Propagate cancellation |

## 9. Opt-in anonymized telemetry (`cbash/telemetry/v1`)

To support ecosystem analytics backends such as slopalitics, a conforming hub `MAY` record anonymized operational telemetry matching [`spec/schemas/telemetry.v1.schema.json`](schemas/telemetry.v1.schema.json).

Privacy rules are strict and non-negotiable.

1. Remote upload `MUST` be disabled by default (`telemetry.enabled = false`).
2. A tool `MUST NOT` transmit any payload unless the user explicitly enables `telemetry.enabled = true` in `config.toml` or sets `CBASH_TELEMETRY=1`.
3. Telemetry records `MUST NOT` contain prompt text, response text, file paths, repository names, usernames, hostnames, API keys, or custom account names.
4. The `install_hash` field `MUST` be a one-way SHA-256 hash of a locally generated random UUID, never derived from hardware IDs, MAC addresses, or OS usernames.
5. Account tiers `MUST` be bucketed into a fixed allowlist (`personal`, `edu`, `business`, `local`, `free`, `other`) before serialization.
6. The user `MUST` be able to inspect the exact JSON payload locally via `cbash stats --inspect-payload` before opting in.

## 10. Free open-model inference discovery

A hub `SHOULD` expose a built-in catalog of free open-weight inference connections via `cbash free [--json]` and `capabilities --json` under `free_models`.

Built-in free entries include:

- `open-research` (Open Research / FreeInference open-weight academic endpoint, `OPEN_RESEARCH_API_KEY`)
- `huggingface` (Hugging Face Inference Router `https://router.huggingface.co/v1/chat/completions`, `HF_TOKEN`)
- `openrouter` (OpenRouter `:free` models and `openrouter/free` auto-router, `OPENROUTER_API_KEY`)
- `ollama` (local zero-cost inference on `http://127.0.0.1:11434`)

`cbash init` `SHOULD` register ready-to-use free profiles (`free-open-research`, `free-huggingface`, `free-openrouter`) alongside detected local CLIs so connected tools can immediately discover and invoke them.

## 11. Compute and sandbox accounts

Orchestrators and researchers require compute execution alongside model inference. A hub `SHOULD` manage isolated compute profiles under `[compute.<id>]` in `config.toml` and expose them in `capabilities --json` (`compute_profiles` and `compute_providers`) and `cbash compute`.

| Backend ID | Category | CLI or transport | Isolation and auth |
| --- | --- | --- | --- |
| `modal` | `serverless` | `modal` | `MODAL_PROFILE`, `MODAL_TOKEN_ID`, `MODAL_TOKEN_SECRET` |
| `tinker` | `training` | `tinker` or HTTP API | `TINKER_API_KEY`, `TINKER_BASE_URL` |
| `hf-jobs` | `serverless` | `hf jobs run` | `HF_TOKEN` |
| `open-research` | `cluster` | HTTP API or CLI | `OPEN_RESEARCH_API_KEY`, `OPEN_RESEARCH_COMPUTE_URL` |
| `kubernetes` | `cluster` | `kubectl` | `KUBECONFIG`, `--context`, `--namespace` |
| `vercel-sandbox` | `sandbox` | `vercel` or sandbox API | `VERCEL_TOKEN`, `VERCEL_ORG_ID`, `VERCEL_PROJECT_ID` |
| `prime-intellect` | `sandbox` | `prime` or Compute API | `PRIME_API_KEY` |
| `slurm` | `cluster` | `sbatch` / `srun` | Partition, account, queue, optional SSH target |
| `ray` | `cluster` | `ray job submit` | `RAY_ADDRESS`, working directory |

`cbash compute run -C <compute-profile> [--dry-run] [--gpu <spec>] [--image <img >] -- <command...>` `MUST` compile a pure `ComputePlan` with secret redaction on `--dry-run` before invoking the backend.

## 12. Encrypted local secret vault (`cbash vault`)

A hub `MAY` provide a local encrypted vault (`vault.json` beside `config.toml`) to store inference API keys and compute tokens securely without plaintext keys in `config.toml` or shell history.

A conforming vault `MUST` meet these cryptographic requirements:

1. Key derivation `MUST` use Argon2id with a unique random 16-byte salt per vault (minimum 64 MiB memory, 3 iterations, 4 lanes in production mode).
2. Encryption `MUST` use an AEAD cipher with at least 256-bit keys and 192-bit random nonces (`XChaCha20-Poly1305`) authenticating both ciphertext and vault header metadata as associated data (AAD).
3. Any 1-bit modification to ciphertext, nonce, salt, or AAD `MUST` fail decryption with an authentication error.
4. Passphrases, derived keys, and decrypted secret buffers `MUST` be zeroized in memory on drop.
5. Vault files `MUST` be written atomically and created with owner-only permissions (`0600` on Unix).
6. Commands that do not reference a `vault:<KEY>` secret `MUST NOT` read or unlock the vault, preserving sub-10ms startup latency on normal CLI invocations.

## 13. Provider OAuth sign-in and user identity (`login`, `whoami`, `logout`)

A hub `SHOULD` support authenticating providers via OAuth 2.0 with PKCE (`S256`) on a local loopback callback (`127.0.0.1`) or via isolated vendor CLI OAuth delegation (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `XDG_CONFIG_HOME`).

When an OAuth provider returns an OIDC `id_token` or UserInfo endpoint response, the hub `MUST` extract available user identity fields:

- `user_name` (from `name`, `preferred_username`, or `login`)
- `user_email` (from `email` or verified primary email)
- `account_tier` inferred from email domain when not explicitly set (`.edu` and `.ac.*` map to `edu`, common consumer mail domains map to `personal`, and organization domains map to `business`)

Identity rules:

1. Access and refresh tokens `MUST NOT` be written to `config.toml`. Tokens `MUST` be stored in the encrypted vault when initialized or in an owner-only (`0600`) per-profile token file.
2. `cbash whoami [--json]` `MUST` report `user_name`, `user_email`, `account_tier`, and auth method for signed-in profiles.
3. `user_name` and `user_email` `MUST NEVER` be included in `cbash/telemetry/v1` payloads.

## 14. Interactive setup UX and shareable rig cards (`setup`, `card`)

Human-facing subcommands (`setup`, `card`, `doctor`, `free`, `whoami`, `stats`) `MAY` include terminal personality and colorized banners when writing to an interactive TTY without `--json` and without `NO_COLOR` or `CBASH_BORING=1`.

1. Structured modes (`--json`, `-f json`, `-f ndjson`) and non-TTY `stdout` `MUST` remain strictly POSIX-clean with zero commentary or ANSI escapes.
2. `cbash card` (alias `flex`) `MUST` mask `user_email` by default unless `--show-identity` is explicitly passed so users can safely screenshot or share terminal, Markdown (`--markdown`), or SVG (`--svg <path>`) rig cards.

## 15. Conformance levels

A tool declares conformance by passing `cbash conformance <executable>`.

- **Level 1 (Core POSIX):** `--version`, `--help`, exit code `2` on invalid flags, `run --dry-run` with stdin piping and `--` separator, `NO_COLOR` compliance on stdout, and valid `capabilities --json`.
- **Level 2 (Structured Streams):** Valid `json` and `ndjson` (`cbash/v1`) envelopes including `start` and `done` events and semantic exit code propagation.
- **Level 3 (Multi-Account Hub):** Isolated profile management (`profile list --json`), free inference and compute capability discovery, and privacy-checked telemetry payload inspection (`stats --inspect-payload`).
