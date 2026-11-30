<p align="center">
  <img src="assets/cbash-logo.svg" alt="cbash logo" width="560" />
</p>

<p align="center">
  <strong>One fast POSIX CLI hub for every AI model, free inference endpoint, compute cluster, and encrypted secret.</strong>
</p>

<p align="center">
  <a href="spec/CBASH-1.md">Specification (CBASH-1)</a>
  &middot;
  <a href="docs/oauth-and-identity.md">OAuth &amp; Rig Cards</a>
  &middot;
  <a href="docs/compute-and-free-inference.md">Free Inference &amp; Compute</a>
  &middot;
  <a href="docs/vault-security.md">Encrypted Vault</a>
  &middot;
  <a href="docs/orchestrator-integration.md">Orchestrator Integration</a>
  &middot;
  <a href="docs/sdk.md">Developer SDK</a>
  &middot;
  <a href="https://cbash.ai/tokenmaxxing/">Tokenmaxxing Leaderboard</a>
  &middot;
  <a href="docs/slopalitics-telemetry.md">Analytics &amp; Telemetry</a>
</p>

---

AI CLIs disagree on every flag, auth directory, and exit code. Compute tools and sandboxes multiply the problem across Modal, Tinker, HF Jobs, Open Research, Kubernetes, Vercel Sandboxes, Prime Intellect, Slurm, and Ray.

`cbash` puts one fast Rust binary and one POSIX contract in front of all of them. Connect a coding tool or orchestrator once via `cbash capabilities --json` and expose:

1. **Multi-account AI CLIs** (`claude`, `codex`, `grok`, `gemini`, `opencode`, `ollama`, `local`, `posix`) with isolated personal, edu, and business profiles.
2. **Built-in free open-model inference** (`open-research`, `huggingface`, `openrouter`, and local `ollama`) discoverable out of the box via `cbash free`.
3. **Compute and sandbox accounts** (`modal`, `tinker`, `hf-jobs`, `open-research`, `kubernetes`, `vercel-sandbox`, `prime-intellect`, `slurm`, `ray`) via `cbash compute`.
4. **Encrypted local secret storage** (`cbash vault`) using Argon2id and XChaCha20-Poly1305 AEAD, loaded lazily so normal invocations stay fast.
5. **Built-in CBASH-1 conformance suite** (`cbash conformance <binary>`) and opt-in anonymized telemetry (`cbash stats`) for backends such as slopalitics.

## Connect once, use everything

```sh
# Discover installed CLIs, free inference endpoints, compute accounts, and vault status in one call
cbash capabilities --json

# Pipe a diff to any subscription or free model with identical flags
git diff | cbash run -P claude-work        "Review this diff for race conditions"
git diff | cbash run -P claude-edu         "Review this diff for race conditions"
git diff | cbash run -P codex-work         "Review this diff for race conditions"
git diff | cbash run -P free-huggingface   "Review this diff for race conditions"
git diff | cbash run -P free-open-research "Review this diff for race conditions"
git diff | cbash run -P free-openrouter    "Review this diff for race conditions"

# List built-in free inference connections and see which tokens are ready
cbash free

# Connect and target compute or sandbox accounts from the same hub
cbash compute add slurm-lab --backend slurm --tier edu --partition gpu --gpu a100:1
cbash compute add modal-dev --backend modal --tier personal
cbash compute add prime-rl  --backend prime-intellect --tier personal
cbash compute run -C slurm-lab --dry-run -- python train.py

# Store inference keys encrypted locally (Argon2id + XChaCha20-Poly1305, 0600 permissions)
cbash vault init
cbash vault set HF_TOKEN --from-env HF_TOKEN
cbash profile add hf-secure --provider huggingface --tier free --secret-ref vault:HF_TOKEN
```

## Quick start

### One-line install (macOS, Linux, WSL, Windows)

**macOS, Linux, and WSL:**

```sh
curl -fsSL https://cbash.ai/install.sh | sh
```

**Windows (PowerShell):**

```powershell
irm https://cbash.ai/install.ps1 | iex
```

Both installers download the SHA-256 verified release binary for your platform and fall back to building from source with `cargo` if no prebuilt archive matches. You can also run directly from GitHub (`curl -fsSL https://raw.githubusercontent.com/ricfulop/cbash/main/install.sh | sh`).

### Update later

```sh
cbash update --check   # check for a newer GitHub Release without downloading
cbash update           # download, verify SHA-256, and atomically replace cbash (alias: upgrade)
```

### Build from source

Requires Rust 1.78 or newer. Release builds enable thin LTO and symbol stripping for ~7-9 ms startup latency.

```sh
git clone https://github.com/ricfulop/cbash.git
cd cbash
cargo install --path .
```

### Auto-detect installed CLIs, sign in via OAuth, and flex your rig

```sh
cbash discover              # read-only scan of ~/.claude*, ~/.codex*, ~/.gemini*, ~/.grok*, opencode
cbash setup                 # auto-discover multi-account folders, wire free endpoints, print rig card
cbash login --all           # sign into remaining services (skips already signed-in folders)
cbash login open-research   # or sign into one provider at a time
cbash whoami                # see every signed-in account (name, email, tier)
cbash card                  # terminal flex card (alias: cbash flex)
cbash card --svg my-rig.svg # shareable on-brand SVG card
```

`cbash setup` (and `cbash init`) scan `PATH` lazily in ~8 ms, detect installed AI and compute CLIs, and register ready-to-use free inference profiles (`free-open-research`, `free-huggingface`, `free-openrouter`) in:

- macOS and Linux: `$XDG_CONFIG_HOME/cbash/config.toml` (defaults to `~/.config/cbash/config.toml`)
- Windows: `%APPDATA%\cbash\config.toml`
- Override anywhere: `CBASH_CONFIG=/path/to/config.toml`

## Provider translation matrix

| Concept | `cbash` (CBASH-1) | `claude` | `codex` | `gemini` | `opencode` | `huggingface` / `openrouter` / `open-research` |
| --- | --- | --- | --- | --- | --- | --- |
| One-shot prompt | `cbash run "<prompt>"` | `claude -p "<prompt>"` | `codex exec "<prompt>"` | `gemini -p "<prompt>"` | `opencode run "<prompt>"` | `POST /v1/chat/completions` |
| Model | `-m <id>` | `--model <id>` | `-m <id>` | `-m <id>` | `-m <id>` | `"model": "<id>"` |
| Structured stream | `-f ndjson` | `--output-format stream-json` | `--json` | `--output-format stream-json` | `--format json` | Wrapped in `cbash/v1` |
| Permission policy | `--permission readonly` | `--permission-mode plan` | `--sandbox read-only` | `--approval-mode default` | Default guarded | N/A |
| Account isolation | `-P <profile>` | `CLAUDE_CONFIG_DIR` | `CODEX_HOME` | `GEMINI_CLI_HOME` | `XDG_CONFIG_HOME` | `api_key_env` or `vault:<KEY>` |

## Compute and sandbox backends

| Backend | Category | CLI or transport | Auth or isolation |
| --- | --- | --- | --- |
| `modal` | Serverless | `modal` | `MODAL_PROFILE`, `MODAL_TOKEN_ID`, `MODAL_TOKEN_SECRET` |
| `tinker` | Training | `tinker` | `TINKER_API_KEY` |
| `hf-jobs` | Serverless | `hf jobs run` | `HF_TOKEN` |
| `open-research` | Cluster | Open Research API / CLI | `OPEN_RESEARCH_API_KEY` |
| `kubernetes` | Cluster | `kubectl` | `KUBECONFIG`, `--context`, `--namespace` |
| `vercel-sandbox` | Sandbox | `vercel` | `VERCEL_TOKEN` |
| `prime-intellect` | Sandbox | `prime` | `PRIME_API_KEY` |
| `slurm` | Cluster | `srun` / `sbatch` | Partition, account, GPU spec, optional SSH target |
| `ray` | Cluster | `ray job submit` | `RAY_ADDRESS` |

See [`docs/compute-and-free-inference.md`](docs/compute-and-free-inference.md) for examples.

## Semantic exit codes

Orchestrators branch on stable POSIX exit codes instead of scraping vendor stderr strings.

| Exit code | Name | Meaning |
| --- | --- | --- |
| `0` | `OK` | Command succeeded |
| `2` | `USAGE_ERROR` | Invalid flags, missing prompt, or invalid config |
| `10` | `PROVIDER_NOT_FOUND` | Provider binary or endpoint missing |
| `11` | `AUTH_ERROR` | Expired credentials or failed vault decryption |
| `12` | `RATE_LIMITED` | Quota exhausted (fail over to next account profile) |
| `13` | `UNSUPPORTED` | Flag or model unsupported by backend |
| `14` | `CONTEXT_EXCEEDED` | Input exceeded context window |
| `15` | `PERMISSION_DENIED` | Blocked by permission or sandbox policy |
| `16` | `TIMEOUT` | Exceeded `--timeout` |
| `17` | `NETWORK_ERROR` | Transport or upstream error |
| `130` | `INTERRUPTED` | Cancelled by `SIGINT` |

## Developer SDK (`cbash-sdk/v1`)

Embed `cbash` in IDE extensions, agent orchestrators, MCP servers, or CLI apps to discover every signed-in AI subscription and compute cluster on the user's machine with zero API keys stored in your app:

```sh
cbash sdk discover --json
cbash sdk snippet ts      # ts, python, rust, go, mcp
```

See [`docs/sdk.md`](docs/sdk.md) for the schema, security guarantees, and language snippets.

## Model Analytics & Tokenmaxxing Leaderboard

Local model analytics (`cbash analytics` / `cbash tokenmaxxing`) is **on by default** and stays 100% local unless you explicitly opt in during install or via `cbash analytics --opt-in` to contribute anonymized model & token counts (zero prompts, paths, or emails) to **[https://cbash.ai/tokenmaxxing/](https://cbash.ai/tokenmaxxing/)**.

```sh
cbash analytics                 # inspect local model usage across Claude, Codex, and cbash
cbash analytics --json          # audit exact anonymized tokenmaxxing/v1 payload
cbash analytics --opt-in        # opt in to the Tokenmaxxing Leaderboard (--opt-out anytime)
```

See [`docs/slopalitics-telemetry.md`](docs/slopalitics-telemetry.md) for the privacy contract and collector schema.

## Conformance testing

```sh
cbash conformance cbash
cbash conformance ./my-custom-ai-cli --json
```

## License & Attribution

MIT License — (c) 2026, written by [Ric Fulop](https://pub.cba.mit.edu/ric.fulop/home/), MIT Center for Bits and Atoms. See [`LICENSE`](LICENSE).
