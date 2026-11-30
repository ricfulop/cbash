<p align="center">
  <img src="assets/cbash-logo.svg" alt="cbash logo" width="540" />
</p>

<p align="center">
  <strong>One 8 ms Rust CLI &amp; Developer SDK for every AI model, multi-account login, GPU cluster, and 2FA encrypted vault on your machine.</strong>
</p>

<p align="center">
  <a href="https://github.com/ricfulop/cbash/releases/latest"><img src="https://img.shields.io/github/v/release/ricfulop/cbash?style=flat-square&color=00e676&labelColor=0a0a0a" alt="Latest Release" /></a>
  <a href="https://github.com/ricfulop/cbash/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ricfulop/cbash/ci.yml?style=flat-square&label=CI&color=00e676&labelColor=0a0a0a" alt="CI Status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-ffb000?style=flat-square&labelColor=0a0a0a" alt="MIT License" /></a>
  <a href="https://cbash.ai"><img src="https://img.shields.io/badge/site-cbash.ai-00e676?style=flat-square&labelColor=0a0a0a" alt="cbash.ai" /></a>
  <a href="https://cbash.ai/tokenmaxxing/"><img src="https://img.shields.io/badge/leaderboard-tokenmaxxing-ffb000?style=flat-square&labelColor=0a0a0a" alt="Tokenmaxxing Leaderboard" /></a>
</p>

<p align="center">
  <a href="https://cbash.ai">Website</a>
  &middot;
  <a href="https://cbash.ai/tokenmaxxing/">Tokenmaxxing Leaderboard</a>
  &middot;
  <a href="docs/sdk.md">Developer SDK</a>
  &middot;
  <a href="spec/CBASH-1.md">CBASH-1 Spec</a>
  &middot;
  <a href="docs/vault-security.md">2FA Vault &amp; Security</a>
  &middot;
  <a href="docs/compute-and-free-inference.md">Free Models &amp; GPUs</a>
</p>

---

## Install in 10 Seconds

Every release binary is **SHA-256 verified (fail-closed)** and backed by **GitHub SLSA Build Provenance Attestations**.

```sh
# macOS / Linux / WSL
curl -fsSL https://cbash.ai/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://cbash.ai/install.ps1 | iex
```

```sh
# From source (Rust 1.78+, thin LTO, stripped)
cargo install --git https://github.com/ricfulop/cbash.git --locked
```

On install, `cbash` automatically scans known user CLI folders **read-only** (`cbash accounts`), turns on local model analytics by default, and asks whether you want to opt in to contributing anonymized model/token counts to the **[Tokenmaxxing Leaderboard](https://cbash.ai/tokenmaxxing/)**. Pass `--no-setup` (or `CBASH_NO_SETUP=1`) for headless CI installs.

---

## Why `cbash` Exists

Every AI coding CLI invented its own flags, JSON schema, auth directory, and error text — and every new agent app asks you to paste raw API keys even when you already pay for Claude, Codex, Gemini, Grok, Modal, or Prime Intellect.

### Without `cbash`
```sh
CLAUDE_CONFIG_DIR=~/.claude-2 claude -p --output-format stream-json --permission-mode plan "Review diff"
CODEX_HOME=~/.codex-work codex exec --json --sandbox read-only "Review diff"
GEMINI_CLI_HOME=~/.gemini-edu gemini -p --approval-mode default "Review diff"
srun --partition=gpu --gres=gpu:a100:1 python train.py
```

### With `cbash`
```sh
git diff | cbash run -P claude           --permission readonly -f ndjson "Review diff"
git diff | cbash run -P claude-2         --permission readonly -f ndjson "Review diff"
git diff | cbash run -P codex            --permission readonly -f ndjson "Review diff"
git diff | cbash run -P free-huggingface --permission readonly -f ndjson "Review diff"
cbash compute run -C slurm-lab -- python train.py
```

- **Zero logouts across multiple Claude accounts:** `cbash` detects `~/.claude`, `~/.claude-2`, `~/.claude-3` read-only and respects Claude Code's native macOS Keychain behavior (`CLAUDE_CONFIG_DIR` unset for default `~/.claude`, isolated for secondary profiles).
- **11 AI backends, 4 built-in free open-model endpoints, 9 compute clusters:** Claude, Codex, Gemini, Grok, OpenCode, Ollama, Local OpenAI-compatible HTTP, Open Research, Hugging Face, OpenRouter, POSIX — plus Modal, Tinker, HF Jobs, Open Research, Kubernetes, Vercel Sandboxes, Prime Intellect, Slurm, and Ray.
- **Zero daemon, ~8 ms cold start:** Single stripped Rust binary, synchronous `ureq` HTTP, no Node/Python runtime.

---

## See Every Account on Your Machine (Read-Only)

```sh
cbash accounts
```

```text
cbash accounts  CBASH.AI
────────────────────────────────────────────────────────────────────────
AI & INFERENCE (6 logged in)
  ACCOUNT   PROVIDER  TIER      IDENTITY                                        SOURCE
  claude    claude    personal  ricfulop@gmail.com [max]                        ~/.claude
  claude-2  claude    business  General Flash <ricfulop@generalflash.com> [team] ~/.claude-2
  claude-3  claude    business  General Flash <yoloneercode1@generalflash.com>  ~/.claude-3
  codex     codex     business  Ric Fulop <ricfulop@generalflash.com>           ~/.codex
  gemini    gemini    personal  Ricardo Fulop <ricfulop@gmail.com>              ~/.gemini
  grok      grok      personal  signed in                                       ~/.grok

COMPUTE & PLATFORMS (4 logged in)
  SERVICE          CATEGORY  TIER      IDENTITY                              SOURCE
  github           platform  personal  ricfulop (github.com)                 ~/.config/gh/hosts.yml
  modal            compute   personal  ricfulop (active)                     ~/.modal.toml
  prime-intellect  compute   business  Ric Fulop (Generalflash)              ~/.prime/config.json
  gcloud           platform  business  ricfulop@generalflash.com (yoloneer)  ~/.config/gcloud
────────────────────────────────────────────────────────────────────────
Total: 10 logged-in account(s) (6 inference, 4 compute/platform)
```

Then wire up your config, log in across remaining services, or self-update anytime:

```sh
cbash setup          # save discovered accounts into ~/.config/cbash/config.toml (never edits vendor folders)
cbash login --all    # sign in across services (PKCE / GitHub Device Flow / vendor CLI)
cbash card           # render your shareable terminal / Markdown / SVG rig card
cbash update         # SHA-256 verified atomic self-update
```

---

## Security & Zero-Trust Architecture

`cbash` is designed to withstand serious security scrutiny:

| Layer | Guarantee |
| --- | --- |
| **Encrypted Vault (`cbash vault`)** | **Argon2id v0x13** (`64 MiB`, `t=3`, `p=4`, bounded against KDF DoS) + **XChaCha20-Poly1305 AEAD** with AAD header binding (version, KDF, cipher, 2FA mode, salt), fresh 128-bit `OsRng` salt + 192-bit `OsRng` nonce rotated on **every write**, `Zeroizing` RAM wipes, atomic `0600` writes, and zero `vault get` plaintext dump command. `0 ms` KDF tax on normal runs. |
| **Opt-In 2FA Vault Wrapping** | `cbash vault init --hardware-key --generate-passphrase` (or `--keyfile <path>`) mixes a random 256-bit OS Keychain / keyfile secret with Argon2id — blocking offline cracking even if `vault.json` is stolen. |
| **Per-App SDK Capability Grants** | `cbash sdk grant <app> --profiles claude --max-permission readonly --daily-limit 50` issues a SHA-256-hashed `cbash_app_...` token. Untrusted apps can **only** see and invoke approved profiles and never see work or GPU accounts. Enable `cbash sdk policy --strict-auth true` to require tokens for all non-interactive callers. |
| **Supply Chain & Updates** | Fail-closed SHA-256 checks in `install.sh` / `install.ps1`, GitHub SLSA Build Provenance Attestations on every release, and locked-down HTTPS `cbash update`. |
| **Strictly Read-Only Discovery** | Never edits `~/.claude*`, `~/.codex`, `~/.gemini`, `~/.grok`, or `~/.config/gh`; temporary credential reads wipe via `Zeroizing`. `config.toml`, `sdk-grants.json`, and `stats.ndjson` write atomically with `0600`/`0700`. |

---

## Developer SDK (`cbash-sdk/v1`) for Agentic Apps

Stop asking users to paste API keys into your IDE extension, MCP server, or coding agent. Discover and invoke the subscriptions already authenticated on their machine in 5 lines — with scoped per-app grants so users stay in control:

```sh
# User grants your app read-only access to one profile (work & GPU accounts stay hidden)
cbash sdk grant my-agent --profiles claude,free-openrouter --max-permission readonly --daily-limit 50

# Your app discovers only what it was granted (zero secrets returned)
CBASH_APP_TOKEN=cbash_app_... cbash sdk discover --json

# Print drop-in snippets for TypeScript, Python, Rust, Go, or MCP
cbash sdk snippet ts
```

```ts
import { execFileSync, spawn } from "node:child_process";

const { subscriptions } = JSON.parse(
  execFileSync("cbash", ["sdk", "discover", "--json"], { encoding: "utf8" })
);
const [bin, ...args] = subscriptions[0].invoke.argv;
const child = spawn(bin, [...args, "--permission", "readonly", "Review diff"]);
```

See [`docs/sdk.md`](docs/sdk.md) for full TypeScript, Python, Rust, Go, and MCP integration guides.

---

## Local Model Analytics & Tokenmaxxing Leaderboard

Local model analytics is **on by default** and never leaves your machine unless you explicitly opt in (`cbash analytics --opt-in`). It tracks **tokens by model**, **cache reads & writes**, **reasoning effort**, **tool calls**, **response timing (p50/p95)**, and **plan-limit readings & hits** — with strict built-in privacy:
- **Zero prompts, file paths, or emails** ever collected.
- **HMAC-scrambled IDs:** Session & install IDs are hashed with a 256-bit key stored strictly on your machine (`~/.config/cbash/analytics-salt.key`, `0600`).
- **Private model scrubbing:** Any model that is not a known public release (company deployments, internal codenames) is deterministically mapped to `private-model-xxxx` before export (pass `--raw-models` locally to view unredacted names in your own terminal).

```sh
cbash analytics                 # inspect privacy-scrubbed 2026 tokens, effort, tools, timing & plan limits
cbash analytics --raw-models    # show unredacted local model names in this terminal (never applies to --export)
cbash analytics --json          # audit exact anonymized tokenmaxxing/v1 payload
cbash analytics --opt-in        # opt in to https://cbash.ai/tokenmaxxing/ (--opt-out anytime)
```

Live leaderboard seeded with 133.4B privacy-scrubbed 2026 tokens across 9 harnesses: **[https://cbash.ai/tokenmaxxing/](https://cbash.ai/tokenmaxxing/)**

---

## Semantic POSIX Exit Codes

Branch failover deterministically on `$?` instead of grepping vendor stderr:

| Exit code | Name | Meaning |
| --- | --- | --- |
| `0` | `OK` | Command succeeded |
| `2` | `USAGE_ERROR` | Invalid flags, missing prompt, or invalid config |
| `10` | `PROVIDER_NOT_FOUND` | Provider binary or endpoint missing |
| `11` | `AUTH_ERROR` | Expired credentials, revoked SDK token, or failed vault decryption |
| `12` | `RATE_LIMITED` | Quota or app daily limit exhausted (fail over to next profile) |
| `13` | `UNSUPPORTED` | Flag or `--permission readonly` unsupported (fail-closed) |
| `14` | `CONTEXT_EXCEEDED` | Input exceeded context window |
| `15` | `PERMISSION_DENIED` | Blocked by permission policy or SDK profile grant |
| `16` | `TIMEOUT` | Exceeded `--timeout` |
| `17` | `NETWORK_ERROR` | Transport or upstream error |
| `130` | `INTERRUPTED` | Cancelled by `SIGINT` |

## Conformance Testing

```sh
cbash conformance cbash
cbash conformance ./my-custom-ai-cli --json
```

## License & Attribution

MIT License — (c) 2026, written by [Ric Fulop](https://pub.cba.mit.edu/ric.fulop/home/), MIT Center for Bits and Atoms. See [`LICENSE`](LICENSE).
