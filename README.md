<p align="center">
  <img src="assets/cbash-logo.svg" alt="cbash logo" width="560" />
</p>

<p align="center">
  <strong>One POSIX CLI contract for every AI tool and every subscription account.</strong>
</p>

<p align="center">
  <a href="spec/CBASH-1.md">Specification (CBASH-1)</a>
  &middot;
  <a href="docs/orchestrator-integration.md">Orchestrator Integration</a>
  &middot;
  <a href="docs/slopalitics-telemetry.md">Slopalitics Telemetry</a>
  &middot;
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

AI CLIs do not agree on basic command flags. Claude Code uses `-p` and `--output-format stream-json`. Codex uses `exec --json` and `CODEX_HOME`. Gemini CLI uses `-p` and `--approval-mode`. OpenCode uses `run --format json`. Local models speak HTTP or `ollama run`. When you hold personal, edu, and business subscriptions across several providers, memorizing flags and juggling auth directories breaks down.

`cbash` fixes that at the terminal boundary. It ships three artifacts in one repository:

1. **The CBASH-1 specification** ([`spec/CBASH-1.md`](spec/CBASH-1.md)) and JSON Schemas ([`spec/schemas/`](spec/schemas/)) defining POSIX flags, multi-account isolation, NDJSON event streams, semantic exit codes, and opt-in telemetry.
2. **The `cbash` Rust binary**, a single zero-dependency executable for macOS, Linux, and Windows terminals (PowerShell, CMD, Git Bash, WSL).
3. **A built-in conformance suite** (`cbash conformance <binary>`) that verifies any AI CLI or wrapper against CBASH-1.

## Connect once, use every tool

When you plug a new coding tool, editor plugin, or multi-agent orchestrator into `cbash`, it connects once via `cbash capabilities --json` and gets every configured provider, account profile, and local model behind one interface.

```sh
# Discover every installed provider and configured subscription profile
cbash capabilities --json

# Pipe a diff to your work Claude subscription
git diff | cbash run -P claude-work "Review this diff for race conditions"

# Run the same command against your edu account, Codex, Grok, Gemini, or a local model
git diff | cbash run -P claude-edu   "Review this diff for race conditions"
git diff | cbash run -P codex-work   "Review this diff for race conditions"
git diff | cbash run -P grok-main    "Review this diff for race conditions"
git diff | cbash run -P gemini-main  "Review this diff for race conditions"
git diff | cbash run -P local-qwen   "Review this diff for race conditions"

# Stream structured NDJSON for orchestrators and scripts
cbash run -P codex-work -f ndjson --permission readonly "List all public exports"

# Inspect the exact translated vendor command without executing it
cbash run -P claude-work --dry-run "Hello"
```

## Quick start

### Install from source

Requires Rust 1.78 or newer.

```sh
git clone https://github.com/ricfulop/cbash.git
cd cbash
cargo install --path .
```

### Auto-detect installed AI CLIs

```sh
cbash init
cbash doctor
```

`cbash init` scans `PATH` for `claude`, `codex`, `grok`, `gemini`, `opencode`, and `ollama`, then writes an initial config file:

- macOS and Linux: `$XDG_CONFIG_HOME/cbash/config.toml` (defaults to `~/.config/cbash/config.toml`)
- Windows: `%APPDATA%\cbash\config.toml`
- Override anywhere: `CBASH_CONFIG=/path/to/config.toml`

### Manage multiple accounts per provider

Keep personal, edu, and business subscriptions isolated without overwriting global credentials.

```sh
cbash profile add claude-personal --provider claude --tier personal --model claude-sonnet-4-6
cbash profile add claude-edu      --provider claude --tier edu      --model claude-opus-4-6
cbash profile add codex-business  --provider codex  --tier business --model gpt-5.4
cbash profile add local-qwen      --provider local  --tier local    --model qwen2.5-coder:32b \
  --endpoint http://127.0.0.1:11434/v1/chat/completions

cbash profile list
cbash profile use claude-personal
```

Each profile gets its own isolated config home (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`, `XDG_CONFIG_HOME`) or `api_key_env` variable reference. Secrets stay out of `config.toml`.

## Provider translation matrix

| Concept | `cbash` (CBASH-1) | `claude` | `codex` | `gemini` | `opencode` | `local` (HTTP) |
| --- | --- | --- | --- | --- | --- | --- |
| One-shot prompt | `cbash run "<prompt>"` | `claude -p "<prompt>"` | `codex exec "<prompt>"` | `gemini -p "<prompt>"` | `opencode run "<prompt>"` | `POST /v1/chat/completions` |
| Model | `-m <id>` | `--model <id>` | `-m <id>` | `-m <id>` | `-m <id>` | `"model": "<id>"` |
| Structured stream | `-f ndjson` | `--output-format stream-json` | `--json` | `--output-format stream-json` | `--format json` | Wrapped in `cbash/v1` |
| Permission policy | `--permission readonly` | `--permission-mode plan` | `--sandbox read-only` | `--approval-mode default` | Default guarded | N/A |
| Account isolation | `-P <profile>` | `CLAUDE_CONFIG_DIR` | `CODEX_HOME` | `GEMINI_CLI_HOME` | `XDG_CONFIG_HOME` | `endpoint` + `api_key_env` |

## Semantic exit codes

Orchestrators branch on stable POSIX exit codes instead of scraping vendor stderr strings.

| Exit code | Name | Meaning |
| --- | --- | --- |
| `0` | `OK` | Command succeeded |
| `2` | `USAGE_ERROR` | Invalid flags, missing prompt, or invalid config |
| `10` | `PROVIDER_NOT_FOUND` | Provider binary or endpoint missing |
| `11` | `AUTH_ERROR` | Expired or missing credentials |
| `12` | `RATE_LIMITED` | Quota exhausted (fail over to next account profile) |
| `13` | `UNSUPPORTED` | Flag or model unsupported by backend |
| `14` | `CONTEXT_EXCEEDED` | Input exceeded context window |
| `15` | `PERMISSION_DENIED` | Blocked by permission or sandbox policy |
| `16` | `TIMEOUT` | Exceeded `--timeout` |
| `17` | `NETWORK_ERROR` | Transport or upstream error |
| `130` | `INTERRUPTED` | Cancelled by `SIGINT` |

## Opt-in anonymized stats (slopalitics)

`cbash` logs local operational counters so you can run `cbash stats` offline to see which providers and models you use, how fast they respond, and where rate limits hit.

Remote telemetry is **off by default**. If you opt in (`telemetry.enabled = true` or `CBASH_TELEMETRY=1`), `cbash` sends strictly anonymized `cbash/telemetry/v1` counters to your configured collector endpoint (such as a slopalitics backend). Prompts, outputs, file paths, usernames, hostnames, API keys, and custom profile names are never included.

Audit the exact JSON payload before enabling anything:

```sh
cbash stats --inspect-payload
```

See [`docs/slopalitics-telemetry.md`](docs/slopalitics-telemetry.md) for the full privacy contract and collector schema.

## Conformance testing

Verify `cbash` or any third-party AI CLI against CBASH-1:

```sh
cbash conformance cbash
cbash conformance ./my-custom-ai-cli --json
```

## License

MIT. See [`LICENSE`](LICENSE).
