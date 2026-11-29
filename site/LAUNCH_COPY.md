# cbash launch copy

## Show HN

### Title

Show HN: cbash, a 100% open source Rust POSIX CLI hub for 11 AI backends and 9 compute clusters

### First comment

I built cbash because playing flag roulette across AI coding CLIs and juggling four separate logins turned my shell workflow into brittle glue code.

Every vendor invented a different dialect. Claude expects `claude -p` with `--output-format stream-json --verbose`, `--permission-mode plan`, and `CLAUDE_CONFIG_DIR`. Codex expects `codex exec` with `--json`, `--sandbox read-only`, and `CODEX_HOME`. Gemini expects `gemini -p` with `--output-format stream-json`, `--approval-mode default`, and `GEMINI_CLI_HOME`. OpenCode expects `opencode run` with `--format json`, `XDG_CONFIG_HOME`, and `XDG_DATA_HOME`. Add personal, `.edu`, work, and free accounts alongside nine compute tools, and half your scripts turn into environment exports and fragile stderr regex checks.

cbash is 100% open source under the MIT license, super fast, and written in Rust. It puts one native binary and one POSIX contract named CBASH-1 in front of the AI CLIs, free open models, and compute clusters on your machine.

Here are the main engineering decisions behind the binary.

1. Native release build with zero daemon. Release builds compile with Rust 1.78 or newer using `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, and `strip = "symbols"`. HTTP requests run synchronously through `ureq` with no background server, no Node runtime, and no Python interpreter. `cbash init` scans `PATH` in a single pass.
2. Per-invocation account isolation. Passing `-P <profile>` sets `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`, or `XDG_CONFIG_HOME` and `XDG_DATA_HOME` for that child process alone, so you never run `/logout` or overwrite global dotfiles.
3. Fail-closed permission flags. If you pass `--permission readonly` to a backend that has no sandbox mode, such as `opencode` or a direct HTTP router, cbash prints an error to stderr and exits with code `13` for `UNSUPPORTED` instead of silently dropping the guard.
4. Semantic POSIX exit codes. Quota exhaustion returns exit code `12` for `RATE_LIMITED`, auth failure returns `11` for `AUTH_ERROR`, context overflow returns `14` for `CONTEXT_EXCEEDED`, and timeouts return `16` for `TIMEOUT`. Shell scripts and coding agents can fail over from a work account to a `.edu` account or free open model by checking `$?`.
5. Built-in free open models and nine compute adapters. `cbash free` lists four ready open-weight profiles covering Open Research DeepSeek-R1, Hugging Face Qwen2.5-Coder-32B-Instruct, OpenRouter free routing, and local Ollama. `cbash compute run -C <profile> --dry-run` prints the compiled command and redacted environment before hitting Modal, Tinker, HF Jobs, Open Research, Kubernetes, Vercel Sandboxes, Prime Intellect, Slurm, or Ray.
6. Lazy encrypted local vault. `cbash vault` derives keys with Argon2id using 64 MiB of memory, 3 iterations, 4 lanes, and a fresh 16-byte `OsRng` salt, then encrypts with XChaCha20-Poly1305 AEAD. Header metadata is bound via AAD, and Poly1305 authenticates both ciphertext and header. Buffers wipe on drop via `zeroize::Zeroizing`, and saves write atomically with `0600` Unix permissions. Normal commands never open `vault.json`, so standard runs pay 0 ms of KDF overhead unless a profile references `vault:<KEY>`.

Install from source with Rust 1.78 or newer.

```sh
git clone https://github.com/ricfulop/cbash.git
cd cbash && cargo install --path .
cbash init && cbash doctor && cbash capabilities --json
```

Website: https://cbash.ai
Repository: https://github.com/ricfulop/cbash

I would appreciate feedback on two questions. Which provider flags or cluster schedulers create the ugliest shell workarounds in your current setup? Also, if you maintain a custom AI CLI wrapper, let me know what breaks when you test it with `cbash conformance <binary>`.

---

## Six-post X thread

### Post 1 of 6

Welcome to the AI CLI Support Group.

Raise your hand if you typed --output-format stream-json into codex, logged out of Claude four times this week, and kept plaintext keys in ~/.zshrc.

I built cbash, a 100% open source, super fast Rust POSIX hub: https://cbash.ai

### Post 2 of 6

Every AI CLI invents its own grammar. Claude takes -p and CLAUDE_CONFIG_DIR. Codex takes exec and CODEX_HOME. Gemini takes GEMINI_CLI_HOME. OpenCode takes run and XDG_CONFIG_HOME.

cbash puts one POSIX contract across all 11 AI backends with zero logouts.

### Post 3 of 6

Stop grepping vendor stderr for rate limit errors.

cbash maps every backend to stable POSIX exit codes. Exit 12 always means RATE_LIMITED. Hit quota on your work profile and fail over straight to your .edu account or free Hugging Face in one shell line.

### Post 4 of 6

cbash init scans PATH once and wires up 4 built-in free open models via cbash free, including DeepSeek-R1 and Qwen2.5-Coder-32B.

cbash compute puts Modal, Slurm, Ray, Kubernetes, HF Jobs, Tinker, Vercel Sandbox, Prime Intellect, and Open Research behind --dry-run.

### Post 5 of 6

Keep keys out of ~/.zshrc. cbash vault encrypts tokens locally with Argon2id and XChaCha20-Poly1305, wipes RAM with zeroize, and writes 0600 files atomically.

Normal runs never open vault.json, so you pay 0 ms of KDF overhead unless a profile calls vault:KEY.

### Post 6 of 6

Pass --permission readonly to a backend without sandbox support and cbash exits 13 instead of silently dropping your guard.

Built in Rust with thin LTO and zero daemon. 100% open source under MIT.

Site: https://cbash.ai
Code: https://github.com/ricfulop/cbash

---

## Standalone viral posts

### Standalone post 1

Tired of playing flag roulette across every AI CLI and logging out of 4 accounts when quotas hit? You are not alone.

cbash is a 100% open source, super fast Rust POSIX hub for 11 AI backends, 4 free open models, and 9 compute clusters.

https://cbash.ai

### Standalone post 2

Every AI CLI invented its own JSON flag, read-only flag, and login dir. Then 9 compute CLIs did it again across Modal, Slurm, Ray, K8s, and HF Jobs.

cbash collapses them into one super fast, 100% open source Rust binary with zero daemon.

https://cbash.ai

---

## Reddit post for r/rust, r/LocalLLaMA, and r/commandline

### Title

I wrote cbash, a 100% open source and super fast Rust POSIX hub for 11 AI backends, 4 free open models, and 9 compute clusters

### Body

If you use more than one AI coding CLI or switch across personal, `.edu`, work, and free accounts on one laptop, you know the friction. Every tool expects different flags for prompts, structured JSON streams, and read-only sandboxes, plus different environment variables for auth directories. Submitting jobs across Modal, Tinker, HF Jobs, Open Research, Kubernetes, Vercel Sandboxes, Prime Intellect, Slurm, and Ray adds nine more incompatible flag grammars on top.

I wrote `cbash` in Rust to put one POSIX contract named CBASH-1 in front of all of them. The project is 100% open source under the MIT license and compiles to a single stripped native binary using `opt-level = 3`, `lto = "thin"`, and `codegen-units = 1`. It runs with zero daemon, synchronous HTTP via `ureq`, and no Python or Node runtime.

What works today.

- Unified AI CLI grammar across 11 AI backends. `cbash run -P <profile> -m <model> -f ndjson --permission readonly "<prompt>"` translates flags cleanly for `claude`, `codex`, `gemini`, `opencode`, `grok`, `ollama`, `local`, `posix`, `open-research`, `huggingface`, and `openrouter`. If a backend cannot honor `--permission readonly`, cbash fails closed with exit code `13`.
- Isolated multi-account profiles with zero logouts. `-P <profile>` injects `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`, or `XDG_CONFIG_HOME` and `XDG_DATA_HOME` per child process without touching your global dotfiles.
- Deterministic POSIX exit codes for shell failover. Exit code `12` always means `RATE_LIMITED`, so you can fail over from a work subscription to a `.edu` account or a free open model without scraping stderr text.

```sh
git diff | cbash run -P claude-work "Review this diff for race conditions"
if [ $? -eq 12 ]; then
  git diff | cbash run -P free-huggingface "Review this diff for race conditions"
fi
```

- Four built-in free open models through `cbash free`. `cbash init` scans `PATH` once and registers ready profiles for Open Research DeepSeek-R1, Hugging Face Qwen2.5-Coder-32B-Instruct, OpenRouter free routing, and local Ollama.
- Nine compute and sandbox backends under `cbash compute`. Preview the translated command and redacted environment before running jobs on `modal`, `tinker`, `hf-jobs`, `open-research`, `kubernetes`, `vercel-sandbox`, `prime-intellect`, `slurm`, or `ray` with `--dry-run`.
- Local encrypted secret vault via `cbash vault`. Secrets encrypt at rest using Argon2id with 64 MiB of memory, 3 iterations, 4 lanes, and a 16-byte `OsRng` salt, paired with XChaCha20-Poly1305 AEAD. Header metadata is bound via AAD, Poly1305 authenticates both ciphertext and header, buffers scrub with `zeroize::Zeroizing`, and saves write atomically with `0600` permissions. Normal runs never open `vault.json` and pay 0 ms of KDF overhead.
- Single-call discovery and conformance testing. Connect any coding tool once via `cbash capabilities --json`, or validate a custom wrapper with `cbash conformance <binary>`.

Install from source with Rust 1.78 or newer.

```sh
git clone https://github.com/ricfulop/cbash.git
cd cbash && cargo install --path .
cbash init
cbash doctor
cbash free
```

Website: https://cbash.ai
Source and CBASH-1 specification: https://github.com/ricfulop/cbash

Feedback on the Rust architecture, vault cryptography, and backend adapters is welcome.
