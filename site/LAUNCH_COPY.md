# cbash v0.5.3 Launch Copy

## Show HN

### Title
Show HN: cbash – Rust POSIX hub, 2FA vault, and scoped SDK for AI CLIs and GPUs

### URL
https://cbash.ai

### First comment
Hi HN, I'm Ric (MIT Center for Bits and Atoms). I built `cbash` because running three Claude Code accounts alongside Codex, Gemini, Grok, Modal, and Prime Intellect turned my shell workflows into brittle env-var hacks (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, incompatible JSON and sandbox flags, and grepping stderr for rate limits).

`cbash` is a single stripped Rust binary (MIT licensed, zero daemon, ~8 ms startup) implementing a small POSIX contract (`CBASH-1`):

1. **Read-only account discovery (`cbash accounts`)**: Detects local Claude folders (including the macOS Keychain behavior where default `~/.claude` requires `CLAUDE_CONFIG_DIR` unset while secondary folders isolate via `CLAUDE_CONFIG_DIR`), Codex, Gemini, Grok, OpenCode, plus GitHub, Modal, Prime Intellect, and gcloud without touching any vendor directory.
2. **Uniform invocation & fail-closed permissions**: `cbash run -P <profile> -f ndjson --permission readonly` translates flags across 11 AI backends and exits `13` (`UNSUPPORTED`) if a backend cannot honor read-only sandboxing instead of silently dropping the guard. Rate limits always exit `12` for clean shell failover.
3. **Scoped per-app SDK (`cbash sdk`)**: Agentic apps run `cbash sdk discover --json` to connect to the user's existing subscriptions without asking for API keys. Users can lock apps down with `cbash sdk grant <app> --profiles claude --max-permission readonly --daily-limit 50` (SHA-256 hashed capability tokens, instant `cbash sdk revoke`, plus `cbash sdk policy --strict-auth true`) so work accounts and GPU clusters stay invisible to untrusted apps.
4. **2FA encrypted vault & hardened supply chain**: Argon2id (`64 MiB`, `t=3`, `p=4`, bounded against DoS) + XChaCha20-Poly1305 AEAD with AAD header binding, fresh salt + 192-bit nonce per write, `Zeroizing` RAM wipes, and opt-in 2FA OS Keychain or keyfile key wrapping (`cbash vault init --hardware-key --generate-passphrase`). Releases ship with fail-closed SHA-256 installers and GitHub SLSA Build Provenance Attestations.
5. **Local model analytics & Tokenmaxxing Leaderboard**: `cbash analytics` tracks local 2026 tokens, cache reads/writes, reasoning effort, tool calls, response timing (p50/p95), and plan-limit readings/hits across Claude Code, Cursor, OpenResearch, Antigravity, Codex, and OpenCode. Session IDs are HMAC-scrambled with a machine-local key and any non-public model is scrubbed to `private-model-xxxx`. Sharing to https://cbash.ai/tokenmaxxing/ (seeded with 133.4B real tokens) is strictly opt-in.

Install in 10 seconds:
```sh
curl -fsSL https://cbash.ai/install.sh | sh
```

Site: https://cbash.ai
Leaderboard: https://cbash.ai/tokenmaxxing/
Repo: https://github.com/ricfulop/cbash

Curious which AI CLIs, auth quirks, or cluster schedulers are still breaking your workflows, and what agentic app authors would want in `cbash-sdk/v1`.

---

## X / Twitter Thread

### Post 1 (attach dark-mode screenshot of `cbash accounts` + `cbash analytics`)
I got tired of juggling 3 Claude accounts, Codex, Gemini, Grok, Modal, and Prime Intellect across incompatible flags and env vars.

So I built **cbash** at MIT Center for Bits and Atoms. One 8 ms Rust binary, MIT licensed:

- Auto-discovers every AI & GPU CLI on your machine (read-only, zero logouts)
- Unifies 11 AI CLIs + 9 GPU clusters behind one POSIX contract + exit-12 failover
- Scoped SDK (`cbash sdk grant`) so agent apps use your existing subscriptions without asking for API keys
- Argon2id + XChaCha20-Poly1305 vault with optional 2FA OS Keychain wrapping + SLSA provenance
- Local model analytics + Tokenmaxxing Leaderboard (seeded with 133.3B real 2026 tokens)

Install in 10s:
`curl -fsSL https://cbash.ai/install.sh | sh`

https://cbash.ai | https://github.com/ricfulop/cbash

### Post 2 (Security & Scoped SDK)
Built for security-conscious devs:

- `cbash vault init --hardware-key --generate-passphrase` wraps Argon2id + XChaCha20-Poly1305 with a 256-bit OS Keychain secret (blocks offline password cracking even if `vault.json` is stolen)
- `cbash sdk grant my-agent --profiles claude --max-permission readonly --daily-limit 50` keeps your work accounts and GPU clusters invisible to untrusted apps
- Fail-closed SHA-256 installers + GitHub SLSA Build Provenance Attestations + zero daemon

https://cbash.ai/#security

### Post 3 (Tokenmaxxing Leaderboard — attach Pareto chart screenshot)
Also launched the **Tokenmaxxing Model Leaderboard** (`cbash analytics`).

Local analytics stays on your machine by default; contributing anonymized model & token counts is strictly opt-in (zero prompts, zero paths, zero emails).

Biggest takeaway from my first 133.3B 2026 tokens across Claude Code, Cursor, OpenResearch, Antigravity/Gemini, and Codex: prompt cache hit rate (93%–98%) dominates real agentic coding workloads.

https://cbash.ai/tokenmaxxing/
