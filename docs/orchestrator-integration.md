# Integrating an orchestrator or coding tool with cbash

This guide shows how an editor plugin, coding agent, or multi-model orchestrator connects to `cbash` once and gains access to every AI CLI and subscription account configured by the user.

## 1. Discover profiles and capabilities once

Run `cbash capabilities --json` on startup or when refreshing tool configuration.

```sh
cbash capabilities --json
```

The JSON response matches [`spec/schemas/capabilities.v1.schema.json`](../spec/schemas/capabilities.v1.schema.json):

- `default_profile` and `default_compute`: the user's active defaults, or `null`.
- `profiles`: every configured inference profile (for example `claude-personal`, `claude-edu`, `codex-business`, `free-huggingface`, `free-open-research`, `local-qwen`), its `provider`, `account_tier`, default `model`, and whether the backend is `available`.
- `providers`: feature flags (`streaming`, `sessions`, `system_prompt`, `permission_modes`, `multi_account`) for each registered inference driver.
- `free_models`: built-in zero-cost open-model inference endpoints (`open-research`, `huggingface`, `openrouter`, `ollama`) with live token or binary `ready` flags.
- `compute_profiles` and `compute_providers`: connected compute and sandbox accounts (`modal`, `tinker`, `hf-jobs`, `open-research`, `kubernetes`, `vercel-sandbox`, `prime-intellect`, `slurm`, `ray`).
- `vault`: whether the local Argon2id + XChaCha20-Poly1305 secret vault is initialized.

## 2. Invoke any profile with one command shape

Pass `-f ndjson`, `--client <your-tool>`, and `-P <profile>` to `cbash run`.

```sh
cbash run \
  --client my-orchestrator \
  --profile claude-work \
  --permission readonly \
  --format ndjson \
  -- "Summarize the architecture of src/"
```

Every line on `stdout` is a `cbash/v1` JSON object:

1. `type: "start"` arrives first with `run_id`, `provider`, and `model`.
2. `type: "delta"` or `type: "message"` carries assistant output.
3. `type: "error"` (when a failure occurs) includes a normalized error `code` and diagnostic `message`.
4. `type: "done"` arrives last with `exit_code` and `duration_ms`.

## 3. Handle multi-account failover with exit codes

Do not parse vendor-specific error messages. Branch on the process exit code defined in [`spec/CBASH-1.md`](../spec/CBASH-1.md):

- Exit code `12` (`RATE_LIMITED`): retry with the user's secondary profile (for example fall back from `claude-personal` to `claude-edu` or `codex-work`).
- Exit code `11` (`AUTH_ERROR`): prompt the user to re-authenticate that profile with `cbash chat -P <profile>`.
- Exit code `14` (`CONTEXT_EXCEEDED`): compact context and retry.
- Exit code `16` (`TIMEOUT`) or `17` (`NETWORK_ERROR`): retry with exponential backoff.
- Exit code `2` (`USAGE_ERROR`) or `13` (`UNSUPPORTED`): surface the error without retrying.

## 4. Preview commands safely during development

Pass `--dry-run -f json` to verify how `cbash` resolves flags, working directories, and isolated profile environment variables without making network calls or consuming tokens:

```sh
cbash run -P codex-work --permission readonly --dry-run -f json "Check tests"
```

Secret environment variables (keys matching `*KEY*`, `*TOKEN*`, `*SECRET*`) are automatically redacted in `--dry-run` output.
