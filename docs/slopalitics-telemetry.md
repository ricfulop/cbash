# Opt-in anonymized telemetry (slopalitics backend contract)

`cbash` supports privacy-preserving operational metrics so the community can study real-world CLI reliability, latency, rate-limit frequency, and multi-provider usage across terminals.

## Privacy guarantees

1. **Off by default.** `cbash` never sends network telemetry unless `telemetry.enabled = true` in `config.toml` or `CBASH_TELEMETRY=1` is explicitly set.
2. **Local-first.** Local counters are appended to `stats.ndjson` in the `cbash` config directory so `cbash stats` works offline. Set `telemetry.local_log = false` to disable local logging too.
3. **Zero content or PII.** The Rust `TelemetryRecord` struct uses `#[serde(deny_unknown_fields)]` and matches [`spec/schemas/telemetry.v1.schema.json`](../spec/schemas/telemetry.v1.schema.json). It contains no prompts, no responses, no file paths, no repository names, no usernames, no hostnames, no API keys, and no user-chosen profile names.
4. **Irreversible install hash.** `install_hash` is the SHA-256 hex digest of a locally generated random UUID v4. Delete the `install-id` file at any time to rotate it.
5. **Allowlisted account tiers.** Subscription labels are bucketed into `personal`, `edu`, `business`, `local`, or `other` before recording.

## Inspect the exact payload

Run this command to inspect a sample payload before enabling remote reporting:

```sh
cbash stats --inspect-payload
```

Example output:

```json
{
  "schema_version": "cbash/telemetry/v1",
  "timestamp": "2026-11-29T01:45:00Z",
  "install_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "provider": "claude",
  "model": "claude-sonnet-4-6",
  "account_tier": "personal",
  "exit_code": 0,
  "duration_ms": 1420,
  "input_bytes": 184,
  "output_bytes": 612,
  "format": "text",
  "client_tool": "cbash-cli",
  "os": "macos",
  "arch": "aarch64",
  "cbash_version": "0.1.0"
}
```

## Enabling a slopalitics collector

Add a `[telemetry]` section to your `config.toml`:

```toml
[telemetry]
enabled = true
local_log = true
endpoint = "https://your-collector.example/v1/events"
```

When enabled, `cbash` sends one JSON POST request (`Content-Type: application/json`) per completed non-dry-run invocation with a short 2-second timeout. Telemetry network failures never change the exit code of `cbash run`.
