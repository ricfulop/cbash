# cbash Developer SDK (`cbash-sdk/v1`)

Connect your IDE extension, agent orchestrator, MCP server, or desktop/CLI app to every AI subscription and compute cluster already signed in on the user's machine — without asking for API keys, parsing vendor credential files, or breaking existing CLI configs.

> Copyright (c) 2026, written by [Ric Fulop](https://pub.cba.mit.edu/ric.fulop/home/), MIT Center for Bits and Atoms. MIT License.

---

## Why integrate `cbash`?

Users already pay for Claude Max/Team, ChatGPT/Codex Business, Gemini, Grok, Modal, Prime Intellect, and Google Cloud. Asking them to paste API keys into every new agentic app creates friction and spreads plaintext keys across disk.

With `cbash`, your app shells out to one fast Rust binary (~8 ms startup):

1. **Discover subscriptions** in one read-only JSON call (`cbash sdk discover --json`) — zero secrets returned, masked emails by default.
2. **Invoke any subscription** with one uniform POSIX argv (`subscription.invoke.argv`) and structured `cbash/v1` NDJSON events.
3. **Fail over automatically** on semantic exit codes (`11` = auth expired, `12` = rate limited, `13` = unsupported flag).

---

## Discovery Contract (`cbash sdk discover --json`)

```sh
cbash sdk discover --json
```

```json
{
  "sdk_version": "cbash-sdk/v1",
  "spec_version": "cbash/v1",
  "cbash_version": "0.4.0",
  "subscriptions": [
    {
      "id": "claude",
      "provider": "claude",
      "tier": "personal",
      "signed_in": true,
      "default": false,
      "display_label": "claude (personal · max)",
      "plan": "max",
      "account_hint": "r***@gmail.com",
      "capabilities": {
        "streaming_ndjson": true,
        "readonly_sandbox": true,
        "directory_isolation": true
      },
      "invoke": {
        "argv": ["cbash", "run", "-P", "claude", "-f", "ndjson"],
        "chat_argv": ["cbash", "chat", "-P", "claude"]
      }
    }
  ],
  "compute_services": [
    {
      "service": "modal",
      "category": "compute",
      "tier": "personal",
      "account_hint": "ricfulop",
      "detail": "active"
    }
  ],
  "free_endpoints": [
    {
      "id": "open-research-deepseek",
      "provider": "open-research",
      "model": "deepseek-ai/DeepSeek-R1"
    }
  ]
}
```

### Flags
- `--json`: Always emit machine-readable `cbash-sdk/v1` JSON (also automatic whenever stdout is piped).
- `--cached`: Skip live CLI auth probes for sub-10 ms startup using saved `config.toml` + local metadata.
- `--all`: Include unsigned local folders alongside ready subscriptions.
- `--show-identity`: Show unmasked account emails (masked by default).

---

## Language Snippets

You can also print any snippet directly from the CLI via `cbash sdk snippet <ts|python|rust|go|mcp>`.

### TypeScript / Node.js

```ts
import { execFileSync, spawn } from "node:child_process";

export interface CbashSubscription {
  id: string;
  provider: string;
  tier: "personal" | "edu" | "business" | "free" | "local" | "other";
  signed_in: boolean;
  display_label: string;
  account_hint?: string;
  invoke: { argv: string[]; chat_argv: string[] };
}

export function discoverSubscriptions(): CbashSubscription[] {
  const raw = execFileSync("cbash", ["sdk", "discover", "--json"], { encoding: "utf8" });
  return JSON.parse(raw).subscriptions;
}

export function runPrompt(sub: CbashSubscription, prompt: string) {
  const [bin, ...args] = sub.invoke.argv;
  return spawn(bin, [...args, "--permission", "readonly", prompt], {
    stdio: ["ignore", "pipe", "pipe"],
  });
}
```

### Python

```python
import json, subprocess

def discover_subscriptions() -> list[dict]:
    raw = subprocess.check_output(["cbash", "sdk", "discover", "--json"], text=True)
    return json.loads(raw)["subscriptions"]

def run_with_failover(subs: list[dict], prompt: str) -> str:
    for sub in subs:
        proc = subprocess.run(
            [*sub["invoke"]["argv"], prompt],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return proc.stdout
        if proc.returncode == 12:  # rate limited -> try next subscription
            continue
        raise RuntimeError(f"{sub['id']} failed (exit {proc.returncode}): {proc.stderr}")
    raise RuntimeError("all subscriptions rate limited")
```

### Rust

```rust
use std::process::Command;

pub fn discover_subscriptions() -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let out = Command::new("cbash")
        .args(["sdk", "discover", "--json"])
        .output()?;
    Ok(serde_json::from_slice(&out.stdout)?)
}
```

### Go

```go
package cbashsdk

import (
	"encoding/json"
	"os/exec"
)

type DiscoverDoc struct {
	SDKVersion    string `json:"sdk_version"`
	Subscriptions []struct {
		ID           string `json:"id"`
		Provider     string `json:"provider"`
		Tier         string `json:"tier"`
		SignedIn     bool   `json:"signed_in"`
		DisplayLabel string `json:"display_label"`
		Invoke       struct {
			Argv []string `json:"argv"`
		} `json:"invoke"`
	} `json:"subscriptions"`
}

func Discover() (*DiscoverDoc, error) {
	out, err := exec.Command("cbash", "sdk", "discover", "--json").Output()
	if err != nil {
		return nil, err
	}
	var doc DiscoverDoc
	return &doc, json.Unmarshal(out, &doc)
}
```

### Agentic Harnesses & MCP Tools

1. Call `cbash sdk discover --json` on startup to populate your app's model/account picker with every Claude, Codex, Gemini, Grok, free-endpoint, and GPU account already authenticated on the machine.
2. Spawn `sub.invoke.argv` with `--permission readonly` for safe inspection turns or default permissions for edit turns, reading `cbash/v1` NDJSON lines (`delta`, `usage`, `done`, `error`).
3. On exit code `12` (`RATE_LIMITED`), automatically fail over to the next matching subscription in `subscriptions[]`.
4. On exit code `11` (`AUTH_ERROR`), tell the user to run `cbash login -P <sub.id>`.

---

## Security Guarantees & Per-App Capability Grants

- **Scoped per-app capability tokens (`cbash sdk grant`):** Users can issue least-privilege `cbash_app_...` tokens (stored only as SHA-256 hashes in `0600` `sdk-grants.json`) restricting which profiles, compute services, maximum permission mode (`readonly`, `ask`, `auto`, `yolo`), and daily turn limit an app may use:
  ```sh
  cbash sdk grant my-agent --profiles claude,free-openrouter --max-permission readonly --daily-limit 50
  cbash sdk grants
  cbash sdk policy --strict-auth true   # require CBASH_APP_TOKEN for all non-interactive callers
  cbash sdk revoke my-agent             # instant revocation
  ```
- **Zero secret exposure:** `cbash sdk discover --json` never outputs API keys, OAuth tokens, refresh tokens, or vendor credential files. Ungranted work and GPU accounts are completely invisible to scoped tokens.
- **Strictly read-only discovery:** User `~/.claude*`, `~/.codex`, `~/.gemini`, `~/.grok`, `~/.modal.toml`, `~/.prime`, and `~/.config/gh` directories are never modified.
- **Isolated execution:** Multi-account Claude profiles (`.claude`, `.claude-2`, `.claude-3`) run with the exact native environment semantics (`CLAUDE_CONFIG_DIR` unset for default `~/.claude`, isolated for secondary profiles) so your app never logs the user out of their other sessions.
