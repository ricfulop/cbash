# Provider OAuth sign-in, user identity, and shareable rig cards

`cbash` connects your provider accounts via secretless OAuth 2.0 Device Flow (GitHub), OAuth 2.0 with PKCE (`S256`), or isolated vendor CLI sessions, captures your `user_name` and `user_email` per profile, automatically separates `.edu`, personal, and business accounts, and generates shareable terminal, Markdown, and SVG rig cards.

## Sign in with OAuth (`cbash login`)

Authenticate a provider in your browser via GitHub Device Flow (`open-research`) or local loopback PKCE (`127.0.0.1`) with RFC 7636 `S256` and state CSRF verification:

```sh
# Sign into all detected AI CLIs and ready OAuth providers in one sequential pass
cbash login --all                 # alias: cbash login all
cbash login --all --dry-run       # preview every service that will be authenticated
cbash login --all --skip grok     # exclude specific providers
cbash login --all --force         # re-authenticate already signed-in profiles

# Or sign into one provider at a time (OAuth 2.0 Device Flow / PKCE)
cbash login open-research
cbash login huggingface
cbash login openrouter
cbash login gemini

# Isolated native vendor CLI OAuth (never overwrites your other accounts)
cbash login claude -P claude-edu --tier edu
cbash login codex  -P codex-work --tier business
cbash login opencode -P opencode-main

# Custom enterprise OIDC / Okta / Auth0 / lab SSO
cbash login open-research \
  --client-id my-lab-client \
  --authorize-url https://sso.example.edu/oauth2/authorize \
  --token-url https://sso.example.edu/oauth2/token \
  --userinfo-url https://sso.example.edu/oauth2/userinfo
```

When the OAuth provider returns an OIDC `id_token` or UserInfo payload, `cbash`:

1. Extracts `user_name` and `user_email`.
2. Infers `account_tier` from the email domain when `--tier` is omitted (`.edu` and `.ac.*` map to `edu`, consumer mail domains map to `personal`, and organization domains map to `business`).
3. Stores the access token inside your encrypted `cbash vault` (when initialized and unlocked) or an owner-only (`0600`) per-profile token file, never in `config.toml`.
4. Never includes `user_name` or `user_email` in `cbash/telemetry/v1` slopalitics payloads.

Client IDs resolve in order: `--client-id`, `CBASH_<PROVIDER>_CLIENT_ID`, `[oauth.<provider>]` in `config.toml`, then compile-time public client IDs baked into official release builds. See [`docs/oauth-app-setup.md`](oauth-app-setup.md) to register public PKCE apps for official releases. If no client ID is configured for `open-research` or `huggingface`, `cbash login` falls back to an authenticated `gh` or `hf` CLI to capture `user_name` and `user_email`.

## Auto-discover existing multi-account folders (`cbash discover` and `cbash setup`)

If you already maintain multiple isolated directories (for example `~/.claude`, `~/.claude-2`, `~/.claude-3`, `~/.claude-science`, `~/.codex`, `~/.gemini`, `~/.grok`, or `~/.config/opencode`), `cbash discover` and `cbash setup` detect them in strictly read-only mode:

```sh
cbash discover              # read-only preview of detected folders and active logins
cbash discover --save       # register discovered folders in config.toml
cbash setup                 # discover + wire free endpoints + print rig card
```

Safety guarantees:

- Discovery never writes, moves, or copies files inside your existing provider folders. It only stores each folder path (`config_dir`) in `~/.config/cbash/config.toml`.
- Backup and temporary directories (`*-backup*`, `*.bak`, `*.tmp`, `*.old`) and unrelated folders (such as `~/.grokbot`) are ignored.
- Folders with active sessions are marked signed in, so `cbash login --all` skips them unless you pass `--force`.

## Check who is signed in (`cbash whoami` and `cbash logout`)

```sh
cbash whoami
cbash whoami --json
cbash logout gemini-edu
```

## Guided setup and shareable rig cards (`cbash setup` and `cbash card`)

Run `cbash setup` for guided detection, OAuth hints, and your personalized AI and compute rig card:

```sh
cbash setup
cbash card                  # alias: cbash flex
cbash card --markdown       # paste into GitHub README, Slack, or Discord
cbash card --svg rig.svg    # export a black phosphor-green and amber SVG card
```

Privacy and POSIX guarantees:

- `cbash card` masks email addresses by default (`r***@mit.edu`) so screenshots and exports never accidentally expose your email. Pass `--show-identity` only if you want your full name and email shown.
- Pass `--quiet` or set `CBASH_BORING=1` to disable terminal banter.
- All `--json`, `-f json`, and `-f ndjson` outputs stay strictly machine-readable with zero commentary or ANSI escape codes.
