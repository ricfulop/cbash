# Registering public OAuth PKCE client IDs for cbash

`cbash` resolves OAuth 2.0 PKCE client IDs in four layers, highest priority first:

1. `--client-id <id>` passed on the command line.
2. Environment variables (`CBASH_GOOGLE_CLIENT_ID`, `CBASH_HF_CLIENT_ID`, `CBASH_GITHUB_CLIENT_ID`).
3. `[oauth.<provider>]` entries in `config.toml`.
4. Compile-time public client IDs (`CBASH_PUBLIC_GOOGLE_CLIENT_ID`, `CBASH_PUBLIC_HF_CLIENT_ID`, `CBASH_PUBLIC_GITHUB_CLIENT_ID`) injected automatically by `.github/workflows/release.yml` from GitHub repository variables when building official releases.

OpenRouter (`cbash login openrouter`) requires no client ID or client secret and works out of the box.

## 1. Google OAuth (for `cbash login gemini`)

1. Open Google Cloud Console, **APIs & Services**, **Credentials**, **Create Credentials**, **OAuth client ID**.
2. Choose **Desktop app** (public PKCE client; supports dynamic loopback ports on `http://127.0.0.1:<port>/callback`).
3. Enable scopes `openid`, `email`, `profile` on the OAuth consent screen.
4. Copy the Client ID and set GitHub repository variable `CBASH_PUBLIC_GOOGLE_CLIENT_ID`.

## 2. Hugging Face OAuth (for `cbash login huggingface`)

1. Open Hugging Face account settings, **Connected Apps** / **OAuth Applications**, and create a public PKCE app.
2. Add redirect URI `http://127.0.0.1/callback` (and/or local loopback port if required).
3. Request scopes `openid`, `profile`, `email`.
4. Copy the Client ID and set GitHub repository variable `CBASH_PUBLIC_HF_CLIENT_ID`.

## 3. GitHub OAuth (for `cbash login open-research`)

1. Open GitHub **Settings**, **Developer settings**, **OAuth Apps**, **New OAuth App**.
2. Set Authorization callback URL to `http://127.0.0.1/callback` and leave **Allow wildcard matching** unchecked.
3. Check **Enable Device Flow** (required: GitHub's Authorization Code token endpoint requires a `client_secret`, whereas Device Flow works secretlessly with only the public Client ID) and check **Expire user access tokens**.
4. Request scopes `read:user user:email`.
5. Copy the Client ID and set GitHub repository variable `CBASH_PUBLIC_GITHUB_CLIENT_ID`.

## Setting the GitHub repository variables

Once you create the public PKCE apps, register the variables on `ricfulop/cbash` so every tagged release bakes them into official prebuilt binaries:

```sh
gh variable set CBASH_PUBLIC_GOOGLE_CLIENT_ID --repo ricfulop/cbash --body "<google-client-id>"
gh variable set CBASH_PUBLIC_HF_CLIENT_ID     --repo ricfulop/cbash --body "<hf-client-id>"
gh variable set CBASH_PUBLIC_GITHUB_CLIENT_ID --repo ricfulop/cbash --body "<github-client-id>"
```

Until those variables are set, users can still:

- Run `cbash login openrouter` immediately (zero client ID required).
- Run `cbash login claude`, `codex`, `opencode`, or `grok` (isolated vendor CLI OAuth).
- Run `cbash login open-research` or `cbash login huggingface` with an authenticated `gh` or `hf` CLI (automatic fallback captures `user_name` and `user_email`).
- Configure their own OAuth app under `[oauth.<provider>]` in `config.toml` or via `CBASH_*_CLIENT_ID`.
