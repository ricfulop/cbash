#!/bin/sh
set -eu

REPO="ricfulop/cbash"
BIN_NAME="cbash"
INSTALL_DIR="${CBASH_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${CBASH_VERSION:-latest}"
FROM_SOURCE=0
DRY_RUN=0
NO_SETUP="${CBASH_NO_SETUP:-0}"

use_color() {
  [ -z "${NO_COLOR:-}" ] && [ -t 1 ]
}

brand() {
  if use_color; then
    printf '\033[1;38;2;0;230;118mcbash\033[0m'
  else
    printf 'cbash'
  fi
}

usage() {
  cat <<EOF
Install cbash (POSIX CLI hub for AI CLIs, free models, compute, and encrypted vault).

Usage:
  curl -fsSL https://cbash.ai/install.sh | sh
  sh install.sh [options]

Options:
  --version <tag>   Install a specific release tag (default: latest)
  --dir <path>      Install directory (default: ~/.local/bin or \$CBASH_INSTALL_DIR)
  --from-source     Build from source via cargo instead of downloading a release archive
  --no-setup        Skip post-install read-only account scan and leaderboard opt-in prompt
  --dry-run         Print resolved target and URLs without downloading or modifying files
  -h, --help        Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="$2"
      shift 2
      ;;
    --dir)
      INSTALL_DIR="$2"
      shift 2
      ;;
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
    --no-setup)
      NO_SETUP=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Darwin)
      case "$arch" in
        arm64|aarch64) printf 'aarch64-apple-darwin' ;;
        x86_64)        printf 'x86_64-apple-darwin' ;;
        *)             return 1 ;;
      esac
      ;;
    Linux)
      case "$arch" in
        x86_64|amd64)  printf 'x86_64-unknown-linux-gnu' ;;
        aarch64|arm64) printf 'aarch64-unknown-linux-gnu' ;;
        *)             return 1 ;;
      esac
      ;;
    *)
      return 1
      ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    return 1
  fi
}

install_from_source() {
  if command -v rustup >/dev/null 2>&1 && rustup run stable cargo --version >/dev/null 2>&1; then
    CARGO_CMD="rustup run stable cargo"
  elif command -v cargo >/dev/null 2>&1 && cargo --version >/dev/null 2>&1; then
    CARGO_CMD="cargo"
  else
    printf 'Error: working cargo is required for source installation. Install Rust from https://rustup.rs\n' >&2
    exit 1
  fi
  printf 'Building %s from source via %s...\n' "$(brand)" "$CARGO_CMD"
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] %s install --git https://github.com/%s.git --locked --root %s\n' "$CARGO_CMD" "$REPO" "$(dirname "$INSTALL_DIR")"
    return 0
  fi
  # shellcheck disable=SC2086
  $CARGO_CMD install --git "https://github.com/${REPO}.git" --locked --force
}

resolve_tag() {
  if [ "$VERSION" != "latest" ]; then
    printf '%s' "$VERSION"
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1; then
    return 1
  fi
  tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)"
  if [ -z "$tag" ]; then
    return 1
  fi
  printf '%s' "$tag"
}

printf '%s installer - one POSIX shell for every AI CLI, free model, and compute box.\n' "$(brand)"

if [ "$FROM_SOURCE" -eq 1 ]; then
  install_from_source
  exit 0
fi

TARGET=""
if ! TARGET="$(detect_target)"; then
  printf 'No prebuilt target mapping for %s/%s; falling back to source install.\n' "$(uname -s)" "$(uname -m)" >&2
  install_from_source
  exit 0
fi

TAG=""
if ! TAG="$(resolve_tag)"; then
  if [ "$DRY_RUN" -eq 1 ]; then
    TAG="v0.3.0"
  else
    printf 'No published GitHub Release found yet; falling back to source install.\n' >&2
    install_from_source
    exit 0
  fi
fi

ARCHIVE="${BIN_NAME}-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
ARCHIVE_URL="${BASE_URL}/${ARCHIVE}"
CHECKSUMS_URL="${BASE_URL}/checksums.txt"

if [ "$DRY_RUN" -eq 1 ]; then
  printf 'target:      %s\n' "$TARGET"
  printf 'tag:         %s\n' "$TAG"
  printf 'archive_url: %s\n' "$ARCHIVE_URL"
  printf 'checksums:   %s\n' "$CHECKSUMS_URL"
  printf 'install_dir: %s\n' "$INSTALL_DIR"
  exit 0
fi

if ! command -v curl >/dev/null 2>&1; then
  printf 'Error: curl is required to download release archives.\n' >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

printf 'Downloading %s (%s)...\n' "$ARCHIVE" "$TAG"
if ! curl -fsSL "$ARCHIVE_URL" -o "${TMP_DIR}/${ARCHIVE}"; then
  printf 'Prebuilt archive unavailable for %s; falling back to source install.\n' "$TARGET" >&2
  install_from_source
  exit 0
fi

if ! curl -fsSL "$CHECKSUMS_URL" -o "${TMP_DIR}/checksums.txt"; then
  printf 'Error: failed to download %s; refusing unverified install.\n' "$CHECKSUMS_URL" >&2
  exit 1
fi

EXPECTED="$(awk -v file="$ARCHIVE" '$2 == file || $2 == "*" file { print $1; exit }' "${TMP_DIR}/checksums.txt")"
if [ -z "$EXPECTED" ]; then
  printf 'Error: %s has no SHA-256 entry for %s; refusing unverified install.\n' "$CHECKSUMS_URL" "$ARCHIVE" >&2
  exit 1
fi

if ! ACTUAL="$(sha256_file "${TMP_DIR}/${ARCHIVE}")"; then
  printf 'Error: sha256sum, shasum, or openssl is required to verify download integrity.\n' >&2
  exit 1
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  printf 'Error: SHA-256 checksum mismatch for %s\nexpected: %s\nactual:   %s\n' "$ARCHIVE" "$EXPECTED" "$ACTUAL" >&2
  exit 1
fi
printf 'SHA-256 verified (%s).\n' "$ACTUAL"

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
mkdir -p "$INSTALL_DIR"

FOUND_BIN="$(find "$TMP_DIR" -maxdepth 2 -type f -name "$BIN_NAME" | head -n 1)"
if [ -z "$FOUND_BIN" ]; then
  printf 'Error: %s binary not found inside %s\n' "$BIN_NAME" "$ARCHIVE" >&2
  exit 1
fi

chmod 755 "$FOUND_BIN"
mv "$FOUND_BIN" "${INSTALL_DIR}/${BIN_NAME}"

printf 'Installed %s to %s/%s\n' "$(brand)" "$INSTALL_DIR" "$BIN_NAME"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf 'Add to PATH: export PATH="%s:$PATH"\n' "$INSTALL_DIR"
    ;;
esac

if [ "$NO_SETUP" != "1" ]; then
  printf '\nScanning known local CLI folders (read-only, zero secrets copied)...\n'
  "${INSTALL_DIR}/${BIN_NAME}" accounts || true

  if [ -r /dev/tty ] && [ -w /dev/tty ]; then
    printf '\nLocal model analytics is ON by default (stored only on this machine).\n' > /dev/tty
    printf 'Contribute fully anonymized model/token counts (zero prompts, paths, or emails)\n' > /dev/tty
    printf 'to the Tokenmaxxing Model Leaderboard (https://cbash.ai/tokenmaxxing/)? [y/N] ' > /dev/tty
    if IFS= read -r REPLY < /dev/tty; then
      case "$REPLY" in
        y|Y|yes|YES)
          "${INSTALL_DIR}/${BIN_NAME}" analytics --opt-in -q >/dev/null 2>&1 || true
          printf 'Opted in to Tokenmaxxing Leaderboard (run `cbash analytics --opt-out` anytime).\n' > /dev/tty
          ;;
        *)
          printf 'Keeping analytics local-only (run `cbash analytics --opt-in` anytime).\n' > /dev/tty
          ;;
      esac
    fi
  fi
fi

printf 'Next step: run `%s setup` to save discovered accounts into ~/.config/cbash/config.toml.\n' "$BIN_NAME"
