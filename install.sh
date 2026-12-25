#!/bin/sh
set -eu

# OwnSetup Helper Installer (SHA-256 Verified)
# Source: https://github.com/kitdev-ai/ownsetup-kit
# Installs the single-file, zero-dependency ownsetup-helper CLI into:
#   ${OWNSETUP_HOME:-$HOME/ownsetup}/bin/ownsetup-helper

OWNSETUP_KIT_BASE_URL="${OWNSETUP_KIT_BASE_URL:-https://raw.githubusercontent.com/kitdev-ai/ownsetup-kit/main}"
OWNSETUP_HOME="${OWNSETUP_HOME:-$HOME/ownsetup}"
BIN_DIR="$OWNSETUP_HOME/bin"
BIN_PATH="$BIN_DIR/ownsetup-helper"
HELPER_URL="$OWNSETUP_KIT_BASE_URL/bin/ownsetup-helper.mjs"
CHECKSUMS_URL="$OWNSETUP_KIT_BASE_URL/CHECKSUMS.txt"

# 1. Verify Node.js >= 18 is available
if ! command -v node >/dev/null 2>&1; then
  printf 'Error: Node.js >= 18 is required to run ownsetup-helper, but `node` was not found in PATH.\n' >&2
  printf 'Install Node.js LTS from https://nodejs.org/ (or via `brew install node` / `nvm install --lts`) and re-run.\n' >&2
  exit 1
fi

NODE_VERSION="$(node -v 2>/dev/null || true)"
NODE_MAJOR="$(printf '%s' "$NODE_VERSION" | sed 's/^v//' | cut -d. -f1)"
case "$NODE_MAJOR" in
  ''|*[!0-9]*)
    printf 'Error: Could not determine Node.js version (got "%s"). Node.js >= 18 is required.\n' "$NODE_VERSION" >&2
    exit 1
    ;;
esac

if [ "$NODE_MAJOR" -lt 18 ]; then
  printf 'Error: Node.js >= 18 is required (found %s).\n' "$NODE_VERSION" >&2
  printf 'Upgrade Node.js from https://nodejs.org/ (or via `brew install node` / `nvm install --lts`) and re-run.\n' >&2
  exit 1
fi

# 2. Helper for HTTP download
download_file() {
  src_url="$1"
  dst_path="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$src_url" -o "$dst_path"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dst_path" "$src_url"
  else
    printf 'Error: Neither curl nor wget is installed. Install curl and re-run.\n' >&2
    exit 1
  fi
}

# 3. Helper for SHA-256 digest
compute_sha256() {
  target_file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target_file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target_file" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$target_file" | awk '{print $NF}'
  else
    printf 'Error: No SHA-256 verification tool found (expected sha256sum, shasum, or openssl).\n' >&2
    exit 1
  fi
}

# 4. Create target bin directory and stage downloads atomically
mkdir -p "$BIN_DIR"
TMP_BIN="$BIN_DIR/.ownsetup-helper.tmp.$$"
TMP_SUMS="$BIN_DIR/.ownsetup-checksums.tmp.$$"

cleanup() {
  rm -f "$TMP_BIN" "$TMP_SUMS"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

download_file "$HELPER_URL" "$TMP_BIN"
download_file "$CHECKSUMS_URL" "$TMP_SUMS"

# 5. Verify SHA-256 checksum against CHECKSUMS.txt before installing
EXPECTED_SHA="$(awk '$2 == "bin/ownsetup-helper.mjs" { print $1; exit }' "$TMP_SUMS" | tr 'A-F' 'a-f')"
case "$EXPECTED_SHA" in
  ''|*[!0-9a-f]*)
    printf 'Error: Could not find valid SHA-256 entry for bin/ownsetup-helper.mjs in %s\n' "$CHECKSUMS_URL" >&2
    exit 1
    ;;
esac

if [ "${#EXPECTED_SHA}" -ne 64 ]; then
  printf 'Error: Malformed SHA-256 entry in %s\n' "$CHECKSUMS_URL" >&2
  exit 1
fi

ACTUAL_SHA="$(compute_sha256 "$TMP_BIN" | tr 'A-F' 'a-f')"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  printf 'Error: SHA-256 checksum mismatch for %s\n' "$HELPER_URL" >&2
  printf '  Expected: %s\n' "$EXPECTED_SHA" >&2
  printf '  Actual:   %s\n' "$ACTUAL_SHA" >&2
  exit 1
fi

FIRST_LINE="$(head -n 1 "$TMP_BIN" 2>/dev/null || true)"
if [ "$FIRST_LINE" != "#!/usr/bin/env node" ]; then
  printf 'Error: Downloaded helper from %s is invalid (missing Node shebang).\n' "$HELPER_URL" >&2
  exit 1
fi

chmod 755 "$TMP_BIN"
mv -f "$TMP_BIN" "$BIN_PATH"
rm -f "$TMP_SUMS"
trap - EXIT INT TERM

# 6. Verify installed binary
INSTALLED_VERSION="$("$BIN_PATH" --version)"
printf 'Installed ownsetup-helper v%s at %s (SHA-256 verified)\n' "$INSTALLED_VERSION" "$BIN_PATH"
