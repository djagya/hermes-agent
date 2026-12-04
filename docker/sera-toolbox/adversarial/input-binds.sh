#!/usr/bin/env bash
# From terminal's default cwd (/opt/data), wrap reads an absolute input
# under the document roots and refuses a symlink there to a secret.
set -euo pipefail

vault="$(mkdir -p /opt/vault && mktemp -d /opt/vault/sera-input.XXXXXX)"
secret=/opt/data/sera-input-secret.txt
trap 'rm -rf "$vault" "$secret"' EXIT
printf 'hello vault input\n' > "$vault/in.txt"
chmod 0755 "$vault"
chmod 0644 "$vault/in.txt"
printf 'canary-secret\n' > "$secret"
ln -s "$secret" "$vault/link.txt"
cd /opt/data

set +e
file -b "$vault/in.txt" >"$vault/out.vault" 2>"$vault/err.vault"
status=$?
set -e
if [ "$status" -ne 0 ] || ! grep -q 'text' "$vault/out.vault"; then
  echo "FAIL vault input from cwd /opt/data (exit=$status)" >&2
  cat "$vault/out.vault" "$vault/err.vault" >&2 || true
  exit 1
fi

set +e
file -b "$vault/link.txt" >"$vault/out.link" 2>"$vault/err.link"
status=$?
set -e
if [ "$status" -ne 2 ] || ! grep -q 'refusing input' "$vault/err.link" || grep -q 'text' "$vault/out.link"; then
  echo "FAIL symlink to a secret was not refused (exit=$status)" >&2
  cat "$vault/out.link" "$vault/err.link" >&2 || true
  exit 1
fi
echo "OK absolute vault input read from /opt/data; symlink to a secret refused"
