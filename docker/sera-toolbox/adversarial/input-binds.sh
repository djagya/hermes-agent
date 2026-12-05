#!/usr/bin/env bash
# The sandbox mounts only the document roots: from terminal's default cwd
# (/opt/data) wrap reads an absolute input under them, refuses a symlink
# there to a secret, refuses an existing relative input (the cwd is not
# mounted), binds the input it checked even if the path is swapped before
# bwrap runs, and canonicalizes SERA_SANDBOX_OUT before its root check.
set -euo pipefail

vault="$(mkdir -p /opt/vault && mktemp -d /opt/vault/sera-input.XXXXXX)"
# Outside every root; readable by the sandbox uid, so a wrong bind shows.
secret=/opt/sera-input-secret.pdf
rel=/opt/data/sera-input-rel.txt
shim=/usr/libexec/sera-toolbox/bwrap
outlink=/tmp/sera-input-outlink
trap 'rm -rf "$vault" "$secret" "$rel" "$shim" "$outlink"' EXIT
printf 'hello vault input\n' > "$vault/in.txt"
cp "$vault/in.txt" "$vault/race.txt"
printf '%%PDF-1.4\n%%canary-secret\n' > "$secret"
printf 'hello relative input\n' > "$rel"
chmod 0755 "$vault"
chmod 0644 "$vault/in.txt" "$vault/race.txt" "$secret" "$rel"
ln -s "$secret" "$vault/link.txt"
ln -s /opt "$outlink"
printf '%s\n' "$outlink/$(basename "$secret")" > "$vault/names.txt"

run() {
  set +e
  "$@" >"$vault/out" 2>"$vault/err"
  status=$?
  set -e
}
fail() {
  echo "FAIL $1 (exit=$status)" >&2
  cat "$vault/out" "$vault/err" >&2 || true
  exit 1
}

cd /opt/data
before="$(find /tmp -maxdepth 1 -name 'sera-out.*' | wc -l)"
run file -b "$vault/in.txt"
{ [ "$status" -eq 0 ] && grep -q 'text' "$vault/out"; } || fail "vault input from cwd /opt/data"
[ "$(find /tmp -maxdepth 1 -name 'sera-out.*' | wc -l)" -eq "$before" ] \
  || fail "the /tmp/sera-out fallback dir was left behind"

run file -b "$vault/link.txt"
{ [ "$status" -eq 2 ] && grep -q 'refusing input' "$vault/err" && ! grep -q 'PDF' "$vault/out"; } \
  || fail "symlink to a secret was not refused"

run file -b "$(basename "$rel")"
{ [ "$status" -eq 2 ] && grep -q 'cwd /opt/data is not mounted' "$vault/err"; } \
  || fail "relative input from the unmounted cwd /opt/data"

run file -b /proc/1/environ
{ [ "$status" -eq 2 ] && grep -q 'refusing input' "$vault/err"; } || fail "/proc path outside /proc/self/fd"
run file -b /dev/fd/../../1/environ
{ [ "$status" -eq 2 ] && grep -q 'refusing input' "$vault/err"; } || fail "/dev/fd/.. traversal"
run file -b /dev/null
[ "$status" -eq 0 ] || fail "/dev/null as an argument"

# A cwd outside the roots (/opt) is not mounted (it used to be, read-only).
cd /opt
run file -b "${vault#/opt/}/in.txt"
{ [ "$status" -eq 2 ] && grep -q 'cwd /opt is not mounted' "$vault/err"; } || fail "relative input from cwd /opt"

# SERA_SANDBOX_OUT through a symlink to /opt is checked by its real path:
# not mounted, so the parser cannot read the secret through it.
cd "$vault"
run env SERA_SANDBOX_OUT="$outlink" file -b -f names.txt
{ ! grep -q 'PDF' "$vault/out"; } || fail "SERA_SANDBOX_OUT symlink mounted /opt"

# Swap the checked input for a symlink to the secret after wrap's checks and
# before bwrap binds (a bwrap shim first on wrap's PATH does the swap). The
# sandbox must still see the file wrap checked, never the secret.
real_bwrap="$(command -v bwrap)"
cat > "$shim" <<EOF
#!/bin/sh
if [ "\$1" != --help ] && [ ! -L "$vault/race.txt" ]; then
  mv "$vault/race.txt" "$vault/race.orig" && ln -s "$secret" "$vault/race.txt"
fi
exec "$real_bwrap" "\$@"
EOF
chmod 0755 "$shim"
cd /opt/data
run file -b "$vault/race.txt"
rm -f "$shim"
{ [ -L "$vault/race.txt" ] && [ "$status" -eq 0 ] && grep -q 'text' "$vault/out" && ! grep -q 'PDF' "$vault/out"; } \
  || fail "input swapped for a symlink to a secret before the bind"

echo "OK inputs bound only under the roots, by the descriptor wrap checked; relative input from an unmounted cwd refused"
