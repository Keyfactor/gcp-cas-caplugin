#!/usr/bin/env bash
# Repository checks that run in CI before build and test (BLD-7, BLD-8, BLD-11, DOC-1, DOC-6).
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail=0
say() { printf '%b\n' "$*"; }
bad() { say "FAIL: $*"; fail=1; }
warn() { say "WARN: $*"; }

EXCLUDE=(--exclude-dir=bin --exclude-dir=obj --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=TestResults)

# Findings a person has looked at and accepted are listed in tools/ci-checks.allow: one extended regular expression per line,
# matched against the whole "file:line:text" of a finding in checks 2 and 3. Lines starting with # are comments; say why on
# the line above each entry. Keep the expressions narrow (name the file), so a new finding elsewhere still fails.
ALLOW="tools/ci-checks.allow"
allowed() {
  if [ -f "$ALLOW" ] && grep -qvE '^[[:space:]]*(#|$)' "$ALLOW"; then
    grep -vE -f <(grep -vE '^[[:space:]]*(#|$)' "$ALLOW") || true
  else
    cat
  fi
}

# 1. No committed binaries (BLD-7).
if found="$(find . \( -name bin -o -name obj -o -name .git \) -prune -o \( -name '*.dll' -o -name '*.exe' -o -name '*.nupkg' \) -print | head -5)" && [ -n "$found" ]; then
  bad "binaries are committed: $found"
fi

# 2. Key material, key files and credential-like strings (BLD-11).
found="$(find . \( -name bin -o -name obj -o -name .git \) -prune -o \( -name '*.pfx' -o -name '*.p12' -o -name '*.key' -o -name '*.pem' \) -print | head -5)"
[ -n "$found" ] && bad "key or certificate files are committed: $found"
hits="$(grep -rInE "${EXCLUDE[@]}" -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' . | grep -v 'ci-checks\.' | allowed || true)"
[ -n "$hits" ] && bad "private key material found:\n$hits"
hits="$(grep -rInE "${EXCLUDE[@]}" -e 'AKIA[0-9A-Z]{16}' -e 'ghp_[A-Za-z0-9]{30,}' -e '\bs\.[A-Za-z0-9]{24,}\b' . | grep -v 'ci-checks\.' | allowed || true)"
[ -n "$hits" ] && bad "credential-like strings found:\n$hits"

# Personal email addresses in tests and docs. Documentation and test domains are allowed (BLD-11).
hits="$(grep -rInEo "${EXCLUDE[@]}" --include='*.cs' --include='*.md' --include='*.json' --include='*.yml' \
        -e '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' . \
        | grep -viE '@(example\.(com|org|net)|[a-z0-9.-]*\.test|localhost|users\.noreply\.github\.com)$' \
        | grep -viE 'noreply@' | grep -v 'ci-checks\.' | allowed || true)"
[ -n "$hits" ] && bad "email addresses that are not documentation or test domains (use user@example.com):\n$hits"

# 3. No placeholder text in shipped docs (DOC-1).
hits="$(grep -rInE "${EXCLUDE[@]}" --include='*.md' -e '<Company>' -e '<Product>' -e 'Lorem ipsum' -e 'TODO:' . | grep -v 'ci-checks\.' | allowed || true)"
[ -n "$hits" ] && bad "placeholder text in docs:\n$hits"

# 4. Vendored third-party code must be declared (BLD-8).
for dir in vendor third_party ThirdParty; do
  if [ -d "$dir" ]; then
    if [ ! -f THIRD-PARTY-NOTICES.md ] || ! grep -qi "$dir" THIRD-PARTY-NOTICES.md; then
      bad "'$dir/' exists but THIRD-PARTY-NOTICES.md does not mention it. Declare the source, version and licence."
    fi
  fi
done

# Every vendored item must name its licence (BLD-8). A row with no licence, or "unknown", "tbd" or "todo" in its place, fails the build.
if [ -f THIRD-PARTY-NOTICES.md ]; then
  rows="$(awk -F'|' '
    /^\|/ && !/^\|[-| ]+\|?[ ]*$/ {
      c = $2; l = $5
      gsub(/^[ \t]+|[ \t]+$/, "", c); gsub(/^[ \t]+|[ \t]+$/, "", l)
      if (c == "Component" || c ~ /^\(none\)$/) next
      if (c == "" || l == "" || tolower(l) ~ /^(unknown|tbd|todo|n\/a)$/) print "  " c " (no licence stated)"
    }' THIRD-PARTY-NOTICES.md)"
  [ -n "$rows" ] && bad "THIRD-PARTY-NOTICES.md lists vendored code without a licence:\n$rows"
fi
# 5. The README's permissions section must not ask for more than needed (DOC-6). A warning: a person decides.
if [ -f README.md ]; then
  section="$(awk '/^## Minimum permissions/{f=1;next} /^## /{f=0} f' README.md)"
  if printf '%s' "$section" | grep -qiE 'super[ -]?admin|administrator|domain admin|owner role|"?Resource"?[ :=]+"?\*"?|\*:\*|[a-z-]+:\*'; then
    warn "README 'Minimum permissions' mentions an administrator role or a wildcard. Name the exact permission and the specific resource."
  fi
fi

# 6. Compatibility must be declared once (BLD-13).
[ -f compatibility.json ] || bad "compatibility.json is missing. It is the one place the minimum Gateway version and target frameworks are declared."

if [ "$fail" -eq 0 ]; then say "All repository checks passed."; fi
exit "$fail"
