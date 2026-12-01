#!/usr/bin/env bash
# Phase 2 tests with stubbed git/gh/gitleaks. No network, no mutations.
set -euo pipefail
cd "$(dirname "$0")/.."

STUB=$(mktemp -d); trap 'rm -rf "$STUB"' EXIT
printf '#!/bin/sh\nexit 0\n' >"$STUB/git"
printf '#!/bin/sh\nexit 0\n' >"$STUB/gitleaks"
chmod +x "$STUB/git" "$STUB/gitleaks"

# write_gh [substring-that-must-fail]
write_gh() {
  local fail="${1:-}"
  cat >"$STUB/gh" <<'SH'
#!/bin/sh
case "$*" in
  *"auth status"*) exit 0 ;;
  *"api user"*)    echo nboliv; exit 0 ;;
esac
SH
  if [ -n "$fail" ]; then
    printf 'case "$*" in *"%s"*) exit 1 ;; esac\n' "$fail" >>"$STUB/gh"
  fi
  cat >>"$STUB/gh" <<'SH'
case "$*" in
  *"/rulesets"*)          printf 'protect-default\nprotect-tags\nrequire-codeql\n'; exit 0 ;;
  *"--jq .visibility"*)   echo public; exit 0 ;;
  *"--jq .default_branch"*) echo main; exit 0 ;;
  *"code-scanning/analyses"*) echo 1; exit 0 ;;
esac
exit 0
SH
  chmod +x "$STUB/gh"
}

run() { # run <fail-substring> <expected-exit>
  local fail="$1" want="$2" got=0
  write_gh "$fail"
  PATH="$STUB:$PATH" REPORTS="$STUB/reports" \
    ./publish.sh --apply repo-a >"$STUB/out" 2>&1 || got=$?
  if [[ "$got" != "$want" ]]; then
    echo "expected exit $want, got $got (fail=$fail)" >&2
    cat "$STUB/out" >&2
    exit 1
  fi
}

run "" 0
grep -q "done: 1 repositories" "$STUB/out" \
  || { echo "missing success summary" >&2; cat "$STUB/out" >&2; exit 1; }

run "fork-pr-contributor-approval" 1
grep -q "failed to harden: repo-a" "$STUB/out" \
  || { echo "missing failure summary" >&2; cat "$STUB/out" >&2; exit 1; }
grep -q "fork PR approval" "$STUB/out" \
  || { echo "failing step was not reported" >&2; cat "$STUB/out" >&2; exit 1; }

echo "phase 2 ok"
