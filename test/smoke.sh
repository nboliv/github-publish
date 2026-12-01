#!/usr/bin/env bash
# Smoke tests. No network, no gh, no gitleaks required.
set -euo pipefail
cd "$(dirname "$0")/.."

bash -n publish.sh
echo "syntax ok"

python3 - <<'PY'
import json, re
src = open("publish.sh").read()
for name in ("branch", "tags", "codeql"):
    start = src.index(f"$WORK/{name}.json")
    m = re.search(r"'JSON'\n(.*?)\nJSON\n", src[start:], re.S)
    assert m, f"{name}: heredoc not found"
    d = json.loads(m.group(1))
    assert d["name"], f"{name}: missing name"
    assert d["target"] in ("branch", "tag"), f"{name}: bad target"
    assert d["enforcement"] == "active", f"{name}: not active"
    assert d["rules"], f"{name}: no rules"
    assert d["bypass_actors"] == [], f"{name}: bypass list must stay empty"
    assert d["conditions"]["ref_name"]["include"], f"{name}: no ref condition"
print("rulesets ok")
PY

expect() {
  local want="$1"; shift
  local got=0
  "$@" >/dev/null 2>&1 || got=$?
  if [[ "$got" != "$want" ]]; then
    echo "expected exit $want, got $got: $*" >&2
    exit 1
  fi
}

expect 0 ./publish.sh --help
expect 2 ./publish.sh
expect 2 ./publish.sh --nope repo-a
expect 2 ./publish.sh --apply
echo "flags ok"

echo "all good"
