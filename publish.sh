#!/usr/bin/env bash
# publish.sh — publish GitHub repos with a history scan and a ruleset.
# Usage: ./publish.sh [--apply] <repo>...
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./publish.sh [--apply] <repo>...

Without --apply: scan only (dry-run), nothing is published.
With --apply: publish and apply the ruleset, but only if EVERY scan passes.

Env:
  OWNER    repository owner (default: the user authenticated in gh)
  REPORTS  report directory (default: ./gitleaks-reports)
EOF
}

[[ "${1:-}" == "-h" || "${1:-}" == "--help" ]] && { usage; exit 0; }

APPLY=0
[[ "${1:-}" == "--apply" ]] && { APPLY=1; shift; }
(( $# )) || { usage >&2; exit 2; }

command -v gh       >/dev/null || { echo "missing: gh" >&2; exit 2; }
command -v gitleaks >/dev/null || { echo "missing: gitleaks (brew install gitleaks)" >&2; exit 2; }
gh auth status >/dev/null 2>&1  || { echo "run: gh auth login" >&2; exit 2; }

OWNER="${OWNER:-$(gh api user --jq .login)}"
REPORTS="${REPORTS:-./gitleaks-reports}"

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
mkdir -p "$REPORTS"

cat >"$WORK/ruleset.json" <<'JSON'
{
  "name": "protect-default",
  "target": "branch",
  "enforcement": "active",
  "bypass_actors": [],
  "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "pull_request", "parameters": {
      "required_approving_review_count": 0,
      "dismiss_stale_reviews_on_push": true,
      "require_code_owner_review": false,
      "require_last_push_approval": false,
      "required_review_thread_resolution": true,
      "allowed_merge_methods": ["squash", "merge", "rebase"]
    }}
  ]
}
JSON

echo "== phase 1: history scan ($OWNER)"
failed=()
for repo in "$@"; do
  full="$OWNER/$repo"; dest="$WORK/$repo"
  printf '   %-32s ' "$repo"
  if ! git clone --quiet "https://github.com/$full.git" "$dest" 2>/dev/null; then
    echo "clone failed"; failed+=("$repo"); continue
  fi
  if gitleaks git "$dest" --log-opts=--all --no-banner --redact \
       --report-path "$REPORTS/$repo.json" >/dev/null 2>&1; then
    echo "ok"
  else
    echo "LEAK -> $REPORTS/$repo.json"; failed+=("$repo")
  fi
done

if (( ${#failed[@]} )); then
  printf '\naborted, nothing was published. review: %s\n' "${failed[*]}" >&2
  exit 1
fi
(( APPLY )) || { echo; echo "dry-run ok — nothing published. run with --apply."; exit 0; }

echo
echo "== phase 2: publish + harden"
for repo in "$@"; do
  full="$OWNER/$repo"
  vis=$(gh api "repos/$full" --jq .visibility)
  if [[ "$vis" != "public" ]]; then
    gh repo edit "$full" --visibility public --accept-visibility-change-consequences
  fi
  gh api -X PATCH "repos/$full" \
    -f 'security_and_analysis[secret_scanning_push_protection][status]=enabled' >/dev/null || true
  gh api -X PUT "repos/$full/actions/permissions/workflow" \
    -f default_workflow_permissions=read >/dev/null || true
  if gh api "repos/$full/rulesets" --jq '.[].name' | grep -qx protect-default; then
    echo "   = $full"
  else
    gh api -X POST "repos/$full/rulesets" --input "$WORK/ruleset.json" >/dev/null
    echo "   + $full"
  fi
done
