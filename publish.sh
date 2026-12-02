#!/usr/bin/env bash
# publish.sh — publish GitHub repos with a history scan and a safe baseline.
# Usage: ./publish.sh [--apply] [--codeql] <repo>...
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./publish.sh [--apply] [--codeql] <repo>...

Without --apply: scan only (dry-run), nothing is published.
With --apply: publish and harden, but only if EVERY scan passes.
With --codeql: also enable CodeQL default setup and, once the first analysis
             exists, gate merges on its results. Run twice: the gate is only
             added after an analysis, otherwise it blocks every merge.

Env:
  OWNER    repository owner (default: the user authenticated in gh)
  REPORTS  report directory (default: $XDG_CACHE_HOME/github-publish/reports)
EOF
}

[[ "${1:-}" == "-h" || "${1:-}" == "--help" ]] && { usage; exit 0; }

APPLY=0
CODEQL=0
while [[ "${1:-}" == -* ]]; do
  case "$1" in
    --apply)  APPLY=1;  shift ;;
    --codeql) CODEQL=1; shift ;;
    *) echo "unknown flag: $1" >&2; usage >&2; exit 2 ;;
  esac
done
(( $# )) || { usage >&2; exit 2; }

command -v gh       >/dev/null || { echo "missing: gh" >&2; exit 2; }
command -v gitleaks >/dev/null || { echo "missing: gitleaks (brew install gitleaks)" >&2; exit 2; }
gh auth status >/dev/null 2>&1  || { echo "run: gh auth login" >&2; exit 2; }

OWNER="${OWNER:-$(gh api user --jq .login)}"
REPORTS="${REPORTS:-${XDG_CACHE_HOME:-$HOME/.cache}/github-publish/reports}"

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
mkdir -p "$REPORTS"

cat >"$WORK/branch.json" <<'JSON'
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

cat >"$WORK/tags.json" <<'JSON'
{
  "name": "protect-tags",
  "target": "tag",
  "enforcement": "active",
  "bypass_actors": [],
  "conditions": { "ref_name": { "include": ["refs/tags/*"], "exclude": [] } },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" }
  ]
}
JSON

cat >"$WORK/codeql.json" <<'JSON'
{
  "name": "require-codeql",
  "target": "branch",
  "enforcement": "active",
  "bypass_actors": [],
  "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
  "rules": [
    { "type": "code_scanning", "parameters": {
      "code_scanning_tools": [
        { "tool": "CodeQL",
          "security_alerts_threshold": "high_or_higher",
          "alerts_threshold": "errors" }
      ]
    }}
  ]
}
JSON

# Collected per repository in phase 2. Never aborts the run: a published repo
# that failed to harden is worse than one that was never touched, so every
# failure has to be reported instead of swallowed.
errs=()

try() { # try <label> <cmd...>
  local label="$1"; shift
  "$@" >/dev/null 2>&1 || errs+=("$label")
  return 0
}

# codeql_ready <owner/repo> <ref>
# 0 = analyses exist, 1 = none yet (the API answers 404 "no analysis found"),
# 2 = real failure. The distinction matters: 1 means "rerun later", 2 means the
# repo is not hardened and the run has to fail.
codeql_ready() {
  local out code body flat
  out=$(gh api --include \
    "repos/$1/code-scanning/analyses?ref=$2&tool_name=CodeQL" 2>/dev/null) || true
  code=$(printf '%s\n' "$out" | head -n1 | awk '{print $2}')
  case "$code" in
    404) return 1 ;;
    200) ;;
    *)   return 2 ;;
  esac
  # body follows the blank line that ends the headers; "[]" means no analyses
  body=$(printf '%s\n' "$out" | awk '{sub(/\r$/,"")} !f && $0=="" {f=1; next} f')
  flat="${body//[[:space:]]/}"
  [[ "$flat" != "[]" ]]
}

ensure_ruleset() { # ensure_ruleset <owner/repo> <name> <file>
  local full="$1" name="$2" file="$3" existing
  if ! existing=$(gh api "repos/$full/rulesets" --jq '.[].name' 2>/dev/null); then
    errs+=("ruleset $name: cannot list")
    return 0
  fi
  if printf '%s\n' "$existing" | grep -qx "$name"; then
    echo "     = $name"
    return 0
  fi
  if gh api -X POST "repos/$full/rulesets" --input "$file" >/dev/null 2>&1; then
    echo "     + $name"
  else
    errs+=("ruleset $name: create failed")
  fi
  return 0
}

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
ok=(); bad=()
for repo in "$@"; do
  full="$OWNER/$repo"
  errs=()
  echo "   $full"

  if ! vis=$(gh api "repos/$full" --jq .visibility 2>/dev/null); then
    errs+=("cannot read repository")
    printf '     ! %s\n' "${errs[@]}"; bad+=("$repo"); continue
  fi
  if [[ "$vis" != "public" ]]; then
    if gh repo edit "$full" --visibility public \
         --accept-visibility-change-consequences >/dev/null 2>&1; then
      echo "     + visibility public"
    else
      errs+=("could not change visibility")
      printf '     ! %s\n' "${errs[@]}"; bad+=("$repo"); continue
    fi
  fi

  # public repos get secret scanning automatically; push protection is opt-in
  try "push protection" gh api -X PATCH "repos/$full" \
    -f 'security_and_analysis[secret_scanning_push_protection][status]=enabled'
  # forks can now open PRs that run workflows: approval for every outside contributor
  try "fork PR approval" gh api -X PUT \
    "repos/$full/actions/permissions/fork-pr-contributor-approval" \
    -f approval_policy=all_external_contributors
  try "actions read-only token" gh api -X PUT \
    "repos/$full/actions/permissions/workflow" \
    -f default_workflow_permissions=read
  try "private vulnerability reporting" gh api -X PUT \
    "repos/$full/private-vulnerability-reporting"
  try "dependabot alerts" gh api -X PUT "repos/$full/vulnerability-alerts"
  try "dependabot security updates" gh api -X PUT "repos/$full/automated-security-fixes"
  try "delete branch on merge" gh api -X PATCH "repos/$full" -F delete_branch_on_merge=true

  ensure_ruleset "$full" protect-default "$WORK/branch.json"
  ensure_ruleset "$full" protect-tags    "$WORK/tags.json"

  if (( CODEQL )); then
    if gh api -X PATCH "repos/$full/code-scanning/default-setup" \
         -f state=configured >/dev/null 2>&1; then
      br=$(gh api "repos/$full" --jq .default_branch 2>/dev/null || echo "")
      if [[ -z "$br" ]]; then
        errs+=("codeql: cannot read default branch")
      else
        rc=0; codeql_ready "$full" "$br" || rc=$?
        if (( rc == 2 )); then
          errs+=("codeql: cannot list analyses")
        elif (( rc == 0 )); then
          ensure_ruleset "$full" require-codeql "$WORK/codeql.json"
        else
          echo "     ~ codeql on, rerun --codeql after the first scan"
        fi
      fi
    else
      errs+=("codeql: could not enable default setup")
    fi
  fi

  if (( ${#errs[@]} )); then
    printf '     ! %s\n' "${errs[@]}" >&2
    bad+=("$repo")
  else
    ok+=("$repo")
  fi
done

echo
if (( ${#bad[@]} )); then
  printf 'failed to harden: %s\n' "${bad[*]}" >&2
  echo "these repositories are PUBLIC but incomplete. fix and rerun." >&2
  exit 1
fi
echo "done: ${#ok[@]} repositories published and hardened"
