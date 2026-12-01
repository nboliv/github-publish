# github-publish

Publishes private GitHub repositories with a safety floor: it scans the entire history
for credentials and only publishes if **every** repository passes. It then applies push
protection, read-only Actions and a ruleset on the default branch.

Without `--apply` nothing is published. The default is dry-run.

## Requirements

```bash
brew install gh gitleaks
gh auth login
gh auth setup-git   # required to clone private repositories
```

## Usage

```bash
./publish.sh repo-a repo-b repo-c    # dry-run: scan only
./publish.sh --apply repo-a repo-b   # publish, if phase 1 passes
```

`OWNER` defaults to the authenticated user (`gh api user --jq .login`). To publish to an
organization:

```bash
OWNER=my-org ./publish.sh --apply repo1 repo2
```

gitleaks reports are written to `./gitleaks-reports/<repo>.json` (override with `REPORTS=...`).

## How it works

Two phases, on purpose:

1. **Scan.** Clones each repository and runs `gitleaks git --log-opts=--all` over the full
   history. If any repository fails, the script aborts without publishing anything.
2. **Publish.** Runs only if phase 1 passed in full. For each repository:
   - `gh repo edit --visibility public`
   - enables secret scanning push protection
   - sets `default_workflow_permissions=read` for Actions
   - creates the `protect-default` ruleset

The ruleset targets the default branch (`~DEFAULT_BRANCH`, so it works for `main`,
`master` and anything else):

| Rule | Effect |
|---|---|
| `deletion` | the branch cannot be deleted |
| `non_fast_forward` | no force pushes |
| `pull_request` | every change goes through a PR |
| `required_approving_review_count: 0` | you can still merge on your own |
| `required_review_thread_resolution` | comments must be resolved |

`0` approvals is intentional: GitHub does not allow approving your own PR, and requiring
1 would lock a solo repository. `required_status_checks` is **not** in the baseline —
declaring a check that does not exist blocks merges forever. Add it per repository once
CI exists.

## What this script does not do

- **It does not detect personal data.** gitleaks finds credential patterns, not "this is
  my resume".
- **It does not undo.** Publishing is practically irreversible: anyone can clone within
  seconds.
- **It does not cover fork PRs.** The local clone has no `refs/pull/*`. Since the
  repository was private, those PRs came from trusted collaborators.
- **It does not replace human review.** A clean gitleaks run can still contain an ID
  number, an address, a client name or third-party content.

## Checklist before running `--apply`

- [ ] Does the repository have a license?
- [ ] Does the repository contain third-party material (data, fixtures, music, ebooks)?
- [ ] Does the repository contain personal data (name, ID, address, phone, resume, bank
      statement)?
- [ ] Do the commit messages expose internal context?
- [ ] Do the commit authors use an email address you accept making public?
- [ ] Do the workflows use `pull_request_target` together with `secrets`?

The last two items survive any history rewrite.

## If you want to publish a repository with personal data

Do not publish the history. Create a new repository from a curated export:

```bash
mkdir clean-repo && cd clean-repo
git init
# copy only the files that can be public
git add -A && git commit -m "initial"
gh repo create clean-repo --public --source=.
```

Rewriting with `git filter-repo` does not fix it: commit messages, author emails and dates
are still there.

### PII detection tools

| Tool | Covers | Limit |
|---|---|---|
| [Presidio](https://microsoft.github.io/presidio/) | names, phone, email, card, IBAN, location; extensible via regex | NLP, noisy on code; pt-BR models are partial |
| `rg -e` with regex | ID numbers, tax IDs, phone, email, card | only what you can describe |
| Google Cloud DLP | many infoTypes, high accuracy | paid and sends content out |

For structured data, regex is better and cheaper:

```bash
rg -n --hidden -g '!.git' \
  -e '\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b' \
  -e '\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b' \
  -e '\b(?:\+?55\s?)?\(?\d{2}\)?\s?9?\d{4}-?\d{4}\b' \
  -e '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
```

None of them catches the most important case: "this file is my resume". That is human
judgement, which is why the checklist exists.
