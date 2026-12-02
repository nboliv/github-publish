# github-publish

Publishes private GitHub repositories with a safety floor: it scans the entire history
for credentials and only publishes if **every** repository passes. It then applies push
protection, read-only Actions and a ruleset on the default branch.

Without `--apply` nothing is published. The default is dry-run.

If the history itself needs rewriting, this is the wrong tool — see
[How this differs from go-public](#how-this-differs-from-go-public).

## Requirements

```bash
brew install gh gitleaks
gh auth login
gh auth setup-git   # required to clone private repositories
```

## Install

Run it from the checkout, or put it on your `PATH`:

```bash
install -m 755 publish.sh ~/.local/bin/publish
```

Then `publish repo-a repo-b` works from any directory. Reports go to
`$XDG_CACHE_HOME/github-publish/reports` (default `~/.cache/github-publish/reports`), so
nothing is written into the current directory.

Everything the script needs is on `PATH`: no relative paths, no config file, no state
outside the clone temp dir and the report cache.

## Usage

```bash
./publish.sh repo-a repo-b repo-c              # dry-run: scan only
./publish.sh --apply repo-a repo-b             # publish, if phase 1 passes
./publish.sh --apply --codeql repo-a           # publish + CodeQL merge gate
```

`OWNER` defaults to the authenticated user (`gh api user --jq .login`). To publish to an
organization:

```bash
OWNER=my-org ./publish.sh --apply repo1 repo2
```

gitleaks reports go to the report cache (override with `REPORTS=...`).

## How it works

Two phases, on purpose:

1. **Scan.** Clones each repository and runs `gitleaks git --log-opts=--all` over the full
   history. If any repository fails, the script aborts without publishing anything.
2. **Publish.** Runs only if phase 1 passed in full. For each repository:
   - `gh repo edit --visibility public`
   - enables secret scanning push protection
   - requires approval for workflows from every outside contributor
   - sets `default_workflow_permissions=read` for Actions
   - enables private vulnerability reporting, Dependabot alerts and security updates
   - deletes the branch after merge
   - creates the `protect-default` and `protect-tags` rulesets
   - with `--codeql`, enables CodeQL and adds the `require-codeql` gate once an analysis exists

A failure in phase 2 never aborts the run. By then the repository is already public, so
stopping would leave it half-hardened with no report. Instead the script keeps going, prints
every step that failed, and exits non-zero listing the repositories that need attention.

The ruleset targets the default branch (`~DEFAULT_BRANCH`, so it works for `main`,
`master` and anything else):

| Rule | Effect |
|---|---|
| `deletion` | the branch cannot be deleted |
| `non_fast_forward` | no force pushes |
| `pull_request` | every change goes through a PR |
| `required_approving_review_count: 0` | you can still merge on your own |
| `required_review_thread_resolution` | comments must be resolved |

A second ruleset, `protect-tags`, blocks deletion and force push on `refs/tags/*`.

`0` approvals is intentional: GitHub does not allow approving your own PR, and requiring
1 would lock a solo repository. `required_status_checks` is **not** in the baseline —
declaring a check that does not exist blocks merges forever. Add it per repository once
CI exists.

## Optional: CodeQL merge gate (`--codeql`)

Code scanning is free for public repositories. With `--codeql`, the script enables CodeQL
default setup and gates merges on its results.

It takes **two runs**, on purpose:

```bash
./publish.sh --apply --codeql repo-a   # enables CodeQL, prints "rerun after the first scan"
# wait for the first analysis to finish on the default branch
./publish.sh --apply --codeql repo-a   # adds the require-codeql ruleset
```

The second run only creates the `require-codeql` ruleset once at least one CodeQL analysis
exists for the default branch. Adding it earlier would block every merge, because the rule
also fails when the tool "is not configured" or "analysis is still in progress".

The rule blocks a merge when CodeQL reports a security alert of `high` or `critical`, or an
error-level finding. Lower severities stay advisory.

Pull requests opened **before** that first analysis stay blocked with "Code scanning is
waiting for results from CodeQL": the rule wants an analysis for the PR's head commit and
CodeQL only scans on push, never retroactively. Push any commit to the branch — an empty one
works and disappears on squash merge — to trigger the scan.

Language support: C/C++, C#, Go, Java/Kotlin, JavaScript/TypeScript, Python, Ruby, Rust,
Swift and GitHub Actions workflows. A repository with none of those simply does not run any
scan and uses no Actions minutes, so enabling it everywhere is safe.

## Gates deliberately left out

| Gate | Why not |
|---|---|
| `required_status_checks` | blocks merges when the named check does not exist yet; add once CI exists |
| `required_signatures` | only worth it if you actually sign commits |
| `required_linear_history` | forces squash/rebase, a preference rather than safety |
| `creation` / `update` | blocks legitimate branch work and PR merges |
| push rulesets (`max_file_size`, `file_path_restriction`, …) | private/internal only, unavailable on public repos |
| `merge_queue` | public repos owned by an organization only |

`code_scanning` lives behind `--codeql` because it needs a first analysis to exist.
GitHub also has a public-preview rule, "Require secret scanning alerts are resolved", which
blocks a merge when the PR introduces an open secret scanning alert — worth enabling by hand
once it leaves preview.

## What this script does not do

- **It does not detect personal data.** gitleaks finds credential patterns, not "this is
  my resume".
- **It does not undo.** Publishing is practically irreversible: anyone can clone within
  seconds.
- **It does not check issues, pull request comments, wikis or Actions logs.** Going public
  exposes that content too; anything ever pasted into a PR, issue or workflow log becomes
  readable.
- **It does not scan `refs/pull/*`.** The local clone does not have them.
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

## How this differs from go-public

[go-public](https://github.com/B0yko/go-public) answers a different question. It audits
every ref and blob, builds a fix plan, and exports a clean copy with rewritten history and
stripped metadata. It is the right tool when the history itself has to be sanitised.

This script never rewrites anything. It answers a narrower question: *can I flip the
switch on this repository as it is, and is it protected afterwards?* — history scan,
visibility, hardening, in one idempotent pass.

Use go-public when the answer is no. Use this when the answer is yes.

## Similar projects

- [B0yko/go-public](https://github.com/B0yko/go-public) — scans every ref and blob, builds
  a clean export, never pushes. Much deeper than this script; use it when the history
  itself has to be sanitised.
- [takuan1017/repo-public-audit](https://github.com/takuan1017/repo-public-audit) —
  pre-publication checklist CLI.
- [herakles-dev/opensource-pipeline](https://github.com/herakles-dev/opensource-pipeline) —
  seven scan categories with a PASS/FAIL/WARN verdict.
- [step-security/secure-repo](https://github.com/step-security/secure-repo) — hardens
  Actions through a pull request.
- [ossf/scorecard](https://github.com/ossf/scorecard) — scores repository posture; its
  Branch-Protection check is a good benchmark for the ruleset above.

## Development

```bash
bash test/smoke.sh    # syntax, ruleset JSON, flag parsing
bash test/phase2.sh   # phase 2 error handling, with stubbed git/gh/gitleaks
```

CI runs both plus `shellcheck -S warning`.

## License

MIT — see [LICENSE](LICENSE).
