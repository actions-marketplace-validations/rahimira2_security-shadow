---
name: security-shadow
description: "Change-scoped security review before release: find security risks introduced by new changes (diff, branch, commit range, PR, staged or uncommitted work). Maps the blast radius, hunts secrets, auth/authz, injection, SSRF, crypto, dependency, CI/CD, cloud/IaC and smart-contract risks in the diff, verifies reachability, and issues a release verdict with concrete fixes. Reports in English or Persian, matching the user's language. Triggers: 'Security Shadow', 'security check before release', 'pre-release security review', 'review my changes for security risks', 'run security shadow', 'ریسک امنیتی تغییرات', 'بررسی امنیتی قبل از انتشار', 'Security Shadow را اجرا کن'."
---

# Security Shadow

Find the security risks that **this change** introduces — before it ships. You are the change's shadow: you review what the change touches and everything it can reach, then issue a clear release verdict.

## Scope of this skill

- **In scope:** vulnerabilities introduced, exposed, or made reachable by the diff being reviewed (new code, removed controls, new dependencies, config/CI/IaC changes, new or modified smart contracts).
- **Out of scope (but recorded):** pre-existing issues found along the way go under "Pre-existing observations" and do not drive the verdict.
- **Not a full-repo audit:** if the user wants a whole-repository audit, say that this skill is change-scoped, then still run the workflow on the broadest scope they named (e.g. a full release range).

## Non-negotiables

1. **Every finding ties to the change.** Cite the changed line or the direct consequence of the change (a new call path, a removed guard, a new dependency, a config flip). No diff link, no finding.
2. **Evidence over speculation.** Each finding needs: location (`file:line`), the relevant diff hunk, a source → sink data flow or concrete abuse case, and preconditions. If reachability cannot be established, downgrade confidence and say what is missing.
3. **Hints are not findings.** Output from `shadow_scope.py` and scanners is a lead. Confirm it in context or discard it.
4. **Protect secrets.** Mask any secret value you encounter (`sk-…`, `ghp_…`, `AKIA…`, private keys) as `[REDACTED]` in output and reports. Never print full credentials, never write them into files.
5. **Do not weaponize.** Do not run exploits against live or third-party systems, do not send real attack traffic, do not exfiltrate data. Local reproduction (unit test, local request, Foundry test) only when safe and useful; otherwise describe the proof.
6. **Fix first.** Every confirmed finding gets a concrete minimal fix, a regression test to add, and a verification step.
7. **Do not edit code unless asked.** This skill reviews by default. If the user asks to apply fixes, make minimal patches and re-run the relevant checks.
8. **History is exposure.** A secret added in this change and removed in a later commit of the same change is still live in git history, still belongs to this review, and still requires rotation/revocation first. Treat a history-scan hit as a real secret candidate and verify it in context.
9. **Suppressions are auditable, never silent.** `.security-shadow.json` only filters heuristic signals from `shadow_scope.py`; it never hides a confirmed finding, never changes the verdict rubric, and every active rule needs a `reason`. Prefer adding an entry only when the user asks; if one exists, honor it and mention the suppressed count. Never edit the ignore config to make a finding disappear.
10. **Scope new config carefully.** `.security-shadow.json` applies to `shadow_scope.py` hint output only. Read it (and its expired/invalid entries, which the script reports) before trusting a clean signal list.
11. **Baseline is for pre-existing noise, not for new risk.** `.security-shadow.baseline.json` marks known historical signals so CI can gate on *new* ones. Never write or extend a baseline to silence findings introduced by the change under review. `--write-baseline` is the **only** scope-script operation that writes a file; every other run is read-only.
12. **Read the project context.** If the scope output reports `.security-shadow/context.md`, read it before risk analysis and use it to judge exposure, trust boundaries, and auth assumptions. If it is missing, state the assumptions you made instead of guessing silently.

## Output language (English ↔ Persian)

The skill is fully bilingual. Choose the report language from the user's message:

- **User writes in English** → write the report in English with the English template headings.
- **User writes in Persian (فارسی)** → write the report in Persian (RTL-friendly Markdown); use the Persian heading equivalents from `references/report-template.md` so structure stays consistent.
- **User asks for both / bilingual** → produce both versions (English first, then Persian) or ask which they prefer if the report is long.
- **Mixed message** → follow the dominant language; if unclear, ask one short question.

In every language: keep code snippets, commands, file paths, line numbers, CWE IDs, rule IDs, and severity/verdict labels (`BLOCK RELEASE`, `CRITICAL`, `HIGH`, …) in English. Finding IDs (`SS-01`, …) are language-independent. Natural-language trigger phrases work in both languages, e.g. "Run Security Shadow on this diff" or "Security Shadow را روی این تغییرات اجرا کن".

## Workflow

### 1. Fix the scope

Determine what "the change" is from the user's request. If unspecified, use the default: committed changes on the current branch since its merge-base with the default branch + staged + unstaged + untracked files.

Run the read-only scope collector (resolve `<skill_dir>` as the folder containing this `SKILL.md`):

```bash
python <skill_dir>/scripts/shadow_scope.py                       # default: branch + working tree vs base
python <skill_dir>/scripts/shadow_scope.py --staged              # staged only
python <skill_dir>/scripts/shadow_scope.py --working             # uncommitted + untracked only
python <skill_dir>/scripts/shadow_scope.py --base origin/main    # explicit base
python <skill_dir>/scripts/shadow_scope.py --range v1.2.0..HEAD  # release range / PR range
python <skill_dir>/scripts/shadow_scope.py --range origin/main...HEAD
python <skill_dir>/scripts/shadow_scope.py --commit <sha>        # single commit
python <skill_dir>/scripts/shadow_scope.py --pr 42               # GitHub PR (uses `gh`; base...head + history)
python <skill_dir>/scripts/shadow_scope.py --json                # machine-readable
python <skill_dir>/scripts/shadow_scope.py --sarif               # SARIF 2.1.0 for code scanning / CI
python <skill_dir>/scripts/shadow_scope.py --fail-on high        # CI gate: exit 3 on failure (none|high|review)
python <skill_dir>/scripts/shadow_scope.py --no-history          # skip commit-history secret scan
python <skill_dir>/scripts/shadow_scope.py --max-history-commits 200
python <skill_dir>/scripts/shadow_scope.py --config path/to/.security-shadow.json
python <skill_dir>/scripts/shadow_scope.py --no-config           # ignore suppression config
python <skill_dir>/scripts/shadow_scope.py --baseline path/to/baseline.json   # explicit baseline file
python <skill_dir>/scripts/shadow_scope.py --no-baseline         # ignore baseline
python <skill_dir>/scripts/shadow_scope.py --write-baseline      # write baseline (only write operation)
python <skill_dir>/scripts/shadow_scope.py --no-reachability     # skip symbol reference search
python <skill_dir>/scripts/shadow_scope.py --no-attribution      # skip git blame attribution
```

What the collector adds on top of the diff inventory:

- **PR mode (`--pr N`)** resolves the pull request through `gh`, diffs `merge-base..head`, scans history `base..head`, and reports PR metadata (number, title, author, refs, URL, redacted body excerpt). If the PR commits are not available locally it fails with the exact `git fetch` command to run.
- **Reachability** extracts changed functions/classes/contract methods and greps the repo for references, flagging references near route/decorator entry points. Treat it as prioritization, not proof of exploitability.
- **Dependency diff** parses changed manifest lines (`package.json`, `requirements*.txt`, `pyproject.toml`, `Cargo.toml`, `go.mod`, `Gemfile`) and flags new packages (`DEP002`), loose/remote specs (`DEP003`), possible typosquats (`DEP004`), and entries missing from the lockfile (`DEP005`).
- **Security-controls inventory** compares added/removed control tokens (auth decorators, guards, CSRF, rate limits, sanitizers, headers, reentrancy guards, workflow permissions, TLS verify). A removed control that no longer appears anywhere in the new file is listed and gets an `RM004` hint.
- **Commit attribution** blames changed lines to report the introducing commit/author/subject (or `uncommitted` for untracked files) on each active signal.

The collector runs a **commit-history secret scan** automatically in `branch`, `range`, `commit`, and `pr` modes (newest-first, merges excluded, capped by `--max-history-commits`, default 100). It scans added lines and commit messages of every commit in scope so that a secret committed and later removed inside the same change is still surfaced — the net diff alone would miss it. It also reads an optional **`.security-shadow.json`** ignore config (repo root, or `--config PATH`) and lists every suppressed signal with its reason, expiry, and owner in the output and in `ignored_signals` of the JSON. Expired rules stop applying automatically and are reported; malformed or incomplete entries are skipped with a warning. Both features are heuristic: verify history hits before reporting, and never treat a suppressed hint as cleared without checking the code.

It also detects **`.security-shadow/context.md`** (optional project context — see `examples/context.example.md`), applies an optional **`.security-shadow.baseline.json`** (known pre-existing signals marked `baseline: true` and ignored by `--fail-on`), and reports a **CI gate** block (`--fail-on high|review`, exit code 3 when tripped). Dependency findings are heuristic too: verify new packages in the manifest, lockfile, and registry, and check install scripts manually.

**Secrets and entropy:** rule `SS013` flags high-entropy tokens (20+ chars, mixed classes or 32+ hex) next to a secret-like keyword, masked as `[REDACTED]`; secret-like values removed by the change produce an `info` signal to confirm they were rotated/revoked. Never paste a real value into the report.

**Baseline protocol:** review current signals first; write a baseline only when the user explicitly asks to accept *pre-existing* noise for CI gating (`--write-baseline [PATH]`). Never baseline a signal introduced by the change under review or suppress a newly introduced high-risk finding.

If the script cannot run (no Python, not a git repo), fall back to git directly:

- uncommitted: `git status --porcelain` and `git diff HEAD`
- branch: `git diff $(git merge-base <base> HEAD)` and `git log --oneline <base>..HEAD`
- commit: `git show <sha>`
- PR: `gh pr view <n> --json title,body,files,baseRefName,headRefName` and `gh pr diff <n>`

If the scope is empty, report "No changes in scope" and stop — do not invent findings.

If the change set is large (roughly >60 files or >3,000 changed lines), say so up front, review highest-risk areas first (secrets, auth, payments, contract code, CI/CD, dependencies), and state coverage honestly.

### 2. Map the blast radius

From the scope table and diff, establish:

- **Risk areas touched** — secrets/config, auth, payments, crypto, API routes, data access, dependencies, CI/CD, containers/IaC, smart contracts, frontend, scripts/ops.
- **Trust boundaries crossed** — internet → app, user → admin, tenant → tenant, service → database, CI → secrets/registry, EVM → contract. Name the boundary for each risky file.
- **Controls added, removed, weakened, or bypassed** — read removed lines (`-`) closely: deleted auth checks, validation, sanitizers, rate limits, permission blocks, security headers, reentrancy guards, tests. A removed control is the highest-signal change in any diff.
- **Reachability** — who can call the changed code? Use the collector's **Reachability** section (changed symbols and references flagged near entry points), then read the enclosing functions, route registrations, webhook handlers, schedulers, CLI entry points, and public/external contract functions. Read the whole enclosing function/class, not just the hunk.
- **Project context** — if `.security-shadow/context.md` exists (the collector reports `context.found`), read it before judging exploitability: deployment exposure, auth model, tenants, sensitive assets, and trust boundaries. Cite it where it changes the severity; if missing, state your assumptions.

### 3. Hunt by risk class

Read `references/risk-catalog.md` for the full checklist and per-stack patterns; for Solidity/Vyper/upgradeable contracts also read `references/smart-contract.md` (storage layout, `__gap`, upgrade auth, external functions, signatures, oracles, deployment). Start with the scope output: check the **History secret scan** section for secrets committed and removed or rewritten within the same change, the **Dependencies (manifest diff)** flags (`DEP002`–`DEP005`), the **Security controls inventory** for removed controls (`RM004`), the **Reachability** list for entry-point-referenced changed symbols, and any **Suppressed signals** or baseline markers before accepting them as intentional. Prioritize in this order, adapting to the stack:

1. Secrets and credentials added or logged — including secrets only present in commit history or commit messages of this change, and deployer private keys / mnemonics in scripts or configs
2. Access control: missing/removed authorization checks, IDOR/BOLA, privilege escalation, tenant isolation
3. Injection and input handling: SQL/NoSQL/command/template/XSS/path traversal/unsafe deserialization
4. SSRF, open redirect, file upload, and outbound request handling
5. AuthN/session/JWT/OAuth/crypto misuse and TLS verification disabling
6. Business logic: price/amount tampering, race conditions, quota/limit bypass, replay
7. Dependencies and supply chain: new/updated packages, install scripts, lockfile mismatch
8. CI/CD and release pipeline: `pull_request_target`, expression injection, over-broad permissions, unpinned actions, secret exposure
9. Containers/IaC/cloud: root user, public exposure, wildcard IAM, public storage
10. Smart contracts (Solidity/Vyper/etc.): access control, reentrancy, arbitrary call/delegatecall, oracle manipulation, signature replay, upgrade storage layout, initialization, DoS, unchecked math
11. Frontend and API exposure: client-side secrets (`NEXT_PUBLIC_*`, `VITE_*`), raw HTML sinks, permissive CORS, debug mode
12. Error handling and observability: stack traces, verbose errors, PII/tokens in logs

### 4. Run available scanners (optional augmentation)

The scope report lists scanners detected on PATH and relevant to the changed files. Run only read-only scans, scoped to the change when possible. Never install tools without asking.

- Secret scanning: `gitleaks detect --source . --redact -v` or `trufflehog filesystem . --results=verified`
- SAST: `semgrep scan --config auto --metrics=off <changed files>`; Python: `bandit -q -r <changed .py files>`
- Dependencies: `pip-audit`, `npm audit --omit=dev`, `cargo audit`, `govulncheck ./...`
- Smart contracts: `slither .`, `aderyn .`, plus Foundry/Hardhat tests if present
- IaC/containers: `trivy config --severity HIGH,CRITICAL .`, `checkov -d . --compact`, `hadolint <Dockerfiles>`

Rules for using scanner output: map each result to a changed line and the vulnerability gate below; drop results that are pre-existing, unreachable, or in untouched files (record them under pre-existing notes if relevant); never paste raw scanner output as the report. If no scanners are installed, note the gap and rely on manual review — do not claim the change is clean because no tool ran.

### 5. Verify each candidate

Apply this gate to every candidate (manual or tool-reported):

| Check | If "no" |
|---|---|
| Introduced or exposed by this change? | Move to **Pre-existing observations** (out of scope). |
| Reachable from an attacker-controlled or untrusted input / boundary? | Downgrade to Low/Info or drop with a one-line note. |
| Is a control actually missing, weak, or bypassed (not just a scary-looking API)? | Drop as false positive; do not report pattern matches as bugs. |
| Can you state source → sink, or the concrete abuse scenario? | Keep as "Needs verification" with Low confidence and say what is unknown. |

**Severity rubric**

| Severity | Criteria |
|---|---|
| Critical | Directly exploitable with little or no preconditions and leads to full compromise: RCE, auth bypass, live secret/private-key exposure, fund loss or drain in contracts, mass data exposure, supply-chain compromise. |
| High | Exploitable under realistic preconditions with major impact, or a clearly missing control on a sensitive path: privilege escalation, IDOR on sensitive data, SQLi, stored XSS, SSRF to cloud metadata, broken access control, signature replay, unprotected initializer. |
| Medium | Requires unusual preconditions or has limited impact, or a defense-in-depth failure on a risky path: missing rate limit on login, verbose errors, weak hashing outside password storage, permissive CORS with limited exposure. |
| Low | Hardening gap or narrow-scenario issue with minor practical impact. |
| Info | Observation, best practice, or pre-existing note; no effect on the verdict. |

**Confidence**

- **High** — proven from the code path/data flow in the repo, or reproduced locally with a minimal test/PoC.
- **Medium** — strong static evidence, one runtime assumption unverified (config, feature flag, proxy behavior).
- **Low** — plausible but needs runtime/context confirmation.

**Release verdict**

- `BLOCK RELEASE` — any Critical; any High with confidence Medium or High; or any confirmed live secret in the diff.
- `REVIEW REQUIRED` — any Medium; any High/Low with confidence Low; or a high-risk area changed but not fully verifiable (name exactly what is missing).
- `PASS WITH NOTES` — only Low/Info findings and/or pre-existing observations.
- `PASS` — no findings and every applicable category clear. State residual risk and any scanner/tool gaps.

### 6. Report

Use `references/report-template.md` for structure and `examples/example-report.md` as a filled reference.

- **Default:** print the full report in the conversation. Write it to `security-shadow-report.md` in the repo root only if the user asks (or passes `--write`). Warn that the report may contain sensitive details, so it should not be committed.
- **Language (English & Persian):** auto-detect from the user's message and write the whole report in that language — **English** for English requests, **Persian (فارسی)** for Persian requests — unless the user explicitly asks for another language (e.g. "report in English" / "گزارش را انگلیسی بنویس"). Keep code, commands, file paths, CWE IDs, and rule IDs in English. Translate section headings and finding titles; keep verdict labels in English (`BLOCK RELEASE`, `REVIEW REQUIRED`, `PASS WITH NOTES`, `PASS`) with a short translation in parentheses on first use if writing in Persian. Keep it terse and factual — no filler.
- **Required sections:** verdict banner; scope (include PR metadata when relevant, project-context status, commits scanned by the history secret scan, suppressed-signal count, baseline summary, dependency-control-reachability summary if non-empty); findings summary table; detailed findings; pre-existing observations; coverage matrix (each applicable risk class marked `clear`, `findings`, `not verified`, or `n/a`); scanners run and gaps; next steps.
- **History, baseline and suppressions in the report:** if the history scan found candidates, either promote a verified one to a finding (with the commit and line) or state briefly why it is a false positive. If an ignore rule suppressed a signal, state how many were suppressed and confirm the corresponding code was still reviewed manually; do not omit suppressions silently. If baseline-matched signals were skipped, state the baseline path and count; baseline items still belong under pre-existing observations if relevant.
- **Each finding:** ID (`SS-01`…), title, severity + confidence, category + CWE, location (`file:line`), introduced-by hunk/lines and commit/author when attribution is available, root cause, attack scenario (step by step, with preconditions and actor), evidence (code snippet and/or data flow), fix (minimal diff or exact change), regression test suggestion, verification step.
- **Coverage matrix is mandatory.** Absence of findings is only credible if it is visible which classes were checked and which were not. Mark anything you could not inspect as `not verified` with the reason.
- **Ordering:** findings sorted by severity (Critical → Info), then confidence.
- **Clean changes:** if nothing is found, say so plainly with the verdict, the checked coverage, and any residual risk — do not manufacture findings or pad with generic advice.

### 7. Close out (and Fix mode)

- **Review mode (default):** do not edit project files. Keep the verdict consistent with the rubric. If you downgrade or drop something, that is fine — just state why in one line when it is notable.
- **Fix mode (when the user asks to fix, e.g. "fix the findings", "apply fixes", `/security-shadow --fix`):**
  1. Fix confirmed findings only, in severity order (Critical → High → Medium). Leave heuristic hints, pre-existing observations, and unverified candidates untouched unless the user asks.
  2. Apply the smallest patch per finding that removes the root cause — never weaken or delete security tests, loosen ignore/baseline config, or add suppressions to make a check pass.
  3. Add or update a regression test that fails before the fix and passes after (e.g., 403/404 for IDOR, rejected request for missing validation, Foundry test for contract access control). Put tests next to existing tests following project conventions.
  4. Run the relevant test suite plus linters/type checks available in the repo. Report exact commands and results; if a suite or tool is unavailable, say so instead of claiming it passed.
  5. Re-run `shadow_scope.py` on the same scope to confirm which signals changed, then update the report: mark each fixed finding **Fixed** with its file:line/commit and implementation summary, keep the original finding text and ID, and re-issue the verdict for remaining findings.
  6. Do not commit, push, or open a PR unless the user explicitly asks; list the files changed and the verification output.
- If the user only asks for a fix plan (not execution), produce the same minimal patches and regression tests as diffs in the report without editing the repo.

## Invocation examples

- `/security-shadow` — review the current branch + uncommitted work against the default branch.
- `/security-shadow staged` — review only staged changes before committing.
- `/security-shadow --range v1.2.0..HEAD` — release gate between two versions.
- `/security-shadow --commit <sha>` — review a single commit.
- `/security-shadow --pr 42` — review PR #42 (the scope script uses `gh pr view` + local `base...head`; fetch PR refs if missing).
- CI/pre-commit usage: `python shadow_scope.py --fail-on high --no-history` (exit 3 trips the gate); `--sarif` emits SARIF 2.1.0 for code scanning. See `examples/pre-commit`, `examples/security-shadow-workflow.yml`, and `action.yml`.
- Natural language works in English or Persian: "before I release, run Security Shadow on these changes and report in English"; "Security Shadow را روی این تغییرات اجرا کن و گزارش فارسی بده". Add `--lang en` or `--lang fa` only if the user wants the report in a language different from the conversation.
- Fix mode: "fix the High findings and re-run the report" / "یافته‌های High را رفع کن و گزارش را دوباره بده".

## Files in this skill

- `scripts/shadow_scope.py` — read-only scope collector: change inventory, risk-area mapping, heuristic signals (secrets incl. entropy `SS013`, injection/web, auth, CI/CD, IaC, smart contracts `SC*`), commit-history secret scan, dependency diff (`DEP002`–`DEP005`), security-controls inventory (`RM004`), reachability references, commit attribution, `.security-shadow.json` suppressions, baseline support (`--write-baseline` is the only write op), PR metadata via `gh`, SARIF 2.1.0 output, CI gate (`--fail-on`). Runs only git/gh and reads files; masks secret-like values; never executes project code.
- `references/risk-catalog.md` — full risk checklist with CWE IDs and per-stack patterns (web, Python, JS/TS, CI/CD, cloud/IaC, smart contracts).
- `references/smart-contract.md` — deep smart-contract checklist (proxy storage layout, `__gap`, upgrade auth, access control on external functions, reentrancy, signatures, oracles, deployment).
- `references/report-template.md` — report skeleton and finding format, with Persian heading equivalents.
- `examples/example-report.md` — sample completed report.
- `examples/security-shadow.example.json` — sample `.security-shadow.json` ignore config (copy to the repo root to use).
- `examples/context.example.md` — template for `.security-shadow/context.md` project context.
- `examples/pre-commit`, `examples/pre-commit.ps1` — optional git pre-commit hooks using `--staged --fail-on high`.
- `examples/security-shadow-workflow.yml` — example GitHub Actions workflow (SARIF upload + gate).
- `action.yml` — composite GitHub Action wrapping the scope collector.
- `tests/test_shadow_scope.py` — stdlib `unittest` regression suite (`python -m unittest discover -s tests -v`).
