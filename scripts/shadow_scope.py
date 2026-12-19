#!/usr/bin/env python3
"""shadow_scope.py - collect the change scope for a Security Shadow review.

Read-only helper for the `security-shadow` skill. It only runs `git` read
commands and reads untracked text files; it never executes project code and
never modifies the repository.

Usage:
    python shadow_scope.py                       # branch + working tree vs base
    python shadow_scope.py --staged              # staged changes only
    python shadow_scope.py --working             # uncommitted changes only
    python shadow_scope.py --base origin/main    # explicit base ref
    python shadow_scope.py --range v1.0.0..HEAD  # explicit git diff range
    python shadow_scope.py --commit abc1234      # single commit
    python shadow_scope.py --json                # machine-readable output

Requires Python 3.8+ and git. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.0.0"
MAX_UNTRACKED_BYTES = 2_000_000
MAX_SCAN_LINE_CHARS = 4_000
MAX_SNIPPET_CHARS = 180
DEFAULT_MAX_SIGNALS = 150

STATUS_LABELS = {
    "A": "added",
    "M": "modified",
    "D": "deleted",
    "R": "renamed",
    "C": "copied",
    "T": "type-changed",
    "U": "unmerged",
    "X": "unknown",
}


# --------------------------------------------------------------------------
# git helpers
# --------------------------------------------------------------------------

def run_git(repo, args, input_bytes=None):
    """Run a git command in `repo`. Returns (returncode, stdout, stderr) as text."""
    cmd = ["git", "-C", str(repo), "-c", "core.quotepath=false", *args]
    try:
        proc = subprocess.run(cmd, input=input_bytes, capture_output=True)
    except FileNotFoundError:
        return 127, "", "git executable not found on PATH"
    out = proc.stdout.decode("utf-8", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace")
    return proc.returncode, out, err


def run_git_bytes(repo, args):
    cmd = ["git", "-C", str(repo), "-c", "core.quotepath=false", *args]
    try:
        proc = subprocess.run(cmd, capture_output=True)
    except FileNotFoundError:
        return 127, b"", b"git executable not found on PATH"
    return proc.returncode, proc.stdout, proc.stderr


def is_git_repo(repo):
    rc, out, _ = run_git(repo, ["rev-parse", "--is-inside-work-tree"])
    return rc == 0 and out.strip() == "true"


def rev_parse(repo, ref):
    rc, out, _ = run_git(repo, ["rev-parse", "--verify", "--quiet", ref + "^{commit}"])
    return out.strip() if rc == 0 and out.strip() else None


def empty_tree(repo):
    rc, out, err = run_git(repo, ["mktree"], input_bytes=b"")
    if rc != 0 or not out.strip():
        raise SystemExit("error: could not compute the empty tree: " + err.strip())
    return out.strip()


def detect_default_base(repo):
    rc, out, _ = run_git(repo, ["symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"])
    if rc == 0 and out.strip() and rev_parse(repo, out.strip()):
        return out.strip()
    for cand in ("origin/main", "origin/master", "origin/develop", "main", "master", "develop"):
        if rev_parse(repo, cand):
            return cand
    return None


def untracked_files(repo):
    rc, out, _ = run_git_bytes(repo, ["ls-files", "--others", "--exclude-standard", "-z"])
    if rc != 0:
        return []
    return [p.decode("utf-8", "replace") for p in out.split(b"\0") if p]


# --------------------------------------------------------------------------
# diff parsing
# --------------------------------------------------------------------------

def parse_name_status(raw):
    tokens = raw.split("\0")
    entries = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        code = tok[0]
        if code in ("R", "C"):
            old = tokens[i + 1] if i + 1 < len(tokens) else ""
            new = tokens[i + 2] if i + 2 < len(tokens) else ""
            entries.append({"status": code, "score": tok[1:], "old_path": old, "path": new})
            i += 3
        else:
            path = tokens[i + 1] if i + 1 < len(tokens) else ""
            entries.append({"status": code, "path": path})
            i += 2
    return entries


def parse_numstat(raw):
    stats = {}
    tokens = raw.split("\0")
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        parts = tok.split("\t")
        if len(parts) < 3:
            i += 1
            continue
        added, deleted = parts[0], parts[1]
        if len(parts) >= 4 or parts[2] == "":
            old = tokens[i + 1] if i + 1 < len(tokens) else ""
            new = tokens[i + 2] if i + 2 < len(tokens) else ""
            stats[new] = (added, deleted, old)
            i += 3
        else:
            stats[parts[2]] = (added, deleted, None)
            i += 1
    return stats


def to_count(value):
    if value is None or value == "-":
        return None
    try:
        return int(value)
    except ValueError:
        return None


def parse_unified(diff_text):
    """Return (added, removed) maps: path -> list of (line_number, text)."""
    added, removed = {}, {}
    current = None
    in_hunk = False
    old_no = new_no = 0
    old_rem = new_rem = 0

    for raw in diff_text.splitlines():
        if in_hunk:
            if raw.startswith("+"):
                if current is not None:
                    added.setdefault(current, []).append((new_no, raw[1:]))
                new_no += 1
                new_rem -= 1
            elif raw.startswith("-"):
                if current is not None:
                    removed.setdefault(current, []).append((old_no, raw[1:]))
                old_no += 1
                old_rem -= 1
            elif raw.startswith(" "):
                old_no += 1
                new_no += 1
                old_rem -= 1
                new_rem -= 1
            if old_rem <= 0 and new_rem <= 0:
                in_hunk = False
            continue

        if raw.startswith("diff --git "):
            current = None
        elif raw.startswith("+++ "):
            target = raw[4:].strip()
            if target == "/dev/null":
                current = None
            else:
                if target.startswith("b/"):
                    target = target[2:]
                current = target
                added.setdefault(current, [])
                removed.setdefault(current, [])
        elif raw.startswith("@@ "):
            m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", raw)
            if m and current is not None:
                old_no = int(m.group(1))
                old_rem = int(m.group(2)) if m.group(2) is not None else 1
                new_no = int(m.group(3))
                new_rem = int(m.group(4)) if m.group(4) is not None else 1
                in_hunk = (old_rem > 0 or new_rem > 0)
    return added, removed


# --------------------------------------------------------------------------
# categorization
# --------------------------------------------------------------------------

LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json",
    "poetry.lock", "pipfile.lock", "uv.lock", "pdm.lock", "requirements.lock",
    "cargo.lock", "go.sum", "gemfile.lock", "composer.lock", "gradle.lockfile",
    "packages.lock.json", "bun.lockb", "bun.lock",
}

RISK_RULES = [
    ("secrets-config", re.compile(
        r"(^|/)(\.env($|\.)|.*\.(pem|key|p12|pfx|jks|keystore|asc|gpg)$|id_rsa|id_dsa|id_ecdsa|id_ed25519|"
        r"credentials(\.json|\.ya?ml)?|secrets?\.(ya?ml|json|toml|txt|env)|\.npmrc|\.pypirc|\.netrc|\.htpasswd)$",
        re.I)),
    ("auth", re.compile(
        r"(^|/)(auth|authn|authz|oauth2?|oidc|jwt|session|sessions|login|logout|signin|signup|register|"
        r"password|passwords|passwd|mfa|totp|otp|rbac|acl|permissions?|middleware|guards?|security|"
        r"access|iam|tokens?)(/|\.|$)",
        re.I)),
    ("crypto", re.compile(
        r"(^|/)(crypto|cipher|encrypt|encryption|decrypt|hash|hashing|sign|signing|signature|keys?|kms|vault)(/|\.|$)",
        re.I)),
    ("payments", re.compile(
        r"(^|/)(pay|payment|payments|billing|invoice|invoices|checkout|wallet|wallets|withdraw|withdrawal|"
        r"deposit|transfer|transfers|balance|balances|ledger|refund|refunds|payout|payouts)(/|\.|$)",
        re.I)),
    ("api-routes", re.compile(
        r"(^|/)(api|routes?|routers?|controllers?|handlers?|endpoints?|webhooks?|graphql|resolvers?|views?)(/|\.|$)",
        re.I)),
    ("data-access", re.compile(
        r"(^|/)(migrations?|seeders?|models?|repositories|dao|db|database|sql|queries|orm)(/|\.|$)|\.sql$|schema\.prisma$",
        re.I)),
    ("dependencies", re.compile(
        r"(^|/)(package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|npm-shrinkwrap\.json|"
        r"requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|pipfile($|\.lock)|uv\.lock|pdm\.lock|setup\.py|setup\.cfg|"
        r"cargo\.toml|cargo\.lock|go\.mod|go\.sum|gemfile($|\.lock)|composer\.(json|lock)|pom\.xml|"
        r"build\.gradle(\.kts)?|gradle\.properties|.*\.csproj|packages\.lock\.json|bun\.lockb?|package\.swift|"
        r"pubspec\.ya?ml|mix\.exs|mix\.lock)$",
        re.I)),
    ("ci-cd", re.compile(
        r"(^|/)(\.github/(?:workflows|actions)/|\.circleci/|\.buildkite/|\.gitlab-ci\.ya?ml|jenkinsfile|"
        r"azure-pipelines\.ya?ml|bitbucket-pipelines\.ya?ml|\.drone\.ya?ml|\.travis\.ya?ml|"
        r"makefile|justfile|taskfile\.ya?ml|release\.ya?ml|\.goreleaser\.ya?ml|nx\.json|turbo\.json)",
        re.I)),
    ("containers-iac", re.compile(
        r"(^|/)(dockerfile(?:\..+)?|.+\.dockerfile|docker-compose[^/]*\.ya?ml|compose\.ya?ml|.+\.tf|.+\.tfvars|"
        r".+\.hcl|chart\.yaml|values[^/]*\.ya?ml|k8s/|kubernetes/|helm/|ansible/|playbooks?/|serverless\.ya?ml|"
        r".+\.bicep|.+\.template\.json|fly\.toml|vercel\.json|netlify\.toml|render\.ya?ml|procfile|"
        r"cloudbuild\.ya?ml|skaffold\.ya?ml|helmfile\.ya?ml)",
        re.I)),
    ("smart-contracts", re.compile(
        r"\.(sol|vy|move|cairo|func|tact)$|(^|/)(foundry\.toml|hardhat\.config\.[cm]?[jt]s|truffle-config\.[jt]s|"
        r"brownie-config\.ya?ml|anchor\.toml|scarb\.toml|move\.toml|remappings\.txt)$",
        re.I)),
    ("frontend", re.compile(
        r"\.(html?|css|scss|sass|less|jsx|tsx|vue|svelte|astro)$|(^|/)(public|static|client|frontend|components?|pages)/.*\.(js|ts|jsx|tsx|vue|svelte|astro|html?|css|scss)$",
        re.I)),
    ("scripts-ops", re.compile(
        r"(^|/)(scripts?|bin|ops|deploy|deployments?|infra|tools?)(/|\.|$)|\.(sh|bash|ps1|bat|cmd|zsh)$",
        re.I)),
    ("config", re.compile(
        r"\.(ya?ml|json|toml|ini|cfg|conf|properties|xml|env|plist)$", re.I)),
    ("tests", re.compile(
        r"(^|/)(tests?|spec|specs|__tests__|e2e|integration)(/|\.|$)|(_test\.|\.test\.|\.spec\.|Test\.(java|kt|cs|php|swift)$)|(^|/)test_[^/]+\.py$",
        re.I)),
    ("docs", re.compile(
        r"\.(md|mdx|rst|txt|adoc)$|(^|/)(docs?|documentation)/|(^|/)(license|licence|changelog|contributing)(\.|$)",
        re.I)),
]

NON_RISK_AREAS = {"tests", "docs", "other"}


def categorize(path, old_path=None):
    cats = []
    for name, pattern in RISK_RULES:
        if pattern.search(path) or (old_path and pattern.search(old_path)):
            cats.append(name)
    if "dependencies" in cats and "docs" in cats:
        cats.remove("docs")
    if "tests" in cats and "docs" in cats:
        cats.remove("docs")
    if not cats:
        cats.append("other")
    return cats


# --------------------------------------------------------------------------
# heuristic signal rules (hints, NOT findings)
# --------------------------------------------------------------------------

PY_EXTS = {".py"}
JS_EXTS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
WEB_EXTS = JS_EXTS | {".html", ".htm", ".vue", ".svelte", ".astro", ".php"}
SOL_EXTS = {".sol", ".vy", ".move", ".cairo"}
CONTAINER_EXTS = {".yml", ".yaml", ".tf", ".tfvars"}
CI_PATH_RE = re.compile(r"(^|/)(\.github/workflows/|\.gitlab-ci|\.circleci/|azure-pipelines|bitbucket-pipelines|\.buildkite/|\.drone\.ya?ml|jenkinsfile)", re.I)

SIGNAL_RULES = []


def rule(rule_id, category, hint, message, pattern, where="added", exts=None, paths=None,
         mask_group=None, flags=0, accept=None):
    SIGNAL_RULES.append({
        "id": rule_id,
        "category": category,
        "hint": hint,
        "message": message,
        "pattern": re.compile(pattern, flags),
        "where": where,
        "exts": exts,
        "paths": paths,
        "mask_group": mask_group,
        "accept": accept,
    })


PLACEHOLDER_RE = re.compile(
    r"(\$\{|\{\{|<[^>]*>|%\(|process\.env|os\.environ|getenv|env\(|secrets\.|vault|"
    r"example|sample|placeholder|changeme|change_me|your[_-]|dummy|fake|redacted|"
    r"^\*+$|^x+$|^\.\.\.$|^none$|^null$|^true$|^false$)",
    re.I,
)


def not_placeholder(m):
    if m.re.groups < 2:
        return True
    value = m.group(2)
    if len(value.strip()) < 8:
        return False
    return not PLACEHOLDER_RE.search(value)


# --- secrets ---------------------------------------------------------------
rule("SS001", "secrets", "high", "Private key block",
     r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----", mask_group=0)
rule("SS002", "secrets", "high", "AWS access key ID",
     r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b", mask_group=0)
rule("SS003", "secrets", "high", "GitHub token",
     r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b", mask_group=0)
rule("SS004", "secrets", "high", "Slack token",
     r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", mask_group=0)
rule("SS005", "secrets", "high", "Stripe / AI provider API key",
     r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b|\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b", mask_group=0)
rule("SS006", "secrets", "high", "Google API key",
     r"\bAIza[0-9A-Za-z_-]{35}\b", mask_group=0)
rule("SS007", "secrets", "review", "Hardcoded secret or credential assignment",
     r"""(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret|jwt[_-]?secret|signing[_-]?secret|db[_-]?pass(?:word)?|mnemonic|seed[_-]?phrase)\b\s*[:=]\s*(['"])([^'"]{8,})\1""",
     mask_group=2, accept=not_placeholder)
rule("SS008", "secrets", "review", "Credentials embedded in a URL",
     r"\b[a-z][a-z0-9+.-]*://[^/\s:@\"']+:[^/\s@\"']+@", mask_group=0)

# --- injection, crypto, web -------------------------------------------------
rule("PI001", "injection", "review", "eval()/exec() call - check whether input can be influenced",
     r"\b(?:eval|exec)\s*\(", exts=PY_EXTS | JS_EXTS)
rule("PI002", "injection", "review", "Shell execution enabled (shell=True / os.system)",
     r"\b(?:os\.system|os\.popen)\s*\(|subprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True",
     exts=PY_EXTS)
rule("PI003", "injection", "review", "Potential unsafe deserialization / YAML load",
     r"\b(?:pickle|cPickle|dill|marshal|jsonpickle)\.(?:loads?|decode)\s*\(|\byaml\.load\s*\(",
     exts=PY_EXTS)
rule("PI004", "injection", "review", "Dynamic command execution with string interpolation",
     r"\b(?:exec|execSync|execFileSync)\s*\(\s*[`\"'][^`\"']*\$\{", exts=JS_EXTS)
rule("PI005", "injection", "review", "String-built SQL query - verify parameterization",
     r"\b(?:execute|executemany|query|raw)\s*\(\s*(?:f[\"'`]|[\"'`][^\"'`]*[\"'`]\s*(?:\+|%|\.format\s*\())",
     exts=PY_EXTS | JS_EXTS | {".php", ".java", ".kt", ".go", ".rb"})
rule("PI006", "xss", "review", "Raw HTML sink - verify sanitization or escaping",
     r"\.innerHTML\s*=(?!=)|dangerouslySetInnerHTML|document\.write\s*\(|v-html\s*=", exts=WEB_EXTS)
rule("PI007", "ssrf", "info", "HTTP client call with a non-literal URL - check allowlist",
     r"\b(?:requests\.(?:get|post|put|delete|patch|head|request)|httpx\.(?:get|post|put|delete|patch|request|stream)|"
     r"axios(?:\.(?:get|post|put|delete|patch|request))?|urllib\.request\.urlopen|urlopen|fetch)\s*\(\s*(?:[A-Za-z_$][\w$.[\]\"']*|f[\"'`]|`[^`]*\$\{)",
     exts=PY_EXTS | JS_EXTS)
rule("PI008", "tls", "high", "TLS certificate verification disabled",
     r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|_create_unverified_context\s*\(|CERT_NONE|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0")
rule("PI009", "crypto", "review", "Weak hash algorithm (MD5 / SHA-1)",
     r"\b(?:hashlib\.)?(?:md5|sha1)\s*\(|createHash\s*\(\s*['\"](?:md5|sha1)['\"]|['\"](?:MD5|SHA-?1)['\"]",
     exts=PY_EXTS | JS_EXTS | {".java", ".kt", ".go", ".php", ".rb", ".cs"})
rule("PI010", "injection", "review", "Path / file operation on user-controlled value",
     r"\b(?:sendFile|send_file|res\.download|FileResponse)\s*\(\s*(?:[A-Za-z_$][\w$.]*|f[\"'`]|`[^`]*\$\{)",
     exts=PY_EXTS | JS_EXTS)
rule("PI011", "redirect", "review", "Redirect target taken from request data (open redirect)",
     r"\b(?:redirect|res\.redirect|RedirectResponse)\s*\(\s*(?:request|req)\b",
     exts=PY_EXTS | JS_EXTS)
rule("PI012", "injection", "review", "SQL query built with interpolation - verify parameterization",
     r"""(?i)\bf["'][^"'\n]*\b(?:select|insert|update|delete)\b[^"'\n]*\{|`[^`\n]*\b(?:select|insert|update|delete)\b[^`\n]*\$\{|["'][^"'\n]*\b(?:select|insert|update|delete)\b[^"'\n]*["']\s*\+""",
     exts=PY_EXTS | JS_EXTS | {".php", ".java", ".kt", ".rb"})

# --- auth / session / config ------------------------------------------------
rule("AC001", "jwt", "high", "JWT verification disabled or 'none' algorithm accepted",
     r"algorithms\s*[:=]\s*\[[^\]]*['\"]none['\"]|verify_signature['\"]?\s*:\s*False|"
     r"jwt\.decode\s*\([^)]*(?:verify\s*=\s*False|options\s*=\s*\{[^}]*verify)")
rule("AC002", "cors", "review", "Permissive CORS configuration",
     r"Access-Control-Allow-Origin['\"]?\]?\s*[:=]\s*['\"]\*['\"]|"
     r"\bcors\s*\(\s*\{[^}]*origin\s*:\s*['\"]\*['\"]|allow_origins\s*=\s*\[\s*['\"]\*['\"]|"
     r"allow_origin_regex\s*=\s*['\"][^'\"]*\.\*")
rule("AC003", "auth", "review", "Auth guard or decorator changed/added - verify coverage",
     r"@(?:login_required|jwt_required|requires_auth|authenticated|PreAuthorize|Secured|RolesAllowed)|"
     r"\b(?:requireAuth|ensureAuth|isAuthenticated|verifyToken|authorize|authMiddleware|requireRole|requirePermission)\b")
rule("AC004", "session", "review", "Insecure cookie flags",
     r"secure\s*[:=]\s*False|httpOnly\s*[:=]\s*False|same_site\s*[:=]\s*['\"]none['\"]|SameSite\s*=\s*None")
rule("AC005", "config", "info", "Debug / development mode enabled",
     r"\bdebug\s*[:=]\s*True\b|DEBUG\s*[:=]\s*True\b|app\.(?:run|listen)\s*\([^)]*debug\s*=\s*True|"
     r"NODE_ENV\s*[:=]\s*['\"]?development")
rule("AC006", "config", "review", "Binding to all interfaces (0.0.0.0 / ::)",
     r"['\"](?:0\.0\.0\.0|::)['\"]\s*[,:\]]|host\s*[:=]\s*['\"](?:0\.0\.0\.0|::)['\"]|--host(?:=|\s+)0\.0\.0\.0")

# --- CI/CD & supply chain ---------------------------------------------------
rule("CI001", "ci-cd", "high", "GitHub Actions expression injection risk (attacker-controlled context)",
     r"\$\{\{[^}]*github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages|workflow_run)[^}]*\}\}",
     paths=CI_PATH_RE)
rule("CI002", "ci-cd", "review", "pull_request_target can expose secrets to PR code",
     r"\bpull_request_target\b", paths=CI_PATH_RE)
rule("CI003", "ci-cd", "review", "Over-broad workflow permissions (write-all / write on contents, packages, actions)",
     r"permissions\s*:\s*write-all|\b(?:contents|packages|actions|id-token|security-events)\s*:\s*write\b",
     paths=CI_PATH_RE)
rule("CI004", "ci-cd", "high", "Remote script piped into a shell",
     r"\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")
rule("CI005", "ci-cd", "review", "Workflow inherits all secrets",
     r"\bsecrets\s*:\s*inherit\b", paths=CI_PATH_RE)
rule("CI006", "supply-chain", "info", "GitHub Action not pinned to a full commit SHA",
     r"\buses\s*:\s*[\w.-]+/[\w./-]+@(?:v?\d[\w.-]*|main|master|latest)\s*(?:#.*)?$",
     paths=CI_PATH_RE)
rule("CI007", "ci-cd", "review", "Unpinned or remote interpreter execution in CI / scripts",
     r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:python3?|node|ruby|perl)\b",
     paths=CI_PATH_RE)

# --- containers / IaC -------------------------------------------------------
rule("IA001", "containers-iac", "review", "Container running as root or privileged",
     r"^\s*USER\s+(?:root|0)\s*$|\bprivileged\s*:\s*true\b|--privileged\b", exts={".dockerfile", ".yml", ".yaml", ".sh"})
rule("IA002", "containers-iac", "review", "Network exposed to the whole internet (0.0.0.0/0 / ::/0)",
     r"['\"]?(?:0\.0\.0\.0/0|::/0)['\"]?",
     exts={".tf", ".tfvars", ".yaml", ".yml", ".json", ".template", ".bicep"})
rule("IA003", "containers-iac", "review", "Public storage or public-read ACL",
     r"\bacl\s*=\s*['\"](?:public-read|public-read-write)['\"]|\bpublicly_accessible\s*=\s*true\b|"
     r"\ballUsers\b|\ballAuthenticatedUsers\b|\bPrincipal\s*:\s*['\"]\*['\"]",
     exts={".tf", ".tfvars", ".yaml", ".yml", ".json", ".template", ".bicep"})
rule("IA004", "containers-iac", "review", "Wildcard IAM permission",
     r"['\"]Action['\"]\s*:\s*(?:\[[^\]]*)?['\"](?:\*|iam:\*|s3:\*)['\"]|\bactions\s*=\s*\[\s*['\"]\*['\"]",
     exts={".tf", ".tfvars", ".yaml", ".yml", ".json", ".template", ".bicep"})
rule("IA005", "containers-iac", "info", "Secret or credential passed via image build arg / ENV",
     r"^\s*(?:ARG|ENV)\s+.*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)\s*[= ]",
     exts={".dockerfile", ".tf", ".yaml", ".yml"})

# --- smart contracts --------------------------------------------------------
rule("SC001", "smart-contracts", "high", "tx.origin used for authorization", r"\btx\.origin\b", exts=SOL_EXTS)
rule("SC002", "smart-contracts", "review", "delegatecall - verify target and storage layout", r"\.delegatecall\s*\(|\bdelegatecall\s*\(", exts=SOL_EXTS)
rule("SC003", "smart-contracts", "review", "selfdestruct usage", r"\b(?:selfdestruct|suicide)\s*\(", exts=SOL_EXTS)
rule("SC004", "smart-contracts", "review", "Low-level call with value - check reentrancy and return value",
     r"\.call\s*\{\s*value\s*:", exts=SOL_EXTS)
rule("SC005", "smart-contracts", "review", "Inline assembly block", r"\bassembly\s*\{", exts=SOL_EXTS)
rule("SC006", "smart-contracts", "review", "unchecked arithmetic block", r"\bunchecked\s*\{", exts=SOL_EXTS)
rule("SC007", "smart-contracts", "review", "Weak on-chain randomness source", r"\b(?:blockhash\s*\(|block\.difficulty\b|block\.prevrandao\b)", exts=SOL_EXTS)
rule("SC008", "smart-contracts", "info", "block.timestamp used - check for manipulation / deadline logic", r"\bblock\.timestamp\b", exts=SOL_EXTS)
rule("SC009", "smart-contracts", "review", "ecrecover - verify zero-address, replay protection and malleability", r"\becrecover\s*\(", exts=SOL_EXTS)
rule("SC010", "smart-contracts", "review", "Initializer function touched - check initializer takeover protection",
     r"\bfunction\s+initialize\w*\s*\(", exts=SOL_EXTS)
rule("SC011", "smart-contracts", "review", "Low-level .call without value - verify target and success check",
     r"\.call\s*\(\s*", exts=SOL_EXTS)
rule("SC012", "smart-contracts", "info", "Signature verification / permit logic changed", r"\b(?:ECDSA|ecrecover|permit|isValidSignature)\b", exts=SOL_EXTS)

# --- removed security controls ---------------------------------------------
rule("RM001", "removed-control", "review", "Access-control check or modifier removed on this line",
     r"\b(?:onlyOwner|onlyRole|onlyAdmin|onlyAuthorized|hasRole|isOwner|isAuthorized|require\s*\(\s*msg\.sender|"
     r"require_(?:auth|login|admin|role|permission|user|owner|authenticated)\w*|check_(?:permission|access|ownership|auth)\w*|"
     r"isAuthenticated|ensureAuthenticated|requireAuth|verifyToken|checkPermission|canAccess|authorize|"
     r"@login_required|@jwt_required|@PreAuthorize|@Secured|@RolesAllowed|@authenticated)\b",
     where="removed")
rule("RM002", "removed-control", "review", "Validation, sanitization, rate-limit or reentrancy guard removed on this line",
     r"\b(?:sanitize\w*|escapeHtml|escape\w*|validate\w*|nonReentrant|whenNotPaused|rateLimit\w*|rate_limit\w*|"
     r"throttle\w*|limiter|csrf\w*|verify_signature|verifySignature|allowlist|whitelist|isAllowed|"
     r"check_access|checkAccess|safeTransfer\w*|SafeERC20)\b",
     where="removed")
rule("RM003", "removed-control", "info", "Security-relevant test or assertion removed on this line",
     r"\b(?:401|403|unauthorized|forbidden|permission|csrf|xss|injection|reentrancy|access_control|accessControl|"
     r"onlyOwner|should_revert|revert\()\b",
     where="removed", paths=re.compile(r"(^|/)(tests?|specs?|__tests__|e2e)(/|\.)|(_test\.|\.test\.|\.spec\.|Test\.)"))

SIGNAL_ORDER = {"high": 0, "review": 1, "info": 2}

# files where line-level signal scanning adds noise without value
SKIP_SIGNAL_PATHS = re.compile(
    r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|pipfile\.lock|uv\.lock|cargo\.lock|"
    r"composer\.lock|gemfile\.lock|go\.sum|gradle\.lockfile|packages\.lock\.json)$",
    re.I,
)


def mask_snippet(text, match, mask_group):
    if mask_group is None:
        return text
    try:
        start, end = match.span(mask_group)
    except IndexError:
        return text
    if start < 0 or end < 0:
        return text
    return text[:start] + "[REDACTED]" + text[end:]


def scan_signals(code_files, added, removed, untracked_lines):
    """Build signal list from added/removed lines and file-level heuristics."""
    signals = []
    records = []
    for path, lines in added.items():
        for lineno, text in lines:
            records.append((path, lineno, text, "added"))
    for path, lines in untracked_lines.items():
        for lineno, text in lines:
            records.append((path, lineno, text, "added"))
    for path, lines in removed.items():
        for lineno, text in lines:
            records.append((path, lineno, text, "removed"))

    for path, lineno, raw_text, side in records:
        norm = path.replace("\\", "/")
        if SKIP_SIGNAL_PATHS.search(norm):
            continue
        base = norm.rsplit("/", 1)[-1]
        ext = os.path.splitext(base)[1].lower()
        if base.lower().startswith("dockerfile"):
            ext = ".dockerfile"
        text = raw_text[:MAX_SCAN_LINE_CHARS]
        for r in SIGNAL_RULES:
            if r["where"] != side:
                continue
            if r["exts"] is not None and ext not in r["exts"]:
                continue
            if r["paths"] is not None and not r["paths"].search(norm):
                continue
            m = r["pattern"].search(text)
            if not m:
                continue
            if r["accept"] is not None and not r["accept"](m):
                continue
            snippet = mask_snippet(text, m, r["mask_group"]).strip()
            if len(snippet) > MAX_SNIPPET_CHARS:
                snippet = snippet[: MAX_SNIPPET_CHARS - 1] + "..."
            signals.append({
                "rule": r["id"],
                "category": r["category"],
                "hint": r["hint"],
                "path": path,
                "line": lineno,
                "side": side,
                "message": r["message"],
                "snippet": snippet,
            })

    # file-level heuristics
    for f in code_files:
        path = f["path"]
        norm = path.replace("\\", "/")
        base = norm.rsplit("/", 1)[-1].lower()
        status = f["status"]
        if re.match(r"^\.env(\.|$)", base):
            if base in (".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults"):
                signals.append({
                    "rule": "SS000", "category": "secrets", "hint": "info", "path": path, "line": 0,
                    "side": "file", "message": "Environment template changed - confirm no real values were added",
                    "snippet": "",
                })
            elif status == "D":
                signals.append({
                    "rule": "SS010", "category": "secrets", "hint": "review", "path": path, "line": 0,
                    "side": "file", "message": "Env file deleted - secrets may still live in git history; rotate if they were real",
                    "snippet": "",
                })
            else:
                signals.append({
                    "rule": "SS011", "category": "secrets", "hint": "high", "path": path, "line": 0,
                    "side": "file", "message": "Env file modified/added in git - verify it is gitignored and holds no live secrets",
                    "snippet": "",
                })
        if re.search(r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)$|\.(pem|key|p12|pfx|jks|keystore)$", base) and status != "D":
            signals.append({
                "rule": "SS012", "category": "secrets", "hint": "high", "path": path, "line": 0,
                "side": "file", "message": "Key or certificate material added/changed - confirm it is not a real private key",
                "snippet": "",
            })
        if "dependencies" in f["categories"] and status in ("A", "M"):
            signals.append({
                "rule": "DEP001", "category": "supply-chain", "hint": "info", "path": path, "line": 0,
                "side": "file", "message": "Dependency manifest/lockfile changed - review added or updated packages",
                "snippet": "",
            })
    return signals


# --------------------------------------------------------------------------
# scanner discovery
# --------------------------------------------------------------------------

SCANNER_DEFS = [
    {"name": "gitleaks", "kind": "secret scanning", "needs": "always",
     "command": "gitleaks detect --source . --redact -v"},
    {"name": "trufflehog", "kind": "secret scanning", "needs": "always",
     "command": "trufflehog filesystem . --results=verified"},
    {"name": "semgrep", "kind": "SAST", "needs": "always",
     "command": "semgrep scan --config auto --metrics=off <changed files>"},
    {"name": "bandit", "kind": "Python SAST", "needs": "python",
     "command": "bandit -q -r <changed .py files>"},
    {"name": "pip-audit", "kind": "Python dependencies", "needs": "python-deps",
     "command": "pip-audit -r <requirements file>  # or: pip-audit ."},
    {"name": "npm", "kind": "JS dependencies (npm audit)", "needs": "js-deps",
     "command": "npm audit --omit=dev"},
    {"name": "cargo", "kind": "Rust dependencies (cargo audit)", "needs": "rust-deps",
     "command": "cargo audit"},
    {"name": "govulncheck", "kind": "Go dependencies", "needs": "go-deps",
     "command": "govulncheck ./..."},
    {"name": "slither", "kind": "Solidity static analysis", "needs": "solidity",
     "command": "slither ."},
    {"name": "aderyn", "kind": "Solidity static analysis", "needs": "solidity",
     "command": "aderyn ."},
    {"name": "trivy", "kind": "IaC / container misconfiguration", "needs": "iac",
     "command": "trivy config --severity HIGH,CRITICAL ."},
    {"name": "checkov", "kind": "IaC policy checks", "needs": "iac",
     "command": "checkov -d . --compact"},
    {"name": "hadolint", "kind": "Dockerfile lint", "needs": "docker",
     "command": "hadolint <Dockerfiles>"},
]


def build_scanners(files, categories):
    present = set(categories)
    has_py = any(f["path"].lower().endswith(".py") for f in files)
    has_sol = any(f["path"].lower().endswith(".sol") for f in files)
    has_docker = any("Dockerfile" in f["path"] or f["path"].lower().endswith(".dockerfile") for f in files)
    dep_basenames = {f["path"].replace("\\", "/").rsplit("/", 1)[-1].lower() for f in files}

    def relevant(needs):
        if needs == "always":
            return True
        if needs == "python":
            return has_py
        if needs == "solidity":
            return "smart-contracts" in present and has_sol
        if needs == "iac":
            return "containers-iac" in present
        if needs == "docker":
            return has_docker
        if needs == "python-deps":
            return "dependencies" in present and any(
                n.startswith("requirements") or n in ("pyproject.toml", "pipfile", "poetry.lock", "uv.lock", "setup.py")
                for n in dep_basenames)
        if needs == "js-deps":
            return "dependencies" in present and any(
                n in ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml") for n in dep_basenames)
        if needs == "rust-deps":
            return "dependencies" in present and any(n in ("cargo.toml", "cargo.lock") for n in dep_basenames)
        if needs == "go-deps":
            return "dependencies" in present and "go.mod" in dep_basenames
        return False

    detected, suggestions, unavailable = [], [], []
    for s in SCANNER_DEFS:
        path = shutil.which(s["name"])
        is_rel = relevant(s["needs"])
        if path:
            detected.append({"name": s["name"], "kind": s["kind"], "path": path, "relevant": is_rel})
            if is_rel:
                command = s["command"]
                if s["name"] == "pip-audit":
                    reqs = sorted(n for n in dep_basenames if n.startswith("requirements") and n.endswith(".txt"))
                    if reqs:
                        command = f"pip-audit -r {reqs[0]}"
                suggestions.append({"name": s["name"], "kind": s["kind"], "command": command})
        elif is_rel:
            unavailable.append({"name": s["name"], "kind": s["kind"]})
    return {"detected": detected, "suggestions": suggestions, "not_available": unavailable}


def collect(args):
    repo = Path(args.repo).resolve()
    warnings = []
    if not repo.is_dir():
        raise SystemExit(f"error: repository path not found: {repo}")
    if not is_git_repo(repo):
        raise SystemExit(f"error: not a git repository: {repo}")

    rc, top, _ = run_git(repo, ["rev-parse", "--show-toplevel"])
    if rc == 0 and top.strip():
        repo = Path(top.strip())
    _, branch, _ = run_git(repo, ["rev-parse", "--abbrev-ref", "HEAD"])
    branch = branch.strip()
    if branch in ("", "HEAD"):
        branch = None
    head_sha = rev_parse(repo, "HEAD")

    include_untracked = False
    mode = "branch"
    base_sha = None
    diff_spec = []
    head_label = "working tree"
    base_label = "HEAD"

    if args.range:
        mode = "range"
        diff_spec = [args.range]
        base_label = args.range
        head_label = args.range
    elif args.commit:
        mode = "commit"
        commit_sha = rev_parse(repo, args.commit)
        if not commit_sha:
            raise SystemExit(f"error: cannot resolve commit: {args.commit}")
        _, parents_line, _ = run_git(repo, ["rev-list", "--parents", "-n", "1", commit_sha])
        parts = parents_line.split()
        parent = parts[1] if len(parts) > 1 else None
        base_sha = parent if parent else empty_tree(repo)
        diff_spec = [base_sha, commit_sha]
        head_label = commit_sha[:12] + (f" ({args.commit})" if args.commit != commit_sha else "")
        base_label = parent[:12] if parent else "(root commit / empty tree)"
    elif args.staged:
        mode = "staged"
        diff_spec = ["--cached"]
        base_sha = head_sha
        head_label = "index (staged)"
        base_label = "HEAD"
    elif args.working:
        mode = "working"
        base_sha = head_sha if head_sha else empty_tree(repo)
        diff_spec = [base_sha]
        base_label = "HEAD" if head_sha else "(empty tree)"
        include_untracked = True
    else:
        mode = "branch"
        base_ref = args.base or detect_default_base(repo)
        if not base_ref:
            warnings.append(
                "No base branch found (origin/HEAD, origin/main, main, master). "
                "Falling back to uncommitted changes; pass --range or --commit to include committed history."
            )
            mode = "working"
            base_sha = head_sha if head_sha else empty_tree(repo)
            diff_spec = [base_sha]
            base_label = "HEAD" if head_sha else "(empty tree)"
            include_untracked = True
        else:
            base_commit = rev_parse(repo, base_ref)
            if not base_commit:
                raise SystemExit(f"error: cannot resolve base ref: {base_ref}")
            target_for_mb = "HEAD" if head_sha else base_ref
            rc, mb, _ = run_git(repo, ["merge-base", base_ref, target_for_mb])
            mb = mb.strip()
            if rc == 0 and mb:
                base_sha = mb
                base_label = f"{base_ref} (merge-base {base_sha[:12]})"
            else:
                base_sha = base_commit
                base_label = base_ref
                if args.base:
                    warnings.append("Could not compute merge-base with base ref; diffing against the base tree directly.")
            diff_spec = [base_sha]
            head_label = "working tree"
            include_untracked = True

    # --- diff name-status ---------------------------------------------------
    rc, ns_raw, ns_err = run_git_bytes(repo, ["diff", "--name-status", "-z", "-M", *diff_spec])
    if rc != 0:
        raise SystemExit("error: git diff failed: " + ns_err.decode("utf-8", "replace").strip())
    entries = parse_name_status(ns_raw.decode("utf-8", "replace"))

    rc, nstat_raw, _ = run_git_bytes(repo, ["diff", "--numstat", "-z", "-M", *diff_spec])
    stats = parse_numstat(nstat_raw.decode("utf-8", "replace")) if rc == 0 else {}

    rc, diff_text, _ = run_git(repo, [
        "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "-M", *diff_spec,
    ])
    added, removed = parse_unified(diff_text) if rc == 0 else ({}, {})

    # --- untracked files ----------------------------------------------------
    untracked_paths = untracked_files(repo) if include_untracked else []
    untracked_lines = {}
    untracked_meta = {}
    for p in untracked_paths:
        full = repo / p
        try:
            size = full.stat().st_size
        except OSError:
            continue
        meta = {"added": None, "binary": True}
        if size <= MAX_UNTRACKED_BYTES:
            try:
                data = full.read_bytes()
            except OSError:
                data = b""
            if b"\0" not in data[:8192]:
                text = data.decode("utf-8", "replace")
                lines = text.splitlines()
                untracked_lines[p] = list(enumerate(lines, start=1))
                meta = {"added": len(lines), "binary": False}
        untracked_meta[p] = meta

    # --- assemble files -----------------------------------------------------
    files = []
    seen = set()
    for e in entries:
        path = e["path"]
        stat = stats.get(path)
        added_c = to_count(stat[0]) if stat else 0
        removed_c = to_count(stat[1]) if stat else 0
        binary = added_c is None or removed_c is None
        files.append({
            "path": path,
            "old_path": e.get("old_path"),
            "status": e["status"],
            "status_label": STATUS_LABELS.get(e["status"], e["status"]),
            "score": e.get("score"),
            "added": added_c,
            "removed": removed_c,
            "binary": bool(binary),
            "untracked": False,
            "categories": categorize(path, e.get("old_path")),
        })
        seen.add(path)

    for p in untracked_paths:
        if p in seen:
            continue
        meta = untracked_meta.get(p, {"added": None, "binary": True})
        files.append({
            "path": p,
            "old_path": None,
            "status": "A",
            "status_label": "added (untracked)",
            "score": None,
            "added": meta["added"],
            "removed": 0,
            "binary": meta["binary"],
            "untracked": True,
            "categories": categorize(p),
        })
        seen.add(p)

    files.sort(key=lambda f: f["path"])

    # --- signals ------------------------------------------------------------
    signals = scan_signals(files, added, removed, untracked_lines)
    signals.sort(key=lambda s: (SIGNAL_ORDER.get(s["hint"], 9), s["path"], s["line"]))

    hint_counts = {"high": 0, "review": 0, "info": 0}
    for s in signals:
        hint_counts[s["hint"]] = hint_counts.get(s["hint"], 0) + 1
    total_signals = len(signals)
    max_signals = max(1, args.max_signals)
    signals_truncated = total_signals > max_signals
    if signals_truncated:
        warnings.append(f"Heuristic signals capped at {max_signals} of {total_signals}; raise --max-signals to see all.")
    signals_out = signals[:max_signals]

    # --- summary / categories / scanners -----------------------------------
    added_total = sum(f["added"] for f in files if isinstance(f["added"], int))
    removed_total = sum(f["removed"] for f in files if isinstance(f["removed"], int))
    categories = {}
    for f in files:
        for c in f["categories"]:
            categories.setdefault(c, []).append(f["path"])
    cat_order = [name for name, _ in RISK_RULES] + ["other"]
    categories = {k: categories[k] for k in cat_order if k in categories}

    scanners = build_scanners(files, list(categories.keys()))

    if not files:
        warnings.append(
            "No changes found in scope. If you expected committed changes, pass --range <A..B>, --commit <sha>, or --base <ref>."
        )
    elif len(files) > 60 or (added_total + removed_total) > 3000:
        warnings.append(
            f"Large change set ({len(files)} files, +{added_total}/-{removed_total} lines): "
            "review highest-risk areas first and state coverage explicitly."
        )

    result = {
        "tool": "shadow_scope",
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repo": str(repo),
        "branch": branch,
        "mode": mode,
        "base": base_label,
        "base_sha": base_sha,
        "head": head_label,
        "head_sha": head_sha,
        "diff_spec": diff_spec,
        "summary": {
            "files": len(files),
            "added_lines": added_total,
            "removed_lines": removed_total,
            "untracked_files": sum(1 for f in files if f["untracked"]),
            "binary_files": sum(1 for f in files if f["binary"]),
            "signals_total": total_signals,
            "signals_high": hint_counts.get("high", 0),
            "signals_review": hint_counts.get("review", 0),
            "signals_info": hint_counts.get("info", 0),
            "signals_truncated": signals_truncated,
        },
        "categories": categories,
        "files": files,
        "signals": signals_out,
        "scanners": scanners,
        "warnings": warnings,
    }
    return result


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------

def fmt_count(n):
    return "-" if n is None else str(n)


def render_markdown(res):
    s = res["summary"]
    lines = []
    lines.append("# Security Shadow - Change Scope")
    lines.append("")
    lines.append(f"- Repository: `{res['repo']}`")
    lines.append(f"- Mode: `{res['mode']}` | Base: `{res['base']}` | Head/compare: `{res['head']}`")
    if res.get("branch"):
        lines.append(f"- Branch: `{res['branch']}`")
    lines.append(f"- Generated: {res['generated_at']}")
    lines.append(
        f"- Summary: **{s['files']} files** | **+{s['added_lines']} / -{s['removed_lines']}** | "
        f"untracked: {s['untracked_files']} | binary: {s['binary_files']}"
    )
    lines.append("")

    lines.append("## Risk areas")
    lines.append("")
    if res["categories"]:
        lines.append("| Area | Files |")
        lines.append("|---|---|")
        for area, paths in res["categories"].items():
            shown = ", ".join(f"`{p}`" for p in paths[:8])
            if len(paths) > 8:
                shown += f", ... (+{len(paths) - 8} more)"
            lines.append(f"| {area} | {shown} |")
    else:
        lines.append("_No changed files._")
    lines.append("")

    lines.append("## Changed files")
    lines.append("")
    if res["files"]:
        lines.append("| Status | + | - | Risk areas | Path |")
        lines.append("|---|---|---|---|---|")
        for f in res["files"]:
            status = f["status"]
            if f["status"] in ("R", "C") and f.get("old_path"):
                path = f"{f['old_path']} -> {f['path']}"
            else:
                path = f["path"]
            plus = "bin" if f["binary"] and f["added"] is None else fmt_count(f["added"])
            minus = "bin" if f["binary"] and f["removed"] is None else fmt_count(f["removed"])
            lines.append(f"| {status} | {plus} | {minus} | {', '.join(f['categories'])} | `{path}` |")
    else:
        lines.append("_No files changed in scope._")
    lines.append("")

    lines.append("## Heuristic signals (verify manually - hints, NOT findings)")
    lines.append("")
    if res["signals"]:
        lines.append(
            f"Total: {s['signals_total']} (high hint: {s['signals_high']}, review: {s['signals_review']}, "
            f"info: {s['signals_info']})"
        )
        if s["signals_truncated"]:
            lines.append(f"_Showing first {len(res['signals'])} signals._")
        lines.append("")
        lines.append("| Hint | Rule | Location | Side | Note | Snippet |")
        lines.append("|---|---|---|---|---|---|")
        for sig in res["signals"]:
            loc = f"`{sig['path']}:{sig['line']}`" if sig["line"] else f"`{sig['path']}`"
            snip = sig["snippet"].replace("|", "\\|").replace("`", "'")
            if len(snip) > 90:
                snip = snip[:89] + "..."
            lines.append(
                f"| {sig['hint']} | {sig['rule']} | {loc} | {sig['side']} | {sig['message']} | `{snip}` |"
            )
        lines.append("")
        lines.append("> Hints come from regex matching on added/removed lines. Confirm each in context, discard false positives, and never report a hint as a finding without evidence.")
    else:
        lines.append("_No heuristic signals. This does not mean the change is safe - complete the manual review._")
    lines.append("")

    lines.append("## Scanners")
    lines.append("")
    sc = res["scanners"]
    if sc["detected"]:
        lines.append("Detected on PATH: " + ", ".join(f"`{d['name']}` ({d['kind']})" for d in sc["detected"]))
    else:
        lines.append("No supported scanners detected on PATH. Manual review is the primary control for this run.")
    lines.append("")
    if sc["suggestions"]:
        lines.append("Suggested read-only scans (only when relevant to the changed files; run from the repo root):")
        lines.append("")
        for sug in sc["suggestions"]:
            lines.append(f"- `{sug['command']}` - {sug['kind']} ({sug['name']})")
        lines.append("")
    if sc["not_available"]:
        lines.append("Relevant but not installed (optional gaps): " + ", ".join(f"`{u['name']}`" for u in sc["not_available"]))
        lines.append("")

    if res["warnings"]:
        lines.append("## Warnings")
        lines.append("")
        for w in res["warnings"]:
            lines.append(f"- {w}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        prog="shadow_scope.py",
        description="Collect the change scope for a Security Shadow review (read-only).",
    )
    p.add_argument("--repo", default=".", help="Path to the git repository (default: current directory).")
    scope = p.add_mutually_exclusive_group()
    scope.add_argument("--base", metavar="REF", help="Base ref to compare against the working tree.")
    scope.add_argument("--range", metavar="A..B", help="Explicit git diff range, e.g. origin/main...HEAD or v1.0.0..HEAD.")
    scope.add_argument("--commit", metavar="REF", help="Review a single commit (diff against its first parent).")
    scope.add_argument("--staged", action="store_true", help="Only staged changes (git diff --cached).")
    scope.add_argument("--working", action="store_true", help="Only uncommitted changes (working tree vs HEAD + untracked).")
    p.add_argument("--json", action="store_true", help="Emit JSON instead of Markdown.")
    p.add_argument("--max-signals", type=int, default=DEFAULT_MAX_SIGNALS, help="Cap on signals in the output.")
    p.add_argument("--version", action="version", version=f"shadow_scope {VERSION}")
    return p


def main(argv=None):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    args = build_parser().parse_args(argv)
    result = collect(args)
    if args.json:
        sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(render_markdown(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())




