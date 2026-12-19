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
    python shadow_scope.py --pr 42               # GitHub pull request (uses `gh`)
    python shadow_scope.py --json                # machine-readable output
    python shadow_scope.py --sarif               # SARIF 2.1.0 for code scanning
    python shadow_scope.py --fail-on high        # CI gate (exit 3 on failure)

Requires Python 3.8+ and git. Standard library only. `--pr` additionally needs
the GitHub CLI (`gh`). `--write-baseline` is the only mode that writes a file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path

VERSION = "1.2.0"
EXIT_GATE_FAILED = 3
MAX_UNTRACKED_BYTES = 2_000_000
MAX_SCAN_LINE_CHARS = 4_000
MAX_SNIPPET_CHARS = 180
DEFAULT_MAX_SIGNALS = 150
DEFAULT_MAX_HISTORY_COMMITS = 100
MAX_IGNORED_SIGNALS = 200
MAX_REACHABILITY_SYMBOLS = 25
MAX_REFS_PER_SYMBOL = 8
MAX_BLAME_FILES = 40
MAX_DEPENDENCIES = 100
MAX_CONTROL_ENTRIES = 80
CONFIG_FILENAME = ".security-shadow.json"
BASELINE_FILENAME = ".security-shadow.baseline.json"
CONTEXT_RELPATH = ".security-shadow/context.md"
HISTORY_MARKER = "__SS_COMMIT__"
HISTORY_SECRET_RULE_IDS = {"SS001", "SS002", "SS003", "SS004", "SS005", "SS006", "SS007", "SS008", "SS009"}
HISTORY_MESSAGE_RULE_IDS = {"SS001", "SS002", "SS003", "SS004", "SS005", "SS006", "SS008"}
SECRET_RULE_IDS = set(HISTORY_SECRET_RULE_IDS) | {"SS013"}
REACHABILITY_EXTS = {
    ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs",
    ".java", ".kt", ".kts", ".cs", ".rb", ".php", ".swift", ".c", ".cc", ".cpp",
    ".hpp", ".sol", ".vy", ".move", ".cairo", ".scala", ".ex", ".exs", ".lua",
    ".dart", ".vue", ".svelte",
}
SYMBOL_STOPLIST = {
    "get", "set", "run", "main", "init", "index", "call", "apply", "read",
    "write", "load", "save", "start", "stop", "parse", "build", "setup",
    "update", "create", "delete", "render", "handle", "process", "execute",
    "check", "validate", "test", "helper", "logger", "debug", "error",
}
DEP_SPEC_RE = re.compile(r"^(?:[\^~]|>=?|<=?|\*|latest\b|workspace:|git\+|git://|https?://|github:|file:|link:|npm:|\d)")
DEP_POPULAR_NPM = set("""
lodash react react-dom express axios next vue angular typescript webpack eslint
prettier chalk commander debug dotenv moment zod uuid request body-parser
mongoose sequelize prisma jest vite svelte tailwindcss cors jsonwebtoken bcrypt
bcryptjs socket.io ws cheerio yargs glob minimatch semver underscore ramda rxjs
dayjs nanoid classnames styled-components nodemon ts-node tsx esbuild rollup
postcss autoprefixer babel-core core-js regenerator-runtime graphql apollo-server
""".split())
DEP_POPULAR_PYPI = set("""
requests numpy pandas django flask fastapi pytest setuptools wheel urllib3
certifi idna chardet pyyaml cryptography boto3 botocore sqlalchemy pydantic
click jinja2 pillow scipy matplotlib celery redis psycopg2 psycopg2-binary
aiohttp httpx beautifulsoup4 lxml openai anthropic langchain transformers torch
tensorflow uvicorn gunicorn starlette attrs packaging six python-dateutil pytz
tqdm rich typer black ruff mypy pre-commit pip
""".split())
DEP_ROOT_METADATA_KEYS = {
    "name", "version", "description", "main", "module", "types", "typings",
    "license", "author", "contributors", "homepage", "repository", "bugs",
    "keywords", "private", "type", "engines", "scripts", "files", "workspaces",
    "publishConfig", "peerDependenciesMeta", "browserslist", "eslintConfig",
    "jest", "babel", "exports", "imports", "sideEffects", "packageManager",
}
DEP_LOCKFILES = [
    ("package-lock.json", "npm"), ("pnpm-lock.yaml", "npm"), ("yarn.lock", "npm"),
    ("poetry.lock", "pypi"), ("uv.lock", "pypi"), ("Pipfile.lock", "pypi"),
    ("Cargo.lock", "cargo"), ("go.sum", "go"),
]

SECRET_KEYWORD_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|passw(?:or)?d|credential|authorization|bearer|"
    r"private[_-]?key|access[_-]?key|auth[_-]?key|client[_-]?secret|session[_-]?key|"
    r"encryption[_-]?key|signing[_-]?key)"
)
ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
ENTROPY_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

CONTROL_RULES = [
    ("login_required", re.compile(r"@login_required\b")),
    ("jwt_required", re.compile(r"@jwt_required\b")),
    ("preauthorize", re.compile(r"@PreAuthorize\b")),
    ("secured", re.compile(r"@Secured\b")),
    ("roles_allowed", re.compile(r"@RolesAllowed\b")),
    ("authenticated", re.compile(r"@authenticated\b")),
    ("only_owner", re.compile(r"\bonlyOwner\b")),
    ("only_role", re.compile(r"\bonlyRole\b")),
    ("only_admin", re.compile(r"\bonlyAdmin\b")),
    ("non_reentrant", re.compile(r"\bnonReentrant\b")),
    ("when_not_paused", re.compile(r"\bwhenNotPaused\b")),
    ("auth_guard", re.compile(r"\b(?:requireAuth|ensureAuth|isAuthenticated|verifyToken|authenticate(?:d)?|authMiddleware|requireRole|requirePermission|checkPermission|canAccess|authorize)\b")),
    ("csrf", re.compile(r"\b(?:csrf\w*|CSRF\w*|csurf)\b")),
    ("rate_limit", re.compile(r"\b(?:rateLimit\w*|rate_limit\w*|throttle\w*|Throttler\w*)\b")),
    ("sanitize", re.compile(r"\b(?:sanitize\w*|escapeHtml|escape\w*)\b")),
    ("validate", re.compile(r"\bvalidate\w*\b")),
    ("security_headers", re.compile(r"\bhelmet\s*\(|Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|X-Content-Type-Options|Referrer-Policy")),
    ("cors", re.compile(r"\bcors\s*\(|allow_origins|Access-Control-Allow-Origin")),
    ("workflow_permissions", re.compile(r"^\s*permissions\s*:")),
    ("tls_verify", re.compile(r"verify\s*=\s*True|rejectUnauthorized\s*:\s*true")),
]
ENTRY_POINT_RE = re.compile(
    r"@\w+\.(?:route|get|post|put|patch|delete)\(|"
    r"\b(?:app|router|server)\.(?:get|post|put|patch|delete|use)\(|"
    r"\burlpatterns\b|\bpath\(\s*['\"]|\bexpose\s*:|\badd_url_rule\b|"
    r"\bregister_route\b|\b#[_[]?\[?route\]?|@(?:Get|Post|Put|Delete|Patch)Mapping\b|"
    r"\bhttp\.HandleFunc\(|\bHandleFunc\("
)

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

def run_git(repo, args, input_bytes=None, timeout=None):
    """Run a git command in `repo`. Returns (returncode, stdout, stderr) as text."""
    cmd = ["git", "-C", str(repo), "-c", "core.quotepath=false", *args]
    try:
        proc = subprocess.run(cmd, input=input_bytes, capture_output=True, timeout=timeout)
    except FileNotFoundError:
        return 127, "", "git executable not found on PATH"
    except subprocess.TimeoutExpired:
        return 124, "", "git command timed out"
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
rule("SS009", "secrets", "high", "Private key or mnemonic literal in deploy/contract code",
     r"""(?i)\b(?:private[_-]?key|deployer[_-]?key|mnemonic|seed[_-]?phrase)\b\s*[:=]\s*['"](?:0x)?[0-9a-f]{40,}(?:\s+[a-z]{3,10}){0,23}['"]""",
     mask_group=0, exts=PY_EXTS | JS_EXTS | SOL_EXTS)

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
rule("SC013", "smart-contracts", "info", "New externally callable function - verify access control matches sibling functions",
     r"\bfunction\s+[A-Za-z_]\w*\s*\([^)]*\)[^{;]*\b(?:public|external)\b(?![^;{]*\b(?:view|pure)\b)", exts=SOL_EXTS)
rule("SC014", "smart-contracts", "review", "Proxy storage gap / layout marker changed - verify upgrade storage compatibility",
     r"\b__gap\b|\bERC7201\w*|\bstorage\s+layout\b", exts=SOL_EXTS)
rule("SC015", "smart-contracts", "review", "Contract upgrade entrypoint touched - verify upgrade authorization and storage layout",
     r"\b(?:_authorizeUpgrade|_upgradeTo|_upgradeToAndCall|upgradeTo|upgradeToAndCall|upgradeAndCall)\s*\(", exts=SOL_EXTS)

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


# --------------------------------------------------------------------------
# entropy-based secret detection & removed-secret hints
# --------------------------------------------------------------------------

def shannon_entropy(value):
    if not value:
        return 0.0
    length = len(value)
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    import math
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def entropy_candidate(text):
    """Return a high-entropy token on a line that also mentions a secret keyword."""
    if not SECRET_KEYWORD_RE.search(text):
        return None
    for m in ENTROPY_TOKEN_RE.finditer(text):
        tok = m.group(0)
        if PLACEHOLDER_RE.search(tok):
            continue
        if tok.isalpha() or tok.isdigit():
            continue
        if UUID_RE.match(tok):
            continue
        if re.fullmatch(r"[a-z_]+", tok):
            continue
        if tok.count("_") >= 3 and not any(ch.isdigit() for ch in tok):
            continue
        low = tok.lower()
        if any(p in low for p in ("example", "placeholder", "changeme", "your_", "dummy", "sample", "redacted", "xxxx")):
            continue
        ent = shannon_entropy(tok)
        if ENTROPY_HEX_RE.match(tok):
            if len(tok) < 32 or ent < 3.0:
                continue
        else:
            if len(tok) < 24 or ent < 4.0:
                continue
            classes = sum([
                any(c.islower() for c in tok),
                any(c.isupper() for c in tok),
                any(c.isdigit() for c in tok),
                any(c in "+/=-_" for c in tok),
            ])
            if classes < 3:
                continue
        return tok
    return None


def mask_entropy_token(text, token):
    return text.replace(token, "[REDACTED]", 1)


def redact_secret_text(text):
    """Best-effort redaction of secret-like values and high-entropy tokens in free text."""
    if not text:
        return text
    out = text
    secret_rules = [r for r in SIGNAL_RULES if r["id"] in HISTORY_SECRET_RULE_IDS and r["where"] == "added"]
    for r in secret_rules:
        spans = []
        for m in r["pattern"].finditer(out):
            if r["accept"] is not None and not r["accept"](m):
                continue
            try:
                start, end = m.span(r["mask_group"])
            except (IndexError, TypeError):
                start, end = m.span(0)
            if start >= 0 and end >= start:
                spans.append((start, end))
        for start, end in sorted(spans, reverse=True):
            out = out[:start] + "[REDACTED]" + out[end:]
    if ENTROPY_TOKEN_RE.search(out):
        tok = entropy_candidate(out)
        if tok:
            out = mask_entropy_token(out, tok)
    return out


DOC_EXTS = {".md", ".mdx", ".rst", ".txt", ".adoc"}


def scan_entropy_secrets(added, untracked_lines, existing_keys):
    signals = []
    seen = set()
    for path, lines in list(added.items()) + list(untracked_lines.items()):
        norm = path.replace("\\", "/")
        if SKIP_SIGNAL_PATHS.search(norm):
            continue
        base = norm.rsplit("/", 1)[-1]
        ext = os.path.splitext(base)[1].lower()
        if ext in DOC_EXTS:
            continue
        for lineno, raw_line in lines:
            key = (path, lineno)
            if key in existing_keys or key in seen:
                continue
            text = raw_line[:MAX_SCAN_LINE_CHARS]
            tok = entropy_candidate(text)
            if not tok:
                continue
            snippet = mask_entropy_token(text, tok).strip()
            if len(snippet) > MAX_SNIPPET_CHARS:
                snippet = snippet[: MAX_SNIPPET_CHARS - 1] + "..."
            seen.add(key)
            signals.append({
                "rule": "SS013",
                "category": "secrets",
                "hint": "review",
                "path": path,
                "line": lineno,
                "side": "added",
                "message": "High-entropy string near a secret-like keyword - verify it is not a live token/secret",
                "snippet": snippet,
            })
    return signals


def scan_removed_secret_signals(removed):
    """Flag secret-like values deleted in this change: still require rotation/revocation."""
    signals = []
    secret_rules = [r for r in SIGNAL_RULES if r["id"] in HISTORY_SECRET_RULE_IDS and r["where"] == "added"]
    for path, lines in removed.items():
        norm = path.replace("\\", "/")
        if SKIP_SIGNAL_PATHS.search(norm):
            continue
        base = norm.rsplit("/", 1)[-1]
        ext = os.path.splitext(base)[1].lower()
        if base.lower().startswith("dockerfile"):
            ext = ".dockerfile"
        for lineno, raw_line in lines:
            text = raw_line[:MAX_SCAN_LINE_CHARS]
            for r in secret_rules:
                if r["exts"] is not None and ext not in r["exts"]:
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
                    "category": "secrets",
                    "hint": "info",
                    "path": path,
                    "line": lineno,
                    "side": "removed",
                    "message": f"Removed secret-like value ({r['message']}) - confirm it was rotated/revoked",
                    "snippet": snippet,
                })
                break
    return signals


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
# dependency analysis (new packages, loose specs, typosquatting, lockfile)
# --------------------------------------------------------------------------

def read_repo_text(repo, relpath, max_bytes=5_000_000):
    try:
        p = repo / relpath
        if not p.is_file() or p.stat().st_size > max_bytes:
            return None
        data = p.read_bytes()
        if b"\0" in data[:4096]:
            return None
        return data.decode("utf-8", "replace")
    except OSError:
        return None


def read_file_text(repo, relpath, ref=None, max_bytes=5_000_000):
    """Read a repo file from the reviewed snapshot (`ref`) or the working tree."""
    if not ref:
        return read_repo_text(repo, relpath, max_bytes=max_bytes)
    rc, out, _ = run_git(repo, ["show", f"{ref}:{relpath}"], timeout=15)
    if rc != 0 or len(out) > max_bytes:
        return None
    return out


def _osa_distance(a, b, limit=1):
    """Optimal string alignment distance with early cutoff."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    la, lb = len(a), len(b)
    prev2 = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[lb]


def _typosquat_match(name, ecosystem):
    if ecosystem not in ("npm", "pypi") or name.startswith("@"):
        return None
    lower = name.lower()
    popular = DEP_POPULAR_NPM if ecosystem == "npm" else DEP_POPULAR_PYPI
    if lower in popular:
        return None
    norm = re.sub(r"[-_.]", "", lower)
    for p in popular:
        if len(p) < 4:
            continue
        if norm == p:
            return p
        if len(lower) >= 5 and len(p) >= 4 and abs(len(lower) - len(p)) <= 1:
            if _osa_distance(lower, p, 1) <= 1:
                return p
    return None


def _norm_pkg_name(ecosystem, name):
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem in ("npm", "cargo"):
        return name.lower()
    return name


def _parse_manifest_lines(base, lines):
    """Parse added/removed lines of a dependency manifest into (lineno, name, spec)."""
    out = []
    if base == "package.json" or base == "composer.json":
        pat = re.compile(r'^\s*"(@?[A-Za-z0-9][A-Za-z0-9._/-]*)"\s*:\s*"([^"]+)"')
        skip_meta = DEP_ROOT_METADATA_KEYS | {"node", "npm", "yarn", "pnpm"}
        for lineno, raw in lines:
            m = pat.match(raw)
            if not m:
                continue
            name, spec = m.group(1), m.group(2).strip()
            if name in skip_meta:
                continue
            if not DEP_SPEC_RE.match(spec):
                continue
            out.append((lineno, name, spec))
    elif re.match(r"^requirements.*\.(?:txt|in)$", base, re.I):
        pat = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:(===|==|~=|!=|>=|<=|>|<|@)\s*([^;#\s]+))?")
        for lineno, raw in lines:
            line = raw.strip()
            if not line or line.startswith(("#", "-", "--")):
                continue
            m = pat.match(line)
            if not m:
                continue
            name = m.group(1)
            op = m.group(2) or ""
            ver = m.group(3) or ""
            spec = (op + ver) if op else ""
            out.append((lineno, name, spec))
    elif base == "pyproject.toml":
        meta_keys = {
            "name", "version", "description", "requires-python", "readme", "license",
            "authors", "maintainers", "keywords", "classifiers", "homepage", "repository",
            "documentation", "dependencies", "optional-dependencies", "build-system",
            "requires", "build-backend", "packages", "include", "exclude", "line-length",
            "target-version", "pythonpath", "testpaths", "select", "ignore",
        }
        pat_pep508 = re.compile(r"""^\s*["']([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*([<>=!~^].*?)["']\s*,?\s*$""")
        pat_poetry = re.compile(r"""^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*["']([^"']+)["']""")
        for lineno, raw in lines:
            m = pat_pep508.match(raw)
            if m and m.group(1) not in meta_keys:
                out.append((lineno, m.group(1), m.group(2).strip()))
                continue
            m = pat_poetry.match(raw)
            if m and m.group(1) not in meta_keys and DEP_SPEC_RE.match(m.group(2).strip()):
                out.append((lineno, m.group(1), m.group(2).strip()))
    elif base == "Cargo.toml":
        meta_keys = {
            "name", "version", "edition", "rust-version", "authors", "license",
            "license-file", "description", "repository", "homepage", "documentation",
            "readme", "keywords", "categories", "workspace", "members", "resolver",
            "default-members", "exclude", "include", "build", "links", "publish",
            "path", "proc-macro", "crate-type",
        }
        pat_simple = re.compile(r"""^\s*([A-Za-z0-9_-]+)\s*=\s*["']([^"']+)["']""")
        pat_table = re.compile(r"""^\s*([A-Za-z0-9_-]+)\s*=\s*\{([^}]*)\}""")
        for lineno, raw in lines:
            m = pat_table.match(raw)
            if m and m.group(1) not in meta_keys:
                body = m.group(2)
                vm = re.search(r"""version\s*=\s*["']([^"']+)["']""", body)
                if vm:
                    out.append((lineno, m.group(1), vm.group(1)))
                elif re.search(r"\bgit\s*=", body):
                    out.append((lineno, m.group(1), "git"))
                continue
            m = pat_simple.match(raw)
            if m and m.group(1) not in meta_keys:
                spec = m.group(2).strip()
                if DEP_SPEC_RE.match(spec):
                    out.append((lineno, m.group(1), spec))
    elif base == "go.mod":
        pat = re.compile(r"^\s*(?:require\s+)?([a-z0-9][a-z0-9.-]*\.[a-z]{2,}/[^\s]+)\s+(v[0-9][^\s]*)")
        for lineno, raw in lines:
            m = pat.match(raw)
            if m:
                out.append((lineno, m.group(1), m.group(2)))
    elif base == "Gemfile":
        pat = re.compile(r"""^\s*gem\s+["']([^"']+)["'](?:\s*,\s*["']([^"']+)["'])?""")
        for lineno, raw in lines:
            m = pat.match(raw)
            if m:
                out.append((lineno, m.group(1), m.group(2) or ""))
    return out


def _manifest_ecosystem(base):
    if base in ("package.json", "composer.json"):
        return "npm" if base == "package.json" else "composer"
    if re.match(r"^requirements.*\.(?:txt|in)$", base, re.I) or base == "pyproject.toml":
        return "pypi"
    if base == "Cargo.toml":
        return "cargo"
    if base == "go.mod":
        return "go"
    if base == "Gemfile":
        return "gem"
    return None


def _find_lockfile(repo, manifest_path, ecosystem, review_ref=None):
    names = {
        "npm": ["package-lock.json", "pnpm-lock.yaml", "yarn.lock"],
        "pypi": ["poetry.lock", "uv.lock", "Pipfile.lock", "requirements.lock"],
        "cargo": ["Cargo.lock"],
        "go": ["go.sum"],
        "gem": ["Gemfile.lock"],
        "composer": ["composer.lock"],
    }.get(ecosystem, [])
    if not names:
        return None, None
    parent = manifest_path.rsplit("/", 1)[0] if "/" in manifest_path else ""
    for base in names:
        cand = f"{parent}/{base}" if parent else base
        text = read_file_text(repo, cand, review_ref)
        if text is not None:
            return cand, text
        if parent:
            text = read_file_text(repo, base, review_ref)
            if text is not None:
                return base, text
    return None, None


def _pkg_in_lockfile(name, lockfile_text, ecosystem):
    esc = re.escape(name)
    if ecosystem == "npm":
        return bool(
            re.search(r'"node_modules/' + esc + r'"', lockfile_text)
            or re.search(r'(?:^|\n)\s*["\']?' + esc + r'@', lockfile_text)
            or re.search(r'"' + esc + r'"\s*:\s*"', lockfile_text)
        )
    if ecosystem == "pypi":
        return bool(
            re.search(r'(?im)^\s*name\s*=\s*["\']?' + esc + r'["\']?\s*$', lockfile_text)
            or re.search(r'(?im)^\s*["\']?' + esc + r'["\']?\s*==', lockfile_text)
            or re.search(r'(?i)["\']' + esc + r'["\']\s*:\s*\{', lockfile_text)
        )
    if ecosystem == "cargo":
        return bool(re.search(r'(?im)^\s*name\s*=\s*["\']' + esc + r'["\']', lockfile_text))
    if ecosystem == "go":
        return (name + " ") in lockfile_text
    if ecosystem == "gem":
        return bool(re.search(r'(?m)^\s+' + esc + r' \(', lockfile_text))
    if ecosystem == "composer":
        return bool(re.search(r'"' + esc + r'"\s*:\s*\{', lockfile_text))
    return False


def analyze_dependencies(repo, files, added, removed, review_ref=None):
    """Detect new dependencies and emit supply-chain hints. Returns (meta, signals)."""
    meta = {"manifests": [], "added": [], "truncated": False}
    dep_signals = []

    manifests = []
    for f in files:
        base = f["path"].replace("\\", "/").rsplit("/", 1)[-1]
        if _manifest_ecosystem(base):
            manifests.append(f["path"])
    meta["manifests"] = sorted(manifests)

    seen_new = set()
    for manifest in meta["manifests"]:
        norm = manifest.replace("\\", "/")
        base = norm.rsplit("/", 1)[-1]
        eco = _manifest_ecosystem(base)
        added_parsed = _parse_manifest_lines(base, added.get(manifest, []))
        removed_parsed = _parse_manifest_lines(base, removed.get(manifest, []))
        removed_names = {_norm_pkg_name(eco, n) for _, n, _ in removed_parsed}
        lockfile_path, lockfile_text = _find_lockfile(repo, norm, eco, review_ref)

        for lineno, name, spec in added_parsed:
            norm_name = _norm_pkg_name(eco, name)
            if norm_name in removed_names:
                continue
            key = (norm, norm_name)
            if key in seen_new:
                continue
            seen_new.add(key)
            if len(meta["added"]) >= MAX_DEPENDENCIES:
                meta["truncated"] = True
                break
            flags = []
            s = (spec or "").strip()
            unpinned = (
                not s or s in ("*", "latest", "x", "X") or s.startswith(">")
                or s.startswith("git+") or s.startswith("git://") or s.startswith("http://")
                or s.startswith("https://") or s.startswith("github:") or s.startswith("file:")
                or s.startswith("link:") or s == "git"
            )
            typo = _typosquat_match(name, eco)
            in_lock = None
            if lockfile_text is not None:
                in_lock = _pkg_in_lockfile(name, lockfile_text, eco)

            entry = {
                "ecosystem": eco, "name": name, "spec": spec, "file": norm, "line": lineno,
                "flags": flags, "lockfile": lockfile_path, "in_lockfile": in_lock,
            }
            snippet_dep = redact_secret_text(f"{name} {spec}".strip())[:MAX_SNIPPET_CHARS]

            def add_dep_signal(rule_id, hint, message):
                dep_signals.append({
                    "rule": rule_id, "category": "supply-chain", "hint": hint, "path": norm,
                    "line": lineno, "side": "added", "message": message, "snippet": snippet_dep,
                })

            if unpinned:
                flags.append("unpinned/remote")
                add_dep_signal("DEP003", "review",
                               f"New dependency uses a loose or remote version spec: {name} ({spec or 'no version'})")
            if typo:
                flags.append("possible-typosquat:" + typo)
                add_dep_signal("DEP004", "high",
                               f"New dependency name closely resembles popular package '{typo}': {name}")
            if in_lock is False:
                flags.append("missing-in-lockfile:" + (lockfile_path or ""))
                add_dep_signal("DEP005", "review",
                               f"New dependency not found in {lockfile_path}: {name} - lockfile may be stale or out of sync")
            flags.insert(0, "new")
            add_dep_signal("DEP002", "info", f"New dependency added: {name} ({spec or 'no version'}) - verify it is expected and maintained")
            meta["added"].append(entry)
        if meta["truncated"]:
            break
    return meta, dep_signals


def analyze_controls(repo, files, added, removed, untracked_lines, existing_rm_keys, review_ref=None):
    """Inventory security controls added/removed between the old and new file text."""
    meta = {"removed": [], "added": [], "truncated": False}
    control_signals = []
    file_status = {f["path"]: f["status"] for f in files}
    added_all = {}
    for src in (added, untracked_lines):
        for path, lines in src.items():
            added_all.setdefault(path, []).extend(lines)

    paths = sorted(set(removed) | set(added_all))
    for path in paths:
        norm = path.replace("\\", "/")
        if SKIP_SIGNAL_PATHS.search(norm):
            continue
        rem_lines = removed.get(path, [])
        add_lines = added_all.get(path, [])
        if not rem_lines and not add_lines:
            continue
        rem_names = {}
        for lineno, raw in rem_lines:
            text = raw[:MAX_SCAN_LINE_CHARS]
            for cname, pattern in CONTROL_RULES:
                if pattern.search(text):
                    rem_names.setdefault(cname, (lineno, text))
        if not rem_names:
            continue
        add_names = set()
        add_hits = {}
        for lineno, raw in add_lines:
            text = raw[:MAX_SCAN_LINE_CHARS]
            for cname, pattern in CONTROL_RULES:
                if pattern.search(text):
                    add_names.add(cname)
                    add_hits.setdefault(cname, (lineno, text))
        removed_only = set(rem_names) - add_names
        if removed_only:
            status = file_status.get(path, "M")
            if status == "D":
                new_text = ""
            else:
                new_text = read_file_text(repo, norm, review_ref)
            if new_text is not None:
                for cname in sorted(removed_only):
                    if any(p.search(new_text) for n, p in CONTROL_RULES if n == cname):
                        continue
                    lineno, raw = rem_names[cname]
                    snippet = redact_secret_text(raw.strip())[:MAX_SNIPPET_CHARS]
                    if len(meta["removed"]) >= MAX_CONTROL_ENTRIES:
                        meta["truncated"] = True
                        break
                    meta["removed"].append({"path": norm, "line": lineno, "control": cname, "snippet": snippet})
                    if (norm, lineno) not in existing_rm_keys:
                        control_signals.append({
                            "rule": "RM004", "category": "removed-control", "hint": "review",
                            "path": norm, "line": lineno, "side": "removed",
                            "message": f"Security control no longer present in file: {cname}",
                            "snippet": snippet,
                        })
        added_only = add_names - set(rem_names)
        for cname in sorted(added_only):
            lineno, raw = add_hits[cname]
            if len(meta["added"]) >= MAX_CONTROL_ENTRIES:
                meta["truncated"] = True
                break
            meta["added"].append({
                "path": norm, "line": lineno, "control": cname,
                "snippet": redact_secret_text(raw.strip())[:MAX_SNIPPET_CHARS],
            })
        if meta["truncated"]:
            break
    return meta, control_signals


# --------------------------------------------------------------------------
# reachability (changed symbols -> callers / entry points)
# --------------------------------------------------------------------------

JS_EXTS_LC = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
JVM_EXTS_LC = {".java", ".kt", ".kts", ".cs", ".swift", ".scala"}
DEF_RULES = [
    ({".py", ".pyi"}, re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\("), "function"),
    ({".py", ".pyi"}, re.compile(r"^\s*class\s+([A-Za-z_]\w*)\b"), "class"),
    (JS_EXTS_LC, re.compile(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\("), "function"),
    (JS_EXTS_LC, re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)\b"), "class"),
    (JS_EXTS_LC, re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>"), "function"),
    ({".sol", ".vy", ".move", ".cairo"}, re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\("), "function"),
    ({".sol"}, re.compile(r"\b(?:contract|library|interface)\s+([A-Za-z_]\w*)\b"), "contract"),
    ({".go"}, re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\("), "function"),
    ({".rs"}, re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*[<(]"), "function"),
    ({".rb"}, re.compile(r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[!?=]?)"), "function"),
    ({".php"}, re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\("), "function"),
    (JVM_EXTS_LC, re.compile(r"^\s*(?:public|protected)\s+(?:static\s+|final\s+|abstract\s+|async\s+|override\s+)*(?:[\w<>\[\],.?\s]+\s+)?([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:throws[^{]+)?\{?\s*$"), "method"),
]


def extract_changed_symbols(files, added, untracked_lines):
    cats_by_path = {f["path"]: f.get("categories", []) for f in files}
    all_lines = {}
    for src in (added, untracked_lines):
        for path, lines in src.items():
            all_lines.setdefault(path, []).extend(lines)
    symbols = []
    seen = set()
    for path in sorted(all_lines):
        norm = path.replace("\\", "/")
        base = norm.rsplit("/", 1)[-1]
        ext = os.path.splitext(base)[1].lower()
        if ext not in REACHABILITY_EXTS:
            continue
        cats = cats_by_path.get(path, [])
        if "docs" in cats or "tests" in cats:
            continue
        for lineno, raw in sorted(all_lines[path], key=lambda x: x[0]):
            text = raw[:MAX_SCAN_LINE_CHARS]
            for exts, pattern, kind in DEF_RULES:
                if ext not in exts:
                    continue
                m = pattern.search(text)
                if not m:
                    continue
                name = m.group(1)
                if len(name) < 3 or name.lower() in SYMBOL_STOPLIST or name.startswith("__"):
                    continue
                if ext in (".py", ".pyi") and name.startswith("test_"):
                    continue
                key = (name, path, lineno)
                if key in seen:
                    continue
                seen.add(key)
                symbols.append({"name": name, "kind": kind, "defined_in": path, "line": lineno})
                break
    truncated = len(symbols) > MAX_REACHABILITY_SYMBOLS
    return symbols[:MAX_REACHABILITY_SYMBOLS], truncated


def _nearby_entry_point(repo, relpath, line, window=15, search_ref=None):
    """True when a route/decorator entry-point marker sits near the reference line."""
    text = read_file_text(repo, relpath, search_ref, max_bytes=1_000_000)
    if not text:
        return False
    lines = text.splitlines()
    start = max(0, line - window - 1)
    end = min(len(lines), line + window)
    for candidate in lines[start:end]:
        if ENTRY_POINT_RE.search(candidate):
            return True
    return False


def collect_reachability(repo, files, added, untracked_lines, warnings, enabled=True, search_ref=None):
    meta = {"enabled": bool(enabled), "symbols": [], "truncated": False}
    if not enabled:
        meta["skipped_reason"] = "disabled by --no-reachability"
        return meta
    symbols, symbols_truncated = extract_changed_symbols(files, added, untracked_lines)
    meta["truncated"] = symbols_truncated
    if not symbols:
        return meta
    for sym in symbols:
        name = sym["name"]
        if search_ref:
            grep_args = ["grep", "-n", "-I", "-w", "-F", "-e", name, search_ref, "--"]
        else:
            grep_args = ["grep", "--untracked", "-n", "-I", "-w", "-F", "-e", name, "--"]
        rc, out, err = run_git(repo, grep_args, timeout=20)
        refs = []
        total = 0
        has_entry = False
        if rc not in (0, 1):
            warnings.append(f"Reachability search failed for `{name}`: {err.strip()[:160]}")
        elif rc == 0:
            for line in out.splitlines():
                m = re.match(r"^(.*?):(\d+):(.*)$", line)
                if not m:
                    continue
                rpath, rline, rtext = m.group(1), int(m.group(2)), m.group(3)
                rnorm = rpath.replace("\\", "/")
                if SKIP_SIGNAL_PATHS.search(rnorm):
                    continue
                rext = os.path.splitext(rnorm.rsplit("/", 1)[-1])[1].lower()
                if rext in DOC_EXTS:
                    continue
                if rnorm == sym["defined_in"] and rline == sym["line"]:
                    continue
                total += 1
                is_entry = bool(ENTRY_POINT_RE.search(rtext))
                if not is_entry and len(refs) < MAX_REFS_PER_SYMBOL:
                    is_entry = _nearby_entry_point(repo, rnorm, rline, search_ref=search_ref)
                if is_entry:
                    has_entry = True
                if len(refs) < MAX_REFS_PER_SYMBOL:
                    snippet = redact_secret_text(rtext.strip())[:140]
                    refs.append({
                        "path": rnorm, "line": rline, "snippet": snippet,
                        "entry_point": is_entry, "same_file": rnorm == sym["defined_in"],
                    })
        out_sym = dict(sym)
        out_sym.update({
            "references": refs,
            "total_references": total,
            "truncated": total > len(refs),
            "has_entry_point": has_entry,
        })
        meta["symbols"].append(out_sym)
    return meta


# --------------------------------------------------------------------------
# attribution (git blame for changed lines)
# --------------------------------------------------------------------------

def _blame_ranges(lines, max_gap=20, max_span=200, max_ranges=20):
    ordered = sorted(set(l for l in lines if l and l > 0))
    if not ordered:
        return []
    ranges = []
    start = prev = ordered[0]
    for ln in ordered[1:]:
        if ln - prev <= max_gap and (ln - start + 1) <= max_span:
            prev = ln
        else:
            ranges.append((start, prev))
            if len(ranges) >= max_ranges:
                return ranges
            start = prev = ln
    ranges.append((start, prev))
    return ranges[:max_ranges]


def _blame_file(repo, path, needed_lines):
    result = {}
    for start, end in _blame_ranges(needed_lines):
        rc, out, _ = run_git(repo, [
            "blame", "--line-porcelain", "-L", f"{start},{end}", "--", path,
        ], timeout=20)
        if rc != 0:
            continue
        cur_final = 0
        cur_count = 1
        info = {}
        for raw in out.splitlines():
            hm = re.match(r"^([0-9a-f]{40,64}) (\d+) (\d+)(?: (\d+))?$", raw)
            if hm:
                sha = hm.group(1)
                cur_final = int(hm.group(3))
                cur_count = int(hm.group(4) or 1)
                if set(sha) == {"0"}:
                    info = {"commit": None, "author": None, "date": None, "summary": None, "uncommitted": True}
                else:
                    info = {"commit": sha[:12], "author": None, "date": None, "summary": None, "uncommitted": False}
                continue
            if raw.startswith("\t"):
                for off in range(cur_count):
                    result[cur_final + off] = dict(info)
                continue
            if raw.startswith("author "):
                info["author"] = raw[7:].strip()[:80]
            elif raw.startswith("author-time "):
                try:
                    ts = int(raw.split(" ", 1)[1].strip())
                    info["date"] = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
                except ValueError:
                    pass
            elif raw.startswith("summary "):
                info["summary"] = raw[8:].strip()[:120]
    return result


def attribute_signals(repo, signals, untracked_paths, warnings, enabled=True):
    if not enabled:
        return
    by_path = {}
    for sig in signals:
        path = sig.get("path", "")
        line = sig.get("line") or 0
        if sig.get("side") == "added" and line > 0 and not path.startswith("("):
            by_path.setdefault(path, set()).add(line)
    if not by_path:
        return
    if len(by_path) > MAX_BLAME_FILES:
        warnings.append(f"Commit attribution limited to the first {MAX_BLAME_FILES} changed files.")
    paths = sorted(by_path)[:MAX_BLAME_FILES]
    per_path = {}
    for path in paths:
        if path in untracked_paths:
            per_path[path] = {}
            continue
        try:
            per_path[path] = _blame_file(repo, path, by_path[path])
        except Exception as exc:  # noqa: BLE001 - blame is best-effort
            warnings.append(f"Could not attribute commits for `{path}`: {exc}")
            per_path[path] = {}
    for sig in signals:
        path = sig.get("path", "")
        line = sig.get("line") or 0
        if sig.get("side") != "added" or line <= 0:
            continue
        if path in untracked_paths:
            sig["introduced_by"] = {"commit": None, "author": None, "date": None, "summary": None, "uncommitted": True}
            continue
        info = per_path.get(path, {}).get(line)
        if info:
            sig["introduced_by"] = info


# --------------------------------------------------------------------------
# context file, baseline, gate, PR resolution
# --------------------------------------------------------------------------

def detect_context(repo):
    p = repo / CONTEXT_RELPATH
    try:
        if p.is_file():
            return {"found": True, "path": CONTEXT_RELPATH, "bytes": p.stat().st_size}
    except OSError:
        pass
    return {"found": False, "path": None, "bytes": 0}


def signal_fingerprint(sig):
    raw = "|".join([
        str(sig.get("rule", "")), str(sig.get("side", "")),
        str(sig.get("path", "")), str(sig.get("snippet", "")),
    ])
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def load_baseline(repo, args, warnings):
    meta = {
        "found": False, "path": None, "active": 0, "matched": 0, "new": 0,
        "written": False, "disabled_by_flag": bool(getattr(args, "no_baseline", False)),
    }
    if getattr(args, "no_baseline", False) and not getattr(args, "write_baseline", None):
        return set(), meta
    explicit = getattr(args, "baseline", None)
    if explicit:
        bp = Path(explicit)
        if not bp.is_absolute():
            bp = (Path.cwd() / bp).resolve()
        if not bp.exists():
            raise SystemExit(f"error: baseline file not found: {explicit}")
    else:
        bp = repo / BASELINE_FILENAME
        if not bp.exists():
            return set(), meta
    meta["found"] = True
    try:
        meta["path"] = str(bp.relative_to(repo)).replace("\\", "/")
    except ValueError:
        meta["path"] = str(bp)
    try:
        raw = json.loads(bp.read_text(encoding="utf-8-sig"))
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"Baseline could not be parsed ({meta['path']}): {exc}. Continuing without baseline.")
        return set(), meta
    if not isinstance(raw, dict):
        warnings.append(f"Baseline ({meta['path']}) must be a JSON object. Continuing without baseline.")
        return set(), meta
    if raw.get("version") not in (None, 1):
        warnings.append(f"Baseline ({meta['path']}) has unsupported version {raw.get('version')!r}; expected 1.")
    raw_fps = raw.get("fingerprints", [])
    if not isinstance(raw_fps, list):
        warnings.append(f"Baseline ({meta['path']}): 'fingerprints' must be a list. Continuing without baseline.")
        return set(), meta
    fps = {fp for fp in raw_fps if isinstance(fp, str) and fp}
    meta["active"] = len(fps)
    return fps, meta


def write_baseline_file(repo, args, active_signals, history_signals):
    fps = sorted({signal_fingerprint(s) for s in list(active_signals) + list(history_signals)})
    target = args.write_baseline
    if not target or target == BASELINE_FILENAME:
        bp = repo / BASELINE_FILENAME
    else:
        bp = Path(target)
        if not bp.is_absolute():
            bp = (Path.cwd() / bp).resolve()
    payload = {
        "version": 1,
        "tool": "shadow_scope",
        "tool_version": VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(fps),
        "fingerprints": fps,
    }
    try:
        bp.parent.mkdir(parents=True, exist_ok=True)
        bp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        raise SystemExit(f"error: could not write baseline {bp}: {exc}")
    try:
        shown = str(bp.relative_to(repo)).replace("\\", "/")
    except ValueError:
        shown = str(bp)
    meta = {
        "found": True, "path": shown, "active": len(fps), "matched": len(fps),
        "new": 0, "written": True, "disabled_by_flag": False,
    }
    baseline_set = set(fps)
    return baseline_set, meta


def annotate_baseline(signals, baseline_fps):
    matched = 0
    for sig in signals:
        is_base = signal_fingerprint(sig) in baseline_fps
        sig["baseline"] = is_base
        if is_base:
            matched += 1
    return matched


def compute_gate(fail_on, active_signals, history_signals):
    gate = {
        "fail_on": fail_on, "failed": False, "exit_code": 0,
        "counts": {"high": 0, "review": 0, "info": 0, "baseline_matched": 0},
    }
    if fail_on == "none":
        return gate
    counts = {"high": 0, "review": 0, "info": 0, "baseline_matched": 0}
    for sig in list(active_signals) + list(history_signals):
        if sig.get("baseline"):
            counts["baseline_matched"] += 1
            continue
        hint = sig.get("hint", "info")
        counts[hint] = counts.get(hint, 0) + 1
    triggered = counts["high"] > 0 if fail_on == "high" else (counts["high"] + counts["review"]) > 0
    gate["counts"] = counts
    gate["failed"] = triggered
    gate["exit_code"] = EXIT_GATE_FAILED if triggered else 0
    return gate


def run_gh(repo, args):
    gh = shutil.which("gh") or "gh"
    try:
        proc = subprocess.run([gh, *args], cwd=str(repo), capture_output=True)
    except FileNotFoundError:
        return 127, "", "gh executable not found on PATH"
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


def resolve_pr(repo, number, warnings):
    rc, out, err = run_gh(repo, [
        "pr", "view", str(number), "--json",
        "number,title,url,author,state,isDraft,baseRefName,headRefName,baseRefOid,headRefOid,body",
    ])
    if rc != 0:
        raise SystemExit("error: could not read PR #%s with gh: %s" % (number, (err.strip() or out.strip() or "unknown error")))
    try:
        data = json.loads(out)
    except ValueError as exc:
        raise SystemExit(f"error: unexpected `gh pr view` output for PR #{number}: {exc}")
    base_ref = data.get("baseRefName") or ""
    head_ref = data.get("headRefName") or ""
    base_oid = data.get("baseRefOid") or ""
    head_oid = data.get("headRefOid") or ""
    base_commit = None
    for cand in (base_oid, f"origin/{base_ref}", base_ref):
        if cand:
            base_commit = rev_parse(repo, cand)
            if base_commit:
                break
    head_commit = None
    for cand in (head_oid, f"refs/pull/{number}/head", f"origin/{head_ref}", head_ref):
        if cand:
            head_commit = rev_parse(repo, cand)
            if head_commit:
                break
    if not base_commit or not head_commit:
        raise SystemExit(
            f"error: PR #{number} base/head commits are not available locally. "
            f"Run `git fetch origin pull/{number}/head` (and fetch `{base_ref or 'the base branch'}`), "
            "or use --range/--base instead."
        )
    rc, mb, _ = run_git(repo, ["merge-base", base_commit, head_commit])
    mb = mb.strip() if rc == 0 else ""
    diff_base = mb or base_commit
    author = data.get("author")
    if isinstance(author, dict):
        author = author.get("login") or author.get("name") or ""
    body = (data.get("body") or "").strip()
    body_excerpt = redact_secret_text(body[:600])
    if len(body) > 600:
        body_excerpt += "..."
    pr_meta = {
        "number": int(data.get("number", number)),
        "title": (data.get("title") or "").strip()[:200],
        "url": data.get("url") or "",
        "author": str(author or ""),
        "state": data.get("state") or "",
        "is_draft": bool(data.get("isDraft")),
        "base_ref": base_ref,
        "head_ref": head_ref,
        "base_sha": base_commit,
        "head_sha": head_commit,
        "body_excerpt": body_excerpt,
    }
    return pr_meta, base_commit, head_commit, diff_base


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


# --------------------------------------------------------------------------
# ignore config (.security-shadow.json)
# --------------------------------------------------------------------------

def _meta_date():
    return datetime.now(timezone.utc).date()


def load_ignore_config(repo, args, warnings):
    """Load .security-shadow.json if present. Never raises for a bad auto-discovered file."""
    meta = {
        "found": False,
        "path": None,
        "active": 0,
        "expired": [],
        "invalid": [],
        "disabled_by_flag": bool(getattr(args, "no_config", False)),
    }
    if getattr(args, "no_config", False):
        return [], meta

    explicit = getattr(args, "config", None)
    if explicit:
        cfg_path = Path(explicit)
        if not cfg_path.is_absolute():
            cfg_path = (Path.cwd() / cfg_path).resolve()
        if not cfg_path.exists():
            raise SystemExit(f"error: config file not found: {explicit}")
    else:
        cfg_path = repo / CONFIG_FILENAME
        if not cfg_path.exists():
            return [], meta

    meta["found"] = True
    try:
        meta["path"] = str(cfg_path.relative_to(repo)).replace("\\", "/")
    except ValueError:
        meta["path"] = str(cfg_path)

    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:  # noqa: BLE001 - malformed config must not crash the review
        warnings.append(f"Ignore config could not be parsed ({meta['path']}): {exc}. Continuing without suppressions.")
        return [], meta

    if not isinstance(raw, dict):
        warnings.append(f"Ignore config ({meta['path']}) must be a JSON object. Continuing without suppressions.")
        return [], meta
    if raw.get("version") not in (None, 1):
        warnings.append(f"Ignore config ({meta['path']}) has unsupported version {raw.get('version')!r}; expected 1.")
    raw_ignore = raw.get("ignore", [])
    if not isinstance(raw_ignore, list):
        warnings.append(f"Ignore config ({meta['path']}): 'ignore' must be a list. Continuing without suppressions.")
        return [], meta

    today = _meta_date()
    active = []
    for idx, entry in enumerate(raw_ignore):
        ctx = f"ignore[{idx}]"
        if not isinstance(entry, dict):
            meta["invalid"].append({"entry": ctx, "problem": "must be an object"})
            continue
        rule_pat = entry.get("rule")
        path_pat = entry.get("path")
        reason = entry.get("reason")
        missing = []
        if not isinstance(rule_pat, str) or not rule_pat.strip():
            missing.append("rule")
        if not isinstance(path_pat, str) or not path_pat.strip():
            missing.append("path")
        if not isinstance(reason, str) or not reason.strip():
            missing.append("reason")
        if missing:
            meta["invalid"].append({"entry": ctx, "problem": "missing required field(s): " + ", ".join(missing)})
            continue
        norm_path = path_pat.strip().replace("\\", "/")
        while norm_path.startswith("./"):
            norm_path = norm_path[2:]
        norm = {
            "rule": rule_pat.strip(),
            "path": norm_path,
            "reason": reason.strip(),
            "expires": None,
            "by": str(entry.get("by")).strip() if entry.get("by") else None,
        }
        expires = entry.get("expires")
        if expires is not None:
            if not isinstance(expires, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", expires.strip()):
                meta["invalid"].append({"entry": ctx, "problem": "'expires' must be a YYYY-MM-DD date"})
                continue
            try:
                exp_date = datetime.strptime(expires.strip(), "%Y-%m-%d").date()
            except ValueError:
                meta["invalid"].append({"entry": ctx, "problem": "'expires' is not a valid date"})
                continue
            norm["expires"] = expires.strip()
            if exp_date < today:
                meta["expired"].append({"rule": norm["rule"], "path": norm["path"], "expires": norm["expires"],
                                        "reason": norm["reason"]})
                continue
        active.append(norm)

    meta["active"] = len(active)
    for inv in meta["invalid"]:
        warnings.append(f"Ignore config ({meta['path']}): skipped {inv['entry']} - {inv['problem']}.")
    for exp in meta["expired"]:
        warnings.append(
            f"Ignore rule for {exp['rule']} on {exp['path']} expired on {exp['expires']} and is no longer applied."
        )
    return active, meta


def match_ignore(signal, active_rules):
    rule = signal.get("rule", "")
    path = signal.get("path", "").replace("\\", "/")
    for entry in active_rules:
        if fnmatchcase(rule.upper(), entry["rule"].upper()) and fnmatchcase(path, entry["path"]):
            return entry
    return None


def split_ignored(signals, active_rules):
    """Return (kept, ignored) preserving order. Ignored entries carry their reason."""
    kept, ignored = [], []
    for sig in signals:
        entry = match_ignore(sig, active_rules)
        if entry is None:
            kept.append(sig)
        else:
            item = dict(sig)
            item["ignored"] = {
                "rule": entry["rule"],
                "path": entry["path"],
                "reason": entry["reason"],
                "expires": entry["expires"],
                "by": entry["by"],
            }
            ignored.append(item)
    return kept, ignored


# --------------------------------------------------------------------------
# history secret scan (secrets added in commits of this change)
# --------------------------------------------------------------------------

def history_selector_for_range(range_spec):
    """Commits introduced by the right side of a diff range.

    Diff treats A...B as merge-base(A,B)..B, while git log treats A...B as the
    symmetric difference. Use A..B for history so commits only on the base side
    are not scanned. A single ref (diff against it) maps to `<ref>..HEAD`.
    """
    if "..." in range_spec:
        return range_spec.replace("...", "..", 1)
    if ".." in range_spec:
        return range_spec
    return f"{range_spec}..HEAD"


def scan_history_secrets(repo, history_kind, selector, max_commits, current_keys, warnings):
    """Scan added lines and commit messages of commits in scope for secret-like values.

    Catches secrets that were committed and later removed/rotated inside the same
    change: they are absent from the net diff but still live in git history.
    """
    meta = {
        "enabled": True,
        "kind": history_kind,
        "commits_total": 0,
        "commits_scanned": 0,
        "truncated": False,
        "signals": [],
    }
    secret_rules = [r for r in SIGNAL_RULES if r["id"] in HISTORY_SECRET_RULE_IDS and r["where"] == "added"]
    msg_rules = [r for r in SIGNAL_RULES if r["id"] in HISTORY_MESSAGE_RULE_IDS and r["where"] == "added"]
    limit = max(1, int(max_commits))

    if history_kind == "range":
        count_args = ["rev-list", "--count", "--no-merges", selector]
        log_args = ["log", "--no-merges", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
                    "--date=short", "-n", str(limit), selector, "--"]
    else:  # single commit
        count_args = ["rev-list", "--count", "--no-merges", "-n", "1", selector]
        log_args = ["log", "--no-merges", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
                    "--date=short", "-n", "1", selector, "--"]

    rc, out, err = run_git(repo, count_args)
    if rc != 0:
        meta["error"] = err.strip()
        return meta
    try:
        total = int(out.strip() or "0")
    except ValueError:
        total = 0
    meta["commits_total"] = total
    if total == 0:
        return meta
    meta["truncated"] = total > limit and history_kind == "range"
    meta["commits_scanned"] = min(total, limit)
    if meta["truncated"]:
        warnings.append(
            f"History secret scan covered the {limit} most recent of {total} commits in scope; "
            "older commits were not scanned (raise --max-history-commits to widen)."
        )

    fmt = "--format=" + HISTORY_MARKER + "%H%x1f%s%x1f%b%x1f%an%x1f%ad%x1e"
    rc, text, err = run_git(repo, [*log_args[:-2], fmt, *log_args[-2:]])
    if rc != 0:
        meta["error"] = err.strip()
        return meta

    marker_re = re.compile(
        re.escape(HISTORY_MARKER) + r"([0-9a-f]{40})\x1f([^\x1f\n]*)\x1f(.*?)\x1f([^\x1f\n]*)\x1f([^\x1f\n]*)\x1e",
        re.S,
    )
    matches = list(marker_re.finditer(text))
    signals = []
    seen = set()  # (rule, path, snippet) across history and the net diff

    def consider(rule_obj, path, line, raw_line):
        text_line = raw_line[:MAX_SCAN_LINE_CHARS]
        m = rule_obj["pattern"].search(text_line)
        if not m:
            return None
        if rule_obj["accept"] is not None and not rule_obj["accept"](m):
            return None
        snippet = mask_snippet(text_line, m, rule_obj["mask_group"]).strip()
        if len(snippet) > MAX_SNIPPET_CHARS:
            snippet = snippet[: MAX_SNIPPET_CHARS - 1] + "..."
        key = (rule_obj["id"], path, snippet)
        if key in seen or key in current_keys:
            return None
        seen.add(key)
        return {
            "rule": rule_obj["id"],
            "category": rule_obj["category"],
            "hint": rule_obj["hint"],
            "path": path,
            "line": line,
            "side": "history",
            "message": rule_obj["message"],
            "snippet": snippet,
        }

    for idx, m in enumerate(matches):
        sha, subject, body, author, date = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        chunk = text[m.end():end]
        short = sha[:12]
        subject_clean = subject.strip()[:120]
        author_clean = author.strip()[:80]
        date_clean = date.strip()[:10]
        attribution = {
            "commit": short, "author": author_clean or None, "date": date_clean or None,
            "summary": subject_clean, "uncommitted": False,
        }

        if chunk.strip():
            added_map, _ = parse_unified(chunk)
            for path, lines in added_map.items():
                norm = path.replace("\\", "/")
                if SKIP_SIGNAL_PATHS.search(norm):
                    continue
                base = norm.rsplit("/", 1)[-1]
                ext = os.path.splitext(base)[1].lower()
                if base.lower().startswith("dockerfile"):
                    ext = ".dockerfile"
                for lineno, raw_line in lines:
                    line_matched = False
                    for r in secret_rules:
                        if r["exts"] is not None and ext not in r["exts"]:
                            continue
                        sig = consider(r, path, lineno, raw_line)
                        if sig:
                            line_matched = True
                            sig["commit"] = short
                            sig["commit_subject"] = subject_clean
                            sig["commit_author"] = author_clean
                            sig["commit_date"] = date_clean
                            sig["introduced_by"] = dict(attribution)
                            signals.append(sig)
                    if not line_matched and ext not in DOC_EXTS:
                        text_line = raw_line[:MAX_SCAN_LINE_CHARS]
                        tok = entropy_candidate(text_line)
                        if tok:
                            snippet = mask_entropy_token(text_line, tok).strip()
                            if len(snippet) > MAX_SNIPPET_CHARS:
                                snippet = snippet[: MAX_SNIPPET_CHARS - 1] + "..."
                            key = ("SS013", path, snippet)
                            if key not in seen and key not in current_keys:
                                seen.add(key)
                                signals.append({
                                    "rule": "SS013", "category": "secrets", "hint": "review",
                                    "path": path, "line": lineno, "side": "history",
                                    "message": "High-entropy string near a secret-like keyword - verify it is not a live token/secret",
                                    "snippet": snippet, "commit": short, "commit_subject": subject_clean,
                                    "commit_author": author_clean, "commit_date": date_clean,
                                    "introduced_by": dict(attribution),
                                })

        message_text = (subject + "\n" + body).strip()
        if message_text:
            for raw_line in message_text.splitlines():
                for r in msg_rules:
                    sig = consider(r, "(commit message)", 0, raw_line)
                    if sig:
                        sig["commit"] = short
                        sig["commit_subject"] = subject_clean
                        sig["commit_author"] = author_clean
                        sig["commit_date"] = date_clean
                        sig["introduced_by"] = dict(attribution)
                        signals.append(sig)

    signals.sort(key=lambda s: (SIGNAL_ORDER.get(s["hint"], 9), s.get("commit", ""), s["path"], s["line"]))
    meta["signals"] = signals
    return meta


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
    history_kind = None
    history_selector = None
    pr_meta = None
    review_ref = None

    if getattr(args, "pr", None) is not None:
        mode = "pr"
        pr_meta, pr_base, pr_head, diff_base = resolve_pr(repo, args.pr, warnings)
        head_sha = pr_head
        base_sha = diff_base
        diff_spec = [diff_base, pr_head]
        review_ref = pr_head
        base_label = f"{pr_meta['base_ref']}@{pr_base[:12]} (merge-base {diff_base[:12]})" if diff_base != pr_base else f"{pr_meta['base_ref']}@{pr_base[:12]}"
        head_label = f"{pr_meta['head_ref']}@{pr_head[:12]}"
        history_kind = "range"
        history_selector = f"{pr_base}..{pr_head}"
    elif args.range:
        mode = "range"
        diff_spec = [args.range]
        base_label = args.range
        head_label = args.range
        history_kind = "range"
        history_selector = history_selector_for_range(args.range)
        if "..." in args.range:
            right = args.range.split("...", 1)[1] or "HEAD"
            review_ref = rev_parse(repo, right)
        elif ".." in args.range:
            right = args.range.split("..", 1)[1] or "HEAD"
            review_ref = rev_parse(repo, right)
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
        review_ref = commit_sha
        head_label = commit_sha[:12] + (f" ({args.commit})" if args.commit != commit_sha else "")
        base_label = parent[:12] if parent else "(root commit / empty tree)"
        history_kind = "commit"
        history_selector = commit_sha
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
            if head_sha:
                history_kind = "range"
                history_selector = f"{base_sha}..HEAD"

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
    raw_signals = scan_signals(files, added, removed, untracked_lines)
    raw_signals.extend(scan_removed_secret_signals(removed))

    existing_secret_lines = {
        (s["path"], s["line"]) for s in raw_signals
        if s.get("side") == "added" and s.get("category") == "secrets"
    }
    raw_signals.extend(scan_entropy_secrets(added, untracked_lines, existing_secret_lines))

    dependencies, dep_signals = analyze_dependencies(repo, files, added, removed, review_ref=review_ref)
    raw_signals.extend(dep_signals)

    existing_rm_keys = {
        (s["path"], s["line"]) for s in raw_signals
        if s["rule"] in ("RM001", "RM002", "RM003")
    }
    controls, control_signals = analyze_controls(
        repo, files, added, removed, untracked_lines, existing_rm_keys, review_ref=review_ref
    )
    raw_signals.extend(control_signals)

    raw_signals.sort(key=lambda s: (SIGNAL_ORDER.get(s["hint"], 9), s["path"], s["line"]))
    current_keys = {(s["rule"], s["path"], s["snippet"]) for s in raw_signals if s.get("side") == "added"}

    # --- ignore config (.security-shadow.json) ------------------------------
    ignore_rules, config_meta = load_ignore_config(repo, args, warnings)

    # --- history secret scan ------------------------------------------------
    max_signals = max(1, args.max_signals)
    history = {
        "enabled": False,
        "kind": history_kind,
        "commits_total": 0,
        "commits_scanned": 0,
        "truncated": False,
        "signals": [],
    }
    if getattr(args, "no_history", False):
        history["skipped_reason"] = "disabled by --no-history"
    elif history_kind is None or history_selector is None:
        history["kind"] = None
        history["skipped_reason"] = "no commits in scope for this mode"
    else:
        history = scan_history_secrets(
            repo, history_kind, history_selector,
            getattr(args, "max_history_commits", DEFAULT_MAX_HISTORY_COMMITS),
            current_keys, warnings,
        )
        if history.get("error"):
            warnings.append("History secret scan failed: " + history["error"])
        raw_history_signals = history.get("signals", [])
        if len(raw_history_signals) > max_signals:
            warnings.append(f"History signals capped at {max_signals} of {len(raw_history_signals)}; raise --max-signals to see all.")
            history["signals_truncated"] = True
            history["signals"] = raw_history_signals[:max_signals]
        else:
            history["signals_truncated"] = False

    # --- apply suppressions & counts ---------------------------------------
    active_current, ignored_current = split_ignored(raw_signals, ignore_rules)
    active_history, ignored_history = split_ignored(history.get("signals", []), ignore_rules)
    history["signals"] = active_history
    history["signals_ignored"] = len(ignored_history)

    # --- attribution (best-effort git blame) --------------------------------
    attribute_signals(
        repo, active_current, set(untracked_paths), warnings,
        enabled=not getattr(args, "no_attribution", False),
    )

    # --- baseline -----------------------------------------------------------
    if getattr(args, "write_baseline", None):
        baseline_fps, baseline_meta = write_baseline_file(repo, args, active_current, active_history)
        annotate_baseline(active_current, baseline_fps)
        annotate_baseline(active_history, baseline_fps)
    else:
        baseline_fps, baseline_meta = load_baseline(repo, args, warnings)
        if baseline_meta.get("found"):
            matched_current = annotate_baseline(active_current, baseline_fps)
            matched_history = annotate_baseline(active_history, baseline_fps)
            baseline_meta["matched"] = matched_current + matched_history
            baseline_meta["new"] = max(0, len(active_current) + len(active_history) - baseline_meta["matched"])
        else:
            baseline_meta["new"] = len(active_current) + len(active_history)

    # --- reachability, context, CI gate -------------------------------------
    reachability = collect_reachability(
        repo, files, added, untracked_lines, warnings,
        enabled=not getattr(args, "no_reachability", False),
        search_ref=review_ref,
    )
    context_meta = detect_context(repo)
    gate = compute_gate(getattr(args, "fail_on", "none"), active_current, active_history)

    hint_counts = {"high": 0, "review": 0, "info": 0}
    for s in raw_signals:
        hint_counts[s["hint"]] = hint_counts.get(s["hint"], 0) + 1
    active_hint_counts = {"high": 0, "review": 0, "info": 0}
    for s in active_current:
        active_hint_counts[s["hint"]] = active_hint_counts.get(s["hint"], 0) + 1

    total_signals = len(active_current)
    signals_truncated = total_signals > max_signals
    if signals_truncated:
        warnings.append(f"Heuristic signals capped at {max_signals} of {total_signals} active signals; raise --max-signals to see all.")
    signals_out = active_current[:max_signals]

    ignored_out = ignored_current + ignored_history
    if len(ignored_out) > MAX_IGNORED_SIGNALS:
        warnings.append(f"Suppressed signal list capped at {MAX_IGNORED_SIGNALS} of {len(ignored_out)} entries.")
        ignored_out = ignored_out[:MAX_IGNORED_SIGNALS]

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
            "signals_raw_total": len(raw_signals),
            "signals_ignored": len(ignored_current),
            "signals_total": total_signals,
            "signals_high": active_hint_counts.get("high", 0),
            "signals_review": active_hint_counts.get("review", 0),
            "signals_info": active_hint_counts.get("info", 0),
            "signals_truncated": signals_truncated,
            "signals_baseline_matched": baseline_meta.get("matched", 0),
            "history_commits_total": history.get("commits_total", 0),
            "history_commits_scanned": history.get("commits_scanned", 0),
            "history_signals": len(history.get("signals", [])),
            "history_signals_ignored": history.get("signals_ignored", 0),
            "history_signals_baseline_matched": sum(1 for sig in active_history if sig.get("baseline")),
            "dependencies_added": len(dependencies.get("added", [])),
            "controls_removed": len(controls.get("removed", [])),
            "reachability_symbols": len(reachability.get("symbols", [])),
        },
        "pr": pr_meta,
        "context": context_meta,
        "baseline": baseline_meta,
        "gate": gate,
        "config": config_meta,
        "categories": categories,
        "files": files,
        "signals": signals_out,
        "history": history,
        "ignored_signals": ignored_out,
        "dependencies": dependencies,
        "controls": controls,
        "reachability": reachability,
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
    cfg = res.get("config") or {}
    if cfg.get("found"):
        suppressed = s.get("signals_ignored", 0) + s.get("history_signals_ignored", 0)
        lines.append(
            f"- Ignore config: `{cfg.get('path')}` ({cfg.get('active', 0)} active rule(s), "
            f"{len(cfg.get('expired', []))} expired, {len(cfg.get('invalid', []))} invalid; signals suppressed: {suppressed})"
        )
    lines.append("")
    pr = res.get("pr")
    if pr:
        draft = " (draft)" if pr.get("is_draft") else ""
        lines.append(f"- PR: #{pr.get('number')} {pr.get('title', '')}{draft} by `{pr.get('author') or 'unknown'}` [{pr.get('state', '')}] - {pr.get('url', '')}")
        lines.append(f"- PR refs: `{pr.get('base_ref', '')}` ({str(pr.get('base_sha', ''))[:12]}) <- `{pr.get('head_ref', '')}` ({str(pr.get('head_sha', ''))[:12]})")
    ctx = res.get("context") or {}
    if ctx.get("found"):
        lines.append(f"- Project context: `{ctx.get('path')}` ({ctx.get('bytes', 0)} bytes) - reviewer must read it before risk analysis")
    else:
        lines.append("- Project context: not found (optional `.security-shadow/context.md`)")
    base_meta = res.get("baseline") or {}
    if base_meta.get("written"):
        lines.append(f"- Baseline: **written** `{base_meta.get('path')}` ({base_meta.get('active', 0)} fingerprint(s)) - all current signals marked baseline")
    elif base_meta.get("found"):
        lines.append(
            f"- Baseline: `{base_meta.get('path')}` ({base_meta.get('active', 0)} active; matched: {base_meta.get('matched', 0)}, new: {base_meta.get('new', 0)})"
        )
    else:
        lines.append("- Baseline: none")
    gate = res.get("gate") or {}
    if gate.get("fail_on", "none") != "none":
        verdict = "FAILED" if gate.get("failed") else "passed"
        gcounts = gate.get("counts", {})
        lines.append(
            f"- CI gate (`--fail-on {gate.get('fail_on')}`): **{verdict}** "
            f"(high: {gcounts.get('high', 0)}, review: {gcounts.get('review', 0)}, "
            f"info: {gcounts.get('info', 0)}, baseline-matched skipped: {gcounts.get('baseline_matched', 0)})"
        )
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
        ignored_now = s.get("signals_ignored", 0)
        raw_total = s.get("signals_raw_total", s["signals_total"])
        if ignored_now:
            lines.append(
                f"Active signals: {s['signals_total']} (high hint: {s['signals_high']}, review: {s['signals_review']}, "
                f"info: {s['signals_info']}) | raw before suppressions: {raw_total} | suppressed: {ignored_now}"
            )
        else:
            lines.append(
                f"Total: {s['signals_total']} (high hint: {s['signals_high']}, review: {s['signals_review']}, "
                f"info: {s['signals_info']})"
            )
        if s["signals_truncated"]:
            lines.append(f"_Showing first {len(res['signals'])} signals._")
        lines.append("")
        lines.append("| Hint | Rule | Location | Side | Commit | Note | Snippet |")
        lines.append("|---|---|---|---|---|---|---|")
        for sig in res["signals"]:
            loc = f"`{sig['path']}:{sig['line']}`" if sig["line"] else f"`{sig['path']}`"
            snip = sig["snippet"].replace("|", "\\|").replace("`", "'")
            if len(snip) > 90:
                snip = snip[:89] + "..."
            commit = ""
            ib = sig.get("introduced_by")
            if isinstance(ib, dict):
                if ib.get("uncommitted"):
                    commit = "uncommitted"
                elif ib.get("commit"):
                    commit = f"`{ib['commit']}`"
            if sig.get("baseline"):
                commit = (commit + " (baseline)").strip()
            lines.append(
                f"| {sig['hint']} | {sig['rule']} | {loc} | {sig['side']} | {commit} | {sig['message']} | `{snip}` |"
            )
        lines.append("")
        lines.append("> Hints come from regex matching on added/removed lines. Confirm each in context, discard false positives, and never report a hint as a finding without evidence.")
    elif s.get("signals_ignored"):
        lines.append(
            f"_No active heuristic signals: all {s['signals_ignored']} raw signal(s) are suppressed by ignore config. "
            "This does not mean the change is safe - complete the manual review._"
        )
    else:
        lines.append("_No heuristic signals. This does not mean the change is safe - complete the manual review._")
    lines.append("")

    lines.append("## History secret scan (commits in scope)")
    lines.append("")
    hist = res.get("history") or {}
    if not hist.get("enabled"):
        lines.append(f"_Skipped: {hist.get('skipped_reason', 'unavailable')}._")
    elif hist.get("error"):
        lines.append(f"_History scan failed: {hist['error']}_")
    elif hist.get("commits_total", 0) == 0:
        lines.append("_No commits in scope (0 commits)._")
    else:
        scanned = hist.get("commits_scanned", 0)
        total = hist.get("commits_total", 0)
        note = f"Scanned {scanned} of {total} commit(s) (newest first, merges excluded)."
        if hist.get("truncated"):
            note += " **Truncated** - older commits were not scanned (raise `--max-history-commits` to widen)."
        lines.append(note)
        lines.append("")
        hsig = hist.get("signals") or []
        if hsig:
            lines.append("| Commit | Hint | Rule | Location | Note | Snippet |")
            lines.append("|---|---|---|---|---|---|")
            for sig in hsig:
                loc = f"`{sig['path']}:{sig['line']}`" if sig.get("line") else f"`{sig['path']}`"
                snip = sig["snippet"].replace("|", "\\|").replace("`", "'")
                if len(snip) > 90:
                    snip = snip[:89] + "..."
                commit_cell = f"`{sig.get('commit', '')}`" + (" (baseline)" if sig.get("baseline") else "")
                lines.append(
                    f"| {commit_cell} | {sig['hint']} | {sig['rule']} | {loc} | {sig['message']} | `{snip}` |"
                )

            lines.append("")
            lines.append("> A secret committed and later removed in the same change is still exposed in git history. Verify it and rotate it; deleting the line is not enough.")
        else:
            lines.append("_No secret-like added lines or commit-message tokens found in the scanned commits (heuristic, not a guarantee)._")
    lines.append("")

    deps = res.get("dependencies") or {}
    dep_added = deps.get("added") or []
    lines.append("## Dependencies (manifest diff)")
    lines.append("")
    if not deps.get("manifests"):
        lines.append("_No dependency manifest changed in scope._")
    else:
        lines.append("Manifests changed: " + ", ".join(f"`{m}`" for m in deps.get("manifests", [])))
        if dep_added:
            lines.append("")
            if deps.get("truncated"):
                lines.append(f"_Showing the first {len(dep_added)} new dependencies._")
                lines.append("")
            lines.append("| Ecosystem | Package | Spec | Flags | Lockfile | Location |")
            lines.append("|---|---|---|---|---|---|")
            for d in dep_added:
                flags = ", ".join(d.get("flags", []))
                lock = d.get("lockfile") or "none"
                if d.get("in_lockfile") is True:
                    lock += " (present)"
                elif d.get("in_lockfile") is False:
                    lock += " (missing)"
                spec = (d.get("spec") or "").replace("|", "\\|")
                lines.append(f"| {d.get('ecosystem', '')} | `{d.get('name', '')}` | `{spec}` | {flags} | {lock} | `{d.get('file', '')}:{d.get('line', 0)}` |")
        else:
            lines.append("")
            lines.append("_No new packages detected in changed manifest lines (version-only or removal changes)._")
        lines.append("")
        lines.append("> Dependency parsing is line-based and heuristic. Confirm unpinned specs, typosquatting flags, and missing lockfile entries against the package registry before release.")
    lines.append("")

    ctl = res.get("controls") or {}
    lines.append("## Security controls inventory")
    lines.append("")
    ctl_removed = ctl.get("removed") or []
    ctl_added = ctl.get("added") or []
    if not ctl_removed and not ctl_added:
        lines.append("_No security-control tokens added or removed in the changed lines._")
    else:
        if ctl_removed:
            lines.append("Control tokens no longer present in the changed file:")
            lines.append("")
            lines.append("| Control | Location | Removed line |")
            lines.append("|---|---|---|")
            for c in ctl_removed:
                snip = str(c.get("snippet", "")).replace("|", "\\|").replace("`", "'")
                if len(snip) > 100:
                    snip = snip[:99] + "..."
                lines.append(f"| {c.get('control', '')} | `{c.get('path', '')}:{c.get('line', 0)}` | `{snip}` |")
            lines.append("")
        if ctl_added:
            lines.append("New control tokens added in the changed lines:")
            lines.append("")
            lines.append("| Control | Location | Added line |")
            lines.append("|---|---|---|")
            for c in ctl_added:
                snip = str(c.get("snippet", "")).replace("|", "\\|").replace("`", "'")
                if len(snip) > 100:
                    snip = snip[:99] + "..."
                lines.append(f"| {c.get('control', '')} | `{c.get('path', '')}:{c.get('line', 0)}` | `{snip}` |")
            lines.append("")
        if ctl.get("truncated"):
            lines.append("_Control inventory truncated; raise review coverage manually if needed._")
            lines.append("")
    lines.append("")

    reach = res.get("reachability") or {}
    lines.append("## Reachability (changed symbols -> references)")
    lines.append("")
    if not reach.get("enabled"):
        lines.append(f"_Skipped: {reach.get('skipped_reason', 'disabled')}._")
    elif not reach.get("symbols"):
        lines.append("_No function/class/contract definitions found in the changed lines (heuristic)._")
    else:
        if reach.get("truncated"):
            lines.append(f"_Showing the first {len(reach['symbols'])} changed symbol(s)._")
            lines.append("")
        for sym in reach["symbols"]:
            refs = sym.get("references") or []
            entry = " | entry point reference" if sym.get("has_entry_point") else ""
            lines.append(
                f"- **{sym.get('kind', 'symbol')} `{sym.get('name')}`** defined in `{sym.get('defined_in')}:{sym.get('line')}` "
                f"- {sym.get('total_references', 0)} reference(s){entry}"
            )
            for ref in refs:
                marker = " **[entry point]**" if ref.get("entry_point") else ""
                snip = str(ref.get("snippet", "")).replace("`", "'")
                lines.append(f"  - `{ref.get('path')}:{ref.get('line')}`{marker} - `{snip}`")
            if sym.get("truncated"):
                lines.append(f"  - ... (+{sym.get('total_references', 0) - len(refs)} more references)")
        lines.append("")
        lines.append("> Reference search is a bounded text grep for changed symbol names. Use it to prioritize reachable entry points, then verify call paths and data flow manually.")
    lines.append("")

    ignored = res.get("ignored_signals") or []
    if ignored:
        lines.append("## Suppressed signals (ignore config)")
        lines.append("")
        lines.append("Accepted via `.security-shadow.json` and listed for auditability. Ignore rules only suppress heuristic signals; they never replace manual review.")
        lines.append("")
        lines.append("| Hint | Rule | Location | Side | Reason | Expires | By |")
        lines.append("|---|---|---|---|---|---|---|")
        for sig in ignored:
            meta = sig.get("ignored", {})
            loc = f"`{sig['path']}:{sig['line']}`" if sig.get("line") else f"`{sig['path']}`"
            side = ("history " + str(sig.get("commit", ""))) if sig.get("side") == "history" else str(sig.get("side", ""))
            reason = str(meta.get("reason", "")).replace("|", "\\|")
            expires = meta.get("expires") or "never"
            by = meta.get("by") or "-"
            lines.append(
                f"| {sig['hint']} | {sig['rule']} | {loc} | {side} | {reason} | {expires} | {by} |"
            )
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


def _sarif_level(hint):
    return {"high": "error", "review": "warning", "info": "note"}.get(hint or "info", "note")


def _sarif_rule_id(rule):
    return "SS/" + str(rule or "UNKNOWN")


def _sarif_location(path, line):
    path = str(path or "")
    if path == "(commit message)":
        uri = "commit-message"
        region = None
    else:
        uri = path.replace("\\", "/")
        region = {"startLine": int(line)} if isinstance(line, int) and line > 0 else None
    loc = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
    if region:
        loc["physicalLocation"]["region"] = region
    return {"location": loc}


def _sarif_result(sig, suppressed=False):
    rule_id = _sarif_rule_id(sig.get("rule"))
    msg = f"{sig.get('message', 'Heuristic signal')} (hint: {sig.get('hint', 'info')}, rule {sig.get('rule', '')})"
    if sig.get("baseline"):
        msg += " [baseline]"
    props = {
        "rule": sig.get("rule"),
        "hint": sig.get("hint"),
        "category": sig.get("category"),
        "side": sig.get("side"),
        "baseline": bool(sig.get("baseline")),
    }
    if sig.get("commit"):
        props["commit"] = sig.get("commit")
    if sig.get("commit_subject"):
        props["commit_subject"] = sig.get("commit_subject")
    ib = sig.get("introduced_by")
    if isinstance(ib, dict):
        props["introduced_by"] = {k: ib.get(k) for k in ("commit", "author", "date", "summary", "uncommitted") if k in ib}
    result = {
        "ruleId": rule_id,
        "level": _sarif_level(sig.get("hint")),
        "message": {"text": msg},
        "locations": [_sarif_location(sig.get("path", ""), sig.get("line"))],
        "properties": props,
    }
    snippet = sig.get("snippet")
    if snippet:
        result["locations"][0]["location"]["physicalLocation"]["region"] = dict(
            result["locations"][0]["location"]["physicalLocation"].get("region", {}),
            snippet={"text": str(snippet)[:200]},
        )
    if suppressed:
        meta = sig.get("ignored") or {}
        justification = str(meta.get("reason") or "accepted in ignore config")
        if meta.get("by"):
            justification += f" (by {meta['by']})"
        if meta.get("expires"):
            justification += f" until {meta['expires']}"
        result["suppressions"] = [{"kind": "external", "justification": justification}]
    return result


def render_sarif(res):
    """Render active, history, and suppressed heuristic signals as SARIF 2.1.0."""
    active = list(res.get("signals") or [])
    hist = (res.get("history") or {}).get("signals") or []
    suppressed = list(res.get("ignored_signals") or [])
    all_sigs = active + hist + suppressed
    rules = {}
    for sig in all_sigs:
        rid = _sarif_rule_id(sig.get("rule"))
        if rid in rules:
            continue
        rules[rid] = {
            "id": rid,
            "name": f"SecurityShadow_{sig.get('rule', 'UNKNOWN')}",
            "shortDescription": {"text": sig.get("message", "Security Shadow heuristic signal")[:200]},
            "defaultConfiguration": {"level": _sarif_level(sig.get("hint"))},
            "properties": {"category": sig.get("category", ""), "hint": sig.get("hint", "info")},
        }
    results = []
    for sig in active:
        results.append(_sarif_result(sig, suppressed=False))
    for sig in hist:
        results.append(_sarif_result(sig, suppressed=False))
    for sig in suppressed:
        r = _sarif_result(sig, suppressed=True)
        r["properties"]["suppressedByConfig"] = True
        results.append(r)
    driver = {
        "name": "Security Shadow",
        "version": VERSION,
        "informationUri": "https://github.com/rahimira2/security-shadow",
        "rules": list(rules.values()),
    }
    run = {
        "tool": {"driver": driver},
        "results": results,
        "properties": {
            "mode": res.get("mode"),
            "base": res.get("base"),
            "head": res.get("head"),
            "gate": res.get("gate"),
            "baseline": res.get("baseline"),
            "pr": res.get("pr"),
            "note": "Heuristic hints only; verify manually before reporting as findings.",
        },
    }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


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
    scope.add_argument("--pr", metavar="N", type=int, help="Review a GitHub pull request by number (diff base...head; uses `gh`).")
    scope.add_argument("--staged", action="store_true", help="Only staged changes (git diff --cached).")
    scope.add_argument("--working", action="store_true", help="Only uncommitted changes (working tree vs HEAD + untracked).")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="Emit JSON instead of Markdown.")
    out.add_argument("--sarif", action="store_true", help="Emit SARIF 2.1.0 (for GitHub code scanning / CI).")
    p.add_argument("--fail-on", choices=("none", "high", "review"), default="none",
                   help="CI gate: exit 3 if active hints at this level remain after ignore config and baseline (default: none).")
    p.add_argument("--max-signals", type=int, default=DEFAULT_MAX_SIGNALS, help="Cap on signals in the output.")
    p.add_argument("--no-history", action="store_true", help="Skip the commit-history secret scan.")
    p.add_argument("--max-history-commits", type=int, default=DEFAULT_MAX_HISTORY_COMMITS,
                   help="Max commits scanned for secrets in history, newest first (default: 100).")
    p.add_argument("--no-reachability", action="store_true", help="Skip symbol reference / reachability search.")
    p.add_argument("--no-attribution", action="store_true", help="Skip git blame commit attribution of changed lines.")
    cfg = p.add_mutually_exclusive_group()
    cfg.add_argument("--config", metavar="PATH",
                     help="Path to a .security-shadow.json ignore config (default: <repo>/.security-shadow.json if present).")
    cfg.add_argument("--no-config", action="store_true", help="Ignore any .security-shadow.json config file.")
    base = p.add_mutually_exclusive_group()
    base.add_argument("--baseline", metavar="PATH",
                      help="Path to a baseline JSON file (default: <repo>/.security-shadow.baseline.json if present).")
    base.add_argument("--no-baseline", action="store_true", help="Ignore any baseline file.")
    p.add_argument("--write-baseline", metavar="PATH", nargs="?", const=BASELINE_FILENAME, default=None,
                   help="Write current active signal fingerprints to a baseline file (default: <repo>/.security-shadow.baseline.json). "
                        "This is the only flag that writes a file.")
    p.add_argument("--version", action="version", version=f"shadow_scope {VERSION}")
    return p


def main(argv=None):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    args = build_parser().parse_args(argv)
    if getattr(args, "baseline", None) and getattr(args, "write_baseline", None):
        raise SystemExit("error: --baseline and --write-baseline cannot be combined")
    if getattr(args, "write_baseline", None) and getattr(args, "no_baseline", False):
        raise SystemExit("error: --no-baseline and --write-baseline cannot be combined")
    result = collect(args)
    if getattr(args, "sarif", False):
        sys.stdout.write(json.dumps(render_sarif(result), indent=2, ensure_ascii=False) + "\n")
    elif args.json:
        sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(render_markdown(result))
    gate = result.get("gate") or {}
    if gate.get("exit_code"):
        return int(gate["exit_code"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())




