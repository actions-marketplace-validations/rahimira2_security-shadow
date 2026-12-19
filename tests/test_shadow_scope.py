"""Regression tests for scripts/shadow_scope.py (stdlib unittest, Python 3.8+).

Run from the repository root:
    python -m unittest discover -s tests -v
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "shadow_scope.py"


def git_env(extra=None):
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "author@example.com",
        "GIT_COMMITTER_NAME": "Test Committer",
        "GIT_COMMITTER_EMAIL": "committer@example.com",
        "GIT_TERMINAL_PROMPT": "0",
    })
    if extra:
        env.update(extra)
    return env


def git(repo, *args, env=None, check=True):
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=git_env(env),
    )
    if check and proc.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args), proc.stderr))
    return proc.stdout


def run_scope(repo, *args, env=None):
    full_env = os.environ.copy()
    full_env["PYTHONIOENCODING"] = "utf-8"
    if env:
        full_env.update(env)
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--repo", str(repo), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=full_env,
        cwd=str(repo),
    )
    return proc


class ShadowScopeTestCase(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="ss-unit-"))
        self.addCleanup(shutil.rmtree, str(self.root), ignore_errors=True)
        self.repo = self.make_repo()

    def make_repo(self):
        repo = self.root / "repo"
        repo.mkdir()
        git(repo, "init", "-b", "main")
        (repo / "README.md").write_text("# demo\n", encoding="utf-8")
        git(repo, "add", ".")
        git(repo, "commit", "-m", "init")
        git(repo, "checkout", "-b", "feat/test")
        return repo

    def commit_all(self, message, env=None):
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", message, env=env)

    def json_run(self, *args, expect=0, env=None):
        proc = run_scope(self.repo, "--json", *args, env=env)
        self.assertEqual(proc.returncode, expect, msg="stderr=%s\nstdout=%s" % (proc.stderr, proc.stdout[:2000]))
        return json.loads(proc.stdout)

    # ------------------------------------------------------------------ tests

    def test_gate_attribution_baseline_and_sarif(self):
        (self.repo / "leak.py").write_text('AWS_KEY = "AKIA1234567890ABCDEF"\n', encoding="utf-8")
        self.commit_all("feat: add aws key", env={"GIT_AUTHOR_NAME": "Alice", "GIT_COMMITTER_NAME": "Alice"})
        short_sha = git(self.repo, "rev-parse", "--short=12", "HEAD").strip()

        gate_fail = run_scope(self.repo, "--json", "--fail-on", "high")
        self.assertEqual(gate_fail.returncode, 3, gate_fail.stderr)
        data = json.loads(gate_fail.stdout)
        self.assertEqual(data["gate"]["fail_on"], "high")
        self.assertTrue(data["gate"]["failed"])
        self.assertEqual(data["gate"]["exit_code"], 3)
        self.assertGreaterEqual(data["gate"]["counts"]["high"], 1)
        sig = next(s for s in data["signals"] if s["rule"] == "SS002")
        self.assertEqual(sig["introduced_by"]["commit"], short_sha)
        self.assertEqual(sig["introduced_by"]["author"], "Alice")
        self.assertFalse(sig["introduced_by"]["uncommitted"])
        self.assertNotIn("AKIA1234567890ABCDEF", sig["snippet"])
        self.assertIn("[REDACTED]", sig["snippet"])

        proc_md = run_scope(self.repo, "--fail-on", "high")
        self.assertEqual(proc_md.returncode, 3)
        self.assertIn("CI gate (`--fail-on high`): **FAILED**", proc_md.stdout)
        self.assertIn("| Hint | Rule | Location | Side | Commit | Note | Snippet |", proc_md.stdout)
        self.assertIn(short_sha, proc_md.stdout)

        # Writing a baseline is the only write op; it records current fingerprints.
        baseline_file = self.repo / ".security-shadow.baseline.json"
        written = self.json_run("--write-baseline", "--fail-on", "high")
        self.assertTrue(baseline_file.exists())
        self.assertTrue(written["baseline"]["written"])
        self.assertGreater(written["baseline"]["active"], 0)
        self.assertTrue(all(s.get("baseline") for s in written["signals"]))

        # Baseline-matched signals are annotated and skipped by the gate.
        after = self.json_run("--fail-on", "high")
        self.assertTrue(after["baseline"]["found"])
        self.assertFalse(after["gate"]["failed"])
        self.assertEqual(after["gate"]["counts"]["high"], 0)
        self.assertGreaterEqual(after["gate"]["counts"]["baseline_matched"], 1)
        sig2 = next(s for s in after["signals"] if s["rule"] == "SS002")
        self.assertTrue(sig2["baseline"])

        # --no-baseline disables it again.
        proc_again = run_scope(self.repo, "--json", "--fail-on", "high", "--no-baseline")
        self.assertEqual(proc_again.returncode, 3)
        self.assertFalse(json.loads(proc_again.stdout)["baseline"]["found"])

        # SARIF 2.1.0 output carries level, rule, location, and commit properties.
        sarif_proc = run_scope(self.repo, "--sarif", "--no-baseline")
        self.assertEqual(sarif_proc.returncode, 0, sarif_proc.stderr)
        sarif = json.loads(sarif_proc.stdout)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Security Shadow")
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertIn("SS/SS002", rule_ids)
        res = next(r for r in run["results"] if r["ruleId"] == "SS/SS002")
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["locations"][0]["location"]["physicalLocation"]["artifactLocation"]["uri"], "leak.py")
        self.assertEqual(res["locations"][0]["location"]["physicalLocation"]["region"]["startLine"], 1)
        self.assertEqual(res["properties"]["introduced_by"]["commit"], short_sha)

    def test_config_suppression_in_sarif_and_gate(self):
        (self.repo / "leak.py").write_text('AWS_KEY = "AKIA1234567890ABCDEF"\n', encoding="utf-8")
        self.commit_all("feat: add aws key")
        cfg = {
            "version": 1,
            "ignore": [{
                "rule": "SS002", "path": "leak.py",
                "reason": "rotated fixture key", "expires": "2099-01-01", "by": "sec",
            }],
        }
        (self.repo / ".security-shadow.json").write_text(json.dumps(cfg), encoding="utf-8")

        data = self.json_run("--fail-on", "high")
        self.assertFalse(data["gate"]["failed"])
        self.assertEqual(data["summary"]["signals_total"], 0)
        self.assertEqual(data["summary"]["signals_ignored"], 1)
        self.assertEqual(data["ignored_signals"][0]["ignored"]["reason"], "rotated fixture key")

        sarif = json.loads(run_scope(self.repo, "--sarif").stdout)
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["ruleId"], "SS/SS002")
        self.assertIn("rotated fixture key", results[0]["suppressions"][0]["justification"])
        self.assertTrue(results[0]["properties"]["suppressedByConfig"])

    def test_history_message_sarif_and_gate(self):
        (self.repo / "README.md").write_text("# demo\nupdated\n", encoding="utf-8")
        token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        self.commit_all("chore: update readme\n\nleaked token: " + token)
        short_sha = git(self.repo, "rev-parse", "--short=12", "HEAD").strip()

        data = self.json_run("--fail-on", "high", expect=3)
        self.assertTrue(data["gate"]["failed"])
        self.assertEqual(data["gate"]["exit_code"], 3)
        hist = data["history"]
        self.assertTrue(hist["enabled"])
        self.assertGreaterEqual(hist["commits_scanned"], 1)
        msg_sig = next(s for s in hist["signals"] if s["path"] == "(commit message)")
        self.assertEqual(msg_sig["rule"], "SS003")
        self.assertEqual(msg_sig["side"], "history")
        self.assertEqual(msg_sig["commit"], short_sha)
        self.assertEqual(msg_sig["introduced_by"]["commit"], short_sha)
        self.assertNotIn(token, msg_sig["snippet"])
        self.assertIn("[REDACTED]", msg_sig["snippet"])

        sarif = json.loads(run_scope(self.repo, "--sarif").stdout)
        res = next(r for r in sarif["runs"][0]["results"] if r["properties"].get("side") == "history")
        self.assertEqual(res["locations"][0]["location"]["physicalLocation"]["artifactLocation"]["uri"], "commit-message")
        self.assertEqual(res["properties"]["commit"], short_sha)
        self.assertEqual(res["level"], "error")

        # Baseline written from history findings suppresses the gate on the next run.
        self.json_run("--write-baseline", "--fail-on", "high")
        after = self.json_run("--fail-on", "high")
        self.assertFalse(after["gate"]["failed"])
        self.assertTrue(any(s.get("baseline") for s in after["history"]["signals"]))

    def test_entropy_and_removed_secret(self):
        (self.repo / "entropy.py").write_text(
            "credential = Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0\n", encoding="utf-8")
        self.commit_all("feat: add entropy value")

        data = self.json_run("--fail-on", "high")
        ent = [s for s in data["signals"] if s["rule"] == "SS013"]
        self.assertEqual(len(ent), 1)
        self.assertEqual(ent[0]["hint"], "review")
        self.assertNotIn("Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0", ent[0]["snippet"])
        self.assertIn("[REDACTED]", ent[0]["snippet"])
        # review-level hint does not trip --fail-on high, but does trip --fail-on review.
        self.assertFalse(data["gate"]["failed"])
        self.assertEqual(run_scope(self.repo, "--fail-on", "review").returncode, 3)

        # Removed secret lines produce an info reminder to rotate/revoke.
        git(self.repo, "checkout", "-b", "feat/remove-secret", "main")
        token_line = 'token = "ghp_' + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + '"\n'
        (self.repo / "old.py").write_text(token_line, encoding="utf-8")
        self.commit_all("feat: add old secret")
        (self.repo / "old.py").write_text("# cleaned\n", encoding="utf-8")
        git(self.repo, "add", "old.py")

        data = self.json_run("--working")
        removed = [s for s in data["signals"] if s["side"] == "removed" and s["rule"] == "SS003"]
        self.assertEqual(len(removed), 1)
        self.assertEqual(removed[0]["hint"], "info")
        self.assertIn("rotated/revoked", removed[0]["message"])
        self.assertNotIn("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", removed[0]["snippet"])

    def test_dependency_analysis(self):
        (self.repo / "package.json").write_text(json.dumps({
            "name": "demo", "version": "1.0.0",
            "dependencies": {"lodash": "^4.17.21"},
        }, indent=2) + "\n", encoding="utf-8")
        (self.repo / "package-lock.json").write_text(json.dumps({
            "name": "demo", "lockfileVersion": 3,
            "packages": {"": {"name": "demo"}, "node_modules/lodash": {"version": "4.17.21"}},
        }, indent=2) + "\n", encoding="utf-8")
        self.commit_all("chore: base manifest")

        (self.repo / "package.json").write_text(json.dumps({
            "name": "demo", "version": "1.0.0",
            "dependencies": {
                "lodash": "^4.17.21",
                "axios": "^1.7.0",
                "expres": "latest",
                "payments-sdk": "git+https://github.com/acme/payments-sdk.git",
            },
        }, indent=2) + "\n", encoding="utf-8")

        data = self.json_run("--working", "--no-history")
        deps = data["dependencies"]
        self.assertIn("package.json", deps["manifests"])
        names = {d["name"]: d for d in deps["added"]}
        self.assertEqual(set(names), {"axios", "expres", "payments-sdk"})
        self.assertNotIn("lodash", names)
        self.assertIn("missing-in-lockfile:package-lock.json", names["axios"]["flags"])
        self.assertFalse(names["axios"]["in_lockfile"])
        self.assertIn("unpinned/remote", names["expres"]["flags"])
        self.assertIn("possible-typosquat:express", names["expres"]["flags"])
        self.assertIn("unpinned/remote", names["payments-sdk"]["flags"])

        rules = {(s["rule"], s["hint"]) for s in data["signals"]}
        self.assertIn(("DEP002", "info"), rules)
        self.assertIn(("DEP003", "review"), rules)
        self.assertIn(("DEP004", "high"), rules)
        self.assertIn(("DEP005", "review"), rules)

        # Typosquat is high -> trips the high gate; lockfile fix would clear DEP005.
        self.assertEqual(run_scope(self.repo, "--working", "--no-history", "--fail-on", "high").returncode, 3)
        md = run_scope(self.repo, "--working", "--no-history").stdout
        self.assertIn("## Dependencies (manifest diff)", md)
        self.assertIn("possible-typosquat:express", md)

    def test_controls_inventory_and_removed_control_signal(self):
        base = (
            "from flask import Flask\n"
            "app = Flask(__name__)\n\n"
            "@app.route('/admin')\n"
            "@login_required\n"
            "def admin():\n"
            "    return 'ok'\n"
        )
        (self.repo / "views.py").write_text(base, encoding="utf-8")
        self.commit_all("feat: base view")

        (self.repo / "views.py").write_text(
            "from flask import Flask\n"
            "app = Flask(__name__)\n\n"
            "@app.route('/admin')\n"
            "def admin():\n"
            "    return 'ok'\n\n"
            "@requireAuth\n"
            "def private():\n"
            "    return 'secret'\n",
            encoding="utf-8",
        )
        data = self.json_run("--working", "--no-history")
        controls = data["controls"]
        removed_names = {c["control"] for c in controls["removed"]}
        added_names = {c["control"] for c in controls["added"]}
        self.assertIn("login_required", removed_names)
        self.assertIn("auth_guard", added_names)
        removed_paths = [(c["path"], c["control"]) for c in controls["removed"]]
        self.assertIn(("views.py", "login_required"), removed_paths)
        self.assertTrue(any(s["rule"] in ("RM001", "RM004") and s["side"] == "removed" for s in data["signals"]))
        md = run_scope(self.repo, "--working", "--no-history").stdout
        self.assertIn("## Security controls inventory", md)

    def test_reachability_smart_contracts_and_context(self):
        (self.repo / "src").mkdir()
        (self.repo / "src" / "app.py").write_text(
            "def risky_handler(x):\n    return x\n", encoding="utf-8")
        (self.repo / "src" / "caller.py").write_text(
            "from app import risky_handler\n"
            "from flask import Blueprint\n"
            "router = Blueprint('r', __name__)\n\n"
            "@router.post('/run')\n"
            "def run():\n"
            "    return risky_handler(1)\n", encoding="utf-8")
        (self.repo / "contracts").mkdir()
        (self.repo / "contracts" / "Vault.sol").write_text(
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.20;\n"
            "abstract contract Vault {\n"
            "    uint256[50] private __gap;\n"
            "    function withdraw(uint256 amount) external {\n"
            "        payable(msg.sender).transfer(amount);\n"
            "    }\n"
            "    function _authorizeUpgrade(address newImpl) internal {}\n"
            "}\n", encoding="utf-8")
        (self.repo / ".security-shadow").mkdir()
        (self.repo / ".security-shadow" / "context.md").write_text(
            "# Context\n\nPublic API behind admin auth.\n", encoding="utf-8")
        self.commit_all("feat: handler, contract, context")

        data = self.json_run()
        self.assertTrue(data["context"]["found"])
        self.assertEqual(data["context"]["path"], ".security-shadow/context.md")

        reach = data["reachability"]
        self.assertTrue(reach["enabled"])
        sym = next(s for s in reach["symbols"] if s["name"] == "risky_handler")
        self.assertEqual(sym["defined_in"], "src/app.py")
        self.assertTrue(sym["has_entry_point"])
        self.assertTrue(any(r["path"] == "src/caller.py" and r["entry_point"] for r in sym["references"]))
        self.assertGreaterEqual(sym["total_references"], 1)

        sc = {s["rule"] for s in data["signals"] if s["category"] == "smart-contracts"}
        self.assertIn("SC013", sc)
        self.assertIn("SC014", sc)
        self.assertIn("SC015", sc)

        skipped = self.json_run("--no-reachability")
        self.assertFalse(skipped["reachability"]["enabled"])
        self.assertEqual(skipped["reachability"]["symbols"], [])

        md = run_scope(self.repo).stdout
        self.assertIn("## Reachability (changed symbols -> references)", md)
        self.assertIn("Project context: `.security-shadow/context.md`", md)

    def test_pr_mode_with_fake_gh(self):
        if os.name != "nt" and shutil.which("python3") is None and shutil.which("python") is None:
            self.skipTest("python launcher not found for fake gh")

        base_sha = git(self.repo, "rev-parse", "HEAD").strip()
        (self.repo / "feature.py").write_text("def feature():\n    return 1\n", encoding="utf-8")
        self.commit_all("feat: pr branch")
        head_sha = git(self.repo, "rev-parse", "HEAD").strip()

        bindir = self.root / "bin"
        bindir.mkdir()
        fake_py = self.root / "fake_gh.py"
        fake_py.write_text(
            "import json, os\n"
            "print(json.dumps({\n"
            "    'number': 42,\n"
            "    'title': 'Add feature.py',\n"
            "    'url': 'https://github.com/acme/demo/pull/42',\n"
            "    'author': {'login': 'alice'},\n"
            "    'state': 'OPEN',\n"
            "    'isDraft': False,\n"
            "    'baseRefName': 'main',\n"
            "    'headRefName': 'feat/test',\n"
            "    'baseRefOid': os.environ['FAKE_BASE_OID'],\n"
            "    'headRefOid': os.environ['FAKE_HEAD_OID'],\n"
            "    'body': 'Adds a feature. token in body: ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8',\n"
            "}))\n", encoding="utf-8")
        env_extra = {"PATH": str(bindir) + os.pathsep + os.environ.get("PATH", ""),
                     "FAKE_BASE_OID": base_sha, "FAKE_HEAD_OID": head_sha}
        if os.name == "nt":
            (bindir / "gh.bat").write_text(
                '@echo off\r\n"%s" "%s" %%*\r\n' % (sys.executable, fake_py), encoding="utf-8")
        else:
            gh = bindir / "gh"
            gh.write_text('#!/bin/sh\nexec "%s" "%s" "$@"\n' % (sys.executable, fake_py), encoding="utf-8")
            gh.chmod(gh.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        data = self.json_run("--pr", "42", env=env_extra)
        self.assertEqual(data["mode"], "pr")
        pr = data["pr"]
        self.assertEqual(pr["number"], 42)
        self.assertEqual(pr["title"], "Add feature.py")
        self.assertEqual(pr["author"], "alice")
        self.assertEqual(pr["base_ref"], "main")
        self.assertEqual(pr["head_ref"], "feat/test")
        self.assertEqual(pr["base_sha"], base_sha)
        self.assertEqual(pr["head_sha"], head_sha)
        self.assertNotIn("ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", pr["body_excerpt"])
        self.assertIn("[REDACTED]", pr["body_excerpt"])
        self.assertIn("feature.py", [f["path"] for f in data["files"]])
        self.assertEqual(data["history"]["kind"], "range")
        self.assertEqual(data["history"]["commits_scanned"], 1)

        md = run_scope(self.repo, "--pr", "42", env=env_extra).stdout
        self.assertIn("PR: #42 Add feature.py", md)
        self.assertIn("PR refs: `main`", md)

    def test_historical_commit_uses_reviewed_snapshot(self):
        (self.repo / "views.py").write_text(
            "from flask import Flask\napp = Flask(__name__)\n\n"
            "@app.route('/admin')\n@login_required\ndef admin():\n    return 'ok'\n",
            encoding="utf-8")
        self.commit_all("feat: add guarded admin view")

        (self.repo / "views.py").write_text(
            "from flask import Flask\napp = Flask(__name__)\n\n"
            "@app.route('/admin')\ndef admin():\n    return 'ok'\n",
            encoding="utf-8")
        self.commit_all("refactor: drop login_required")
        bad_sha = git(self.repo, "rev-parse", "HEAD").strip()

        # A later commit re-adds the control, but the reviewed commit still lacks it.
        (self.repo / "views.py").write_text(
            "from flask import Flask\napp = Flask(__name__)\n\n"
            "@app.route('/admin')\n@login_required\ndef admin():\n    return 'ok'\n",
            encoding="utf-8")
        self.commit_all("fix: restore login_required")

        data = self.json_run("--commit", bad_sha, "--no-history")
        self.assertEqual(data["mode"], "commit")
        removed_names = {c["control"] for c in data["controls"]["removed"]}
        self.assertIn("login_required", removed_names)
        self.assertTrue(any(s["rule"] in ("RM001", "RM004") for s in data["signals"]))

    def test_untracked_attribution_and_invalid_baseline(self):
        (self.repo / "fresh.py").write_text('AWS_KEY = "AKIA1234567890ABCDEF"\n', encoding="utf-8")
        data = self.json_run("--working", "--no-history")
        sig = next(s for s in data["signals"] if s["rule"] == "SS002")
        self.assertTrue(sig["introduced_by"]["uncommitted"])
        self.assertIsNone(sig["introduced_by"]["commit"])
        md = run_scope(self.repo, "--working", "--no-history").stdout
        self.assertIn("uncommitted", md)

        (self.repo / ".security-shadow.baseline.json").write_text("{not json", encoding="utf-8")
        bad = self.json_run("--working", "--no-history")
        self.assertFalse(bad["baseline"]["written"])
        self.assertTrue(any("Baseline could not be parsed" in w for w in bad["warnings"]))

        missing = run_scope(self.repo, "--working", "--no-history", "--baseline", "nope.json")
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("baseline file not found", missing.stderr)

    def test_docs_and_cli_help(self):
        proc = run_scope(self.repo, "--help")
        self.assertEqual(proc.returncode, 0)
        for flag in ("--pr", "--fail-on", "--sarif", "--baseline", "--write-baseline",
                     "--no-reachability", "--no-attribution"):
            self.assertIn(flag, proc.stdout)
        skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(skill.startswith("---\n"))
        fm = skill.split("---", 2)[1]
        desc_line = next(line for line in fm.splitlines() if line.startswith("description:"))
        self.assertLessEqual(len(desc_line), 1024)
        self.assertEqual(skill.count("```") % 2, 0, "unbalanced code fences in SKILL.md")
        for rel in ("references/smart-contract.md", "examples/context.example.md",
                    "action.yml", "examples/pre-commit", "examples/security-shadow-workflow.yml"):
            self.assertTrue((ROOT / rel).exists(), rel + " is missing")


if __name__ == "__main__":
    unittest.main(verbosity=2)
