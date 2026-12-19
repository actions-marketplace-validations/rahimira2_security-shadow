<div align="center">

# 🕶️ Security Shadow

**سایه‌ای روی تغییرات جدید؛ ریسک‌های امنیتی را قبل از انتشار پیدا کن.**
**Find the security risks introduced by new changes — before release.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Claude Code Skill](https://img.shields.io/badge/Claude%20Code-Skill-8b5cf6)
![Git](https://img.shields.io/badge/works%20with-git%20%7C%20PR%20%7C%20CI-blue)

[🇮🇷 فارسی](#-فارسی) · [🇬🇧 English](#-english)

</div>

---

## 🇮🇷 فارسی

### Security Shadow چیست؟

یک **Skill** برای Claude Code (و ایجنت‌های کدنویسی سازگار) که قبل از merge یا انتشار، **ریسک‌های امنیتی ناشی از تغییرات جدید** را پیدا می‌کند.

بیشتر آسیب‌پذیری‌ها از تغییرات جدید وارد پروژه می‌شوند: یک route تازه بدون بررسی دسترسی، یک secret که اشتباهی commit شده، یک dependency جدید، یک تغییر در workflow یا یک تابع تازه در قرارداد هوشمند. ابزارهای SAST معمولی روی کل ریپو نویز زیادی تولید می‌کنند؛ Security Shadow فقط روی **diff و پیامدهای آن** تمرکز می‌کند و در پایان یک حکم مشخص برای انتشار می‌دهد.

### چه چیزی دریافت می‌کنید؟

- 🎯 **بررسی محدود به تغییرات** — هر یافته باید به یک خط تغییریافته یا پیامد مستقیم آن گره بخورد. مسائل قدیمی جدا و خارج از حکم گزارش می‌شوند.
- 🧭 **نقشه blast radius** — دسته‌بندی فایل‌های تغییریافته بر اساس حوزه ریسک (auth، پرداخت، قرارداد هوشمند، CI/CD، زیرساخت و …)، مرزهای اعتماد و کنترل‌های حذف‌شده.
- 🔍 **شکار در ۱۴ حوزه امنیتی** — secrets، کنترل دسترسی/IDOR، تزریق (SQL/Command/XSS/…)، SSRF، رمزنگاری، JWT/Session/CORS/CSRF، منطق کسب‌وکار و Race Condition، زنجیره تأمین، CI/CD، Docker/IaC/Cloud، قراردادهای هوشمند (Solidity)، فرانت‌اند، لاگ و خطا، تست‌ها.
- ⛓️ **پوشش ویژه قراردادهای هوشمند** — کنترل دسترسی، reentrancy، delegatecall، oracle manipulation، امضای تکراری، ارتقای proxy و storage layout، initializer، DoS و …
- 🧪 **سیگنال‌های اکتشافی خودکار** — اسکریپت `shadow_scope.py` (فقط‌خواندنی) diff را جمع می‌کند، خطوط حذف‌شده حاوی کنترل‌های امنیتی را علامت می‌زند، secretها را ماسک می‌کند و ابزارهای اسکن نصب‌شده روی سیستم را پیشنهاد می‌دهد.
- 🕰️ **اسکن تاریخچه commitها برای secret** — secretهایی که در همین تغییر commit شده و بعداً حذف یا بازنویسی شده‌اند (که در diff نهایی دیده نمی‌شوند) و توکن‌های لو‌رفته در پیام commitها را پیدا می‌کند تا قبل از انتشار rotate شوند.
- 🙈 **پیکربندی ignore قابل حسابرسی (`.security-shadow.json`)** — هر سیگنال اکتشافی را می‌توان با `reason`، تاریخ انقضا (`expires`) و مالک (`by`) به‌صورت موقت خاموش کرد. قواعد منقضی‌شده خودکار غیرفعال می‌شوند و همه موارد خاموش‌شده در گزارش با دلیل نمایش داده می‌شوند. این قواعد فقط سیگنال‌های اکتشافی را فیلتر می‌کنند، نه یافته‌های تأییدشده یا حکم انتشار.
- 🛡️ **حکم انتشار** — `BLOCK RELEASE` / `REVIEW REQUIRED` / `PASS WITH NOTES` / `PASS` بر اساس شدت، اطمینان و قابلیت بهره‌برداری.
- 🩹 **راه‌حل، نه فقط هشدار** — برای هر یافته تأییدشده: علت ریشه‌ای، سناریوی حمله، شواهد (`file:line` + داده‌کاوی)، patch پیشنهادی، تست regression و مرحله راستی‌آزمایی.
- 🌐 **گزارش به زبان شما (فارسی یا انگلیسی)** — زبان گزارش را از روی پیام شما انتخاب می‌کند: درخواست فارسی → گزارش فارسی، درخواست انگلیسی → گزارش انگلیسی، و در صورت درخواست هر دو نسخه. کد، مسیرها، دستورها و CWEها همیشه انگلیسی می‌مانند.
- 🔒 **بدون افشای secret** — مقادیر حساس در خروجی و گزارش ماسک می‌شوند (`[REDACTED]`).

### نصب

**سطح کاربر (Claude Code):**

```bash
git clone https://github.com/rahimira2/security-shadow.git ~/.claude/skills/security-shadow
```

PowerShell در ویندوز:

```powershell
git clone https://github.com/rahimira2/security-shadow.git "$env:USERPROFILE\.claude\skills\security-shadow"
```

**سطح پروژه** (برای استفاده تیمی، داخل ریپوی پروژه):

```bash
mkdir -p .claude/skills
git clone https://github.com/rahimira2/security-shadow.git .claude/skills/security-shadow
```

> بعد از نصب، Claude Code مهارت را از روی `description` در `SKILL.md` به‌صورت خودکار تشخیص می‌دهد. کافی است بگویید «Security Shadow را روی این تغییرات اجرا کن» یا از `/security-shadow` استفاده کنید.

### استفاده

در Claude Code:

```text
/security-shadow                         # تغییرات فعلی نسبت به main + فایل‌های uncommitted
/security-shadow staged                  # فقط تغییرات stage شده
/security-shadow --range v1.2.0..HEAD    # بررسی انتشار بین دو نسخه
/security-shadow --commit <sha>          # بررسی یک commit خاص
/security-shadow --pr 42                 # بررسی Pull Request شماره ۴۲
```

یا به زبان طبیعی:

```text
Security Shadow را روی این تغییرات اجرا کن، می‌خوام فردا release کنم.
```

اجرای مستقیم اسکریپت جمع‌آوری scope (بدون Claude):

```bash
python scripts/shadow_scope.py                      # branch + working tree نسبت به base
python scripts/shadow_scope.py --staged
python scripts/shadow_scope.py --range origin/main...HEAD
python scripts/shadow_scope.py --json               # خروجی JSON برای CI
python scripts/shadow_scope.py --no-history         # رد شدن از اسکن secret در تاریخچه commitها
python scripts/shadow_scope.py --config path/to/.security-shadow.json
```

| گزینه | توضیح |
|---|---|
| `--base REF` | مقایسه working tree با یک base مشخص (پیش‌فرض: تشخیص خودکار `origin/HEAD`، `origin/main`، `main`، …) |
| `--range A..B` | محدوده صریح `git diff` |
| `--commit REF` | بررسی یک commit نسبت به parent اول |
| `--staged` | فقط تغییرات index |
| `--working` | فقط تغییرات uncommitted + فایل‌های untracked |
| `--json` | خروجی ماشین‌خوان |
| `--max-signals N` | سقف تعداد سیگنال‌های خروجی (پیش‌فرض ۱۵۰) |
| `--no-history` | غیرفعال‌کردن اسکن secret در تاریخچه commitهای همین تغییر |
| `--max-history-commits N` | حداکثر تعداد commit برای اسکن تاریخچه، از جدید به قدیم (پیش‌فرض ۱۰۰) |
| `--config PATH` | مسیر فایل ignore (پیش‌فرض: `.security-shadow.json` در ریشه ریپو در صورت وجود) |
| `--no-config` | نادیده‌گرفتن فایل `.security-shadow.json` |

### اسکن تاریخچه و پیکربندی ignore

- **اسکن تاریخچه commitها** در حالت‌های `branch`، `range` و `commit` به‌صورت خودکار اجرا می‌شود: خطوط اضافه‌شده و پیام commitهای همان تغییر را برای الگوهای secret بررسی می‌کند. اگر یک secret در commit اول اضافه و در commit بعدی حذف شده باشد، در diff نهایی دیده نمی‌شود اما در تاریخچه git همچنان زنده است و گزارش می‌شود. خروجی با کلید `history` در JSON و بخش «History secret scan» در خروجی Markdown می‌آید.
- **فایل `.security-shadow.json`** در ریشه ریپو (یا مسیر `--config`) به شما اجازه می‌دهد سیگنال‌های اکتشافی مشخصی را با دلیل موقتاً خاموش کنید. نمونه در [`examples/security-shadow.example.json`](examples/security-shadow.example.json) موجود است:

```json
{
  "version": 1,
  "ignore": [
    {
      "rule": "SS009",
      "path": "test/fixtures/deployer.ts",
      "reason": "Public Hardhat test key used only on a local ephemeral chain",
      "expires": "2027-06-30",
      "by": "security-team"
    }
  ]
}
```

- `rule` از glob پشتیبانی می‌کند (`SS007` یا `SS0*`)، `path` نسبت به ریشه ریپو با glob یا `**`، و `reason` الزامی است. `expires` اختیاری است (فرمت `YYYY-MM-DD`); بعد از آن تاریخ، قاعده خودکار منقضی می‌شود و دیگر اعمال نمی‌شود. ورودی‌های ناقص یا نامعتبر با هشدار رد می‌شوند و اسکریپت متوقف نمی‌شود.
- **محدودیت مهم:** این فایل فقط سیگنال‌های اکتشافی (regex hints) را فیلتر می‌کند — نه یافته‌های تأییدشده، نه داوری مدل، و نه حکم انتشار. همه موارد خاموش‌شده با دلیل، تاریخ انقضا و مالک در بخش «Suppressed signals» گزارش می‌شوند تا قابل حسابرسی باشند.

### حکم‌های انتشار

| حکم | معنی |
|---|---|
| **BLOCK RELEASE** | حداقل یک یافته Critical، یا یک یافته High با اطمینان Medium/High، یا یک secret زنده در diff وجود دارد. |
| **REVIEW REQUIRED** | یافته Medium، یا یافته High/Low با اطمینان Low، یا بخشی از یک حوزه پرریسک قابل بررسی کامل نبوده است. |
| **PASS WITH NOTES** | فقط یافته‌های Low/Info یا موارد قدیمی (خارج از دامنه) وجود دارد. |
| **PASS** | یافته‌ای نیست، حوزه‌های قابل اعمال بررسی شده‌اند و شکاف‌ها صریحاً ذکر شده‌اند. |

### ساختار ریپو

```text
security-shadow/
├── SKILL.md                      # دستورالعمل مهارت برای Claude (frontmatter + workflow)
├── README.md
├── LICENSE
├── scripts/
│   └── shadow_scope.py           # جمع‌آورنده scope (فقط‌خواندنی، stdlib، Python 3.8+)
├── references/
│   ├── risk-catalog.md           # چک‌لیست کامل ریسک‌ها + CWE + الگوهای هر استک
│   └── report-template.md        # قالب گزارش و ساختار یافته‌ها
└── examples/
    ├── example-report.md         # نمونه گزارش کامل‌شده
    └── security-shadow.example.json  # نمونه فایل ignore برای .security-shadow.json
```

### امنیت خود ابزار

- `shadow_scope.py` فقط دستورات خواندنی `git` را اجرا می‌کند و فایل‌های متنی untracked را می‌خواند؛ **هیچ کدی از پروژه شما اجرا نمی‌کند** و ریپو را تغییر نمی‌دهد.
- اسکن تاریخچه فقط `git log`/`git rev-list` را روی commitهای داخل scope اجرا می‌کند (بدون checkout، بدون اجرای hook). مقادیر secret در خروجی ماسک می‌شوند، اما نام فایل، شماره خط، commit و snippets اطراف ممکن است حساس باشند؛ گزارش را commit نکنید.
- خطوطی که شبیه secret هستند پیش از نمایش ماسک می‌شوند، اما گزارش نهایی ممکن است جزئیات حساس کد را داشته باشد؛ **گزارش را commit نکنید** (در `.gitignore` قرار دهید یا خارج از ریپو ذخیره کنید).
- اگر واقعاً secretی در diff یا تاریخچه commitهای همین تغییر باشد، اولویت اول **revoke/rotate** است، نه فقط حذف از کد یا تاریخچه git.

### مجوز

MIT © [Mahdi Rahimi (rahimira2)](https://github.com/rahimira2)

---

## 🇬🇧 English

### What is Security Shadow?

**Security Shadow** is a **Skill** for Claude Code (and compatible coding agents) that finds the **security risks introduced by new changes** before you merge or ship them.

Most vulnerabilities enter through the latest change: a fresh route without an authorization check, a secret accidentally committed, a new dependency, a workflow edit, or a new smart-contract function. Generic SAST tools flood you with repo-wide noise; Security Shadow focuses only on the **diff and its consequences**, then issues a clear release verdict.

### What you get

- 🎯 **Change-scoped review** — every finding ties to a changed line or a direct consequence of the change. Pre-existing issues are listed separately and never drive the verdict.
- 🧭 **Blast-radius map** — changed files grouped by risk area (auth, payments, smart contracts, CI/CD, infrastructure, …), trust boundaries crossed, and controls removed or weakened.
- 🔍 **14 risk domains** — secrets, access control/IDOR, injection (SQL/Command/XSS/…), SSRF, crypto, JWT/Session/CORS/CSRF, business logic & race conditions, supply chain, CI/CD, Docker/IaC/Cloud, smart contracts (Solidity), frontend exposure, logs & errors, tests.
- ⛓️ **Deep smart-contract coverage** — access control, reentrancy, arbitrary call/delegatecall, oracle manipulation, signature replay, proxy upgrade & storage layout, initializers, DoS, unchecked math, and more.
- 🧪 **Automated discovery signals** — the read-only `shadow_scope.py` collects the diff, flags removed security controls, masks secret-like values, and suggests scanners already installed on your machine.
- 🕰️ **Commit-history secret scan** — catches secrets added in this change and then removed/rewritten in a later commit (invisible in the net diff) plus tokens leaked in commit messages, so they get rotated before release.
- 🙈 **Auditable ignore config (`.security-shadow.json`)** — temporarily suppress a specific heuristic signal with a required `reason`, optional expiry (`expires`), and owner (`by`). Expired rules stop applying automatically, invalid entries are skipped with a warning, and every suppressed signal is listed in the report with its reason. Suppressions filter heuristic signals only — never confirmed findings or the verdict.
- 🛡️ **Release verdict** — `BLOCK RELEASE` / `REVIEW REQUIRED` / `PASS WITH NOTES` / `PASS`, driven by severity, confidence, and exploitability.
- 🩹 **Fixes, not just warnings** — for every confirmed finding: root cause, attack scenario, evidence (`file:line` + data flow), minimal suggested patch, regression test, and verification step.
- 🌐 **Reports in your language** — English or Persian (Farsi), or both on request. Code, paths, commands, CWEs, and IDs always stay in English.
- 🔒 **No secret leakage** — sensitive values are masked in output and reports (`[REDACTED]`).

### Install

**User-level (Claude Code):**

```bash
git clone https://github.com/rahimira2/security-shadow.git ~/.claude/skills/security-shadow
```

Windows PowerShell:

```powershell
git clone https://github.com/rahimira2/security-shadow.git "$env:USERPROFILE\.claude\skills\security-shadow"
```

**Project-level** (for team use, inside your repository):

```bash
mkdir -p .claude/skills
git clone https://github.com/rahimira2/security-shadow.git .claude/skills/security-shadow
```

> After installation, Claude Code discovers the skill automatically from the `description` in `SKILL.md`. Just say "Run Security Shadow on these changes" or use `/security-shadow`.

### Usage

In Claude Code:

```text
/security-shadow                         # current branch + uncommitted changes vs main
/security-shadow staged                  # only staged changes
/security-shadow --range v1.2.0..HEAD    # release gate between two versions
/security-shadow --commit <sha>          # review a single commit
/security-shadow --pr 42                 # review Pull Request #42
```

Or in natural language (English or Persian):

```text
Run Security Shadow on these changes — I'm releasing tomorrow.
Security Shadow را روی این تغییرات اجرا کن، می‌خوام فردا release کنم.
```

Run the scope collector directly (without Claude):

```bash
python scripts/shadow_scope.py                      # branch + working tree vs base
python scripts/shadow_scope.py --staged
python scripts/shadow_scope.py --range origin/main...HEAD
python scripts/shadow_scope.py --json               # machine-readable output for CI
python scripts/shadow_scope.py --no-history         # skip the commit-history secret scan
python scripts/shadow_scope.py --config path/to/.security-shadow.json
```

| Flag | Description |
|---|---|
| `--base REF` | Compare the working tree against a specific base (default: auto-detect `origin/HEAD`, `origin/main`, `main`, …) |
| `--range A..B` | Explicit `git diff` range |
| `--commit REF` | Review a single commit against its first parent |
| `--staged` | Only index changes |
| `--working` | Only uncommitted changes + untracked files |
| `--json` | Machine-readable JSON output |
| `--max-signals N` | Cap on emitted heuristic signals (default: 150) |
| `--no-history` | Skip the commit-history secret scan |
| `--max-history-commits N` | Max commits scanned in history, newest first (default: 100) |
| `--config PATH` | Use a specific ignore config (default: `<repo>/.security-shadow.json` if present) |
| `--no-config` | Ignore any `.security-shadow.json` config file |

### History scanning and ignore config

- **Commit-history secret scan** runs automatically in `branch`, `range`, and `commit` modes. It checks added lines and commit messages of every commit in scope. A secret added in commit A and removed in commit B looks clean in the net diff, but is still live in git history — this scan surfaces it. Results appear in the `history` JSON key and the "History secret scan" section of the Markdown output.
- **`.security-shadow.json`** at the repo root (or passed via `--config`) lets you suppress specific heuristic signals with a justification. Example (also in [`examples/security-shadow.example.json`](examples/security-shadow.example.json)):

```json
{
  "version": 1,
  "ignore": [
    {
      "rule": "SS009",
      "path": "test/fixtures/deployer.ts",
      "reason": "Public Hardhat test key used only on a local ephemeral chain",
      "expires": "2027-06-30",
      "by": "security-team"
    }
  ]
}
```

- `rule` supports globs (`SS007`, `SS0*`), `path` is repo-relative with glob/`**` support, and `reason` is required. `expires` is optional (`YYYY-MM-DD`); after that date the rule stops applying automatically. Incomplete or malformed entries are skipped with a warning and never crash the run.
- **Important limit:** this config filters regex hints from `shadow_scope.py` only — not confirmed findings, not the model's judgment, and not the verdict. Every suppressed signal is still listed (reason, expiry, owner, location) in the "Suppressed signals" section for auditability.

### Release verdicts

| Verdict | Meaning |
|---|---|
| **BLOCK RELEASE** | At least one Critical finding, a High finding with Medium/High confidence, or a confirmed live secret in the diff. |
| **REVIEW REQUIRED** | A Medium finding, a High/Low finding with Low confidence, or part of a high-risk area could not be fully verified. |
| **PASS WITH NOTES** | Only Low/Info findings and/or pre-existing (out-of-scope) observations. |
| **PASS** | No findings, all applicable categories reviewed, and gaps stated explicitly. |

### Report deliverables

Every report includes:

- **Verdict banner** with a one-sentence reason
- **Scope** (base → head, mode, files, +added/−removed, scanners run and gaps)
- **Findings summary table** (ID, severity, confidence, category/CWE, location, title)
- **Detailed findings** (root cause, attack scenario, evidence, fix, regression test, verification)
- **Pre-existing observations** (out of scope, does not affect the verdict)
- **Coverage matrix** (each risk class marked `clear` / `findings` / `not verified` / `n/a`)
- **Next steps**

### How it works

1. **Fix the scope** — collect the diff (branch + working tree by default, or staged / range / commit / PR).
2. **Map the blast radius** — risk areas, trust boundaries, removed controls, reachable entry points.
3. **Hunt by risk class** — follow `references/risk-catalog.md`, reviewing full functions and callers, not isolated hunks.
4. **Run available scanners** — optional, read-only augmentation (gitleaks, semgrep, bandit, pip-audit, slither, trivy, …); never installs tools without asking.
5. **Verify candidates** — introduced by this change? reachable from an untrusted source? real missing control? provable source → sink? Then assign severity and confidence.
6. **Report** — structured report with verdict, evidence, fixes, pre-existing notes, and coverage matrix.
7. **Close out** — apply minimal patches only when asked, then re-run checks and update the report.

### Language support

- **English** — default report language when the user writes in English.
- **Persian (فارسی)** — report in Persian when the user writes in Persian (RTL-friendly structure).
- **Both** — when the user asks for both, or for bilingual release notes, produce both versions or ask which one they prefer.
- Code snippets, commands, file paths, CWE IDs, rule IDs, and verdict labels stay in English in every language.

### Repository layout

```text
security-shadow/
├── SKILL.md                      Skill instructions (frontmatter + workflow)
├── README.md
├── LICENSE
├── scripts/
│   └── shadow_scope.py           Read-only scope collector (stdlib only, Python 3.8+)
├── references/
│   ├── risk-catalog.md           Full risk checklist with CWEs and stack patterns
│   └── report-template.md        Report skeleton and finding format
└── examples/
    ├── example-report.md         Filled sample report
    └── security-shadow.example.json  Sample ignore config for .security-shadow.json
```

### Safety notes

- `shadow_scope.py` only runs read-only `git` commands and reads untracked text files; it never executes project code or modifies the repository.
- The history scan only runs read-only `git log`/`git rev-list` over commits in scope (no checkout, no hooks). Secret-like values are masked, but file names, line numbers, commit SHAs, and surrounding snippets can still be sensitive — do not commit the output.
- Secret-like values are masked, but the final report can still contain sensitive code details — do not commit it (it is already listed in `.gitignore`).
- If a live secret is found in the diff or in the history of commits in scope, rotating/revoking it comes first; removing it from code or git history alone is not enough. Once rotated, note that a secret added and removed within the same change is still a security event (the old value may have been pushed or logged).

### License

MIT © [Mahdi Rahimi (rahimira2)](https://github.com/rahimira2)
