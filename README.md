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
    └── example-report.md         # نمونه گزارش کامل‌شده
```

### امنیت خود ابزار

- `shadow_scope.py` فقط دستورات خواندنی `git` را اجرا می‌کند و فایل‌های متنی untracked را می‌خواند؛ **هیچ کدی از پروژه شما اجرا نمی‌کند** و ریپو را تغییر نمی‌دهد.
- خطوطی که شبیه secret هستند پیش از نمایش ماسک می‌شوند، اما گزارش نهایی ممکن است جزئیات حساس کد را داشته باشد؛ **گزارش را commit نکنید** (در `.gitignore` قرار دهید یا خارج از ریپو ذخیره کنید).
- اگر واقعاً secretی در diff باشد، اولویت اول **revoke/rotate** است، نه فقط حذف از کد یا تاریخچه git.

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
    └── example-report.md         Filled sample report
```

### Safety notes

- `shadow_scope.py` only runs read-only `git` commands and reads untracked text files; it never executes project code or modifies the repository.
- Secret-like values are masked, but the final report can still contain sensitive code details — do not commit it (it is already listed in `.gitignore`).
- If a live secret is found, rotating/revoking it comes first; removing it from code or git history alone is not enough.

### License

MIT © [Mahdi Rahimi (rahimira2)](https://github.com/rahimira2)
