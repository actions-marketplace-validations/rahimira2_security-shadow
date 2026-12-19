<div align="center">

# 🕶️ Security Shadow

**سایه‌ای روی تغییرات جدید؛ ریسک‌های امنیتی را قبل از انتشار پیدا کن.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Claude Code Skill](https://img.shields.io/badge/Claude%20Code-Skill-8b5cf6)
![Git](https://img.shields.io/badge/works%20with-git%20%7C%20PR%20%7C%20CI-blue)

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
- 🌐 **گزارش به زبان شما** — گزارش را به زبان مکالمه (مثلاً فارسی) می‌نویسد و کد، مسیرها و CWEها را انگلیسی نگه می‌دارد.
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

**Security Shadow** is a change-scoped security review skill for Claude Code (and compatible coding agents). It finds the security risks that **new changes introduce** — before release.

Most vulnerabilities enter through the latest change: a new route without an authorization check, a secret accidentally committed, a fresh dependency, a workflow edit, or a new smart-contract function. Generic SAST floods you with repo-wide noise; Security Shadow stays on the diff and its blast radius, then gives a clear release verdict.

### Highlights

- **Change-scoped** — every finding ties to a changed line or a direct consequence; pre-existing issues are listed separately and do not affect the verdict.
- **Blast-radius mapping** — changed files grouped by risk area, trust boundaries crossed, and controls removed or weakened.
- **14 risk domains** — secrets, authN/authZ & IDOR, injection/XSS, SSRF, crypto, JWT/session/CORS/CSRF, business logic & race conditions, supply chain, CI/CD, containers/IaC/cloud, smart contracts (Solidity), frontend exposure, errors/logging, tests.
- **Smart-contract coverage** — access control, reentrancy, arbitrary call/delegatecall, oracle manipulation, signature replay, proxy upgrade & storage layout, initializers, DoS, unchecked math.
- **Read-only scope collector** — `scripts/shadow_scope.py` (Python 3.8+, stdlib only) parses the diff, flags removed security controls, masks secret-like values, and suggests relevant scanners already installed on the machine.
- **Release verdict** — `BLOCK RELEASE`, `REVIEW REQUIRED`, `PASS WITH NOTES`, or `PASS`, driven by severity, confidence, and reachability.
- **Evidence and fixes** — each confirmed finding includes location, diff hunk, data flow or abuse scenario, a minimal fix, a regression test, and a verification step.
- **Coverage matrix** — absence of findings is only credible when it is visible what was checked and what was not.

### Install

```bash
git clone https://github.com/rahimira2/security-shadow.git ~/.claude/skills/security-shadow
```

Or project-level: clone into `.claude/skills/security-shadow` inside your repository.

### Usage

```text
/security-shadow
/security-shadow staged
/security-shadow --range v1.2.0..HEAD
/security-shadow --commit <sha>
/security-shadow --pr 42
```

Standalone scope collection:

```bash
python scripts/shadow_scope.py --json
```

### How it works

1. **Fix the scope** — collect the diff (branch + working tree by default, or staged / range / commit / PR).
2. **Map the blast radius** — risk areas, trust boundaries, removed controls, reachable entry points.
3. **Hunt by risk class** — follow `references/risk-catalog.md`, reviewing full functions and callers, not isolated hunks.
4. **Run available scanners** — optional, read-only augmentation (gitleaks, semgrep, bandit, pip-audit, slither, trivy, …); never installs tools without asking.
5. **Verify candidates** — introduced by this change? reachable from an untrusted source? real missing control? provable source → sink? Then assign severity and confidence.
6. **Report** — structured report with verdict, evidence, fixes, pre-existing notes, and coverage matrix.
7. **Close out** — apply minimal patches only when asked, then re-run checks and update the report.

### Repository layout

```text
SKILL.md                      Skill instructions (frontmatter + workflow)
scripts/shadow_scope.py       Read-only scope collector (stdlib only)
references/risk-catalog.md    Full risk checklist with CWEs and stack patterns
references/report-template.md Report skeleton and finding format
examples/example-report.md    Filled sample report
```

### Safety notes

- `shadow_scope.py` only runs read-only `git` commands and reads untracked text files; it never executes project code or modifies the repository.
- Secret-like values are masked, but the final report can still contain sensitive code details — do not commit it.
- If a live secret is found, rotating/revoking it comes first; removing it from code or git history alone is not enough.

### License

MIT © [Mahdi Rahimi (rahimira2)](https://github.com/rahimira2)
