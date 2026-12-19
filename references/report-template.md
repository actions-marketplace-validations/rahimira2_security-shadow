# Security Shadow — Report Template

Copy this structure. Write prose in the user's language; keep code, paths, commands, CWEs, and IDs in English. Terse, factual, no filler.

---

```markdown
# Security Shadow Report — <project / PR / branch>

**Verdict: <BLOCK RELEASE | REVIEW REQUIRED | PASS WITH NOTES | PASS>**

> One-sentence reason for the verdict. Example: "2 High findings introduced by this change must be fixed before release."

| | |
|---|---|
| Scope | `<base>` → `<head>` (`<mode>`, N files, +A / -R) |
| PR | e.g. #42 Add feature.py by `alice` · `base` ← `head` (omit when not a PR) |
| Project context | `.security-shadow/context.md` reviewed (or: not found — assumptions stated) |
| Reviewed | `<YYYY-MM-DD>` · commit `<sha>` / branch `<name>` |
| Language / stack | e.g. Python, Solidity, GitHub Actions |
| History scan | e.g. 4 of 4 commits scanned (newest first) · 1 history candidate verified/cleared |
| Suppressions | e.g. `.security-shadow.json`: 1 active rule, 0 expired, 1 suppressed signal (manually reviewed) |
| Baseline | e.g. `.security-shadow.baseline.json`: 3 known signals skipped, 2 new signals reviewed (or: none) |
| Dependencies | e.g. 2 new packages in `package.json` (`axios` pinned, `expres` flagged as possible typosquat) — or: none |
| Controls | e.g. 1 control removed (`login_required` in `views.py`), 1 added (`requireAuth`) — or: none |
| Reachability | e.g. changed `risky_handler` has 3 references, 1 at route `/run` — or: no symbols found |
| CI gate | e.g. `--fail-on high`: passed / failed (exit 3) — when run |
| Scanners run | e.g. `semgrep`, `gitleaks`; gaps: `<tools not installed>` |

## 1. Summary

| ID | Severity | Confidence | Category / CWE | Location | Title |
|---|---|---|---|---|---|
| SS-01 | High | High | Broken access control · CWE-639 | `src/api/users.py:42` | Missing ownership check on export endpoint |
| SS-02 | Medium | Medium | TLS · CWE-295 | `src/webhooks.py:18` | Webhook delivery disables TLS verification |

**Finding count:** Critical 0 · High 1 · Medium 1 · Low 0 · Info 0
**Pre-existing observations:** 1 (out of scope, does not affect verdict)

---

## 2. Findings

### SS-01 — Missing ownership check on export endpoint

- **Severity / confidence:** High / High
- **Category / CWE:** Broken access control (IDOR/BOLA) · CWE-639, CWE-862
- **Location:** `src/api/users.py:42` (introduced in this change, lines 38–50)
- **Introduced by:** new route added in hunk `@@ -0,0 +38,13 @@` · commit `<sha>` (author/date from collector attribution, or `uncommitted`)

**Root cause.** `export_user()` loads the user by the path parameter `user_id` and returns their data without comparing the target to the authenticated caller or checking the tenant.

**Attack scenario.**
1. Attacker signs up for a normal account and obtains a valid session.
2. Attacker requests `GET /api/users/<victim_id>/export`.
3. Handler authenticates the caller but never authorizes access to `<victim_id>`, so the response contains another tenant's user record (email, phone, billing address).

**Evidence.**
```python
# src/api/users.py:40-45 (new)
@router.get("/users/{user_id}/export")
@login_required
def export_user(user_id: int, db=Depends(get_db)):
    user = db.query(User).get(user_id)     # attacker-controlled id, no owner/tenant check
    return serialize_export(user)
```

**Fix.**
```diff
 def export_user(user_id: int, db=Depends(get_db), current_user=Depends(current_user)):
-    user = db.query(User).get(user_id)
+    user = db.query(User).filter(
+        User.id == user_id,
+        User.tenant_id == current_user.tenant_id,
+    ).first()
+    if user is None:
+        raise HTTPException(status_code=404)
     return serialize_export(user)
```

**Regression test.** Add an API test where user A requests user B's export from another tenant and assert `404` (not `200`).

**Verification.** Re-run the test; confirm sibling endpoints use the same tenant filter.

---

### SS-02 — Webhook delivery disables TLS verification

- **Severity / confidence:** Medium / Medium
- **Category / CWE:** TLS / CWE-295 (also SSRF-adjacent, CWE-918)
- **Location:** `src/webhooks.py:18`
- **Introduced by:** changed line in hunk `@@ -15,6 +15,8 @@`

**Root cause.** `requests.post(..., verify=False)` was added to make a flaky test environment pass; the callback URL is partially user-controlled. (Confidence Medium: assumes production uses this code path; verify the config flag `WEBHOOK_INSECURE` is unset in prod.)

**Attack scenario.** A network-positioned attacker (or malicious redirect from the callback host) presents any certificate; the app posts signed webhook payloads to it, leaking event data and signatures. If the URL validation is weak, the same call can reach internal metadata endpoints.

**Evidence.** `src/webhooks.py:16-20` — `requests.post(url, json=payload, timeout=5, verify=False)`; `url` originates from `merchant.webhook_url` set via `POST /settings/webhook`.

**Fix.** Remove `verify=False`; if a custom CA is needed, pass `verify=CA_BUNDLE_PATH`. Add scheme/host allowlist and block private/link-local IPs after DNS resolution.

**Regression test.** Assert webhook delivery raises on an invalid certificate in staging; add a URL-validation unit test rejecting `http://169.254.169.254/`.

**Verification.** Confirm no other `verify=False` remains in the changed files.

---

## 3. Pre-existing observations (out of scope)

> Issues noticed in touched files that are **not** introduced by this change. They do not affect the verdict. Keep brief.

- `src/legacy/upload.py:88` — uploads stored with original filename (pre-existing; consider hardening later).

---

## 4. Coverage matrix

Mark each applicable category: `clear`, `findings`, `not verified` (with the reason), or `n/a`.

| # | Category | Status | Notes |
|---|---|---|---|
| 1 | Secrets & credentials | clear | admin export does not log or return credentials; `.env` untouched |
| 2 | AuthN / AuthZ / tenancy | findings | SS-01 |
| 3 | Injection & input handling | clear | queries parameterized in changed code |
| 4 | SSRF / redirects / webhooks | findings | SS-02 |
| 5 | Crypto & data protection | clear | no crypto changes |
| 6 | Sessions / cookies / CORS | clear | no changes |
| 7 | Business logic & race conditions | clear | export is read-only |
| 8 | Dependencies & supply chain | clear | no manifest changes |
| 9 | CI/CD & release pipeline | n/a | no workflow changes |
| 10 | Containers / IaC / cloud | n/a | no infra changes |
| 11 | Smart contracts | n/a | no contract changes |
| 12 | Frontend exposure | clear | no frontend changes |
| 13 | Error handling & logging | not verified | logging config not in repo; verify error handler in deployment |
| 14 | Tests | clear | new tests do not weaken existing assertions |

---

## 5. Scanners and gaps

- **Ran:** `semgrep scan --config auto --metrics=off src/api/users.py src/webhooks.py` → 2 results, both mapped above.
- **Not installed / not run:** `gitleaks` (not on PATH) — manual secret review of the diff found no secrets; gap noted.
- **Noise discarded:** semgrep `python.lang.security.audit.formatted-sql-query` on `src/reports.py:12` — pre-existing, parameterized via SQLAlchemy `text()` bind params.

---

## 6. Next steps

1. Fix SS-01 and SS-02 (patches above) and add the regression tests.
2. Rotate/revoke any credential that may have been exposed (none found in this change).
3. Re-run Security Shadow on the updated diff before tagging the release.

---

### Verdict reminder

- `BLOCK RELEASE` — any Critical, any High with confidence Medium/High, or a confirmed live secret in the diff.
- `REVIEW REQUIRED` — any Medium, any High/Low with confidence Low, or high-risk area not fully verified.
- `PASS WITH NOTES` — only Low/Info and/or pre-existing observations.
- `PASS` — no findings, applicable categories clear, gaps stated.
```

---

## Language versions (English ↔ Persian)

The report structure is identical in both languages. Pick the language from the user's message; if the user asks for both, output the complete English report followed by the complete Persian report.

### Persian heading equivalents

| English | فارسی |
|---|---|
| Security Shadow Report — <scope> | گزارش Security Shadow — <scope> |
| Verdict | حکم |
| 1. Summary | ۱. خلاصه |
| 2. Findings | ۲. یافته‌ها |
| 3. Pre-existing observations (out of scope) | ۳. مشاهدات قبلی (خارج از دامنه) |
| 4. Coverage matrix | ۴. ماتریس پوشش |
| 5. Scanners and gaps | ۵. اسکنرها و شکاف‌ها |
| 6. Next steps | ۶. گام‌های بعدی |
| Finding count | تعداد یافته‌ها |
| Severity / confidence | شدت / اطمینان |
| Category / CWE | دسته‌بندی / CWE |
| Location | محل |
| Introduced by | معرفی‌شده توسط |
| Root cause | علت ریشه‌ای |
| Attack scenario | سناریوی حمله |
| Evidence | شواهد |
| Fix | راه‌حل |
| Regression test | تست regression |
| Verification | راستی‌آزمایی |
| Scope | دامنه بررسی |
| PR | Pull Request |
| Project context | کانتکست پروژه |
| Reviewed | تاریخ بررسی |
| Language / stack | زبان / استک |
| History scan | اسکن تاریخچه commitها |
| Suppressions | موارد خاموش‌شده |
| Baseline | خط پایه (بیس‌لاین) |
| Dependencies | وابستگی‌ها |
| Controls | کنترل‌های امنیتی |
| Reachability | دسترسی‌پذیری (مسیر فراخوانی) |
| CI gate | دروازه CI |
| Scanners run | اسکنرهای اجراشده |
| History candidate | کاندید تاریخچه |

Coverage status values in Persian reports: `clear` → پاک · `findings` → یافته دارد · `not verified` → بررسی نشد · `n/a` → قابل اعمال نیست.

### Labels that always stay in English

Keep these tokens in English inside both languages:

- Verdict: `BLOCK RELEASE`, `REVIEW REQUIRED`, `PASS WITH NOTES`, `PASS`
- Severity: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`
- Confidence: `HIGH`, `MEDIUM`, `LOW`
- Detector/rule/ID tokens: `SS-01`, `SS007`, `RM001`, `CI001`, `SC001`, `CWE-639`, etc.
- Code, commands, file paths, line numbers, and quoted log/diff snippets

On first use in a Persian report, a short Persian gloss in parentheses is welcome, e.g. `BLOCK RELEASE (توقف انتشار)`, `HIGH (بالا)`, `Confidence: Medium (اطمینان: متوسط)`. After that, use the English label alone.

### Example — Persian summary header

```markdown
# گزارش Security Shadow — acme/billing-api · PR #128

**حکم: BLOCK RELEASE (توقف انتشار)**

> یک endpoint جدید بررسی مالکیت/tenant ندارد (High) و یک کلید API زنده در فایل config کامیت شده است (High). هر دو باید قبل از merge رفع شوند.

| | |
|---|---|
| دامنه بررسی | `origin/main...HEAD` (`range`، ۶ فایل، +۱۴۲ / −۹) |
| کانتکست پروژه | `.security-shadow/context.md` بررسی شد (مدل احراز هویت: JWT؛ چندمستأجری با `tenant_id`) |
| خط پایه | `.security-shadow.baseline.json`: ۳ سیگنال شناخته‌شده نادیده گرفته شد، ۲ سیگنال جدید بررسی شد |
| تاریخ بررسی | 2026-12-19 · شاخه `feat/csv-export` · هد `9c41e7a` |
| اسکنرها | `bandit` اجرا شد؛ نصب‌نشده: `gitleaks`، `semgrep` |
```

