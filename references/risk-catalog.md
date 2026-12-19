# Security Shadow — Risk Catalog

Use this as a checklist while reviewing a diff. Start from the changed lines, then follow data and control flow outward. Every category ends with a coverage status in the report: `clear`, `findings`, `not verified`, or `n/a`.

Legend: **Look for** = what to inspect in the diff and its context. **CWEs** = useful identifiers for findings.

---

## 0. Change-level meta risks (check first)

The most reliable signal is not a scary keyword — it is a control that used to be there and is not anymore, or a new path that never had one.

**Look for**
- Removed or weakened checks in `-` lines: auth middleware/decorators, ownership checks, validation, sanitization, rate limits, CSRF tokens, permission blocks (`permissions:` in workflows), `nonReentrant`, `onlyOwner`, `require(msg.sender == ...)`, TLS verification.
- New route/endpoint/controller/event handler/public contract function with no corresponding guard.
- Debug/test/backdoor code: debug endpoints, impersonation, "temporary" bypass flags, feature flags defaulting on, hardcoded admin users, `skipAuth`, `?debug=1`.
- Default configuration changes: bind address, CORS, cookie flags, auth mode, sandbox/escape hatches, logging level and destinations.
- Security tests removed, skipped, or assertions weakened (`skip`, `xit`, commented-out auth tests, deleted 401/403 tests).
- New TODO/FIXME/HACK near security-sensitive code that admits a missing control.
- Renames/copies that accidentally drop a fence: an old guarded file copied to a new unguarded path.

**CWEs:** CWE-693 (protection mechanism failure), CWE-1059, CWE-489 (debug code), CWE-1188 (insecure default).

---

## 1. Secrets and credentials

**Look for**
- Hardcoded API keys, passwords, tokens, JWT signing secrets, DB URLs with credentials, private keys, mnemonics/seed phrases, keystores.
- `.env` files committed or modified in git; secrets in `.env.example` that look real; secrets in fixtures, tests, docs, notebooks, Dockerfiles (`ARG`/`ENV`), CI logs, error messages.
- Credentials in URLs (`https://user:pass@host`, `?token=`, signed URLs without expiry), config defaults, mobile/client bundles, `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, source maps.
- Secrets written to logs, analytics, exception trackers, or API responses (including headers/trailers).
- Secret handling in memory/process args (`--password`, env vars leaked to child processes), secrets stored in git history after deletion.
- **Secrets committed and removed inside the same change:** the net diff is clean, but the value is in the commits of this change. Check the scope collector's "History secret scan" section and commit messages. A secret added then removed in the same PR is still introduced by this change — mark it High/Critical, mask it, and require rotation/revocation; deleting the commit or squashing is not enough.
- For blockchain: deployer private keys or mnemonics in scripts, `.env`, hardhat/foundry config, CI, or committed broadcast/keystore files.

**If a real secret is in the diff (or in the history of commits in scope):** mark it Critical/High, mask the value, tell the user to revoke/rotate first (history rewrite alone is not enough), and suggest loading it from a secret manager/env var. If the change **removes** a previously committed secret, do not assume the problem is gone — the old value may have been pushed, logged, or cached; confirm rotation/revocation (the scope collector emits an `info` signal on removed secret-like lines for exactly this reason).

**Heuristic signals vs findings:** `shadow_scope.py` flags candidates — `SS001`–`SS012` pattern rules (including `SS009` for private-key/mnemonic literals in deploy scripts and contracts), `SS013` for high-entropy tokens near a secret keyword (uses Shannon entropy; masked), and removed-secret info hints. Verify each in context; a fixture key used only on an ephemeral local chain may be a false positive, but an ignore rule that hides it must carry a reason and an expiry (`expires`) in `.security-shadow.json`.

**CWEs:** CWE-798 (hardcoded credentials), CWE-522, CWE-532 (secrets in logs), CWE-312 (cleartext storage), CWE-319 (cleartext transmission), CWE-200.

---

## 2. Authentication, authorization, and tenancy

**Look for**
- **Missing guard on new route:** new endpoint/handler lacks the auth middleware/decorator used by sibling routes; middleware order changed; path normalization/rewrite bypasses the guard (trailing slash, `..`, case, URL encoding, `/api//admin`).
- **IDOR / BOLA (object-level authorization):** handler fetches by client-supplied `id`/slug without checking ownership or tenant. Check every changed query with a user-controlled identifier.
- **Function-level authorization:** admin-only action protected only in the UI; role checks done client-side; client-supplied `role`, `isAdmin`, `tenant_id`, `user_id` trusted in update/create (**mass assignment**).
- **Privilege escalation:** user can update their own roles/permissions; role hierarchy not enforced; invitation flows granting elevated roles; impersonation endpoints.
- **Tenant isolation:** queries missing `tenant_id`/`org_id` filter, cache keys not namespaced per tenant, background jobs losing tenant context, cross-tenant references.
- **JWT/session:** `alg: none`, algorithm confusion (RS256 → HS256), missing signature verification, accepting `exp`/`aud`/`iss` unchecked, secret in code, token not bound to session/device where required, long-lived or non-revocable tokens, `kid` handling without allowlist.
- **OAuth/OIDC:** missing or weak `state` (CSRF), missing PKCE, loose `redirect_uri` matching (substring/wildcard/open redirect), implicit flow, token leakage via Referer, unverified `email_verified`.
- **Password/reset/MFA flows:** reset tokens predictable, reusable, not expiring, not invalidated after use; user enumeration via different responses/timings; reset link host header injection; MFA bypass via alternate endpoint, remember-me cookie, backup codes, or skippable step.
- **API keys / machine auth:** keys in query string, no scoping, no expiry, comparison not constant-time where relevant, no rotation path.
- **Smart contracts:** see section 12 (`onlyOwner`/role checks, `tx.origin`, uninitialized initializers).

**CWEs:** CWE-287, CWE-306 (missing auth), CWE-862 (missing authorization), CWE-863 (incorrect authorization), CWE-639 (IDOR), CWE-269, CWE-915 (mass assignment), CWE-347, CWE-384, CWE-601, CWE-204.

---

## 3. Input handling and injection

**Look for**
- **SQL injection:** string-built queries (`f"SELECT … {x}"`, concatenation, `%`, `.format`, template literals), string-built `ORDER BY`/column/table names, raw SQL in migrations or admin filters; ORM escape hatches (`raw`, `literal`, `whereRaw`, `extra`, `$queryRawUnsafe`).
- **NoSQL injection:** query operator injection from JSON (`{"$ne": null}`, `{"$gt": ""}`), `$where`/`mapReduce` with user input, unsanitized filter objects.
- **Command injection:** `shell=True`, `os.system`, `child_process.exec`, backticks, user input in shell arguments (`exec` with interpolation), argument injection into CLIs (values starting with `-`), ImageMagick/Git/curl wrappers.
- **Template injection (SSTI):** user input compiled as a template (Jinja2, Twig, EJS, Handlebars, Pug), `render_template_string`, format-string style evaluation.
- **XSS:** `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, unescaped template output (`|safe`, `<%-`, `{!! !!}`), DOM sinks fed by `location`/`postMessage`/`document.referrer`; stored XSS in markdown/rich-text renderers; attribute/URL sinks (`javascript:`, `data:`). Check sanitizer config changes (new allowed tags/attributes, `ALLOWED_TAGS` loosened).
- **Path traversal / file read-write:** `open`, `send_file`, `sendFile`, `FileResponse`, `os.path.join`, `path.join`, `resolve` with user-controlled segments; missing `realpath` containment check; symlink following; zip slip (`../` in archive entries).
- **File upload:** extension/MIME allowlist vs blocklist, content-type trust, stored filename derived from user input, uploads served from an executable/HTML context, size limits, antivirus/quarantine for public uploads.
- **Deserialization:** `pickle`, `cPickle`, `dill`, `marshal`, `yaml.load` (not `safe_load`), `jsonpickle`, Java `ObjectInputStream`, PHP `unserialize`, .NET `BinaryFormatter`/`TypeNameHandling`, Node `node-serialize`/`serialize-javascript` on untrusted data.
- **XXE:** XML parsers with DTD/external entities enabled; SVG/DOCX/XLSX parsers; `defusedxml` missing.
- **Prototype pollution:** recursive merge of user JSON (`lodash.merge`, `Object.assign` deep merge, `qs` with `allowPrototypes`), `__proto__`/`constructor.prototype` keys reaching object copy.
- **ReDoS:** new regex with nested quantifiers or catastrophic backtracking applied to user input.
- **Header/log injection:** user input in HTTP headers, `Location`, `Set-Cookie`, log lines (CRLF), CSV export (formula injection `=cmd|...`).
- **Open redirect:** redirect target from `next`/`returnUrl`/`Referer` without allowlist.
- **LLM/prompt injection (if AI features touched):** untrusted content concatenated into prompts with tool access, model output rendered as HTML, tool arguments taken from model output without validation.

**CWEs:** CWE-89, CWE-943, CWE-78, CWE-94, CWE-1336, CWE-79, CWE-22, CWE-434, CWE-502, CWE-611, CWE-1321, CWE-1333, CWE-113, CWE-601, CWE-1427.

---

## 4. SSRF, outbound requests, and webhooks

**Look for**
- HTTP client calls (`requests`, `httpx`, `axios`, `fetch`, `urllib`, `aiohttp`, Go `http.Get`, Java `HttpClient`) with user-controlled URL/host (directly or through a stored config field).
- Allowlist implemented by substring/regex prefix (`startswith("https://trusted")` allows `https://trusted.evil.com`); no DNS-rebinding protection; redirects followed to internal hosts.
- Reachable internal targets: cloud metadata (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`), localhost admin ports, internal DNS names, Docker socket, Redis/Memcached/Elasticsearch.
- Alternative URL forms: IPv6-mapped IPv4, decimal/octal IPs, userinfo `@`, backslashes, DNS wildcards (nip.io, sslip.io), URL parser differentials between validation and request library.
- New webhook senders/receivers: signature verification missing or optional, timestamp/replay window absent, secret compared non-constant-time, SSRF on callback URL, events processed without idempotency.
- Image/PDF/URL preview fetchers, importers, link unfurlers, git clone URLs (`file://`, `--upload-pack`, ext::).

**CWEs:** CWE-918, CWE-441, CWE-346, CWE-290, CWE-345.

---

## 5. Cryptography and data protection

**Look for**
- Weak hashes for passwords (MD5, SHA-1, SHA-256 alone, plain `hashlib`/`crypto.createHash`) or missing salt; low-iteration KDF; pepper hardcoded; password compared with `==`.
- Encryption misuse: ECB mode, static/reused IV/nonce, hardcoded keys, nonce reuse in AES-GCM/ChaCha20-Poly1305, unauthenticated encryption (CBC without MAC), custom crypto, deprecated algorithms (DES, RC4, 3DES, MD5 signatures).
- Randomness: `random`/`Math.random()`/`rand()` used for tokens, passwords, nonces, keys, or contract randomness instead of CSPRNG (`secrets`, `crypto.randomBytes`, `crypto.getRandomValues`).
- TLS: `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `CERT_NONE`, disabled certificate pinning, accepting any certificate for webhooks.
- Data exposure: new API fields returning PII/secrets (`password_hash`, tokens, internal notes), over-fetching (`SELECT *` in new endpoint), error responses leaking stack traces/SQL/queries, PII in logs/metrics/analytics, data retained longer than needed.
- Sensitive data in caches/queues/temp files with weak permissions, unencrypted backups, missing field-level encryption for regulated data.

**CWEs:** CWE-327, CWE-328, CWE-916, CWE-329, CWE-323, CWE-330, CWE-338, CWE-295, CWE-759, CWE-209, CWE-532.

---

## 6. Sessions, cookies, browsers, and API surface

**Look for**
- Cookies: `httpOnly`, `secure`, `sameSite` set to `None`/omitted, overly broad `domain`/`path`, session cookie not rotated on login (session fixation), long expiry, session not invalidated on logout/password change.
- CSRF: new state-changing endpoints that rely on cookies without CSRF token/Origin check; `SameSite=None`; CSRF middleware excluded for new routes; GET requests that mutate state.
- CORS: `Access-Control-Allow-Origin: *` together with credentials, origin reflected from `Origin` header, regex allowlist too loose (`.*`, unescaped dots, allowing `null` origin), `Access-Control-Allow-Credentials: true` on credentialed endpoints.
- Headers: CSP weakened (`unsafe-inline`, `unsafe-eval`, wildcard), removed HSTS/X-Frame-Options/frame-ancestors, `X-Powered-By` added, permissive `Referrer-Policy`, disabled security middleware.
- `postMessage`: missing `targetOrigin` or `event.origin` check; `window.open` without `noopener`; `dangerouslySetInnerHTML`; DOM XSS via hash/query.
- `javascript:`/`data:` URLs allowed by URL validation; host-header trust for absolute links/password resets/cache keys.
- API surface: new unauthenticated info endpoint (version, debug, metrics, Actuator, GraphQL introspection), batch endpoints bypassing rate limits, export endpoints ignoring permissions, HTTP method override or hidden-field tampering.

**CWEs:** CWE-614, CWE-1275, CWE-352, CWE-942, CWE-1021, CWE-346, CWE-601.

---

## 7. Business logic, concurrency, and resource limits

**Look for**
- Client-controlled values trusted for money/quantity/role: price, discount, currency, shipping, fee, status, `is_paid`, `plan`.
- Negative/zero/huge amounts, integer overflow/underflow, rounding (floating point for money, missing decimal handling), coupon reuse/stacking, currency mismatch.
- Race conditions / TOCTOU: check-then-act on balances, inventory, coupons, seats, username/email uniqueness; non-atomic read-modify-write; missing DB constraint or row lock; double-spend via parallel requests; idempotency keys absent on payment endpoints.
- Workflow step skipping: calling step N+1 directly, re-using signed URLs after state change, replay of confirmation/2FA codes, cancellation after shipment, refund after payout.
- Rate limiting/quota: missing on login, OTP, password reset, signup, search, expensive LLM/AI endpoints; keyed only by IP (X-Forwarded-For spoofable) or only by user (no IP); limit bypass via alternate route or header casing.
- Resource exhaustion: unbounded pagination/`limit` from client, large file/JSON bodies, ReDoS, expensive regex/sort/filter, unbounded fan-out to queues, decompression bombs.
- Jobs/webhooks without idempotency, retry storms, missing signature checks, side effects before verification.

**CWEs:** CWE-840, CWE-362, CWE-367, CWE-190, CWE-681, CWE-770, CWE-799, CWE-307, CWE-1284.

---

## 8. Dependencies and supply chain

**Look for**
- New packages: typosquatting (lookalike names, `-`, `_`, `.` confusion), brand-new or low-reputation packages, sudden maintainer change, packages that require install scripts (`postinstall`, `preinstall`, `setup.py` custom commands), obfuscated/minified source, unexpected network calls at import time.
- Version ranges loosened (`^`, `~`, `*`, `>=`) for security-critical packages; lockfile not updated alongside manifest (unpinned transitive versions, CI resolves differently); private registry misconfiguration; dependency confusion (internal package name resolvable from public registry); `git+https://` or URL dependencies without commit pinning; `--trusted-host`, `--index-url http://`, disabled TLS in pip/npm configs (`.npmrc`, `pip.conf`).
- Removed packages that were providing security functionality (sanitizer, auth library, rate limiter) or downgraded versions with known CVEs.
- Python: `requirements.txt` changes, `setup.py`/`pyproject.toml` build hooks, `pickle`/wheel contents, `extras` added. JS: new `scripts` entries, `overrides`/`resolutions`, `bundledDependencies`. Go: `replace` directives, pseudo-versions. Rust: `build.rs`, git deps. Solidity: new imported libraries, remappings pointing to unexpected paths, copied vendored code with changes.
- Docker base images switched to unverified/`latest`/unpinned digests; new third-party actions/plugins.
- **Manifest diff checks (automated hints):** new package names (`DEP002`), unpinned/wildcard/remote specs (`DEP003`), typosquat-like names against popular packages (`DEP004`), and manifest entries missing from the lockfile (`DEP005`). Also check install scripts (`postinstall`/`preinstall`, `setup.py`) for new packages, even when the dependency hints came back clean.

**CWEs:** CWE-829, CWE-1104, CWE-1357, CWE-494, CWE-506, CWE-1329.

---

## 9. CI/CD, release pipeline, and automation

**Look for**
- **Trigger risks:** `pull_request_target` (especially combined with checkout of PR head — "pwn request"), `workflow_run` with untrusted artifacts, `issue_comment`/`issues` bots executing commands from comments, repository_dispatch/workflow_dispatch inputs used unsafely.
- **Expression injection:** `${{ github.event.issue.title }}`, PR title/body/branch names, commit messages, `github.head_ref`, `inputs.*` interpolated directly into `run:` scripts. Correct pattern is passing via `env:` and quoting.
- **Permissions:** missing `permissions:` block (inherits broad defaults), `write-all`, `contents: write`/`packages: write`/`id-token: write` granted to jobs that do not need them, `secrets: inherit` to reusable workflows.
- **Secrets exposure:** secrets printed or echoed, passed to untrusted scripts, available on PR-triggered jobs, leaked through artifacts/logs/error messages, long-lived cloud keys instead of OIDC, `ACTIONS_STEP_DEBUG` left on; secrets written to files that get uploaded or cached.
- **Unpinned actions:** `uses: owner/action@v4` or `@main` instead of a full commit SHA; Docker actions with mutable tags; new third-party actions from unknown owners; actions running with write tokens.
- **Shell hygiene:** `curl … | bash`, `${{ }}` inside shell, unquoted variables in `run:`, `eval`, `set -x` with secrets, `git` config changes from untrusted input.
- **Artifacts/cache poisoning:** uploading artifacts then executing them in privileged jobs, cache keys influenced by PRs, shared caches across trust boundaries.
- **Publishing/release:** publish job runs untrusted code, npm `--provenance` removed, PyPI trusted publishing misconfigured, release notes auto-generated from untrusted text, tag protection removed, deploy keys added, force-push to protected branches, self-hosted runners used for public repos.
- **Scripts and hooks:** changes to `scripts/`, `Makefile`, hooks, `deploy` scripts, install scripts executed with elevated credentials; new cron/scheduled workflows with write tokens.

**CWEs:** CWE-78, CWE-94, CWE-1357, CWE-829, CWE-522, CWE-250, CWE-284, CWE-913.

---

## 10. Containers, IaC, and cloud configuration

**Look for**
- **Dockerfiles:** `USER root` or no `USER` (defaults to root), `:latest` or unpinned base images, secrets in `ENV`/`ARG`/build history, `curl | sh` in `RUN`, `COPY . .` pulling secrets/keys into the image, `chmod 777`, exposed debug ports, `--privileged`, `--cap-add=ALL`, mounting docker socket, disabling healthchecks/read-only rootfs.
- **Kubernetes/Helm:** `privileged: true`, `hostNetwork`/`hostPID`/`hostPath`, `runAsUser: 0`, `allowPrivilegeEscalation: true`, `automountServiceAccountToken` with broad RBAC, wildcard Roles/ClusterRoles, `NetworkPolicy` removal, secrets in plain `env`/ConfigMaps, missing resource limits, public LoadBalancer/Ingress without auth/TLS, `tls: []` / `ssl-redirect: false`.
- **Terraform/CloudFormation/Bicep:** `0.0.0.0/0` on SSH/RDP/DB/management ports, public S3/GCS/Azure Blob (`acl = public-read`, `publicly_accessible = true`, `allUsers`), missing encryption at rest/in transit (`storage_encrypted = false`, `ssl_mode` disabled), IAM wildcards (`Action: "*"`, `Resource: "*"`), long-lived access keys in resources/outputs, disabled logging/trail/flow logs, permissive KMS key policies, state containing secrets, removed bucket policies/block-public-access, VPC peering/route table openings.
- **Serverless/PaaS/config:** function URLs with `AuthType: NONE`, public API Gateway routes without authorizer, env vars containing secrets, `vercel.json`/`netlify.toml`/`fly.toml` exposing debug or permissive headers, open database/Redis ports, removed auth on admin paths.

**CWEs:** CWE-250, CWE-284, CWE-732, CWE-798, CWE-311, CWE-319, CWE-522, CWE-1220, CWE-1188.

---

## 11. Frontend and client-side exposure

**Look for**
- Secrets/keys in client bundles or public env vars (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `PUBLIC_*`) — anything shipped to the browser is public, including "restricted" keys and Firebase/Supabase service keys.
- Auth/authorization enforced only in the UI: hidden buttons, client-side route guards, role checks in components — verify server enforces them too.
- `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `document.write`, markdown/HTML renderer config loosened, syntax highlighters with HTML enabled.
- `postMessage` listeners without origin checks, `targetOrigin: "*"`, `window.open` without `noopener`, leaking tokens via `Referer` or URL fragments.
- Tokens in `localStorage`/`sessionStorage` where httpOnly cookies are the norm; tokens logged to console/analytics; source maps publicly served with secrets.
- Client-side URL fetching/proxying endpoints that forward arbitrary URLs or headers; service worker caching sensitive responses.
- CSP/headers relaxed in `next.config`, `vercel.json`, `_headers`, `helmet` config, meta tags.

**CWEs:** CWE-798, CWE-200, CWE-602, CWE-79, CWE-346, CWE-922.

---

## 12. Smart contracts (Solidity / EVM)

Review every changed or added external/public function as an attacker. Read the whole contract and its inheritance, not only the hunk. Use `slither .` / `aderyn .` and Foundry/Hardhat tests when available, but treat tool output as leads. For the full deep-check workflow (proxy storage layout, `__gap`, upgrade authorization, signatures, oracle/economics, deployment) see `references/smart-contract.md`.

**Access control and initialization**
- New external/public function missing `onlyOwner`/role/`msg.sender` check; `tx.origin` used for auth; unprotected `setOwner`/upgrade/admin setters.
- Uninitialized implementation or child contract; `initialize()` callable by anyone, missing `_disableInitializers()` in constructor, initializer callable multiple times (no `initializer` modifier), front-running `initialize` on a newly deployed proxy.
- Proxy upgrade: missing upgrade authorization, function selector clash between proxy and implementation, changed storage layout (inserted/reordered variables, changed types, removed variables, changed inheritance order), storage gaps changed incorrectly, uninitialized new implementation.
- Access control on `renounceOwnership`/`transferOwnership` flows, two-step ownership mistakes, role admin misconfiguration.

**Reentrancy and external calls**
- State updated after external call / token transfer (checks-effects-interactions violated); missing `nonReentrant` on the new path; cross-function and cross-contract reentrancy; read-only reentrancy via view functions used by others (e.g. `get_virtual_price`-style).
- ETH send via `.transfer`/`.send` (2300 gas, breaks smart wallets) or `.call` without checking success; `send` return value ignored; reverting `receive()` blocking withdrawals (pull vs push payments).
- ERC-777/ERC-1155/ERC-721 receiver callbacks (`tokensReceived`, `onERC721Received`) invoking attacker code; arbitrary external call with user-controlled target and calldata; `delegatecall` to user-controlled address or with user-controlled data; `selfdestruct`.
- Return values of low-level `call`/`delegatecall`/`staticcall` unchecked; arbitrary call allowing approved token pull; ERC-20 `approve` race; missing `SafeERC20` for non-standard tokens; fee-on-transfer/rebasing tokens assumed to deliver exact amounts.

**Input and arithmetic**
- Missing zero-address checks, `msg.sender == address(0)`, array length/duplicate checks, min/max bounds, deadline (`block.timestamp`) checks, slippage (`minAmountOut`) checks, `msg.value` validation.
- Unchecked blocks with subtraction/overflow, rounding/precision loss, division before multiplication, decimal mismatches (1e6 vs 1e18 vs token decimals), casting down (`uint256` → `uint128`/`int256`).
- Signature verification: `ecrecover` returning `address(0)` accepted, missing nonce, missing `chainid`/verifying contract in domain separator (cross-chain/cross-contract replay), malleable signatures (need `s` bound / EIP-2), permit front-running, ERC-1271 contract signatures not supported, replay across batches.
- Merkle proofs: missing leaf/proof length validation, leaf double-hashing, second-preimage with `abi.encodePacked` collisions, root can be set multiple times.
- `abi.encodePacked` with dynamic types (hash collision), `keccak256` of concatenated user inputs.

**Oracles, economics, governance**
- Spot price from DEX reserves / `getAmountsOut` / `balanceOf` used as oracle (flash-loan manipulable); Chainlink feed missing `latestRoundData` checks: `updatedAt` staleness, `answeredInRound >= roundId`, `answer > 0`, decimals (`feed.decimals()`), sequencer uptime for L2s; TWAP window too short; single source with no fallback.
- Front-running/sandwich: swap with `amountOutMin = 0`, missing deadline, slippage set by user without bound; liquidation logic; auction/bid manipulation.
- On-chain randomness from `block.timestamp`, `block.number`, `blockhash`, `block.prevrandao`/`difficulty`, `gasleft()`, or block.coinbase; pseudo-randomness with manipulable seed; used for mint/winner/assignment.
- Flash-loan governance attacks: snapshot from current balance (`balanceOf` at proposal execution), missing timelock, quorum bypass, vote delegation errors, executable proposal without delay.
- Unbounded loops over user-controlled arrays, external calls inside loops, DoS via revert in receiver or gas griefing; `block.gaslimit` assumptions.
- First-depositor/inflation attack on new vaults (ERC-4626 share rounding, donation attacks), initial exchange rate manipulation.
- Missing pause/circuit-breaker on high-risk flows? Only a finding if the project's established pattern was removed.

**Tooling and deployment changes**
- Changes to deployment scripts, constructor args, initializer calldata, admin addresses, proxy admin ownership, upgrade scripts, network configs, or Foundry/Hardhat config weakening checks (`allowUnlimitedContractSize`, `viaIR` changes that hide stack-too-deep, optimizer settings affecting deployed bytecode, fuzz/invariant runs disabled).
- Removed or weakened existing security tests, invariants, or access-control tests; new contracts with zero tests for critical paths (note as coverage gap).
- **Automated smart-contract hints:** `SC013` new externally callable function (check access control matches siblings), `SC014` `__gap`/storage-layout marker touched, `SC015` upgrade entrypoint (`_authorizeUpgrade`, `upgradeTo*`) touched, plus earlier `SC*` rules for delegatecall, tx.origin, selfdestruct, unchecked call, signature/permit, etc.

**CWEs / references:** SWC-105 (unprotected function), SWC-106 (unprotected selfdestruct), SWC-112 (delegatecall to untrusted callee), SWC-107 (reentrancy), SWC-104 (unchecked call return), SWC-115 (tx.origin), SWC-120 (weak randomness), SWC-101 (integer overflow), SWC-114 (transaction order dependence), SWC-117/118 (signature issues), CWE-284, CWE-682, CWE-330.

---

## 13. Error handling, logging, and observability

**Look for**
- Detailed errors returned to clients (stack traces, SQL, file paths, internal hosts, secrets in message); debug mode on in production config; new exception handlers swallowing auth/validation failures (`except Exception: pass`).
- Fail-open behavior: errors in auth/token verification treated as allowed; missing `else` after verification; exception path skipping cleanup/revocation.
- Logging of tokens, passwords, full PII, card data, Authorization/Cookie headers, or request bodies; new log sinks to third parties; logs missing audit events for sensitive actions.
- Health/metrics/debug endpoints added without auth or with sensitive data; verbose tracing of user input.

**CWEs:** CWE-209, CWE-532, CWE-636 (fail-open), CWE-755, CWE-778.

---

## 14. Tests and verification changes

**Look for**
- Tests modified in the same change as security-sensitive code: assertions removed, expected values changed, auth/permission tests skipped (`skip`, `xfail`, `@Disabled`, `it.skip`), flaky tests disabled, coverage excludes widened.
- New security-sensitive path without any test (state as coverage gap, not as a vulnerability).
- Test fixtures with real credentials (finding) vs obviously fake placeholders (ignore).
- Mocks that hide the security check (e.g. mocking the authorization function to always allow) in integration tests.

**CWEs:** CWE-1120, CWE-1059.

---

## 15. Quick CWE / rule reference

| Topic | CWE |
|---|---|
| Missing/incorrect authorization | 862, 863, 639 |
| Missing authentication | 306, 287 |
| Injection (SQL/NoSQL/command/template/XSS) | 89, 943, 78, 94, 1336, 79 |
| Path traversal / upload / XXE / deserialization | 22, 434, 611, 502 |
| SSRF / open redirect | 918, 601 |
| Hardcoded secrets / secrets in logs | 798, 532 |
| Weak crypto / insecure randomness | 327, 330, 338 |
| TLS verification disabled | 295 |
| JWT / OAuth / session | 347, 384, 614, 1275 |
| CSRF / CORS | 352, 942 |
| Race condition / business logic | 362, 367, 840 |
| Supply chain / CI/CD | 829, 1357, 506, 94 |
| Cloud / container misconfiguration | 250, 284, 732, 311 |

Heuristic rule IDs emitted by `shadow_scope.py`: `SS*` secrets (`SS013` entropy), `PI*` injection/web, `AC*` auth/config, `CI*` CI/CD & supply chain, `IA*` containers/IaC, `SC*` smart contracts (`SC013`–`SC015` external function / storage gap / upgrade entrypoint), `RM*` removed controls (`RM004` control token no longer present), `DEP001` dependency manifest changed, `DEP002`–`DEP005` dependency diff checks (new, unpinned, typosquat, lockfile mismatch). Baseline-matched signals are marked `"baseline": true`; ignore-config-suppressed signals are listed separately.

