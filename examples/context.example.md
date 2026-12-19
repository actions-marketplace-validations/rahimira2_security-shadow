# Project Security Context

Copy this file to `.security-shadow/context.md` in the target repository and fill it in.
`shadow_scope.py` reports whether the file exists; Security Shadow reads it **before** risk analysis so findings reflect the real architecture instead of guesses. Keep it short (roughly one screen) and do not put secrets in it.

## Architecture

- Repos/services in scope:
- Main languages/frameworks:
- Where the reviewed change sits (component diagram in words):

## Entry points

- Public HTTP/API routes:
- Webhooks / callbacks / queues / cron jobs:
- CLI / admin / internal tooling:
- Smart contracts / on-chain entry points:

## Authentication and authorization model

- How users authenticate (session/JWT/OAuth/API keys/mTLS):
- Where authorization is enforced (middleware/decorators/policies/DB row-level):
- Admin/staff roles and how they differ from normal users:
- Tenant model (single-tenant, shared DB with tenant_id, per-tenant schema/DB):

## Sensitive assets

- PII / financial / health data and where it lives:
- Secrets, keys, signing material, and their stores:
- Funds, balances, or value-bearing on-chain state:
- Internal-only services or metadata endpoints that must stay unreachable:

## Deployment and exposure

- Environments (dev/staging/prod) and trust level:
- Internet exposure (CDN, WAF, load balancer, private VPC, on-chain):
- Debug/admin endpoints exposed in production (or expected not to be):
- Feature flags / environment toggles that change security behavior:

## Trust boundaries

- Untrusted inputs and where they enter:
- Service-to-service trust (network boundaries, auth between services):
- Third-party integrations and what they can ask the app to do:
- Build/CI/CD trust (who can push, which branches deploy, secret scope):

## Security assumptions and known exceptions

- Threat model notes (e.g., "admin is trusted", "single-tenant per deployment"):
- Accepted risks with owner and review date:
- Where ignore config lives (`.security-shadow.json`) and who owns it:
