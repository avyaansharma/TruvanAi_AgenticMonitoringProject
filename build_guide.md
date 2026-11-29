# TruvanAI Production Build & Deployment Guide

This guide documents how to take TruvanAI from local development to production on **AWS + Vercel** (or **AWS CloudFront + S3**), the exact operational pitfalls we encountered during engineering, and the precautions required before and after launch.

---

## 1. Target Hosting Topologies

| Tier | Frontend | Backend API | Database | When to Use |
|---|---|---|---|---|
| **MVP** | Vercel (`Root Directory = frontend`) | AWS App Runner (1 instance, IAM Instance Role) | Amazon RDS PostgreSQL 16/17 (private VPC) | Fastest launch; **note App Runner's fixed 120s HTTP timeout** (mitigated by `?async=true` polling). |
| **Production** | Vercel **or** CloudFront + S3 (`/api/*` → ALB same-origin) | AWS ECS Fargate behind ALB (`idle_timeout = 300s+`, IAM Task Role) | Amazon RDS PostgreSQL 16/17 (Multi-AZ, `rds.force_ssl=1`) + RDS Proxy | Multi-replica HA, WAF, configurable ALB timeouts, zero CORS complexity if using CloudFront same-origin. |

Terraform IaC for the production topology lives in `infra/terraform/` (`main.tf`, `iam_policy.tf`, `eventbridge.tf`, `variables.tf`, `outputs.tf`, `README.md`).

---

## 2. Database, Migrations & Telemetry Scaling

### What We Encountered
- **URL-encoded passwords in Alembic (`Bug #46`)**: `alembic_cfg.set_main_option("sqlalchemy.url", ...)` crashes `ConfigParser` if `DATABASE_URL` contains `%` (e.g., `%40`). `alembic/env.py` now reads `database_url` via `alembic_cfg.attributes`.
- **Boot-time DDL contention**: Running `init_db()` on every container boot fails under least-privilege RDS roles and causes `ACCESS EXCLUSIVE` lock contention during rolling deploys.
- **Unbounded `agent_telemetry` scans**: `_ensure_self_dogfood_agents()` previously loaded 73% of all historical spans (`tokens_per_second == 0.0` with `output_tokens == 0`) on every crawl.

### Production Precautions & How-To
1. **Run Alembic out-of-band before deploying app containers**:
   - Set `TRUVANAI_AUTO_MIGRATE=false` in production (`TRUVANAI_ENV=production` defaults it to `false`).
   - Run `python scripts/migrate.py` (`alembic upgrade head`) as a one-off ECS release task or CI/CD pre-deploy step using a migration role; run the API containers with a least-privilege `SELECT/INSERT/UPDATE/DELETE` role.
2. **Enforce TLS to RDS**:
   - `build_engine()` enforces `sslmode=require` for all non-local Postgres hosts unless overridden via `TRUVANAI_DB_SSLMODE`. Keep `rds.force_ssl = 1` enabled on RDS.
3. **Schedule `agent_telemetry` retention & watch connection pools**:
   - `agent_telemetry` grows continuously (~14+ platform spans per crawl/observe cycle plus ingested workload traces). Schedule `prune_old_telemetry(db, retention_days)` (default `TRUVANAI_TELEMETRY_RETENTION_DAYS=90`) via an EventBridge/ECS scheduled task, and at high volume partition `agent_telemetry` monthly by `timestamp_start`.
   - Each API process uses `pool_size=5, max_overflow=10` (up to 15 connections) plus `BatchSpanProcessor` background writes. Multiply by ECS task count × uvicorn workers and place **RDS Proxy** in front before exceeding ~60–80 total connections.

---

## 3. Authentication, RBAC & Secrets Hygiene

### What We Encountered
- **Fail-open defaults (`Bug #47`)**: Empty `TRUVANAI_ACTION_TOKEN` / `TRUVANAI_EVENTBRIDGE_SECRET` previously left all mutating endpoints open, and all `GET` endpoints were unauthenticated.
- **Vercel client routing (`Bug #48`)**: `frontend/src/api.ts` previously ignored `VITE_API_BASE_URL` and sent no auth headers.

### Production Precautions & How-To
1. **Never deploy with `TRUVANAI_ENV=development`**:
   - Setting `TRUVANAI_ENV=production` makes startup **fail closed** (`RuntimeError`) if neither JWT auth (`TRUVANAI_JWT_JWKS_URL` or `TRUVANAI_JWT_SECRET`) nor `TRUVANAI_ACTION_TOKEN` is set, or if `TRUVANAI_EVENTBRIDGE_SECRET` is empty.
   - `TRUVANAI_ALLOW_SEED` automatically defaults to `false` in production (keep it `false` so `/api/actions/seed-aws` stays `403`).
2. **Use an OIDC/JWT IdP (Cognito, Auth0, Clerk)**:
   - Configure `TRUVANAI_JWT_JWKS_URL`, `TRUVANAI_JWT_ISSUER`, `TRUVANAI_JWT_AUDIENCE`, and `TRUVANAI_JWT_ROLE_CLAIM`.
   - Map users to `viewer` (read-only), `operator` (crawl/observe/attestation), and `admin` (seed/admin).
   - **Never** put static secrets in `VITE_*` variables — `VITE_*` values are compiled into public browser JS.
3. **CORS & Docs**:
   - Set `TRUVANAI_CORS_ORIGINS` to your exact production frontend origin (e.g., `https://truvanai.vercel.app`). Only set `TRUVANAI_CORS_ORIGIN_REGEX` if you intentionally want Vercel preview URLs allowed.
   - Keep `TRUVANAI_ENABLE_DOCS=false` (default in production) so `/docs`, `/redoc`, and `/openapi.json` return `404`.

---

## 4. Async Jobs, Timeouts & Scaling Beyond 1 Worker

### What We Encountered
- **ALB 60s / App Runner 120s timeouts**: A cold 23-workload crawl takes ~62s, exceeding ALB's default 60s idle timeout.
- **In-memory `jobs` dict (`Bug #46`)**: Lost state on restart and returned `404` across >1 worker/container.

### Production Precautions & How-To
1. **Keep `?async=true` enabled in the frontend**: `api.runCrawl()` and `api.runObserve()` now use `?async=true` and poll `GET /api/jobs/{job_id}` stored in PostgreSQL `background_jobs`.
2. **Multi-replica worker caveat**: While `background_jobs` is now shared across all API replicas, job execution still runs in each container's in-process `ThreadPoolExecutor(max_workers=2)`. If an ECS task scales in or restarts mid-crawl, startup recovery marks orphaned jobs as `"interrupted"`. For heavy multi-account crawls, offload execution to **SQS + a dedicated ECS worker** and add a single-flight lock per `(account_id, region)` so two operators cannot trigger concurrent full crawls simultaneously.
3. **Health checks**: Point ALB/App Runner/ECS target health checks at **`GET /api/live`** (`200`) for container liveness, or **`GET /api/ready`** / **`GET /api/health`** (`503` when RDS is unreachable) for readiness gating.

---

## 5. AWS IAM Least Privilege & Wild-Discovery Blast Radius

### What We Encountered
- **IAM permission surprises (`Bugs #6, #26`)**: Sandbox IAM users often have `events:PutRule` without `events:ListRules`, or `s3`/`ssm`/`logs` without `cloudtrail:LookupEvents` / `apigateway:GetRestApis`.
- **No static keys in AWS**: `has_aws_credentials()` now checks `build_boto_session().get_credentials() is not None`, supporting ECS Task Roles and App Runner Instance Roles natively.

### Production Precautions & How-To
1. **Use an IAM Task Role — never static `AWS_ACCESS_KEY_ID` in ECS/App Runner**.
2. **Attach the least-privilege read-only policy** in `infra/terraform/iam_policy.tf` to the production task role. Never attach write/seed permissions (`s3:PutObject`, `iam:CreateRole`, `lambda:CreateFunction`) to the production API runtime role.
3. **Wild CloudWatch & Env-Key Precautions**:
   - Lambda and ECS probes inspect environment variable **key names only** (never values) and SSM reads omit `WithDecryption=True`.
   - However, the wild log scanner samples recent messages from non-`/truvanai/` log groups matching `ai`/`llm`/`vpc`/`route53` keywords. In production accounts where log groups may contain prompts or PII, restrict `logs:GetLogEvents` / `logs:FilterLogEvents` in the IAM policy to approved log group prefixes.
4. **EventBridge Delivery**: Use `infra/terraform/eventbridge.tf` (or `setup_eventbridge.py` with `TRUVANAI_EVENTBRIDGE_WEBHOOK_URL` + `TRUVANAI_EVENTBRIDGE_DLQ_ARN`) so EventBridge delivers via an **API Destination** (`X-TruvanAI-EventBridge-Secret` Connection) with a 3-attempt `RetryPolicy` and an **SQS DLQ** so transient outages never drop governance events.

---

## 6. Compliance, FinOps & LLM Rate-Limit Precautions

1. **Compliance & EU AI Act (`Bug #50`)**:
   - All automated classifications (`AI-Suggested (Unreviewed)`) and ISO 42001 scores are **technical/metadata evidence signals, not legal advice or formal ISO certification**.
   - Require `operator` human attestation (`POST /api/registry/{system_id}/attest` or the Registry Drawer override form) for high-risk or EU AI Act-regulated systems. Re-crawls preserve `risk_tier_confirmed` and `eu_ai_act_confirmed`.
2. **Pricing Catalog Drift (`Bug #43`)**:
   - Model rates live in `backend/telemetry/pricing_catalog.json` (overridable via `TRUVANAI_PRICING_CATALOG_PATH`). Unknown models report `pricing_status="unpriced"` (`$0.00` + `unpriced_tokens` counter) instead of silent fallback rates.
   - Changing `catalog_version` automatically invalidates `evidence_hash` so FinOps savings recompute on the next crawl.
3. **Gemini Rate Limits (`429 RESOURCE_EXHAUSTED`)**:
   - Free-tier Gemini keys cap at ~15 RPM. Keep `batch_size=5` and incremental `evidence_hash` + `s3_etag_hash` caching enabled, or use a paid-tier Gemini API key / Vertex AI quota in production.

---

## 7. Pre-Launch Verification & Docker Follow-Up

Once **Docker Desktop** is installed locally (deferred during this build):
1. Build and boot the stack: `docker compose up --build` (runs `postgres:16` → `migrate` → `api` with `TRUVANAI_AUTO_MIGRATE=false`).
2. Verify container healthcheck: `curl -f http://localhost:8000/api/live` and `curl -f http://localhost:8000/api/health`.
3. Add a **Playwright E2E smoke test** in CI against the running compose stack (login JWT → Overview → Registry Attestation → Async Crawl polling).
4. Before go-live: run `ruff check backend tests scripts`, `TEST_DATABASE_URL=<staging_rds_url> pytest -v`, `npm test && npm run typecheck && npm run build`, and `terraform validate` inside `infra/terraform/`.
