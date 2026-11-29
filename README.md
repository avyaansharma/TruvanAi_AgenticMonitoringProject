# TruvanAI — AWS AI Discovery, ISO/IEC 42001 Registry & Agentic Observability

TruvanAI is a production **AI Governance, Behavioral Observability, and FinOps Optimization** platform for AWS. It continuously discovers structured and "shadow" AI workloads across AWS, distinguishes **Agentic AI** from **Non-Agentic AI**, maintains an **ISO/IEC 42001 (AIMS)** & **EU AI Act** compliance registry in PostgreSQL, traces runtime behavior using **OpenTelemetry GenAI Semantic Conventions**, recommends cost-optimal models with **Google Gemini**, and surfaces everything in an **Executive Dashboard**.

---

## Production Architecture

```mermaid
flowchart LR
    subgraph AWS["AWS Estate (ap-southeast-2)"]
        S3["S3 Artifacts & OTel Traces"]
        SSM["SSM Parameter Store"]
        CW["CloudWatch Logs"]
        Live["Bedrock / SageMaker / Lambda / ECS / SFN / IAM"]
        EB["EventBridge + SQS DLQ"]
    end

    subgraph Compute["AWS ECS Fargate + CloudFront HTTPS"]
        CF["CloudFront (HTTPS)"] --> ALB["ALB (300s idle timeout)"]
        ALB --> API["FastAPI + Async Jobs\n(Crawler & Observer Agents)"]
    end

    subgraph Data["VPC-Private RDS PostgreSQL 16 (rds.force_ssl=1)"]
        DB[("ai_registry · agent_telemetry\nbackground_jobs · watermarks")]
    end

    subgraph UI["Vercel (React 19 + TypeScript + Vite)"]
        Dash["Executive Dashboard\n(Overview · Registry · OTel · FinOps)"]
    end

    S3 & SSM & CW & Live --> API
    EB --> API
    API --> DB
    Dash <--> CF
```

- **Live AWS + Vercel Topology**: Terraform-provisioned (`infra/terraform/`) ECS Fargate behind ALB + CloudFront HTTPS, VPC-private RDS PostgreSQL 16 (`rds.force_ssl=1`), AWS Secrets Manager, least-privilege IAM Task Role, and EventBridge API Destination with SQS Dead-Letter Queue.
- **Verified Estate Coverage**: Discovers **24 active AWS workloads** (including S3 manifests, SSM parameters with drift detection, Lambda, ECS, Step Functions, IAM AI principals, Bedrock invocation logs, Route53/VPC LLM egress, and wild CloudWatch logs) plus **2 self-dogfooded TruvanAI governance agents** (**26 total systems** in `ai_registry`, with self-dogfood agents scoped out of executive KPIs).
- **Verifiable Metrics (Pillars A, B, C)**:
  - **Pillar A (Governance)**: 9-control ISO/IEC 42001 Annex A evidence pass rate, manifest vs. wild shadow discovery coverage, 5 `X/N` readiness controls, and human `operator` compliance attestation.
  - **Pillar B (Observability)**: `BatchSpanProcessor` + dialect-aware `PostgresSpanExporter`, `p50`/`p95` trace latency SLOs, anomaly detection (`tool_loop`, `token_spike`, `high_latency`, `pii_leak_risk`), and parent-child OTel trace waterfalls.
  - **Pillar C (Catalog-Verified FinOps)**: External versioned pricing catalog (`backend/telemetry/pricing_catalog.json`) with explicit `pricing_status` and verified savings on actual recorded spend.

---

## Key Engineering Challenges & Architectural Solutions

1. **Long-Running AWS Crawls vs. Edge Timeouts & Multi-Replica State**
   - *Challenge*: Cold multi-service AWS crawls exceed standard 60s–120s HTTP timeouts, and in-memory job tracking breaks across container restarts or multiple replicas.
   - *Solution*: Added PostgreSQL-backed `background_jobs` with `?async=true` (`HTTP 202`) polling, startup recovery for interrupted jobs, and a 300s ALB idle timeout fronted by CloudFront HTTPS.
2. **Gemini Rate Limits & Warm-Crawl Latency**
   - *Challenge*: Per-workload LLM classification and per-trace anomaly summarization hit Gemini free-tier RPM limits and added unnecessary latency on unchanged estates.
   - *Solution*: Micro-batched Gemini calls (`batch_size=5`) with deterministic heuristic fallback, and added SHA-256 `evidence_hash` + `s3_etag_hash` caching (`0` Gemini calls and `0` S3 manifest downloads on unchanged runs).
3. **2x Telemetry Double-Counting & Full-Table Scans**
   - *Challenge*: Traces carrying tokens on both parent `invoke_agent` and child `chat` spans double-counted cost/tokens, while naive ORM queries loaded `attributes_json` JSONB payloads into Python memory.
   - *Solution*: Built trace-aware rollup reconciliation, `s3_ingestion_watermarks`, and SQL `GROUP BY` / `ILIKE` pushdown across all overview, metrics, trace, and registry endpoints.
4. **Fail-Closed Production Security & Least-Privilege AWS Discovery**
   - *Challenge*: Empty dev defaults risk exposing mutating endpoints in production, while overly broad IAM policies violate least privilege.
   - *Solution*: Enforced fail-closed startup in `TRUVANAI_ENV=production` (requiring OIDC/JWT or `TRUVANAI_ACTION_TOKEN` + `TRUVANAI_EVENTBRIDGE_SECRET`, disabling `/docs` and `/api/actions/seed-aws`), out-of-band Alembic migrations (`TRUVANAI_AUTO_MIGRATE=false`), and a scoped read-only IAM policy (`infra/terraform/iam_policy.tf`).

---

## Repository Structure

```text
truvanai/
├── backend/             # FastAPI API, Crawler & Observer agents, SQLAlchemy models, OTel & FinOps
├── frontend/            # React 19 + TypeScript + Vite + Tailwind v4 + Recharts dashboard
├── infra/terraform/     # ECS Fargate, ALB, CloudFront HTTPS, RDS PG16, Secrets Manager, IAM & EventBridge
├── alembic/             # Idempotent PostgreSQL schema migrations
├── scripts/             # migrate.py, seed_aws.py, run_crawl.py, run_observe.py, setup_eventbridge.py
└── tests/               # 107 backend pytest tests + 13 frontend Vitest tests
```

---

## Quick Start & Deployment

- **Local Docker Stack**: `docker compose up --build` (runs `postgres:16` → `migrate` → `api` on `:8000`).
- **Tests & Lint**: `ruff check backend tests scripts`, `pytest -q`, and in `frontend/`: `npm run typecheck && npm test && npm run build`.
- **Production Guide**: See [build_guide.md](build_guide.md) and [infra/terraform/README.md](infra/terraform/README.md) for AWS + Vercel deployment details.
