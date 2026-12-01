# TruvanAI — AWS AI Discovery, ISO/IEC 42001 Registry & Agentic Observability

TruvanAI is a production **AI Governance, Behavioral Observability, and FinOps Optimization** platform for enterprise AWS environments. It continuously discovers structured and "shadow" AI workloads across AWS, distinguishes **Agentic AI** from **Non-Agentic AI**, maintains an **ISO/IEC 42001 (AIMS)** & **EU AI Act** compliance registry in PostgreSQL, traces runtime behavior using **OpenTelemetry GenAI Semantic Conventions**, recommends cost-optimal models with **Google Gemini**, and surfaces live **Detection Quality** metrics alongside everything in an **Executive Dashboard**.

---

## The Problem We Solve

Organizations adopting generative and agentic AI on AWS rapidly accumulate **Shadow AI**—unregistered Bedrock/SageMaker endpoints, Lambda functions calling LLM SDKs in handler code or layers, Step Functions looping on `InvokeModel`, ECS tasks injecting provider keys via `secrets.valueFrom` or `command` args, IAM roles with inference permissions, and VPC egress to external LLM APIs. Traditional cloud inventories cannot distinguish autonomous tool-calling agents from single-shot models, lack ISO/IEC 42001 Annex A evidence tracking, and offer no visibility into token-level spend, latency SLOs, or behavioral anomalies (`tool_loop`, `token_spike`, `pii_leak_risk`).

## Our Approach

TruvanAI solves this with a four-capability, evidence-first architecture:

1. **Hardened Multi-Channel Discovery (`Crawler`)**:
   - **Parallel Wave 1 + Wave 2 Probing**: Concurrently probes S3 manifests (case-normalized `workload_key`), SSM Parameter Store (with live config-drift detection), CloudWatch Logs (1,000-group pagination + multi-stream sampling), and 11 live AWS services (`Bedrock Agents/KBs/Guardrails`, `SageMaker`, `IAM`, `Lambda`, `ECS`, `Step Functions`, `API Gateway`, `CloudWatch`, `CloudTrail`).
   - **Deep Signal Inspection**: Scans Lambda deployment zips and layers (deduplicated by `CodeSha256` and layer ARN over a persistent `urllib3` pool), evaluates IAM explicit `Deny` statements and managed/customer policies (including `Comprehend`/`Rekognition`/`Textract`), inspects ECS `secrets.valueFrom` and `command`/`entryPoint`, detects Step Functions ASL `Choice` cycles, and performs exact Route53 DNS domain matching.
   - **Hybrid Classification**: Classifies workloads via structural indicators + concurrent **Google Gemini (`gemini-3.5-flash-lite`)** micro-batches (`batch_size=5`) with deterministic heuristic fallback.
2. **Behavioral Telemetry (`Observer`)**: Instruments agent & crawler runs with `opentelemetry-sdk` (`BatchSpanProcessor` + dialect-aware `PostgresSpanExporter`), ingests S3/CloudWatch OTel traces, flags runtime anomalies, and generates micro-batched Gemini root-cause summaries.
3. **Verifiable Governance & FinOps (Pillars A, B, C)**:
   - **Pillar A (Governance Evidence)**: Tracks active AWS workloads + `2` self-dogfooded governance agents, a 9-control **ISO/IEC 42001 Annex A** matrix (`A.3`–`A.10`), EU AI Act risk tiers, 5 `X/N` readiness controls, and human `operator` compliance attestation.
   - **Pillar B (Audit & Runtime SLOs)**: Measures cold vs. warm crawl latency, SHA-256/ETag/`CodeSha256` cache hit rates, and `p50`/`p95` trace latency & error rates.
   - **Pillar C (Catalog-Verified FinOps)**: Computes verified savings on actual recorded spend using an external versioned pricing catalog (`backend/telemetry/pricing_catalog.json`) with explicit `pricing_status`—zero synthetic multipliers.
4. **Adversarial Hard-Mode Evaluation & Detection Quality UI**:
   - `backend/aws/seeder.py` provisions an adversarial `$0` estate (decoys, name traps, explicit-`Deny` IAM, code/layer-only Lambdas, ECS secrets/commands, SFN loops, hostile S3 manifests, and `SEED_SCALE` noise) with local git-ignored ground truth (`.truvanai/ground_truth.json`).
   - `scripts/eval_discovery.py` measures **100.0% Precision**, **94.7% Recall**, **97.3% F1**, and **100.0% Agentic & Risk-Tier accuracy**, served via `GET /api/detection-quality` (`eval/latest.json`) into the Overview **Detection Quality** panel.

---

## Production Architecture

```mermaid
flowchart LR
    subgraph S1["1 - AWS Estate (ap-southeast-2)"]
        S3["S3 Estate Bucket\n(Manifests, Guardrails, OTel)"]
        SSM["SSM Parameter Store\n(/truvanai/ai-workloads/*)"]
        CW["CloudWatch Logs\n(1k-Group Pagination, Multi-Stream\nDNS Egress & Bedrock Logs)"]
        Live["Live AWS APIs\n(Lambda Code/Layers, IAM Deny,\nECS Secrets/Cmd, SFN ASL Loops)"]
        EB["EventBridge Rule\n(CloudTrail AI Events)"]
        DLQ["SQS Dead-Letter Queue\n(14-day retention)"]
    end

    subgraph S2["2 - ECS Fargate & VPC Networking (Private Subnets)"]
        API["FastAPI Backend (:8000)\n(Auth/RBAC, ?async=true Jobs,\n/api/detection-quality, Webhook)"]
        Crawler["Discovery Crawler Agent\n(Parallel Wave 1+2, CodeSha256 &\nETag Cache, Concurrent Gemini)"]
        Observer["Observability Agent\n(OTel BatchSpanProcessor,\nWatermarks, Anomaly Detection)"]
        Eval["Bundled Eval Report\n(eval/latest.json)"]
        Migrate["One-Off ECS Migration Task\n(scripts/migrate.py)"]
        SM["AWS Secrets Manager\n(DB URL, Action & Webhook Tokens)"]
        NAT["NAT Gateway\n(Private Egress)"]
    end

    subgraph Ext["External LLM"]
        Gemini["Google Gemini API\n(gemini-3.5-flash-lite)"]
    end

    subgraph S3_DB["3 - VPC-Private Data Tier"]
        RDS[("Amazon RDS PostgreSQL 16\n(rds.force_ssl=1)\nai_registry · agent_telemetry\nbackground_jobs · watermarks")]
    end

    subgraph S4["4 - Edge & Executive Dashboard"]
        ALB["Application Load Balancer\n(idle_timeout = 300s)"]
        CF["CloudFront HTTPS\n(TLS Edge Front Door)"]
        UI["Vercel Dashboard\n(React 19 + TypeScript + Vite\nOverview + Detection Quality)"]
    end

    S3 & SSM & CW & Live --> Crawler
    S3 & CW --> Observer
    EB -->|"POST /api/events/aws-eventbridge"| CF
    EB -.->|"After 3 failed retries"| DLQ
    SM -.->|"Runtime Injection"| API
    SM -.->|"DB URL"| Migrate
    Eval --> API
    Crawler & Observer <--> API
    Crawler & Observer -->|"HTTPS"| NAT --> Gemini
    Migrate -->|"Out-of-Band DDL (5432)"| RDS
    API <-->|"SSL/TLS (5432)"| RDS
    API <--> ALB <--> CF <-->|"HTTPS + Bearer Auth"| UI

    classDef aws fill:#fef3c7,stroke:#d97706,color:#78350f,stroke-width:1.5px;
    classDef compute fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e,stroke-width:1.5px;
    classDef db fill:#dcfce7,stroke:#16a34a,color:#14532d,stroke-width:1.5px;
    classDef edge fill:#f3e8ff,stroke:#9333ea,color:#581c87,stroke-width:1.5px;
    classDef ext fill:#ffe4e6,stroke:#e11d48,color:#881337,stroke-width:1.5px;

    class S3,SSM,CW,Live,EB,DLQ aws;
    class API,Crawler,Observer,Eval,Migrate,SM,NAT compute;
    class RDS db;
    class ALB,CF,UI edge;
    class Gemini ext;
```

### How the Layers Work Together
1. **Collection & Eventing**: Scheduled/on-demand crawls and real-time EventBridge CloudTrail triggers (`CreateAgent`, `CreateFunction20150331`, `PutParameter`, `RegisterTaskDefinition`, `InvokeModel`) feed the Crawler and Observer agents using a least-privilege IAM Task Role ([infra/terraform/iam_policy.tf](infra/terraform/iam_policy.tf)).
2. **Compute & Persistence**: FastAPI runs on ECS Fargate in private subnets with `TRUVANAI_AUTO_MIGRATE=false` (migrations run out-of-band via one-off ECS tasks) and connects over enforced TLS (`rds.force_ssl=1`) to VPC-private RDS PostgreSQL 16.
3. **Edge & Dashboard**: CloudFront terminates HTTPS in front of the 300s-timeout ALB, serving the code-split React 19 dashboard hosted on Vercel (`Overview` + `Detection Quality`, `AI Registry`, `OTel Agent Traces`, and `Model-Fit Optimizer`).

---

## Key Engineering Challenges & Architectural Solutions

1. **Adversarial Shadow AI Detection & Scale Optimization**
   - *Challenge*: Sequential AWS probes + per-Lambda zip downloads caused `215.3s` warm crawls at `SEED_SCALE=100`, while naive name matching and unpaginated CloudWatch scans caused false positives (`openai-cost-report-exporter`, explicit-`Deny` IAM roles) and missed deep runtime signals.
   - *Solution*: Refactored `collect_live_aws_probes` into concurrent Wave 1 + Wave 2 pipelines with `CodeSha256`-deduplicated Lambda zip scanning over a `urllib3` keep-alive pool (`215.3s → 28.3s` warm crawl at 110 Lambdas), explicit-`Deny` IAM filtering, ASL cycle detection, and 1,000-group multi-stream CloudWatch sampling.
2. **Long-Running Multi-Service Crawls vs. Edge Timeouts & Multi-Replica State**
   - *Challenge*: Cold crawls across S3, SSM, CloudWatch, Lambda, ECS, Step Functions, and IAM exceed standard 60s HTTP timeouts, and in-memory job state breaks across container restarts or multiple workers.
   - *Solution*: Implemented PostgreSQL-backed `background_jobs` with `?async=true` (`HTTP 202`) polling, startup recovery for interrupted jobs, and a 300s ALB idle timeout fronted by CloudFront HTTPS.
3. **LLM Rate Limits & Warm-Crawl Latency**
   - *Challenge*: Per-workload Gemini classification and per-trace anomaly summarization hit free-tier RPM limits and added avoidable latency on unchanged AWS estates.
   - *Solution*: Concurrent micro-batched Gemini calls (`batch_size=5`) with deterministic heuristic fallback, paired with SHA-256 `evidence_hash` + `s3_etag_hash` + `CodeSha256` caching (`0` Gemini calls and `0` S3 manifest re-downloads on unchanged runs).
4. **Telemetry Double-Counting & Full-Table JSONB Scans**
   - *Challenge*: Traces carrying token counts on both parent `invoke_agent` and child `chat` spans double-counted cost and tokens, while naive ORM queries loaded `attributes_json` payloads into Python RAM.
   - *Solution*: Built trace-aware rollup reconciliation (`_resolve_trace_rollup`), `s3_ingestion_watermarks`, dialect-aware `ON CONFLICT` bulk span upserts, and SQL `GROUP BY` / `ILIKE` pushdown across all API endpoints.
5. **Fail-Closed Production Security & Least-Privilege AWS Discovery**
   - *Challenge*: Permissive dev defaults risk leaving production endpoints open, while overly broad IAM policies violate least privilege.
   - *Solution*: Enforced fail-closed startup in `TRUVANAI_ENV=production` (requiring OIDC/JWT or `TRUVANAI_ACTION_TOKEN` + `TRUVANAI_EVENTBRIDGE_SECRET`, disabling `/docs` and `/api/actions/seed-aws`), separated out-of-band Alembic migrations, and scoped the IAM Task Role policy in [infra/terraform/iam_policy.tf](infra/terraform/iam_policy.tf).

---

## Repository Structure

```text
truvanai/
├── backend/             # FastAPI API, Crawler & Observer agents, SQLAlchemy models, OTel & FinOps
├── frontend/            # React 19 + TypeScript + Vite + Tailwind v4 + Recharts dashboard
├── infra/terraform/     # ECS Fargate, ALB, CloudFront HTTPS, RDS PG16, Secrets Manager, IAM & EventBridge
├── alembic/             # Idempotent PostgreSQL schema migrations
├── eval/                # Baseline & phase evaluation reports (eval/latest.json bundled for UI)
├── scripts/             # migrate.py, seed_aws.py, teardown_aws.py, run_crawl.py, run_observe.py, eval_discovery.py
└── tests/               # 176 backend pytest tests + 16 frontend Vitest tests
```

---

## Quick Start & Verification

- **Local Docker Stack**: `docker compose up --build` (boots `postgres:16` → `migrate` → `api` on `:8000`).
- **Backend Lint & Tests**: `ruff check backend tests scripts` and `pytest -q` (`176` tests).
- **Frontend Checks**: In `frontend/`, `npm run typecheck && npm test && npm run build` (`16` Vitest tests).
- **Seed, Crawl, Observe & Eval**:
  ```bash
  python scripts/seed_aws.py
  python scripts/run_crawl.py --force
  python scripts/run_observe.py
  python scripts/eval_discovery.py --phase latest
  ```
- **Production Deployment**: See [infra/terraform/README.md](infra/terraform/README.md).
