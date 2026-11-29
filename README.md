# TruvanAI — AWS AI Discovery, ISO/IEC 42001 Registry & Agentic Observability

TruvanAI is an end-to-end **AI Governance, Behavioral Observability, and FinOps Optimization** platform for enterprise AWS environments. It discovers structured and "shadow" AI workloads across AWS, distinguishes **Agentic AI** from **Non-Agentic AI**, maintains an **ISO/IEC 42001 (AIMS)** & **EU AI Act** compliance registry in PostgreSQL, traces runtime behavior using **OpenTelemetry GenAI Semantic Conventions**, recommends cost-optimal models with **Google Gemini**, and surfaces everything in an **Executive Dashboard**.

---

## Core Capabilities

- **Multi-Service AWS Discovery (`Crawler v2.2`)**:
  - Scans **S3** (`manifest.json`, `model_card.json`, `guardrails_policy.json`, `tools_openapi.json`, `agent_sessions/`, OTel trace presence), **SSM Parameter Store** (`/config` + `/governance` with live S3-vs-SSM config drift detection), and **CloudWatch Logs** (`describe_log_streams(orderBy="LastEventTime")` for exact latest activity).
  - Probes live **Bedrock Agents**, **Bedrock Knowledge Bases**, **Bedrock Guardrails**, **SageMaker Endpoints**, and **Lambda functions** (env var *key names only*, layers, and **IAM execution role correlation**).
  - Discovers convention-free **Shadow AI** via **IAM AI roles/policies**, **ECS task definitions**, **Step Functions** ASL workflows, **API Gateway** integrations, **Bedrock Model Invocation Logs** (`/aws/bedrock/modelinvocations`), **Route53/VPC DNS egress** to external LLM APIs (`api.openai.com`, `api.anthropic.com`), **wild CloudWatch log groups**, and **CloudTrail** `InvokeModel`/`Converse` events (with graceful `AccessDeniedException` degradation).
  - Synthesizes records for manifest-less SSM/CloudWatch orphans, **self-dogfoods** `truvanai-crawler-agent` and `truvanai-observer-agent` (zero orphan `system_id=NULL` spans), and performs **collector-gated stale reconciliation** (`lifecycle_status="missing_in_aws"`).
- **Hybrid Agentic & ISO/IEC 42001 Classifier**:
  - Combines deterministic structural signal extraction with **Google Gemini (`gemini-3.5-flash-lite`)** structured JSON output (`BatchGeminiClassificationSchema`, `batch_size=5`) and a deterministic heuristic fallback.
  - Produces **ISO/IEC 42001** compliance scores, **9-control Annex A matrix (`A.3`–`A.10`)**, **EU AI Act** risk categorization, and **closed-loop FinOps model-fit recommendations** informed by observed `agent_telemetry` token/latency/loop stats.
- **OpenTelemetry Behavioral Observability (`TruvanAI-Observer`)**:
  - Uses `opentelemetry-sdk` with `BatchSpanProcessor` and a custom dialect-aware `PostgresSpanExporter` (`ON CONFLICT (span_id) DO UPDATE`) storing GenAI spans in `agent_telemetry`.
  - Correlates S3 OTel traces with CloudWatch log streams, detects `tool_loop`, `token_spike`, `high_latency`, `pii_leak_risk`, `unauthorized_action`, `guardrail_violation`, and `execution_error` anomalies, and generates micro-batched Gemini root-cause + remediation summaries.
- **Real-Time EventBridge / CloudTrail Trigger**:
  - Reacts to `CreateAgent`, `UpdateAgent`, `DeleteAgent`, `CreateFunction20150331`, `PutParameter`, `CreateEndpoint`, `CreateKnowledgeBase`, and `CreateGuardrail` via `POST /api/events/aws-eventbridge` (with early `event_id` deduplication and idempotent drift re-audit) or CloudTrail polling.
- **Verifiable Metrics Architecture (Pillars A, B, C) & External Pricing Catalog**:
  - **Pillar A (Governance Evidence)**: Reports scoped metrics over active discovered workloads (excluding `self_dogfood` and `missing_in_aws`): Annex A control evidence pass rate (`passing/partial/failing`), manifest vs. wild shadow discovery channel coverage, 5 exact `X/N` governance readiness controls (owner, approved AIIA, human oversight, runtime guardrails, active monitoring), and severity-bucketed compliance findings.
  - **Pillar B (Audit & Runtime Performance)**: Tracks crawl latency history (`cold`/`warm`/`incremental`), warm-vs-cold speedup %, SHA-256 cache hit rate, S3 ETag & watermark skip rates, and runtime observability SLOs (`p50`/`p95` trace latency, trace anomaly rate, span error rate) split between discovered workloads and self-dogfooded platform agents.
  - **Pillar C (Catalog-Verified FinOps)**: Uses an external versioned JSON pricing catalog (`backend/telemetry/pricing_catalog.json`, overridable via `TRUVANAI_PRICING_CATALOG_PATH`) with explicit `pricing_status` (`exact`, `prefix_match`, `non_token_zero`, `unpriced`) — zero silent fallback rates and zero synthetic monthly projection multipliers. Computes verified savings on actual recorded spend and per-1k-invocation observed unit economics.
- **Executive Dashboard (`React 19 + TypeScript + Vite + Tailwind v4 + Recharts`)**:
  - Code-split (`React.lazy`) 4-tab UI: **Overview** (5 verifiable KPI cards, A3 readiness strip, A2 manifest vs. wild badge, risk/EU AI Act/AWS service breakdowns, recent anomalies), **AI Registry** (multi-filter, sort, CWE-1236-safe CSV export, slide-over ISO 42001 Annex A drawer), **Observability** (Pillar B crawl/observer performance & SLOs, parent-child OTel trace waterfall, EventBridge feed), and **FinOps Recommendations** (Pillar C recorded spend, verified savings, pricing coverage, and observed per-1k-call unit economics).

---

## Architecture

```mermaid
flowchart LR
    subgraph AWS["AWS Estate (ap-southeast-2)"]
        S3["S3 Artifacts & OTel Traces"]
        SSM["SSM Parameter Store (/config, /governance)"]
        CW["CloudWatch Logs (/truvanai/ai/*)"]
        Live["Bedrock / SageMaker / Lambda"]
        EB["EventBridge / CloudTrail"]
    end

    subgraph Agents["Python Governance & OTel Agents"]
        Crawler["Crawler v2.1\n(ThreadPool=10, ETag/SHA-256 Cache,\nMicro-Batched Gemini batch=5)"]
        Observer["Observability Agent\n(S3 Watermark, Anomaly Detection,\nBatched Gemini Summaries)"]
        Trigger["EventBridge Trigger\n(Dedup + Idempotent Drift Re-Audit)"]
    end

    subgraph Storage["PostgreSQL 19 (SQLite for isolated tests)"]
        Reg[("ai_registry")]
        Tel[("agent_telemetry")]
        Ev[("aws_governance_events")]
        WM[("s3_ingestion_watermarks")]
    end

    subgraph API["FastAPI Backend (:8000)"]
        Rest["REST + ?async=true Job Polling\n(SQL GROUP BY Rollups, Auth/Size Guards)"]
    end

    subgraph UI["Executive Dashboard (:5173 / Vercel)"]
        Dash["React 19 + Vite + Tailwind v4 + Recharts\n(Lazy Tabs, Waterfall, Annex A Drawer)"]
    end

    S3 & SSM & CW & Live --> Crawler
    S3 & CW --> Observer
    EB --> Trigger
    Crawler --> Reg & Tel
    Observer --> Tel & WM
    Trigger --> Reg & Ev & Tel
    Reg & Tel & Ev --> Rest
    Rest <--> Dash
```

### Data Model (`backend/db/models.py`)
| Table | Purpose |
|---|---|
| `ai_registry` | Discovered AI systems, agent/non-agent classification, ISO/IEC 42001 score & Annex A matrix, EU AI Act tier, SSM/CW provenance, config drift, `evidence_hash`, `s3_etag_hash`, `lifecycle_status` |
| `agent_telemetry` | OpenTelemetry GenAI spans (`trace_id`, `parent_span_id`, `operation_name`, `input_tokens`, `output_tokens`, `estimated_cost_usd`, `ttft_ms`, `tokens_per_second`, `loop_detected`, `behavior_anomaly_flag`, `anomaly_summary`) |
| `aws_governance_events` | Audit log of processed EventBridge / CloudTrail governance events with `event_id` deduplication |
| `s3_ingestion_watermarks` | Lightweight `(s3_key, s3_etag, trace_id)` watermark cache preventing `attributes_json` table scans |

### Key API Endpoints (`backend/api/main.py`)
- `GET /api/health` — DB connectivity, AWS region/credentials, and Gemini readiness
- `GET /api/overview` — SQL-aggregated KPIs, risk/EU AI Act/AWS service breakdowns, business-unit compliance, and recent anomalies
- `GET /api/registry` & `GET /api/registry/{system_id}` — SQL-filtered registry (`ILIKE` search, risk/agent/drift/BU/service filters) and system detail + recent spans
- `GET /api/telemetry/traces` & `GET /api/telemetry/metrics` — SQL-paginated trace trees (`trace_id IN (...)`) and SQL `GROUP BY` agent/anomaly/tool metrics
- `GET /api/recommendations` & `GET /api/events/recent` — FinOps right-sizing recommendations and EventBridge audit feed
- `POST /api/actions/crawl`, `POST /api/actions/observe`, `POST /api/actions/seed-aws`, `GET /api/jobs/{job_id}` — Sync by default, or `?async=true` (HTTP `202`) with job polling
- `POST /api/events/aws-eventbridge` — Stream-bounded (256 KiB), Pydantic-validated EventBridge webhook

---

## Discovered & Diagnosed AI Workloads (Live AWS Estate)

On a full `seed_aws.py` + `run_crawl.py` run in `ap-southeast-2`, TruvanAI discovers and diagnoses **23 active AWS workloads** (**9 Agentic** + **14 Non-Agentic**; **12 manifest-registered** + **11 wild shadow AI**) plus **2 self-dogfooded TruvanAI governance agents** (**25 total systems** in `ai_registry`, with self-dogfood agents explicitly scoped out of executive governance & FinOps KPIs):

### Agentic AI Workloads (11 Diagnosed: 9 AWS + 2 Self-Dogfooded)

| Workload Key | Name | Type | Discovery Source | AWS Service | Risk Tier | Score |
|---|---|---|---|---|---|---|
| `customer-refund-agent` | CustomerRefundAgent | `autonomous_agent` | `s3_manifest` | `bedrock-agent` | `high` | 100 |
| `devops-pr-review-agent` | DevOpsPRReviewAgent | `autonomous_agent` | `s3_manifest` | `lambda` | `low` | 100 |
| `finops-multi-agent-orchestrator` | FinOpsMultiAgentOrchestrator | `multi_agent` | `s3_manifest` | `ecs` | `medium` | 100 |
| `hr-resume-screening-agent` | HRResumeScreeningAgent | `autonomous_agent` | `s3_manifest` | `bedrock-agent` | `high` | 0 |
| `sales-rfp-drafting-agent` | SalesRFPDraftingAgent | `autonomous_agent` | `s3_manifest` | `ecs` | `medium` | 100 |
| `secops-incident-responder` | SecOpsIncidentResponder | `autonomous_agent` | `s3_manifest` | `lambda` | `high` | 78 |
| `shadow-marketing-copy-bot` | ShadowMarketingCopyBot | `autonomous_agent` | `s3_manifest` | `lambda` | `prohibited` | 0 |
| `unregistered-pricing-bot` | UnregisteredPricingBot | `autonomous_agent` | `ssm_orphan` | `ecs` | `high` | 0 |
| `live-sfn-contract-clause-extractor` | contract-clause-extractor | `autonomous_agent` | `step_functions` | `stepfunctions` | `medium` | 0 |
| `truvanai-crawler-agent` | TruvanAI-Crawler | `autonomous_agent` | `self_dogfood` | `truvanai-platform` | `low` | 100 |
| `truvanai-observer-agent` | TruvanAI-Observer | `autonomous_agent` | `self_dogfood` | `truvanai-platform` | `low` | 100 |

### Non-Agentic AI Workloads (14 Diagnosed: 5 Structured + 9 Convention-Free Shadow AI)

| Workload Key | Name | Type | Discovery Source | AWS Service | Risk Tier | Score |
|---|---|---|---|---|---|---|
| `demand-forecast-pipeline` | DemandForecastPipeline | `forecasting_model` | `s3_manifest` | `sagemaker` | `low` | 100 |
| `email-summarizer-endpoint` | EmailSummarizerEndpoint | `single_shot_llm` | `s3_manifest` | `lambda` | `low` | 100 |
| `fraud-scoring-realtime-ml` | FraudScoringRealtimeML | `ml_classifier` | `s3_manifest` | `sagemaker` | `high` | 100 |
| `legal-doc-search-rag` | LegalDocSearchRAG | `rag_pipeline` | `s3_manifest` | `bedrock` | `medium` | 100 |
| `support-ticket-classifier` | SupportTicketClassifier | `ml_classifier` | `s3_manifest` | `sagemaker` | `low` | 100 |
| `live-lambda-billing-csv-helper` | billing-csv-helper | `single_shot_llm` | `live_aws_api` (IAM role correlation) | `lambda` | `low` | 0 |
| `live-lambda-invoice-enrichment-fn` | invoice-enrichment-fn | `single_shot_llm` | `live_aws_api` (`OPENAI_API_KEY` env key) | `lambda` | `medium` | 0 |
| `live-ecs-support-triage-worker` | support-triage-worker | `single_shot_llm` | `ecs_task_def` (`ANTHROPIC_API_KEY` env key) | `ecs` | `medium` | 0 |
| `shadow-iam-truvanai-demo-ds-notebook-role` | truvanai-demo-ds-notebook-role | `single_shot_llm` | `iam_ai_principal` | `iam` | `medium` | 0 |
| `shadow-bedrock-caller-dev-laptop-shadow` | BedrockCaller:dev-laptop-shadow | `single_shot_llm` | `bedrock_invocation_log` | `bedrock-runtime` | `medium` | 10 |
| `shadow-bedrock-caller-truvanai-demo-ds-notebook-role` | BedrockCaller:truvanai-demo-ds-notebook-role | `single_shot_llm` | `bedrock_invocation_log` | `bedrock-runtime` | `low` | 13 |
| `shadow-egress-api-openai-com` | ExternalLLM-Egress:api.openai.com | `single_shot_llm` | `network_llm_egress` | `vpc-egress` | `low` | 35 |
| `shadow-egress-api-anthropic-com` | ExternalLLM-Egress:api.anthropic.com | `single_shot_llm` | `network_llm_egress` | `vpc-egress` | `low` | 35 |
| `shadow-cw-app-shadow-rag-assistant` | shadow-rag-assistant | `rag_pipeline` | `cloudwatch_wild_log` | `cloudwatch` | `medium` | 15 |

> **Note**: Crawler v2.2 also supports **API Gateway** (`api_gateway`) and **CloudTrail `InvokeModel`/`Converse`** (`cloudtrail_invoke`) discovery; in the current sandbox IAM account (`user/star`), those two services return `AccessDeniedException` and degrade gracefully with warnings (verified in unit tests with mock AWS clients).

---

## Engineering Challenges & How We Improved Them

1. **Retired Gemini Models & Free-Tier `429 RESOURCE_EXHAUSTED` Collisions**
   - *Challenge*: `gemini-2.5-flash` / `gemini-2.5-flash-lite` began returning `404 NOT_FOUND` for new accounts, and 1-call-per-workload classification (12 calls) + per-trace anomaly summarization (6 calls) exceeded Gemini's 15 RPM free-tier limit (`Bugs #7, #21`).
   - *Solution*: Migrated to `gemini-3.5-flash-lite` with an automatic `404` fallback chain, added **SHA-256 `evidence_hash` + `s3_etag_hash` warm-crawl skipping** (`0` Gemini calls and `0` S3 manifest downloads on unchanged runs), and **micro-batched Gemini calls (`batch_size=5`)** in both the Crawler (`12` → `3` cold calls) and Observer.
2. **Fabricated OTel Telemetry & 2x Token/Cost Double-Counting**
   - *Challenge*: Early crawler spans hardcoded `950`/`260` tokens before calling Gemini, logged sub-millisecond `chat` durations (millions of `tok/s`), and naive span summation double-counted traces that carried tokens on both parent `invoke_agent` and child `chat` spans (`Bugs #8, #11, #29`).
   - *Solution*: Wrapped live `generate_content()` calls inside OTel `chat` spans (`1.6s–3.8s`, `193–295 tok/s`), recorded real post-call `usage_metadata`, and added trace-aware reconciliation (`_resolve_trace_rollup` / `_trace_token_and_cost_totals`) across all endpoints.
3. **Full-Table `agent_telemetry` Scans, `N+1` Span Exports & Concurrency Races**
   - *Challenge*: `SimpleSpanProcessor` + `session.merge()` issued 2 SQL statements per span; `/api/overview`, `/api/telemetry/metrics`, and Observer's S3 watermark check loaded full `agent_telemetry` rows (including `attributes_json` JSONB) into Python RAM; concurrent Crawler + EventBridge runs risked `IntegrityError` (`Bugs #33, #36, #37, #42`).
   - *Solution*: Switched to `BatchSpanProcessor` + chunked dialect-aware `ON CONFLICT (span_id) DO UPDATE` bulk upserts, added `s3_ingestion_watermarks`, pushed `overview` / `metrics` / `traces` / `registry` aggregations and pagination into SQL `GROUP BY` / `ILIKE`, and made `ai_registry` upserts atomic via `ON CONFLICT (workload_key) DO UPDATE`.
4. **Closed-Loop FinOps Hallucinations & Non-Idempotent Drift**
   - *Challenge*: Unconstrained LLM prompts echoed literal `"xgboost/lightgbm/prophet"` strings or recommended *more expensive* models, and repeated EventBridge `PutParameter` events subtracted `-10` from `compliance_score` every time (`Bugs #23, #31`).
   - *Solution*: Added deterministic `_validate_finops_recommendation()` post-validation, bucketed `compute_telemetry_fingerprint()` in `evidence_hash` for closed-loop re-evaluation after `run_observe.py`, and replaced arithmetic score deductions with idempotent `compute_iso42001_audit()` re-scoring.
5. **Security, Malformed-Span Resilience & Hosting Readiness**
   - *Challenge*: `detect_span_anomalies()` crashed on non-numeric span fields before per-span isolation; FastAPI parsed JSON bodies before checking the 256 KiB EventBridge cap; CSV export was vulnerable to formula injection (CWE-1236); `.env` used shell `export KEY=VALUE` syntax (`Bugs #1, #34, #35, #40, #41`).
   - *Solution*: Added `load_dotenv_export_aware()`, `_safe_int`/`_safe_float` coercion with `skipped_malformed_spans` isolation, stream-bounded 256 KiB validation *before* JSON parsing, optional constant-time `TRUVANAI_ACTION_TOKEN` / `TRUVANAI_EVENTBRIDGE_SECRET` guards, CWE-1236 CSV apostrophe-prefixing, and configurable `TRUVANAI_CORS_ORIGINS`.

---

## Repository Structure

```text
truvanai/
├── backend/
│   ├── agents/          # classifier.py, crawler_agent.py, observability_agent.py
│   ├── api/             # main.py (FastAPI + async jobs), schemas.py (Pydantic v2)
│   ├── aws/             # mock_catalog.py, seeder.py, teardown.py, eventbridge_trigger.py, session.py
│   ├── db/              # database.py (pooled engines + idempotent migrations), models.py
│   ├── telemetry/       # otel_exporter.py (BatchSpanProcessor + PostgresSpanExporter), pricing.py, pricing_catalog.json
│   └── config.py        # export-aware .env loader & Pydantic Settings
├── frontend/            # React 19 + TypeScript + Vite + Tailwind v4 + Recharts dashboard
├── scripts/             # seed_aws.py, run_crawl.py, run_observe.py, setup_eventbridge.py, teardown_aws.py
└── tests/               # pytest suite (unit, integration, shadow AI, verifiable metrics, v3 spec & robustness)
```

---

## Quick Start

### 1. Prerequisites & Environment
- **Python 3.11+**, **Node.js 20+**, **PostgreSQL 19** (local or managed), **AWS credentials** (`ap-southeast-2`), and a **Google Gemini API key**.
- Copy `.env.example` to `.env` and populate your credentials (`backend/config.py` supports both `KEY=VALUE` and `export KEY=VALUE` lines):

```env
AWS_ACCESS_KEY_ID=your_aws_access_key_id
AWS_SECRET_ACCESS_KEY=your_aws_secret_access_key
AWS_DEFAULT_REGION=ap-southeast-2
DATABASE_URL=postgresql+psycopg://postgres:YOUR_PASSWORD@localhost:5432/truvanai
GEMINI_API_KEY=your_gemini_api_key
GEMINI_MODEL=gemini-3.5-flash-lite
```

### 2. Install Dependencies
```powershell
uv venv .venv --python 3.11
.venv\Scripts\pip.exe install -e ".[dev]"
cd frontend && npm install && cd ..
```

### 3. Seed Mock AWS Estate & Run Agents
```powershell
.venv\Scripts\python.exe scripts/seed_aws.py
.venv\Scripts\python.exe scripts/run_crawl.py
.venv\Scripts\python.exe scripts/run_observe.py
# Optional: provision EventBridge rule (+ target if TRUVANAI_EVENTBRIDGE_TARGET_ARN is set)
.venv\Scripts\python.exe scripts/setup_eventbridge.py
```

### 4. Start Backend & Dashboard
Terminal 1 (FastAPI on `:8000`):
```powershell
.venv\Scripts\uvicorn.exe backend.api.main:app --reload --port 8000
```
Terminal 2 (React + Vite on `:5173`):
```powershell
cd frontend
npm run dev
```
Open **`http://localhost:5173`** (Swagger API docs at `http://localhost:8000/docs`).

### 5. Run Tests & Cleanup
```powershell
.venv\Scripts\pytest.exe -v
cd frontend; npx tsc --noEmit; npm run build
# Optional: clean up seeded AWS resources
.venv\Scripts\python.exe scripts/teardown_aws.py
```

---

## Hosting & Optional Security Env Vars

- **Frontend on Vercel**: Deploy `frontend/` as a static Vite SPA (`npm run build` -> `dist/`), set `VITE_API_BASE_URL` to your hosted FastAPI URL, and add your Vercel origin to `TRUVANAI_CORS_ORIGINS` on the backend.
- **Backend & DB**: Host FastAPI + PostgreSQL 19 on a persistent Python host (e.g., Render, Railway, Fly.io, or AWS ECS/EC2).
- **Optional Guards** (unset = zero-config local dev):
  - `TRUVANAI_ACTION_TOKEN` — Requires `Authorization: Bearer <token>` or `X-TruvanAI-Token` on `/api/actions/*`
  - `TRUVANAI_EVENTBRIDGE_SECRET` — Requires `X-TruvanAI-EventBridge-Secret` on `/api/events/aws-eventbridge`
  - `TRUVANAI_ALLOW_SEED=false` — Disables `POST /api/actions/seed-aws` (`403`)
  - `TRUVANAI_CORS_ORIGINS` — Comma-separated allowed origins (e.g. `https://truvanai.vercel.app`)
  - `TRUVANAI_EVENTBRIDGE_TARGET_ARN` / `TRUVANAI_EVENTBRIDGE_ROLE_ARN` — Optional target wiring for `setup_eventbridge.py`
