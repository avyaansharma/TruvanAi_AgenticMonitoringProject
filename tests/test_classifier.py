"""Tests for Hybrid Agentic vs Non-Agentic Classifier, ISO 42001 Audit & Model Recommendations."""

from __future__ import annotations

from types import SimpleNamespace

from backend.agents.classifier import classify_and_recommend
from backend.aws.mock_catalog import build_mock_workloads
from backend.config import Settings


def test_classifier_separates_all_7_agents_from_5_non_agents(test_settings):
    workloads = build_mock_workloads("123456789012", "ap-southeast-2")
    assert len(workloads) == 12

    expected_agents = {
        "customer-refund-agent": True,
        "secops-incident-responder": True,
        "sales-rfp-drafting-agent": True,
        "devops-pr-review-agent": True,
        "hr-resume-screening-agent": True,
        "finops-multi-agent-orchestrator": True,
        "shadow-marketing-copy-bot": True,
        "support-ticket-classifier": False,
        "legal-doc-search-rag": False,
        "email-summarizer-endpoint": False,
        "demand-forecast-pipeline": False,
        "fraud-scoring-realtime-ml": False,
    }

    results = {}
    for w in workloads:
        ev = {
            "manifest": w["manifest"],
            "model_card": w.get("model_card"),
            "guardrails_policy": w.get("guardrails_policy"),
            "tools_openapi": w.get("tools_openapi"),
            "session_state": w.get("session_state"),
            "otel_traces": w.get("otel_traces", []),
        }
        res = classify_and_recommend(ev, test_settings)
        results[w["workload_key"]] = res
        assert res["is_agent"] is expected_agents[w["workload_key"]], w["workload_key"]
        assert set(res["iso42001_controls_matrix"].keys()) == {
            "A.3",
            "A.4.3",
            "A.4.5",
            "A.4.6",
            "A.5",
            "A.6.2",
            "A.7",
            "A.9",
            "A.10",
        }

    # Multi-agent FinOps orchestrator detected cleanly
    assert results["finops-multi-agent-orchestrator"]["ai_type"] == "multi_agent"

    # Shadow AI agent intentionally lacks owner, AIIA, guardrails, oversight, monitoring
    shadow = results["shadow-marketing-copy-bot"]
    assert shadow["risk_tier"] == "prohibited"
    assert shadow["eu_ai_act_category"] == "unacceptable"
    assert shadow["compliance_score"] <= 15
    assert shadow["iso42001_controls_matrix"]["A.3"]["status"] == "fail"

    # HR agent intentionally lacks AIIA & human oversight -> low compliance score & critical gaps
    hr = results["hr-resume-screening-agent"]
    assert hr["compliance_score"] <= 40
    assert any("A.5" in g["clause"] for g in hr["compliance_gaps"])
    assert any("A.4.6" in g["clause"] for g in hr["compliance_gaps"])

    # Over-provisioned Opus endpoints should recommend unified gemini-3.5-flash-lite
    email = results["email-summarizer-endpoint"]
    assert email["recommended_model"] == "gemini-3.5-flash-lite"
    assert email["estimated_cost_savings_pct"] >= 95.0

    # Classical ML (XGBoost & LightGBM) should stay classical ML with 0% LLM savings
    for ml_key in ("support-ticket-classifier", "fraud-scoring-realtime-ml"):
        ml = results[ml_key]
        assert ml["ai_type"] == "ml_classifier"
        assert ml["estimated_cost_savings_pct"] == 0.0
        assert ml["llm_telemetry"]["input_tokens"] == 0
        assert ml["llm_telemetry"]["output_tokens"] == 0


def test_gemini_deprecated_404_auto_fallback_and_non_agent_autonomy_guardrail():
    calls = []

    class FakeModels:
        def generate_content(self, *, model, contents, config):
            calls.append(model)
            if model == "gemini-retired-model":
                raise RuntimeError("404 NOT_FOUND: models/gemini-retired-model is no longer available")
            return SimpleNamespace(
                text=(
                    '{"is_agent": false, "ai_type": "single_shot_llm", '
                    '"autonomy_level": "fully_autonomous", "classification_confidence": 0.95, '
                    '"classification_rationale": "Stateless summarizer.", "risk_tier": "low", '
                    '"eu_ai_act_category": "minimal_risk", '
                    '"recommended_model": "gemini-3.5-flash-lite", '
                    '"recommendation_rationale": "Cheaper and faster.", '
                    '"estimated_cost_savings_pct": 98.0, "task_complexity_tier": "simple", '
                    '"additional_compliance_gaps": []}'
                ),
                model_version="gemini-3.5-flash-lite-001",
                usage_metadata=SimpleNamespace(prompt_token_count=412, candidates_token_count=128),
            )

    fake_client = SimpleNamespace(models=FakeModels())
    cfg = Settings(gemini_api_key="test-key", gemini_model="gemini-retired-model")
    workloads = build_mock_workloads("123456789012", "ap-southeast-2")
    email_w = next(w for w in workloads if w["workload_key"] == "email-summarizer-endpoint")

    res = classify_and_recommend(
        {"manifest": email_w["manifest"], "otel_traces": email_w["otel_traces"]},
        cfg,
        genai_client=fake_client,
    )

    assert calls == ["gemini-retired-model", "gemini-3.5-flash-lite"]
    assert res["classification_source"] == "gemini"
    assert res["autonomy_level"] == "human_in_loop"
    assert res["llm_telemetry"]["request_model"] == "gemini-3.5-flash-lite"
    assert res["llm_telemetry"]["response_model"] == "gemini-3.5-flash-lite-001"
    assert res["llm_telemetry"]["input_tokens"] == 412
    assert res["llm_telemetry"]["output_tokens"] == 128
    assert res["llm_telemetry"]["model_auto_migrated_from"] == "gemini-retired-model"
