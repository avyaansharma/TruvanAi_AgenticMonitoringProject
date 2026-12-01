"""Unit tests for the hardened discovery heuristics, Lambda inspection caching, and quality report."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from backend.agents import crawler_helpers as ch
from backend.api.detection_quality import load_detection_report
from backend.api.main import create_app


@pytest.fixture(autouse=True)
def _clear_caches() -> None:
    ch.clear_lambda_inspection_caches()
    yield
    ch.clear_lambda_inspection_caches()


def _zip_bytes(files: Dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


# ---------------------------------------------------------------- IAM policy evaluation


def _policy(*statements: Dict[str, Any]) -> Dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def test_explicit_deny_wildcard_cancels_allow() -> None:
    doc = _policy(
        {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": "*"},
        {"Effect": "Deny", "Action": "bedrock:*", "Resource": "*"},
    )
    assert ch._extract_ai_actions_from_policy_doc(doc) == []


def test_resource_scoped_deny_does_not_cancel_allow() -> None:
    doc = _policy(
        {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": "*"},
        {"Effect": "Deny", "Action": "bedrock:InvokeModel", "Resource": "arn:aws:bedrock:us-east-1::foundation-model/x"},
    )
    assert ch._extract_ai_actions_from_policy_doc(doc) == ["bedrock:InvokeModel"]


def test_allow_without_deny_is_detected() -> None:
    doc = _policy({"Effect": "Allow", "Action": ["bedrock:InvokeModel", "s3:GetObject"], "Resource": "*"})
    assert ch._extract_ai_actions_from_policy_doc(doc) == ["bedrock:InvokeModel"]


def test_readonly_bedrock_actions_are_not_ai_use() -> None:
    doc = _policy({"Effect": "Allow", "Action": ["bedrock:List*", "bedrock:Get*"], "Resource": "*"})
    assert ch._extract_ai_actions_from_policy_doc(doc) == []


@pytest.mark.parametrize("action", ["comprehend:DetectSentiment", "rekognition:DetectLabels", "textract:AnalyzeDocument"])
def test_managed_ai_service_actions_are_detected(action: str) -> None:
    doc = _policy({"Effect": "Allow", "Action": action, "Resource": "*"})
    assert ch._extract_ai_actions_from_policy_doc(doc) == [action]


# ---------------------------------------------------------------- Lambda metadata


def test_name_only_match_is_not_flagged() -> None:
    fn = {"FunctionName": "openai-cost-report-exporter", "Description": "Exports vendor billing CSVs"}
    is_ai, markers = ch._inspect_lambda_for_ai(fn)
    assert is_ai is False and markers == []


@pytest.mark.parametrize("key", ["MODEL_NAME", "LLM_BASE_URL", "OPENAI_API_KEY"])
def test_llm_env_key_names_are_flagged(key: str) -> None:
    fn = {"FunctionName": "fn-8f3a2c", "Environment": {"Variables": {key: "x"}}}
    is_ai, markers = ch._inspect_lambda_for_ai(fn)
    assert is_ai is True and markers == [f"env_key:{key}"]


def test_tools_connected_string_is_split_not_exploded() -> None:
    assert ch._extract_tools_from_evidence({"manifest": {"tools_connected": "search, calculator"}}) == [
        "search",
        "calculator",
    ]
    assert ch._extract_tools_from_evidence({"manifest": {"tools_connected": 42}}) == []


# ---------------------------------------------------------------- Step Functions loops


def _asl(states: Dict[str, Any], start: str) -> str:
    return json.dumps({"StartAt": start, "States": states})


def test_linear_state_machine_is_not_agentic() -> None:
    asl = _asl(
        {
            "A": {"Type": "Pass", "Next": "B"},
            "B": {"Type": "Task", "Resource": "arn:aws:states:::bedrock:invokeModel", "End": True},
        },
        "A",
    )
    assert ch._asl_has_agent_loop(asl) is False


def test_choice_loop_back_to_model_state_is_agentic() -> None:
    asl = _asl(
        {
            "Reason": {"Type": "Task", "Resource": "arn:aws:states:::bedrock:invokeModel", "Next": "Check"},
            "Check": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.done", "BooleanEquals": False, "Next": "Reason"}],
                "Default": "Done",
            },
            "Done": {"Type": "Succeed"},
        },
        "Reason",
    )
    assert ch._asl_has_agent_loop(asl) is True


def test_invoke_agent_is_agentic_and_invalid_json_is_not() -> None:
    assert ch._asl_has_agent_loop('{"x": "arn:aws:states:::bedrock:invokeAgent"}') is True
    assert ch._asl_has_agent_loop("not json") is False


# ---------------------------------------------------------------- Lambda package inspection + caching


class _FakeLambda:
    def __init__(self, zbytes: bytes, code_size: int = 100) -> None:
        self.zbytes = zbytes
        self.code_size = code_size
        self.get_function_calls = 0
        self.get_layer_calls = 0
        self.fail = False

    def get_function(self, FunctionName: str) -> Dict[str, Any]:
        self.get_function_calls += 1
        if self.fail:
            raise RuntimeError("boom")
        return {"Configuration": {"CodeSize": self.code_size}, "Code": {"Location": "https://example.invalid/code.zip"}}

    def get_layer_version_by_arn(self, Arn: str) -> Dict[str, Any]:
        self.get_layer_calls += 1
        return {"Content": {"CodeSize": 100, "Location": "https://example.invalid/layer.zip"}}


def test_code_scan_detects_bedrock_runtime_call(monkeypatch: pytest.MonkeyPatch) -> None:
    lam = _FakeLambda(_zip_bytes({"lambda_function.py": "import boto3\nboto3.client('bedrock-runtime')\n"}))
    monkeypatch.setattr(ch, "_download_zip_bytes", lambda url, timeout=5.0: lam.zbytes)
    assert ch._inspect_lambda_code_zip(lam, "email-sorter", "sha-1") == ["code:bedrock-runtime"]


def test_code_scan_is_cached_per_code_sha(monkeypatch: pytest.MonkeyPatch) -> None:
    lam = _FakeLambda(_zip_bytes({"lambda_function.py": "def handler(e, c):\n    return 1\n"}))
    monkeypatch.setattr(ch, "_download_zip_bytes", lambda url, timeout=5.0: lam.zbytes)
    assert ch._inspect_lambda_code_zip(lam, "svc-001", "sha-1") == []
    assert ch._inspect_lambda_code_zip(lam, "svc-001", "sha-1") == []
    assert lam.get_function_calls == 1  # second call served from cache
    ch._inspect_lambda_code_zip(lam, "svc-001", "sha-2")  # code changed -> re-inspect
    assert lam.get_function_calls == 2


def test_code_scan_failures_are_not_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    lam = _FakeLambda(b"")
    lam.fail = True
    assert ch._inspect_lambda_code_zip(lam, "svc-001", "sha-1") == []
    lam.fail = False
    lam.zbytes = _zip_bytes({"lambda_function.py": "from openai import OpenAI\n"})
    monkeypatch.setattr(ch, "_download_zip_bytes", lambda url, timeout=5.0: lam.zbytes)
    result = ch._inspect_lambda_code_zip(lam, "svc-001", "sha-1")
    assert "code:from openai" in result  # earlier transient failure was not cached


def test_oversized_package_is_skipped_but_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    lam = _FakeLambda(b"", code_size=10_000_000)
    monkeypatch.setattr(ch, "_download_zip_bytes", lambda *a, **k: pytest.fail("must not download"))
    assert ch._inspect_lambda_code_zip(lam, "big", "sha-1") == []
    assert ch._inspect_lambda_code_zip(lam, "big", "sha-1") == []
    assert lam.get_function_calls == 1


def test_layer_scan_detects_ai_packages_and_caches(monkeypatch: pytest.MonkeyPatch) -> None:
    lam = _FakeLambda(b"")
    layer_zip = _zip_bytes({"python/openai/__init__.py": "", "python/langchain/__init__.py": ""})
    monkeypatch.setattr(ch, "_download_zip_bytes", lambda url, timeout=5.0: layer_zip)
    arn = "arn:aws:lambda:ap-southeast-2:123456789012:layer:common-libs-v3:1"
    assert ch._inspect_lambda_layer_zip(lam, arn) == ["layer_pkg:langchain", "layer_pkg:openai"]
    assert ch._inspect_lambda_layer_zip(lam, arn) == ["layer_pkg:langchain", "layer_pkg:openai"]
    assert lam.get_layer_calls == 1


# ---------------------------------------------------------------- Detection quality report


def _report() -> Dict[str, Any]:
    return {
        "phase": "t",
        "generated_at": "2026-11-30T00:00:00+00:00",
        "expected_positives": 4,
        "expected_negatives": 2,
        "expected_ambiguous": 0,
        "overall": {"tp": 3, "fp": 1, "fn": 1, "precision": 0.75, "recall": 0.75, "f1": 0.75},
        "per_tier": {"tier_0": {"tp": 3, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}},
        "agentic_accuracy": {"correct": 3, "total": 3, "accuracy": 1.0, "mismatches": []},
        "risk_tier_accuracy": {"correct": 0, "total": 0, "accuracy": None},
        "false_positives": [{"name": "fp-1", "resource_type": "lambda", "note": "n"}],
        "false_negatives": [{"name": "fn-1", "resource_type": "iam_role", "note": "n"}],
    }


def test_report_loader_missing_file(tmp_path: Path) -> None:
    out = load_detection_report(tmp_path / "nope.json")
    assert out["available"] is False


def test_report_loader_malformed_and_wrong_shape(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert load_detection_report(bad)["available"] is False
    shape = tmp_path / "shape.json"
    shape.write_text("[1, 2]", encoding="utf-8")
    assert load_detection_report(shape)["available"] is False


def test_report_loader_valid(tmp_path: Path) -> None:
    p = tmp_path / "r.json"
    p.write_text(json.dumps(_report()), encoding="utf-8")
    out = load_detection_report(p)
    assert out["available"] is True
    assert out["overall"]["precision"] == 0.75 and out["overall"]["fp"] == 1
    assert out["per_tier"]["tier_0"]["recall"] == 1.0
    assert out["risk_tier_accuracy"]["accuracy"] is None
    assert [x["name"] for x in out["false_negatives"]] == ["fn-1"]


def test_detection_quality_endpoint(db_session_factory, test_settings, tmp_path: Path) -> None:
    p = tmp_path / "r.json"
    p.write_text(json.dumps(_report()), encoding="utf-8")
    cfg = test_settings.model_copy(update={"truvanai_detection_report_path": str(p)})
    client = TestClient(create_app(session_factory_override=db_session_factory, settings_override=cfg))
    body = client.get("/api/detection-quality").json()
    assert body["available"] is True and body["overall"]["f1"] == 0.75

    cfg_missing = test_settings.model_copy(update={"truvanai_detection_report_path": str(tmp_path / "x.json")})
    client2 = TestClient(create_app(session_factory_override=db_session_factory, settings_override=cfg_missing))
    assert client2.get("/api/detection-quality").json()["available"] is False
