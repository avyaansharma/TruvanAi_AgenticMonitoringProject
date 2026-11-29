"""WS-H Maintainability tests: structured logging, zero silent excepts, modular decomposition."""

from __future__ import annotations

import ast
import io
import json
import logging
from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent


def _find_silent_except_handlers(py_path: Path) -> list[int]:
    """Return line numbers of `except` blocks whose body is solely `pass` or `continue`."""
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    silent_lines: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            if node.body and all(isinstance(stmt, (ast.Pass, ast.Continue)) for stmt in node.body):
                silent_lines.append(node.lineno)
    return sorted(silent_lines)


def test_wsh_zero_silent_except_handlers_in_crawler_modules() -> None:
    """AST check: 0 silent pass/continue except handlers in crawler_agent.py and crawler_helpers.py."""
    crawler_agent_path = REPO_ROOT / "backend" / "agents" / "crawler_agent.py"
    crawler_helpers_path = REPO_ROOT / "backend" / "agents" / "crawler_helpers.py"

    assert crawler_agent_path.exists(), "crawler_agent.py must exist"
    assert crawler_helpers_path.exists(), "crawler_helpers.py must exist after extraction"

    agent_silent = _find_silent_except_handlers(crawler_agent_path)
    helpers_silent = _find_silent_except_handlers(crawler_helpers_path)

    assert agent_silent == [], f"Silent except handlers remain in crawler_agent.py at lines: {agent_silent}"
    assert helpers_silent == [], f"Silent except handlers remain in crawler_helpers.py at lines: {helpers_silent}"


def test_wsh_structured_json_logging_and_settings_config() -> None:
    """configure_logging('json') emits valid JSON lines with timestamp, level, logger, message, extra."""
    from backend.config import Settings
    from backend.logging_config import JsonLogFormatter, configure_logging

    # Default setting is "text"
    default_cfg = Settings()
    assert default_cfg.truvanai_log_format == "text"

    json_cfg = Settings(truvanai_log_format="json")
    assert json_cfg.truvanai_log_format == "json"

    # Formatter emits valid JSON with extra fields
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonLogFormatter())

    test_logger = logging.getLogger("truvanai.test.ws_h_json")
    test_logger.handlers = [handler]
    test_logger.setLevel(logging.DEBUG)
    test_logger.propagate = False

    test_logger.warning(
        "Probe failed for resource",
        extra={"stage": "live_probes", "resource": "arn:aws:iam::123456789012:role/demo"},
    )

    raw_line = stream.getvalue().strip()
    assert raw_line, "Expected a formatted JSON log line"
    parsed = json.loads(raw_line)
    assert "timestamp" in parsed and parsed["timestamp"]
    assert parsed["level"] == "WARNING"
    assert parsed["logger"] == "truvanai.test.ws_h_json"
    assert parsed["message"] == "Probe failed for resource"
    assert isinstance(parsed["extra"], dict)
    assert parsed["extra"]["stage"] == "live_probes"
    assert parsed["extra"]["resource"] == "arn:aws:iam::123456789012:role/demo"

    # configure_logging works cleanly for both json and text without raising
    root_logger = logging.getLogger()
    orig_handlers = list(root_logger.handlers)
    orig_level = root_logger.level
    try:
        configure_logging(log_format="json", level="INFO")
        assert any(isinstance(h.formatter, JsonLogFormatter) for h in root_logger.handlers)
        configure_logging(log_format="text", level="WARNING")
        assert root_logger.level == logging.WARNING
    finally:
        root_logger.handlers = orig_handlers
        root_logger.setLevel(orig_level)


def test_wsh_clean_module_imports_and_reexports_no_cycles() -> None:
    """Verify no circular imports in a fresh Python interpreter and all re-exports remain intact."""
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import backend.logging_config, backend.api.metrics_service, "
                "backend.api.main, backend.agents.crawler_helpers, backend.agents.crawler_agent; "
                "print('OK')"
            ),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Import cycle or error: {proc.stderr}"
    assert "OK" in proc.stdout

    import backend.agents.crawler_agent as crawler_agent
    import backend.agents.crawler_helpers as crawler_helpers
    import backend.api.main as api_main
    import backend.api.metrics_service as metrics_service

    # Verify metrics_service re-exports on backend.api.main
    for sym in (
        "_query_trace_rollups",
        "_resolve_trace_rollup",
        "_trace_token_and_cost_totals",
        "_build_governance_metrics",
        "_build_audit_performance",
        "_compute_finops_and_pricing_coverage",
        "_compute_runtime_slos",
        "_percentile",
    ):
        assert hasattr(metrics_service, sym), f"metrics_service missing {sym}"
        assert hasattr(api_main, sym), f"backend.api.main missing re-export {sym}"
        assert getattr(api_main, sym) is getattr(metrics_service, sym)

    # Verify crawler_helpers re-exports on backend.agents.crawler_agent
    for sym in (
        "_compute_s3_warm_hash",
        "_parse_date",
        "_read_s3_json",
        "_build_aws_clients",
        "_extract_tools_from_evidence",
        "_detect_ssm_config_drift",
        "_extract_ai_actions_from_policy_doc",
        "_inspect_lambda_for_ai",
        "_upsert_ai_registry",
        "_ensure_self_dogfood_agents",
        "_percentile_95",
        "_load_telemetry_stats_by_workload",
    ):
        assert hasattr(crawler_helpers, sym), f"crawler_helpers missing {sym}"
        assert hasattr(crawler_agent, sym), f"crawler_agent missing re-export {sym}"
        assert getattr(crawler_agent, sym) is getattr(crawler_helpers, sym)


def test_wsh_line_count_reduction() -> None:
    """Verify modular decomposition significantly reduced main.py and crawler_agent.py."""
    main_lines = len((REPO_ROOT / "backend" / "api" / "main.py").read_text(encoding="utf-8").splitlines())
    crawler_lines = len(
        (REPO_ROOT / "backend" / "agents" / "crawler_agent.py").read_text(encoding="utf-8").splitlines()
    )

    # Before WS-H: main.py = 1920 lines, crawler_agent.py = 2346 lines
    assert main_lines < 1500, f"Expected main.py < 1500 lines after extraction, got {main_lines}"
    assert crawler_lines < 1200, f"Expected crawler_agent.py < 1200 lines after extraction, got {crawler_lines}"


def test_wsh_extract_ai_actions_skips_wildcard_without_dead_branch() -> None:
    """_extract_ai_actions_from_policy_doc excludes '*' and extracts AI actions cleanly."""
    from backend.agents.crawler_agent import _extract_ai_actions_from_policy_doc

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["*", "s3:GetObject", "bedrock:InvokeModel", "sagemaker:InvokeEndpoint"],
                "Resource": "*",
            },
            {
                "Effect": "Deny",
                "Action": ["bedrock:Converse"],
                "Resource": "*",
            },
        ],
    }
    actions = _extract_ai_actions_from_policy_doc(policy)
    assert actions == ["bedrock:InvokeModel", "sagemaker:InvokeEndpoint"]
