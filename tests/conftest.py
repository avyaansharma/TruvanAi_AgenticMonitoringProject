"""Shared pytest fixtures for TruvanAI backend tests."""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List

import pytest
from sqlalchemy.orm import Session, sessionmaker

from backend.aws.mock_catalog import build_mock_workloads
from backend.config import Settings
from backend.db.database import build_engine, build_session_factory, init_db
from backend.db.models import Base


@pytest.fixture()
def db_session_factory(tmp_path) -> sessionmaker[Session]:
    test_db_url = os.environ.get("TEST_DATABASE_URL", "").strip()
    if test_db_url:
        engine = build_engine(test_db_url)
        init_db(engine)
        with engine.begin() as conn:
            for table in reversed(Base.metadata.sorted_tables):
                conn.execute(table.delete())
        factory = build_session_factory(engine)
        yield factory
        with engine.begin() as conn:
            for table in reversed(Base.metadata.sorted_tables):
                conn.execute(table.delete())
        engine.dispose()
        return

    db_file = tmp_path / "test_truvanai.db"
    engine = build_engine(f"sqlite:///{db_file}")
    init_db(engine)
    yield build_session_factory(engine)
    engine.dispose()


@pytest.fixture()
def test_settings() -> Settings:
    return Settings(
        aws_access_key_id="AKIA_TEST",
        aws_secret_access_key="SECRET_TEST",
        aws_region="ap-southeast-2",
        database_url="sqlite:///:memory:",
        gemini_api_key="",
        gemini_model="gemini-3.5-flash-lite",
    )


class FakeS3Body:
    def __init__(self, payload: Any) -> None:
        self._bytes = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._bytes


class FakePaginator:
    def __init__(self, key: str, items: list[dict]) -> None:
        self._key = key
        self._items = items

    def paginate(self, **_kwargs):
        yield {self._key: self._items}


class FakeS3Client:
    def __init__(self, objects: Dict[str, Any]) -> None:
        self.objects = objects

    def get_paginator(self, name: str):
        assert name == "list_objects_v2"
        return FakePaginator("Contents", [{"Key": k} for k in sorted(self.objects.keys())])

    def get_object(self, Bucket: str, Key: str):
        return {"Body": FakeS3Body(self.objects[Key])}


class FakeSSMClient:
    def __init__(self, params: List[Dict[str, Any]]) -> None:
        self._params = params

    def get_paginator(self, name: str):
        assert name == "get_parameters_by_path"
        return FakePaginator("Parameters", self._params)


class FakeLogsClient:
    def __init__(self, groups: List[Dict[str, Any]], events_by_group: Dict[str, List[Dict[str, Any]]]) -> None:
        self._groups = groups
        self._events = events_by_group

    def get_paginator(self, name: str):
        assert name == "describe_log_groups"
        return FakePaginator("logGroups", self._groups)

    def filter_log_events(self, logGroupName: str, **_kwargs):
        return {"events": self._events.get(logGroupName, [])}

    def describe_log_streams(self, logGroupName: str, **_kwargs):
        events = self._events.get(logGroupName, [])
        ts = int(events[0].get("timestamp", 0)) if events else 0
        return {"logStreams": [{"logStreamName": "runtime-events", "lastEventTimestamp": ts}]}


class FakeAccessDeniedClient:
    def __getattr__(self, _name):
        from botocore.exceptions import ClientError

        def _raise(*_args, **_kwargs):
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "Simulated access denied"}},
                "FakeOp",
            )

        return _raise


class FakeSTSClient:
    def get_caller_identity(self):
        return {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/test"}


class FakeBotoSession:
    def __init__(self, account_id: str = "123456789012", region: str = "ap-southeast-2") -> None:
        objects: Dict[str, Any] = {}
        ssm_params: List[Dict[str, Any]] = []
        cw_groups: List[Dict[str, Any]] = []
        cw_events: Dict[str, List[Dict[str, Any]]] = {}
        now_ms = int(time.time() * 1000)

        for w in build_mock_workloads(account_id=account_id, region=region):
            wkey = w["workload_key"]
            manifest = w["manifest"]
            prefix = f"workloads/{wkey}"
            objects[f"{prefix}/manifest.json"] = manifest
            objects[f"{prefix}/model_card.json"] = w["model_card"]
            if "guardrails_policy" in w:
                objects[f"{prefix}/guardrails_policy.json"] = w["guardrails_policy"]
            if "tools_openapi" in w:
                objects[f"{prefix}/tools_openapi.json"] = w["tools_openapi"]
            if "session_state" in w:
                sess_id = w["session_state"]["session_id"]
                objects[f"{prefix}/agent_sessions/{sess_id}/state.json"] = w["session_state"]
            for idx, tr in enumerate(w.get("otel_traces", []), start=1):
                objects[f"{prefix}/otel_traces/trace_{idx:03d}.json"] = tr

            drift = w.get("ssm_drift_override", {}) or {}
            cfg_name = f"/truvanai/ai-workloads/{wkey}/config"
            cfg_payload = {
                "workload_key": wkey,
                "name": manifest["name"],
                "current_model": drift.get("current_model", manifest["current_model"]),
                "monitoring_enabled": drift.get("monitoring_enabled", manifest["monitoring_enabled"]),
                "iam_permission_scope": drift.get("iam_permission_scope", manifest["iam_permission_scope"]),
            }
            if drift.get("drift_note"):
                cfg_payload["drift_note"] = drift["drift_note"]
            ssm_params.append(
                {
                    "Name": cfg_name,
                    "ARN": f"arn:aws:ssm:{region}:{account_id}:parameter{cfg_name}",
                    "Value": json.dumps(cfg_payload),
                }
            )
            gov_name = f"/truvanai/ai-workloads/{wkey}/governance"
            ssm_params.append(
                {
                    "Name": gov_name,
                    "ARN": f"arn:aws:ssm:{region}:{account_id}:parameter{gov_name}",
                    "Value": json.dumps(
                        {
                            "workload_key": wkey,
                            "eu_ai_act_category": manifest.get("eu_ai_act_category", "limited_risk"),
                        }
                    ),
                }
            )

            lg_name = f"/truvanai/ai/{wkey}"
            cw_groups.append({"logGroupName": lg_name})
            cw_events[lg_name] = [
                {
                    "timestamp": now_ms - (len(w.get("cloudwatch_logs", [])) - i) * 1000,
                    "message": json.dumps(ev) if isinstance(ev, dict) else str(ev),
                }
                for i, ev in enumerate(w.get("cloudwatch_logs", []))
            ]

        self._s3 = FakeS3Client(objects)
        self._ssm = FakeSSMClient(ssm_params)
        self._logs = FakeLogsClient(cw_groups, cw_events)
        self._sts = FakeSTSClient()
        self._denied = FakeAccessDeniedClient()

    def client(self, service_name: str, **_kwargs):
        if service_name == "sts":
            return self._sts
        if service_name == "s3":
            return self._s3
        if service_name == "ssm":
            return self._ssm
        if service_name == "logs":
            return self._logs
        return self._denied
