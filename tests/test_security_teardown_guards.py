"""Security guard tests for AWS seeder, teardown, and teardown CLI."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest
from botocore.exceptions import ClientError

from backend.aws.seeder import SHADOW_SFN_NAME, seed_aws_estate
from backend.aws.teardown import teardown_aws_estate
from backend.config import Settings

REPO_ROOT = Path(__file__).resolve().parents[1]


def _dev_settings(**overrides: Any) -> Settings:
    defaults: Dict[str, Any] = {
        "truvanai_env": "development",
        "truvanai_allow_seed": True,
        "aws_region": "ap-southeast-2",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _client_error(code: str, op: str = "TestOp") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, op)


class _FakePaginator:
    def __init__(self, pages: List[Dict[str, Any]]) -> None:
        self._pages = pages

    def paginate(self, **_kwargs: Any) -> List[Dict[str, Any]]:
        return self._pages


class _FakeSTS:
    def get_caller_identity(self) -> Dict[str, str]:
        return {"Account": "123456789012"}


class _FakeS3:
    def __init__(self, *, tag_set: List[Dict[str, str]] | None = None, tag_error: str | None = None) -> None:
        self.tag_set = tag_set
        self.tag_error = tag_error
        self.deleted_objects_calls: List[Any] = []
        self.deleted_buckets: List[str] = []
        self.put_object_calls: List[Any] = []

    def head_bucket(self, Bucket: str) -> Dict[str, Any]:
        return {}

    def get_bucket_tagging(self, Bucket: str) -> Dict[str, Any]:
        if self.tag_error:
            raise _client_error(self.tag_error, "GetBucketTagging")
        return {"TagSet": self.tag_set or []}

    def get_paginator(self, name: str) -> _FakePaginator:
        assert name == "list_objects_v2"
        return _FakePaginator([{"Contents": [{"Key": "workloads/a/manifest.json"}]}])

    def delete_objects(self, **kwargs: Any) -> Dict[str, Any]:
        self.deleted_objects_calls.append(kwargs)
        return {}

    def delete_bucket(self, Bucket: str) -> Dict[str, Any]:
        self.deleted_buckets.append(Bucket)
        return {}

    def put_object(self, **kwargs: Any) -> Dict[str, Any]:
        self.put_object_calls.append(kwargs)
        return {}


class _FakeSSM:
    def __init__(self, params_tags: Dict[str, List[Dict[str, str]]] | None = None) -> None:
        self.params_tags = params_tags or {}
        self.deleted_names: List[str] = []

    def get_paginator(self, name: str) -> _FakePaginator:
        assert name == "get_parameters_by_path"
        return _FakePaginator(
            [{"Parameters": [{"Name": n} for n in self.params_tags.keys()]}]
        )

    def list_tags_for_resource(self, ResourceType: str, ResourceId: str) -> Dict[str, Any]:
        return {"TagList": self.params_tags.get(ResourceId, [])}

    def delete_parameters(self, Names: List[str]) -> Dict[str, Any]:
        self.deleted_names.extend(Names)
        return {}

    def put_parameter(self, **kwargs: Any) -> Dict[str, Any]:
        return {}

    def add_tags_to_resource(self, **kwargs: Any) -> Dict[str, Any]:
        return {}


class _FakeLogs:
    def __init__(self, group_tags: Dict[str, Dict[str, str]] | None = None) -> None:
        self.group_tags = group_tags or {}
        self.deleted_groups: List[str] = []

    def get_paginator(self, name: str) -> _FakePaginator:
        assert name == "describe_log_groups"
        return _FakePaginator(
            [
                {
                    "logGroups": [
                        {"logGroupName": g}
                        for g in self.group_tags
                        if g.startswith("/truvanai/")
                    ]
                }
            ]
        )

    def list_tags_for_resource(self, resourceArn: str) -> Dict[str, Any]:
        lg_name = resourceArn.split(":log-group:")[-1]
        if lg_name not in self.group_tags:
            raise _client_error("ResourceNotFoundException", "ListTagsForResource")
        return {"tags": self.group_tags[lg_name]}

    def delete_log_group(self, logGroupName: str) -> None:
        self.deleted_groups.append(logGroupName)

    def create_log_group(self, **kwargs: Any) -> None:
        pass

    def create_log_stream(self, **kwargs: Any) -> None:
        pass

    def put_log_events(self, **kwargs: Any) -> None:
        pass


class _FakeEvents:
    def __init__(self, tags: List[Dict[str, str]] | None = None, targets: List[str] | None = None) -> None:
        self.tags = tags or []
        self.targets = targets or []
        self.calls: List[str] = []
        self.removed_target_ids: List[str] = []
        self.deleted_rules: List[str] = []

    def list_tags_for_resource(self, ResourceARN: str) -> Dict[str, Any]:
        self.calls.append("list_tags_for_resource")
        return {"Tags": self.tags}

    def list_targets_by_rule(self, **kwargs: Any) -> Dict[str, Any]:
        self.calls.append("list_targets_by_rule")
        return {"Targets": [{"Id": tid} for tid in self.targets]}

    def remove_targets(self, Rule: str, Ids: List[str]) -> Dict[str, Any]:
        self.calls.append("remove_targets")
        self.removed_target_ids.extend(Ids)
        return {}

    def delete_rule(self, Name: str, **_kwargs: Any) -> None:
        self.calls.append("delete_rule")
        self.deleted_rules.append(Name)


class _FakeLambda:
    def __init__(
        self,
        tags_by_fn: Dict[str, Dict[str, str]] | None = None,
        include_tags_in_get: bool = True,
    ) -> None:
        self.tags_by_fn = tags_by_fn or {}
        self.include_tags_in_get = include_tags_in_get
        self.deleted_functions: List[str] = []
        self.updated_configs: List[str] = []
        self.created_functions: List[str] = []

    def list_tags(self, Resource: str) -> Dict[str, Any]:
        fn_name = Resource.split(":function:")[-1]
        if fn_name not in self.tags_by_fn:
            raise _client_error("ResourceNotFoundException", "ListTags")
        return {"Tags": self.tags_by_fn[fn_name]}

    def delete_function(self, FunctionName: str) -> None:
        self.deleted_functions.append(FunctionName)

    def get_function(self, FunctionName: str) -> Dict[str, Any]:
        if FunctionName not in self.tags_by_fn:
            raise _client_error("ResourceNotFoundException", "GetFunction")
        resp: Dict[str, Any] = {
            "Configuration": {
                "FunctionArn": f"arn:aws:lambda:ap-southeast-2:123456789012:function:{FunctionName}"
            }
        }
        if self.include_tags_in_get:
            resp["Tags"] = self.tags_by_fn[FunctionName]
        return resp

    def update_function_configuration(self, FunctionName: str, **_kwargs: Any) -> None:
        self.updated_configs.append(FunctionName)

    def create_function(self, FunctionName: str, **_kwargs: Any) -> None:
        self.created_functions.append(FunctionName)


class _FakeStepFunctions:
    def __init__(self, tags: List[Dict[str, str]] | None = None, exists: bool = True) -> None:
        self.tags = tags or []
        self.exists = exists
        self.deleted: List[str] = []
        self.updated: List[str] = []

    def describe_state_machine(self, stateMachineArn: str) -> Dict[str, Any]:
        if not self.exists:
            raise _client_error("StateMachineDoesNotExist", "DescribeStateMachine")
        return {"stateMachineArn": stateMachineArn}

    def list_tags_for_resource(self, resourceArn: str) -> Dict[str, Any]:
        return {"tags": self.tags}

    def delete_state_machine(self, stateMachineArn: str) -> None:
        self.deleted.append(stateMachineArn)

    def create_state_machine(self, **kwargs: Any) -> Dict[str, Any]:
        if self.exists:
            raise _client_error("StateMachineAlreadyExists", "CreateStateMachine")
        return {"stateMachineArn": f"arn:aws:states:ap-southeast-2:123456789012:stateMachine:{kwargs['name']}"}

    def update_state_machine(self, stateMachineArn: str, **_kwargs: Any) -> None:
        self.updated.append(stateMachineArn)


class _FakeECS:
    def __init__(self, td_tags: Dict[str, List[Dict[str, str]]] | None = None) -> None:
        self.td_tags = td_tags or {}
        self.deregistered: List[str] = []

    def get_paginator(self, name: str) -> _FakePaginator:
        assert name == "list_task_definitions"
        arns = list(self.td_tags.keys())
        mid = len(arns) // 2
        pages = [{"taskDefinitionArns": arns[:mid]}, {"taskDefinitionArns": arns[mid:]}]
        return _FakePaginator(pages)

    def list_tags_for_resource(self, resourceArn: str) -> Dict[str, Any]:
        return {"tags": self.td_tags.get(resourceArn, [])}

    def deregister_task_definition(self, taskDefinition: str) -> None:
        self.deregistered.append(taskDefinition)

    def register_task_definition(self, **_kwargs: Any) -> Dict[str, Any]:
        return {}


class _FakeIAM:
    def __init__(self, role_tags: Dict[str, List[Dict[str, str]]] | None = None) -> None:
        self.role_tags = role_tags or {}
        self.deleted_policies: List[str] = []
        self.deleted_roles: List[str] = []

    def list_role_tags(self, RoleName: str) -> Dict[str, Any]:
        if RoleName not in self.role_tags:
            raise _client_error("NoSuchEntity", "ListRoleTags")
        return {"Tags": self.role_tags[RoleName]}

    def delete_role_policy(self, RoleName: str, PolicyName: str) -> None:
        self.deleted_policies.append(f"{RoleName}:{PolicyName}")

    def delete_role(self, RoleName: str) -> None:
        self.deleted_roles.append(RoleName)

    def create_role(self, RoleName: str, **_kwargs: Any) -> Dict[str, Any]:
        return {"Role": {"Arn": f"arn:aws:iam::123456789012:role/{RoleName}"}}

    def put_role_policy(self, **_kwargs: Any) -> None:
        pass


class _FakeSession:
    def __init__(self, clients: Dict[str, Any]) -> None:
        self._clients = clients

    def client(self, service_name: str, **_kwargs: Any) -> Any:
        return self._clients[service_name]


def test_production_env_blocks_teardown_and_seeder() -> None:
    prod_cfg = _dev_settings(truvanai_env="production", truvanai_allow_seed=True)
    assert prod_cfg.is_production is True

    with pytest.raises(RuntimeError, match="production"):
        teardown_aws_estate(prod_cfg)

    with pytest.raises(RuntimeError, match="production"):
        seed_aws_estate(prod_cfg)


def test_allow_seed_false_blocks_teardown_and_seeder() -> None:
    cfg = _dev_settings(truvanai_env="development", truvanai_allow_seed=False)
    assert cfg.is_production is False
    assert cfg.effective_allow_seed is False

    with pytest.raises(RuntimeError, match="allow_seed"):
        teardown_aws_estate(cfg)

    with pytest.raises(RuntimeError, match="allow_seed"):
        seed_aws_estate(cfg)


def test_teardown_skips_untagged_and_foreign_tagged_resources(monkeypatch: pytest.MonkeyPatch) -> None:
    s3 = _FakeS3(tag_set=[{"Key": "ManagedBy", "Value": "Production-Other"}])
    ssm = _FakeSSM(
        {
            "/truvanai/ai-workloads/demo/config": [{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}],
            "/truvanai/ai-workloads/foreign/config": [{"Key": "ManagedBy", "Value": "OtherTeam"}],
        }
    )
    logs = _FakeLogs(
        {
            "/truvanai/ai/demo": {"ManagedBy": "TruvanAI-Demo"},
            "/truvanai/ai/prod-svc": {"ManagedBy": "Prod"},
        }
    )
    events = _FakeEvents(
        tags=[{"Key": "ManagedBy", "Value": "Other"}],
        targets=["target-1"],
    )
    lam = _FakeLambda(
        {
            "billing-csv-helper": {"ManagedBy": "Other"},
            "invoice-enrichment-fn": {},
        }
    )
    sfn = _FakeStepFunctions(tags=[{"key": "ManagedBy", "value": "Other"}], exists=True)
    ecs = _FakeECS(
        {
            "arn:aws:ecs:ap-southeast-2:123456789012:task-definition/support-triage-worker:1": [
                {"key": "ManagedBy", "value": "Other"}
            ],
            "arn:aws:ecs:ap-southeast-2:123456789012:task-definition/support-triage-worker:2": [
                {"key": "ManagedBy", "value": "TruvanAI-Demo"}
            ],
        }
    )
    iam = _FakeIAM(
        {
            "truvanai-demo-billing-helper-role": [{"Key": "ManagedBy", "Value": "Other"}],
            "truvanai-demo-ds-notebook-role": [],
        }
    )

    fake_session = _FakeSession(
        {
            "sts": _FakeSTS(),
            "s3": s3,
            "ssm": ssm,
            "logs": logs,
            "events": events,
            "lambda": lam,
            "stepfunctions": sfn,
            "ecs": ecs,
            "iam": iam,
        }
    )
    monkeypatch.setattr("backend.aws.teardown.build_boto_session", lambda _cfg: fake_session)

    result = teardown_aws_estate(_dev_settings())

    assert result["bucket_deleted"] is False
    assert result["deleted_objects"] == 0
    assert s3.deleted_objects_calls == []
    assert s3.deleted_buckets == []

    assert ssm.deleted_names == ["/truvanai/ai-workloads/demo/config"]
    assert result["deleted_ssm"] == 1

    assert logs.deleted_groups == ["/truvanai/ai/demo"]
    assert result["deleted_log_groups"] == 1

    assert result["eventbridge_rule_deleted"] is False
    assert events.removed_target_ids == []
    assert events.deleted_rules == []

    assert lam.deleted_functions == []
    assert sfn.deleted == []
    assert ecs.deregistered == [
        "arn:aws:ecs:ap-southeast-2:123456789012:task-definition/support-triage-worker:2"
    ]
    assert iam.deleted_policies == []
    assert iam.deleted_roles == []
    assert len(result["warnings"]) >= 7


def test_teardown_s3_no_such_tag_set_and_eventbridge_removes_targets_before_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    s3 = _FakeS3(tag_error="NoSuchTagSet")
    events = _FakeEvents(
        tags=[{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}],
        targets=["truvanai-governance-target"],
    )
    fake_session = _FakeSession(
        {
            "sts": _FakeSTS(),
            "s3": s3,
            "ssm": _FakeSSM(),
            "logs": _FakeLogs(),
            "events": events,
            "lambda": _FakeLambda(),
            "stepfunctions": _FakeStepFunctions(exists=False),
            "ecs": _FakeECS(),
            "iam": _FakeIAM(),
        }
    )
    monkeypatch.setattr("backend.aws.teardown.build_boto_session", lambda _cfg: fake_session)

    result = teardown_aws_estate(_dev_settings())

    assert result["bucket_deleted"] is False
    assert s3.deleted_buckets == []
    assert any("NoSuchTagSet" in w for w in result["warnings"])

    assert result["eventbridge_rule_deleted"] is True
    assert events.removed_target_ids == ["truvanai-governance-target"]
    assert events.calls == [
        "list_tags_for_resource",
        "list_targets_by_rule",
        "remove_targets",
        "delete_rule",
    ]


def test_seeder_skips_overwriting_non_demo_lambda_and_step_function(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lam = _FakeLambda(
        tags_by_fn={
            "billing-csv-helper": {"ManagedBy": "Other"},
            "invoice-enrichment-fn": {"ManagedBy": "Production"},
        },
        include_tags_in_get=False,
    )
    sfn = _FakeStepFunctions(
        tags=[{"key": "ManagedBy", "value": "Production"}],
        exists=True,
    )
    fake_session = _FakeSession(
        {
            "sts": _FakeSTS(),
            "s3": _FakeS3(),
            "ssm": _FakeSSM(),
            "logs": _FakeLogs(),
            "lambda": lam,
            "stepfunctions": sfn,
            "ecs": _FakeECS(),
            "iam": _FakeIAM(),
        }
    )
    monkeypatch.setattr("backend.aws.seeder.build_boto_session", lambda _cfg: fake_session)

    result = seed_aws_estate(_dev_settings())

    assert lam.updated_configs == []
    assert sfn.updated == []
    assert result["shadow_ai_seeded"]["lambdas"] == []
    assert result["shadow_ai_seeded"]["step_functions"] == []
    assert any("billing-csv-helper" in w for w in result["warnings"])
    assert any("invoice-enrichment-fn" in w for w in result["warnings"])
    assert any(SHADOW_SFN_NAME in w for w in result["warnings"])


def test_teardown_cli_requires_confirmation_flag() -> None:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "teardown_aws.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "yes-delete-demo-resources" in (proc.stderr + proc.stdout)
