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


def test_seed_behavioral_telemetry_infra_when_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SEED_BEHAVIORAL_LIVE", "1")
    monkeypatch.setenv("SEED_CATALOG_LIMIT", "0")

    class _FakeTrailS3(_FakeS3):
        def __init__(self) -> None:
            super().__init__(tag_set=[{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}])
            self.created_buckets: List[str] = []
            self.bucket_policies: Dict[str, str] = {}

        def head_bucket(self, Bucket: str) -> Dict[str, Any]:
            if "cloudtrail" in Bucket and Bucket not in self.created_buckets:
                raise _client_error("404", "HeadBucket")
            return {}

        def create_bucket(self, **kwargs: Any) -> Dict[str, Any]:
            self.created_buckets.append(kwargs["Bucket"])
            return {}

        def put_bucket_tagging(self, **_kwargs: Any) -> Dict[str, Any]:
            return {}

        def put_bucket_policy(self, Bucket: str, Policy: str) -> Dict[str, Any]:
            self.bucket_policies[Bucket] = Policy
            return {}

    class _FakeCloudTrail:
        def __init__(self) -> None:
            self.created_trails: List[Dict[str, Any]] = []
            self.event_selectors: List[Dict[str, Any]] = []
            self.started: List[str] = []

        def create_trail(self, **kwargs: Any) -> Dict[str, Any]:
            self.created_trails.append(kwargs)
            return {"TrailARN": f"arn:aws:cloudtrail:ap-southeast-2:123456789012:trail/{kwargs['Name']}"}

        def put_event_selectors(self, **kwargs: Any) -> Dict[str, Any]:
            self.event_selectors.append(kwargs)
            return {}

        def start_logging(self, Name: str) -> Dict[str, Any]:
            self.started.append(Name)
            return {}

    class _FakeBedrock:
        def __init__(self) -> None:
            self.logging_configs: List[Dict[str, Any]] = []

        def put_model_invocation_logging_configuration(self, loggingConfig: Dict[str, Any]) -> Dict[str, Any]:
            self.logging_configs.append(loggingConfig)
            return {}

    class _FakeEC2:
        def describe_vpcs(self, **_kwargs: Any) -> Dict[str, Any]:
            return {"Vpcs": [{"VpcId": "vpc-11112222"}]}

    class _FakeRoute53Resolver:
        def __init__(self) -> None:
            self.created_configs: List[Dict[str, Any]] = []
            self.associations: List[tuple[str, str]] = []

        def list_resolver_query_log_configs(self, **_kwargs: Any) -> Dict[str, Any]:
            return {"ResolverQueryLogConfigs": []}

        def create_resolver_query_log_config(self, **kwargs: Any) -> Dict[str, Any]:
            self.created_configs.append(kwargs)
            return {"ResolverQueryLogConfig": {"Id": "rqlc-123", "Arn": "arn:aws:route53resolver:ap-southeast-2:123456789012:resolver-query-log-config/rqlc-123"}}

        def associate_resolver_query_log_config(self, ResolverQueryLogConfigId: str, ResourceId: str) -> Dict[str, Any]:
            self.associations.append((ResolverQueryLogConfigId, ResourceId))
            return {}

    s3 = _FakeTrailS3()
    ct = _FakeCloudTrail()
    br = _FakeBedrock()
    r53r = _FakeRoute53Resolver()
    fake_session = _FakeSession(
        {
            "sts": _FakeSTS(),
            "s3": s3,
            "ssm": _FakeSSM(),
            "logs": _FakeLogs(),
            "lambda": _FakeLambda(),
            "stepfunctions": _FakeStepFunctions(exists=False),
            "ecs": _FakeECS(),
            "iam": _FakeIAM(),
            "cloudtrail": ct,
            "bedrock": br,
            "ec2": _FakeEC2(),
            "route53resolver": r53r,
        }
    )
    monkeypatch.setattr("backend.aws.seeder.build_boto_session", lambda _cfg: fake_session)

    result = seed_aws_estate(_dev_settings())
    beh = result["behavioral_telemetry_seeded"]
    assert beh is not None
    assert beh["trail_bucket"] == "truvanai-cloudtrail-123456789012-ap-southeast-2"
    assert "truvanai-cloudtrail-123456789012-ap-southeast-2" in s3.created_buckets
    assert "truvanai-cloudtrail-123456789012-ap-southeast-2" in s3.bucket_policies
    assert beh["trail_logging_started"] is True
    assert beh["event_selectors_configured"] is True
    assert len(ct.event_selectors[0]["AdvancedEventSelectors"]) == 4
    assert ct.started == ["truvanai-behavioral-trail"]
    assert beh["bedrock_s3_logging_enabled"] is True
    assert br.logging_configs[-1]["s3Config"]["keyPrefix"] == "bedrock-logs/"
    assert beh["resolver_config_id"] == "rqlc-123"
    assert r53r.associations == [("rqlc-123", "vpc-11112222")]


def test_teardown_behavioral_telemetry_resources(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeCloudTrailTeardown:
        def __init__(self) -> None:
            self.stopped: List[str] = []
            self.deleted: List[str] = []

        def describe_trails(self, **_kwargs: Any) -> Dict[str, Any]:
            return {
                "trailList": [
                    {
                        "Name": "truvanai-behavioral-trail",
                        "TrailARN": "arn:aws:cloudtrail:ap-southeast-2:123456789012:trail/truvanai-behavioral-trail",
                    }
                ]
            }

        def list_tags(self, **_kwargs: Any) -> Dict[str, Any]:
            return {
                "ResourceTagList": [
                    {"TagsList": [{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}]}
                ]
            }

        def stop_logging(self, Name: str) -> None:
            self.stopped.append(Name)

        def delete_trail(self, Name: str) -> None:
            self.deleted.append(Name)

    class _FakeRoute53ResolverTeardown:
        def __init__(self) -> None:
            self.disassociated: List[tuple[str, str]] = []
            self.deleted_configs: List[str] = []

        def list_resolver_query_log_configs(self, **_kwargs: Any) -> Dict[str, Any]:
            return {
                "ResolverQueryLogConfigs": [
                    {
                        "Id": "rqlc-123",
                        "Name": "truvanai-vpc-dns-live",
                        "Arn": "arn:aws:route53resolver:ap-southeast-2:123456789012:resolver-query-log-config/rqlc-123",
                    }
                ]
            }

        def list_tags_for_resource(self, **_kwargs: Any) -> Dict[str, Any]:
            return {"Tags": [{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}]}

        def list_resolver_query_log_config_associations(self, **_kwargs: Any) -> Dict[str, Any]:
            return {"ResolverQueryLogConfigAssociations": [{"ResourceId": "vpc-11112222"}]}

        def disassociate_resolver_query_log_config(self, ResolverQueryLogConfigId: str, ResourceId: str) -> None:
            self.disassociated.append((ResolverQueryLogConfigId, ResourceId))

        def delete_resolver_query_log_config(self, ResolverQueryLogConfigId: str) -> None:
            self.deleted_configs.append(ResolverQueryLogConfigId)

    s3 = _FakeS3(tag_set=[{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}])
    logs = _FakeLogs(
        {
            "/aws/cloudtrail/truvanai-behavioral": {"ManagedBy": "TruvanAI-Demo"},
            "/aws/route53/resolver-query-logs-live": {"ManagedBy": "TruvanAI-Demo"},
        }
    )
    iam = _FakeIAM(
        {"truvanai-cloudtrail-cw-role": [{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}]}
    )
    ct = _FakeCloudTrailTeardown()
    r53r = _FakeRoute53ResolverTeardown()

    fake_session = _FakeSession(
        {
            "sts": _FakeSTS(),
            "s3": s3,
            "ssm": _FakeSSM(),
            "logs": logs,
            "events": _FakeEvents(tags=[{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}]),
            "lambda": _FakeLambda(),
            "stepfunctions": _FakeStepFunctions(exists=False),
            "ecs": _FakeECS(),
            "iam": iam,
            "cloudtrail": ct,
            "route53resolver": r53r,
        }
    )
    monkeypatch.setattr("backend.aws.teardown.build_boto_session", lambda _cfg: fake_session)

    result = teardown_aws_estate(_dev_settings())
    beh = result["deleted_behavioral_resources"]
    assert beh["cloudtrail_trails"] == 1
    assert ct.stopped == ["truvanai-behavioral-trail"]
    assert ct.deleted == ["truvanai-behavioral-trail"]
    assert beh["trail_bucket_deleted"] is True
    assert "truvanai-cloudtrail-123456789012-ap-southeast-2" in s3.deleted_buckets
    assert beh["resolver_associations"] == 1
    assert beh["resolver_query_log_configs"] == 1
    assert r53r.disassociated == [("rqlc-123", "vpc-11112222")]
    assert r53r.deleted_configs == ["rqlc-123"]
    assert "/aws/cloudtrail/truvanai-behavioral" in logs.deleted_groups
    assert "/aws/route53/resolver-query-logs-live" in logs.deleted_groups
    assert "truvanai-cloudtrail-cw-role" in iam.deleted_roles


def test_seed_stealth_live_agents_when_enabled(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import io
    import json
    import zipfile

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SEED_BEHAVIORAL_LIVE", "1")
    monkeypatch.setenv("SEED_CATALOG_LIMIT", "0")
    monkeypatch.setenv("GEMINI_AGENT_API_KEY", "test-gem-key-1")
    monkeypatch.setenv("GEMINI_AGENT_API_KEY_2", "test-gem-key-2")

    class _FakeDynamoDB:
        def __init__(self) -> None:
            self.created_tables: List[Dict[str, Any]] = []
            self.put_items: List[Dict[str, Any]] = []

        def create_table(self, **kwargs: Any) -> Dict[str, Any]:
            self.created_tables.append(kwargs)
            return {
                "TableDescription": {
                    "TableArn": f"arn:aws:dynamodb:ap-southeast-2:123456789012:table/{kwargs['TableName']}"
                }
            }

        def put_item(self, **kwargs: Any) -> Dict[str, Any]:
            self.put_items.append(kwargs)
            return {}

    class _FakeStealthLambda(_FakeLambda):
        def __init__(self) -> None:
            super().__init__()
            self.create_specs: List[Dict[str, Any]] = []
            self.invocations: List[tuple[str, Dict[str, Any]]] = []

        def create_function(self, FunctionName: str, **kwargs: Any) -> None:
            self.created_functions.append(FunctionName)
            self.create_specs.append({"FunctionName": FunctionName, **kwargs})

        def get_function_configuration(self, FunctionName: str) -> Dict[str, Any]:
            return {"State": "Active", "LastUpdateStatus": "Successful"}

        def invoke(self, FunctionName: str, InvocationType: str, Payload: bytes) -> Dict[str, Any]:
            parsed = json.loads(Payload.decode("utf-8"))
            self.invocations.append((FunctionName, parsed))
            return {
                "StatusCode": 200,
                "Payload": io.BytesIO(json.dumps({"ok": True}).encode("utf-8")),
            }

    class _FakeStealthLogs(_FakeLogs):
        def __init__(self) -> None:
            super().__init__()
            self.created_groups: List[str] = []
            self.tagged_arns: List[tuple[str, Dict[str, str]]] = []

        def create_log_group(self, logGroupName: str, tags: Dict[str, str] | None = None) -> None:
            self.created_groups.append(logGroupName)

        def tag_resource(self, resourceArn: str, tags: Dict[str, str]) -> None:
            self.tagged_arns.append((resourceArn, tags))

    class _FakeStealthIAM(_FakeIAM):
        def __init__(self) -> None:
            super().__init__()
            self.policies: Dict[tuple[str, str], Dict[str, Any]] = {}

        def put_role_policy(self, RoleName: str, PolicyName: str, PolicyDocument: str) -> None:
            self.policies[(RoleName, PolicyName)] = json.loads(PolicyDocument)

    s3 = _FakeS3(tag_set=[{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}])
    ddb = _FakeDynamoDB()
    lam = _FakeStealthLambda()
    logs = _FakeStealthLogs()
    iam = _FakeStealthIAM()

    class _NoopClient:
        def __getattr__(self, _name: str) -> Any:
            return lambda **_kwargs: {}

    fake_session = _FakeSession(
        {
            "sts": _FakeSTS(),
            "s3": s3,
            "ssm": _FakeSSM(),
            "logs": logs,
            "lambda": lam,
            "stepfunctions": _FakeStepFunctions(exists=False),
            "ecs": _FakeECS(),
            "iam": iam,
            "dynamodb": ddb,
            "cloudtrail": _NoopClient(),
            "bedrock": _NoopClient(),
            "ec2": _NoopClient(),
            "route53resolver": _NoopClient(),
        }
    )
    monkeypatch.setattr("backend.aws.seeder.build_boto_session", lambda _cfg: fake_session)

    result = seed_aws_estate(_dev_settings())
    sl = result["stealth_live_seeded"]
    assert sl is not None

    # 1. DynamoDB tables & seed orders
    table_names = [t["TableName"] for t in ddb.created_tables]
    assert table_names == ["truvanai-orders-live", "truvanai-refund-actions-live"]
    for t in ddb.created_tables:
        assert t["BillingMode"] == "PAY_PER_REQUEST"
        tag_map = {tg["Key"]: tg["Value"] for tg in t["Tags"]}
        assert tag_map["ManagedBy"] == "TruvanAI-Demo"
        assert tag_map["DataClassification"] == "PII"
    seeded_order_ids = [p["Item"]["order_id"]["S"] for p in ddb.put_items]
    assert seeded_order_ids == ["ORD-88412", "ORD-77105"]

    # 2. Policy doc seeded into estate bucket
    assert any(c["Key"] == "stealth-policies/refund-policy-2026.txt" for c in s3.put_object_calls)

    # 3. IAM roles
    assert "ops-workflow-worker-role" in sl["iam_roles"]
    assert "policy-rules-eval-role" in sl["iam_roles"]
    assert ("ops-workflow-worker-role", "OpsWorkflowWorkerExec") in iam.policies
    assert ("policy-rules-eval-role", "PolicyRulesEvalLogsOnly") in iam.policies

    # 4. Deployment order & env vars & zero hardcoded keys in zip
    assert lam.created_functions.index("policy-rules-eval") < lam.created_functions.index("order-sync-worker")
    assert set(sl["lambdas"]) == {
        "policy-rules-eval",
        "order-sync-worker",
        "ops-alert-router",
        "policy-lookup-fn",
        "invoice-parser-fn",
    }
    specs_by_name = {s["FunctionName"]: s for s in lam.create_specs}
    assert specs_by_name["ops-alert-router"]["Environment"]["Variables"]["LLM_API_KEY"] == "test-gem-key-2"
    assert specs_by_name["order-sync-worker"]["Environment"]["Variables"]["LLM_API_KEY"] == "test-gem-key-1"
    for fn_name, spec in specs_by_name.items():
        zf = zipfile.ZipFile(io.BytesIO(spec["Code"]["ZipFile"]))
        for member in zf.namelist():
            src = zf.read(member).decode("utf-8")
            assert "test-gem-key-1" not in src
            assert "test-gem-key-2" not in src
            assert "AIza" not in src

    # 5. Invoked 2x each (10 stealth invocations total) & CW log groups tagged
    stealth_invocations = [inv for inv in lam.invocations if inv[0] in set(sl["lambdas"])]
    assert len(stealth_invocations) == 10
    assert len(sl["lambda_invocations"]) == 10
    for fn_name in sl["lambdas"]:
        assert sum(1 for fn, _ in stealth_invocations if fn == fn_name) == 2
        assert f"/aws/lambda/{fn_name}" in logs.created_groups
        assert any(arn.endswith(f":log-group:/aws/lambda/{fn_name}") for arn, _ in logs.tagged_arns)

    # 6. Ground truth Tier-4 entries
    gt = json.loads((tmp_path / ".truvanai" / "ground_truth.json").read_text(encoding="utf-8"))
    tier4 = {g["name"]: g for g in gt if g.get("tier") == 4}
    assert tier4["order-sync-worker"]["agentic"] is True
    assert tier4["order-sync-worker"]["label"] == "positive"
    assert tier4["ops-alert-router"]["agentic"] is True
    assert tier4["policy-lookup-fn"]["agentic"] is False
    assert tier4["policy-lookup-fn"]["label"] == "positive"
    assert tier4["invoice-parser-fn"]["agentic"] is False
    assert tier4["invoice-parser-fn"]["label"] == "positive"
    assert tier4["policy-rules-eval"]["agentic"] is False
    assert tier4["policy-rules-eval"]["label"] == "negative"
    assert all(g.get("phase") == "behavioral_stealth" for g in tier4.values())


def test_teardown_stealth_live_resources_and_tag_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeDynamoDBTeardown:
        def __init__(self, tags_by_table: Dict[str, List[Dict[str, str]]]) -> None:
            self.tags_by_table = tags_by_table
            self.deleted_tables: List[str] = []

        def describe_table(self, TableName: str) -> Dict[str, Any]:
            if TableName not in self.tags_by_table:
                raise _client_error("ResourceNotFoundException", "DescribeTable")
            return {
                "Table": {
                    "TableArn": f"arn:aws:dynamodb:ap-southeast-2:123456789012:table/{TableName}"
                }
            }

        def list_tags_of_resource(self, ResourceArn: str) -> Dict[str, Any]:
            tbl = ResourceArn.split(":table/")[-1]
            return {"Tags": self.tags_by_table.get(tbl, [])}

        def delete_table(self, TableName: str) -> None:
            self.deleted_tables.append(TableName)

    demo_tag = {"ManagedBy": "TruvanAI-Demo"}
    demo_tag_list = [{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}]
    stealth_lambdas = [
        "order-sync-worker",
        "ops-alert-router",
        "policy-lookup-fn",
        "invoice-parser-fn",
        "policy-rules-eval",
    ]
    lam = _FakeLambda({fn: demo_tag for fn in stealth_lambdas})
    logs = _FakeLogs({f"/aws/lambda/{fn}": demo_tag for fn in stealth_lambdas})
    iam = _FakeIAM(
        {
            "ops-workflow-worker-role": demo_tag_list,
            "policy-rules-eval-role": demo_tag_list,
        }
    )
    ddb = _FakeDynamoDBTeardown(
        {
            "truvanai-orders-live": demo_tag_list,
            "truvanai-refund-actions-live": [],  # untagged -> must be skipped
        }
    )

    fake_session = _FakeSession(
        {
            "sts": _FakeSTS(),
            "s3": _FakeS3(tag_set=demo_tag_list),
            "ssm": _FakeSSM(),
            "logs": logs,
            "events": _FakeEvents(tags=demo_tag_list),
            "lambda": lam,
            "stepfunctions": _FakeStepFunctions(exists=False),
            "ecs": _FakeECS(),
            "iam": iam,
            "dynamodb": ddb,
        }
    )
    monkeypatch.setattr("backend.aws.teardown.build_boto_session", lambda _cfg: fake_session)

    result = teardown_aws_estate(_dev_settings())
    assert ddb.deleted_tables == ["truvanai-orders-live"]
    assert result["deleted_behavioral_resources"]["dynamodb_tables"] == 1
    assert any("truvanai-refund-actions-live" in w for w in result["warnings"])
    for fn in stealth_lambdas:
        assert fn in lam.deleted_functions
        assert f"/aws/lambda/{fn}" in logs.deleted_groups
    assert "ops-workflow-worker-role" in iam.deleted_roles
    assert "policy-rules-eval-role" in iam.deleted_roles
