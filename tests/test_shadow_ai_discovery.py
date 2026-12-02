"""Tests for convention-free Shadow AI discovery across IAM, Lambda, ECS, Step Functions, API Gateway, Bedrock Logs, DNS Egress, CloudTrail, and EventBridge."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from botocore.exceptions import ClientError

from backend.agents.crawler_agent import run_crawler_agent
from backend.aws.eventbridge_trigger import process_eventbridge_event
from backend.db.models import AIRegistry
from backend.telemetry.otel_exporter import create_tracer


class _EmptyPaginator:
    def paginate(self, **_kwargs: Any):
        return iter([])


class _ListPaginator:
    def __init__(self, key: str, items: List[Dict[str, Any]]):
        self._key = key
        self._items = items

    def paginate(self, **_kwargs: Any):
        return iter([{self._key: self._items}])


class _FakeSTS:
    def get_caller_identity(self):
        return {"Account": "872792314127", "Arn": "arn:aws:iam::872792314127:user/star"}


class _FakeS3:
    def get_paginator(self, _op: str):
        return _EmptyPaginator()


class _FakeSSM:
    def get_paginator(self, _op: str):
        return _EmptyPaginator()


class _FakeBedrockAgent:
    def list_agents(self, **_kwargs: Any):
        return {"agentSummaries": []}

    def list_knowledge_bases(self, **_kwargs: Any):
        return {"knowledgeBaseSummaries": []}


class _FakeBedrock:
    def list_guardrails(self, **_kwargs: Any):
        return {"guardrails": []}

    def get_model_invocation_logging_configuration(self):
        return {"loggingConfig": {"cloudWatchConfig": {"logGroupName": "/aws/bedrock/modelinvocations"}}}


class _FakeSageMaker:
    def list_endpoints(self, **_kwargs: Any):
        return {"Endpoints": []}


class _FakeIAM:
    def list_roles(self, **_kwargs: Any):
        return {
            "Roles": [
                {
                    "RoleName": "truvanai-demo-billing-helper-role",
                    "Arn": "arn:aws:iam::872792314127:role/truvanai-demo-billing-helper-role",
                    "Path": "/",
                },
                {
                    "RoleName": "truvanai-demo-ds-notebook-role",
                    "Arn": "arn:aws:iam::872792314127:role/truvanai-demo-ds-notebook-role",
                    "Path": "/",
                },
                {
                    "RoleName": "AWSServiceRoleForSupport",
                    "Arn": "arn:aws:iam::872792314127:role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport",
                    "Path": "/aws-service-role/support.amazonaws.com/",
                },
            ],
            "IsTruncated": False,
        }

    def list_role_policies(self, RoleName: str):
        if RoleName == "truvanai-demo-billing-helper-role":
            return {"PolicyNames": ["AllowBedrockInvoke"]}
        if RoleName == "truvanai-demo-ds-notebook-role":
            return {"PolicyNames": ["ShadowDataScienceAI"]}
        return {"PolicyNames": []}

    def get_role_policy(self, RoleName: str, PolicyName: str):
        if RoleName == "truvanai-demo-billing-helper-role":
            return {
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": ["bedrock:InvokeModel", "bedrock:Converse"], "Resource": "*"}],
                }
            }
        return {
            "PolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": ["bedrock:InvokeModel", "sagemaker:InvokeEndpoint"], "Resource": "*"}],
            }
        }

    def list_attached_role_policies(self, RoleName: str):
        return {"AttachedPolicies": []}


class _FakeLambda:
    def list_functions(self, **_kwargs: Any):
        return {
            "Functions": [
                {
                    "FunctionName": "billing-csv-helper",
                    "FunctionArn": "arn:aws:lambda:ap-southeast-2:872792314127:function:billing-csv-helper",
                    "Runtime": "python3.11",
                    "Role": "arn:aws:iam::872792314127:role/truvanai-demo-billing-helper-role",
                    "Description": "Normalizes billing CSV rows",
                    "Environment": {"Variables": {"LOG_LEVEL": "INFO"}},
                },
                {
                    "FunctionName": "invoice-enrichment-fn",
                    "FunctionArn": "arn:aws:lambda:ap-southeast-2:872792314127:function:invoice-enrichment-fn",
                    "Runtime": "python3.11",
                    "Role": "arn:aws:iam::872792314127:role/plain-role",
                    "Description": "Enriches vendor invoice line items",
                    "Environment": {"Variables": {"OPENAI_API_KEY": "super-secret-value-never-read"}},
                },
            ]
        }


class _FakeECS:
    def list_task_definitions(self, **_kwargs: Any):
        return {
            "taskDefinitionArns": [
                "arn:aws:ecs:ap-southeast-2:872792314127:task-definition/support-triage-worker:1"
            ]
        }

    def describe_task_definition(self, taskDefinition: str):
        return {
            "taskDefinition": {
                "taskDefinitionArn": taskDefinition,
                "containerDefinitions": [
                    {
                        "name": "triage-bot",
                        "image": "public.ecr.aws/docker/library/python:3.11-slim",
                        "environment": [
                            {"name": "ANTHROPIC_API_KEY", "value": "should-never-appear-in-db"},
                            {"name": "LANGCHAIN_TRACING_V2", "value": "true"},
                        ],
                    }
                ],
            }
        }


class _FakeStepFunctions:
    def list_state_machines(self, **_kwargs: Any):
        return {
            "stateMachines": [
                {
                    "stateMachineArn": "arn:aws:states:ap-southeast-2:872792314127:stateMachine:contract-clause-extractor",
                    "name": "contract-clause-extractor",
                }
            ]
        }

    def describe_state_machine(self, stateMachineArn: str):
        return {
            "stateMachineArn": stateMachineArn,
            "roleArn": "arn:aws:iam::872792314127:role/truvanai-demo-billing-helper-role",
            "definition": json.dumps(
                {
                    "StartAt": "CallBedrock",
                    "States": {
                        "CallBedrock": {
                            "Type": "Task",
                            "Resource": "arn:aws:states:::bedrock:invokeModel",
                            "End": True,
                        }
                    },
                }
            ),
        }


class _FakeApiGatewayV2:
    def get_apis(self, **_kwargs: Any):
        return {"Items": [{"ApiId": "api123", "Name": "shadow-chat-gateway"}]}

    def get_integrations(self, ApiId: str, **_kwargs: Any):
        return {
            "Items": [
                {
                    "IntegrationUri": "arn:aws:lambda:ap-southeast-2:872792314127:function:billing-csv-helper"
                }
            ]
        }


class _FakeApiGatewayV1:
    def get_rest_apis(self, **_kwargs: Any):
        return {"items": []}


class _FakeLogs:
    def get_paginator(self, op: str):
        if op == "describe_log_groups":
            return _ListPaginator(
                "logGroups",
                [
                    {"logGroupName": "/aws/bedrock/modelinvocations"},
                    {"logGroupName": "/aws/route53/resolver-query-logs-demo"},
                    {"logGroupName": "/app/shadow-rag-assistant"},
                ],
            )
        return _EmptyPaginator()

    def describe_log_streams(self, logGroupName: str, **_kwargs: Any):
        return {"logStreams": [{"logStreamName": "stream-1", "lastEventTimestamp": 1700000000000}]}

    def get_log_events(self, logGroupName: str, **_kwargs: Any):
        if logGroupName == "/aws/bedrock/modelinvocations":
            return {
                "events": [
                    {
                        "message": json.dumps(
                            {
                                "operation": "InvokeModel",
                                "modelId": "anthropic.claude-3-5-sonnet-20241022-v2:0",
                                "identity": {"arn": "arn:aws:iam::872792314127:user/dev-laptop-shadow"},
                            }
                        )
                    }
                ]
            }
        if logGroupName == "/aws/route53/resolver-query-logs-demo":
            return {
                "events": [
                    {"message": json.dumps({"query_name": "api.openai.com.", "srcaddr": "10.0.4.22"})},
                    {"message": json.dumps({"query_name": "api.anthropic.com.", "srcaddr": "10.0.4.35"})},
                ]
            }
        if logGroupName == "/app/shadow-rag-assistant":
            return {"events": [{"message": "Calling bedrock:InvokeModel and openai.chat.completions"}]}
        return {"events": []}


class _FakeCloudTrailAccessDenied:
    def lookup_events(self, **_kwargs: Any):
        raise ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "Not authorized"}},
            "LookupEvents",
        )


class _FakeCloudTrailWithEvents:
    def lookup_events(self, LookupAttributes=None, **_kwargs: Any):
        ev_name = (LookupAttributes or [{}])[0].get("AttributeValue")
        if ev_name == "InvokeModel":
            return {"Events": [{"Username": "laptop-bob", "EventName": "InvokeModel"}]}
        return {"Events": []}


class _ShadowSession:
    def __init__(self, cloudtrail_client: Any = None):
        self._ct = cloudtrail_client or _FakeCloudTrailAccessDenied()

    def client(self, service: str, **_kwargs: Any):
        mapping = {
            "sts": _FakeSTS(),
            "s3": _FakeS3(),
            "ssm": _FakeSSM(),
            "logs": _FakeLogs(),
            "bedrock-agent": _FakeBedrockAgent(),
            "bedrock": _FakeBedrock(),
            "sagemaker": _FakeSageMaker(),
            "lambda": _FakeLambda(),
            "iam": _FakeIAM(),
            "ecs": _FakeECS(),
            "stepfunctions": _FakeStepFunctions(),
            "apigatewayv2": _FakeApiGatewayV2(),
            "apigateway": _FakeApiGatewayV1(),
            "cloudtrail": self._ct,
        }
        return mapping[service]


def test_crawler_discovers_all_convention_free_shadow_ai_signals(db_session_factory, test_settings):
    tracer, provider = create_tracer("truvanai-shadow-test", db_session_factory)
    try:
        res = run_crawler_agent(
            db_session_factory,
            settings=test_settings,
            tracer=tracer,
            boto_session=_ShadowSession(_FakeCloudTrailWithEvents()),
        )

        probes = res["live_probes"]
        assert probes["iam_ai_roles"] == 2
        assert probes["lambda_ai_detected"] == 2
        assert probes["ecs_ai_tasks"] == 1
        assert probes["stepfunctions_ai"] == 1
        assert probes["apigateway_ai"] == 1
        assert probes["bedrock_invocation_callers"] == 1
        assert probes["network_llm_egress"] == 2
        assert probes["cloudwatch_wild_logs"] == 1
        assert probes["cloudtrail_invocations"] == 1

        with db_session_factory() as db:
            rows = {r.workload_key: r for r in db.query(AIRegistry).all()}

        # Mundane Lambda caught via IAM role correlation (zero AI env vars)
        assert "live-lambda-billing-csv-helper" in rows
        assert rows["live-lambda-billing-csv-helper"].iam_permission_scope == "read_write"

        # Claimed role is not duplicated; standalone role IS registered
        assert "shadow-iam-truvanai-demo-billing-helper-role" not in rows
        assert "shadow-iam-truvanai-demo-ds-notebook-role" in rows

        # ECS task def caught without storing secret env value
        ecs_row = rows["live-ecs-support-triage-worker"]
        assert ecs_row.discovery_source == "ecs_task_def"
        assert "should-never-appear-in-db" not in (ecs_row.description or "")

        # Step Functions, API Gateway (stitched into canonical Lambda), Bedrock Invocation Log, DNS Egress, Wild CW, CloudTrail
        assert rows["live-sfn-contract-clause-extractor"].discovery_source == "step_functions"
        assert "live-apigw-shadow-chat-gateway" not in rows
        assert any(
            "/apis/api123" in arn for arn in (rows["live-lambda-billing-csv-helper"].aws_resource_arns or [])
        )
        assert rows["shadow-bedrock-caller-dev-laptop-shadow"].discovery_source == "bedrock_invocation_log"
        assert rows["shadow-egress-api-openai-com"].discovery_source == "network_llm_egress"
        assert rows["shadow-egress-api-anthropic-com"].discovery_source == "network_llm_egress"
        assert rows["shadow-cw-app-shadow-rag-assistant"].discovery_source == "cloudwatch_wild_log"
        assert rows["shadow-ct-laptop-bob"].discovery_source == "cloudtrail_invoke"
    finally:
        provider.shutdown()


def test_crawler_degrades_gracefully_when_cloudtrail_access_denied(db_session_factory, test_settings):
    tracer, provider = create_tracer("truvanai-shadow-ct-denied", db_session_factory)
    try:
        res = run_crawler_agent(
            db_session_factory,
            settings=test_settings,
            tracer=tracer,
            boto_session=_ShadowSession(_FakeCloudTrailAccessDenied()),
        )
        assert res["live_probes"]["cloudtrail_invocations"] == 0
        assert any("Live cloudtrail probe skipped: AccessDeniedException" in w for w in res["warnings"])
    finally:
        provider.shutdown()


def test_eventbridge_handles_invoke_model_sfn_and_ecs(db_session_factory, test_settings):
    tracer, provider = create_tracer("truvanai-eb-shadow", db_session_factory)
    try:
        events = [
            {
                "id": "eb-invoke-001",
                "source": "aws.bedrock",
                "region": "ap-southeast-2",
                "account": "872792314127",
                "detail": {
                    "eventName": "InvokeModel",
                    "eventSource": "bedrock.amazonaws.com",
                    "userIdentity": {"arn": "arn:aws:iam::872792314127:user/laptop-dev"},
                    "requestParameters": {"modelId": "anthropic.claude-3-5-sonnet"},
                },
            },
            {
                "id": "eb-sfn-001",
                "source": "aws.states",
                "region": "ap-southeast-2",
                "account": "872792314127",
                "detail": {
                    "eventName": "CreateStateMachine",
                    "eventSource": "states.amazonaws.com",
                    "requestParameters": {"name": "shadow-rag-flow"},
                    "responseElements": {"stateMachineArn": "arn:aws:states:ap-southeast-2:872792314127:stateMachine:shadow-rag-flow"},
                },
            },
            {
                "id": "eb-ecs-001",
                "source": "aws.ecs",
                "region": "ap-southeast-2",
                "account": "872792314127",
                "detail": {
                    "eventName": "RegisterTaskDefinition",
                    "eventSource": "ecs.amazonaws.com",
                    "requestParameters": {"family": "shadow-agent-worker"},
                },
            },
        ]
        for ev in events:
            out = process_eventbridge_event(ev, db_session_factory, settings=test_settings, tracer=tracer)
            assert out["status"] == "processed"
            assert out["event"]["action_taken"] == "upserted_registry"
    finally:
        provider.shutdown()
