"""Teardown utility to cleanly remove all TruvanAI-Demo seeded AWS resources."""

from __future__ import annotations

from typing import Any, Dict, List

from botocore.exceptions import ClientError

from backend.aws.seeder import (
    SHADOW_CW_LOG_GROUPS,
    SHADOW_ECS_FAMILY,
    SHADOW_IAM_ROLES,
    SHADOW_LAMBDA_NAMES,
    SHADOW_SFN_NAME,
    resolve_bucket_name,
)
from backend.aws.session import build_boto_session
from backend.config import Settings, get_settings


def teardown_aws_estate(settings: Settings | None = None) -> Dict[str, Any]:
    """Delete seeded S3 objects/bucket, SSM parameters, CloudWatch log groups, and Shadow AI edge-case resources."""
    cfg = settings or get_settings()
    region = cfg.effective_aws_region
    session = build_boto_session(cfg)
    account_id = session.client("sts", region_name=region).get_caller_identity()["Account"]
    bucket = resolve_bucket_name(account_id, region, cfg.truvanai_s3_bucket)

    s3 = session.client("s3", region_name=region)
    ssm = session.client("ssm", region_name=region)
    logs = session.client("logs", region_name=region)

    deleted_objects = 0
    bucket_deleted = False
    warnings: List[str] = []

    try:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
                deleted_objects += len(objs)
        s3.delete_bucket(Bucket=bucket)
        bucket_deleted = True
    except ClientError as exc:
        warnings.append(f"S3 teardown warning: {exc}")

    deleted_ssm = 0
    try:
        paginator = ssm.get_paginator("get_parameters_by_path")
        names: List[str] = []
        for page in paginator.paginate(Path="/truvanai", Recursive=True):
            names.extend(p["Name"] for p in page.get("Parameters", []))
        for i in range(0, len(names), 10):
            batch = names[i : i + 10]
            ssm.delete_parameters(Names=batch)
            deleted_ssm += len(batch)
    except ClientError as exc:
        warnings.append(f"SSM teardown warning: {exc}")

    deleted_logs = 0
    try:
        paginator = logs.get_paginator("describe_log_groups")
        for page in paginator.paginate(logGroupNamePrefix="/truvanai/"):
            for lg in page.get("logGroups", []):
                logs.delete_log_group(logGroupName=lg["logGroupName"])
                deleted_logs += 1
    except ClientError as exc:
        warnings.append(f"CloudWatch teardown warning: {exc}")

    eventbridge_rule_deleted = False
    try:
        from backend.aws.eventbridge_trigger import EVENTBRIDGE_RULE_NAME

        events_client = session.client("events", region_name=region)
        events_client.delete_rule(Name=EVENTBRIDGE_RULE_NAME, Force=True)
        eventbridge_rule_deleted = True
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code != "ResourceNotFoundException":
            warnings.append(f"EventBridge teardown warning: {exc}")

    deleted_shadow_resources: Dict[str, Any] = {
        "lambdas": 0,
        "step_functions": 0,
        "ecs_task_defs": 0,
        "iam_roles": 0,
        "shadow_log_groups": 0,
    }
    region_acct = account_id

    try:
        lam = session.client("lambda", region_name=region)
        for fn_name in SHADOW_LAMBDA_NAMES:
            try:
                lam.delete_function(FunctionName=fn_name)
                deleted_shadow_resources["lambdas"] += 1
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                    warnings.append(f"Lambda teardown warning ({fn_name}): {exc}")
    except ClientError as exc:
        warnings.append(f"Lambda teardown warning: {exc}")

    try:
        sfn = session.client("stepfunctions", region_name=region)
        sm_arn = f"arn:aws:states:{region}:{region_acct}:stateMachine:{SHADOW_SFN_NAME}"
        try:
            sfn.describe_state_machine(stateMachineArn=sm_arn)
            sfn.delete_state_machine(stateMachineArn=sm_arn)
            deleted_shadow_resources["step_functions"] += 1
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "StateMachineDoesNotExist":
                warnings.append(f"StepFunctions teardown warning: {exc}")
    except ClientError as exc:
        warnings.append(f"StepFunctions teardown warning: {exc}")

    try:
        ecs = session.client("ecs", region_name=region)
        tds = ecs.list_task_definitions(familyPrefix=SHADOW_ECS_FAMILY).get("taskDefinitionArns", [])
        for td_arn in tds:
            ecs.deregister_task_definition(taskDefinition=td_arn)
            deleted_shadow_resources["ecs_task_defs"] += 1
    except ClientError as exc:
        warnings.append(f"ECS teardown warning: {exc}")

    try:
        iam = session.client("iam")
        for role_name, pol_name in SHADOW_IAM_ROLES.items():
            try:
                iam.delete_role_policy(RoleName=role_name, PolicyName=pol_name)
            except ClientError:
                pass
            try:
                iam.delete_role(RoleName=role_name)
                deleted_shadow_resources["iam_roles"] += 1
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                    warnings.append(f"IAM teardown warning ({role_name}): {exc}")
    except ClientError as exc:
        warnings.append(f"IAM teardown warning: {exc}")

    for lg_name in SHADOW_CW_LOG_GROUPS:
        try:
            lg_arn = f"arn:aws:logs:{region}:{region_acct}:log-group:{lg_name}"
            tag_resp = logs.list_tags_for_resource(resourceArn=lg_arn)
            if (tag_resp.get("tags") or {}).get("ManagedBy") == "TruvanAI-Demo":
                logs.delete_log_group(logGroupName=lg_name)
                deleted_shadow_resources["shadow_log_groups"] += 1
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                warnings.append(f"Shadow log group teardown warning ({lg_name}): {exc}")

    return {
        "bucket": bucket,
        "deleted_objects": deleted_objects,
        "bucket_deleted": bucket_deleted,
        "deleted_ssm": deleted_ssm,
        "deleted_log_groups": deleted_logs,
        "eventbridge_rule_deleted": eventbridge_rule_deleted,
        "deleted_shadow_resources": deleted_shadow_resources,
        "warnings": warnings,
    }
