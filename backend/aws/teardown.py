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


def _has_demo_tag(tags: Any) -> bool:
    """Return True if tags (dict or list of Key/Value dicts) include ManagedBy=TruvanAI-Demo."""
    if isinstance(tags, dict):
        return tags.get("ManagedBy") == "TruvanAI-Demo"
    if isinstance(tags, list):
        for tag in tags:
            if not isinstance(tag, dict):
                continue
            key = tag.get("Key") if "Key" in tag else tag.get("key")
            val = tag.get("Value") if "Value" in tag else tag.get("value")
            if key == "ManagedBy" and val == "TruvanAI-Demo":
                return True
    return False


def teardown_aws_estate(settings: Settings | None = None) -> Dict[str, Any]:
    """Delete seeded S3 objects/bucket, SSM parameters, CloudWatch log groups, and Shadow AI edge-case resources."""
    cfg = settings or get_settings()
    if cfg.is_production or not cfg.effective_allow_seed:
        raise RuntimeError(
            "AWS estate teardown is blocked when TRUVANAI_ENV=production or allow_seed is disabled."
        )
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
        tag_resp = s3.get_bucket_tagging(Bucket=bucket)
        if not _has_demo_tag(tag_resp.get("TagSet", [])):
            warnings.append(
                f"S3 bucket {bucket} is missing ManagedBy=TruvanAI-Demo tag; skipping deletion."
            )
        else:
            paginator = s3.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=bucket):
                objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if objs:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
                    deleted_objects += len(objs)
            s3.delete_bucket(Bucket=bucket)
            bucket_deleted = True
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchTagSet":
            warnings.append(
                f"S3 bucket {bucket} has no tags (NoSuchTagSet); skipping deletion."
            )
        elif code != "NoSuchBucket":
            warnings.append(f"S3 teardown warning: {exc}")

    deleted_ssm = 0
    try:
        paginator = ssm.get_paginator("get_parameters_by_path")
        names: List[str] = []
        for page in paginator.paginate(Path="/truvanai", Recursive=True):
            for param in page.get("Parameters", []):
                pname = param["Name"]
                tags = ssm.list_tags_for_resource(
                    ResourceType="Parameter", ResourceId=pname
                ).get("TagList", [])
                if _has_demo_tag(tags):
                    names.append(pname)
                else:
                    warnings.append(
                        f"SSM parameter {pname} is missing ManagedBy=TruvanAI-Demo tag; skipping deletion."
                    )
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
                lg_name = lg["logGroupName"]
                lg_arn = f"arn:aws:logs:{region}:{account_id}:log-group:{lg_name}"
                tag_resp = logs.list_tags_for_resource(resourceArn=lg_arn)
                if _has_demo_tag(tag_resp.get("tags") or {}):
                    logs.delete_log_group(logGroupName=lg_name)
                    deleted_logs += 1
                else:
                    warnings.append(
                        f"CloudWatch log group {lg_name} is missing ManagedBy=TruvanAI-Demo tag; skipping deletion."
                    )
    except ClientError as exc:
        warnings.append(f"CloudWatch teardown warning: {exc}")

    eventbridge_rule_deleted = False
    try:
        from backend.aws.eventbridge_trigger import EVENTBRIDGE_RULE_NAME

        events_client = session.client("events", region_name=region)
        rule_arn = f"arn:aws:events:{region}:{account_id}:rule/{EVENTBRIDGE_RULE_NAME}"
        eb_tags = events_client.list_tags_for_resource(ResourceARN=rule_arn).get("Tags", [])
        if not _has_demo_tag(eb_tags):
            warnings.append(
                f"EventBridge rule {EVENTBRIDGE_RULE_NAME} is missing ManagedBy=TruvanAI-Demo tag; skipping deletion."
            )
        else:
            target_ids: List[str] = []
            next_token: str | None = None
            while True:
                kwargs: Dict[str, Any] = {"Rule": EVENTBRIDGE_RULE_NAME}
                if next_token:
                    kwargs["NextToken"] = next_token
                resp = events_client.list_targets_by_rule(**kwargs)
                target_ids.extend(t["Id"] for t in resp.get("Targets", []) if "Id" in t)
                next_token = resp.get("NextToken")
                if not next_token:
                    break
            if target_ids:
                events_client.remove_targets(Rule=EVENTBRIDGE_RULE_NAME, Ids=target_ids)
            events_client.delete_rule(Name=EVENTBRIDGE_RULE_NAME)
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
                fn_arn = f"arn:aws:lambda:{region}:{region_acct}:function:{fn_name}"
                fn_tags = lam.list_tags(Resource=fn_arn).get("Tags") or {}
                if not _has_demo_tag(fn_tags):
                    warnings.append(
                        f"Lambda {fn_name} is missing ManagedBy=TruvanAI-Demo tag; skipping deletion."
                    )
                    continue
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
            sfn_tags = sfn.list_tags_for_resource(resourceArn=sm_arn).get("tags", [])
            if not _has_demo_tag(sfn_tags):
                warnings.append(
                    f"StepFunction {SHADOW_SFN_NAME} is missing ManagedBy=TruvanAI-Demo tag; skipping deletion."
                )
            else:
                sfn.delete_state_machine(stateMachineArn=sm_arn)
                deleted_shadow_resources["step_functions"] += 1
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "StateMachineDoesNotExist":
                warnings.append(f"StepFunctions teardown warning: {exc}")
    except ClientError as exc:
        warnings.append(f"StepFunctions teardown warning: {exc}")

    try:
        ecs = session.client("ecs", region_name=region)
        paginator = ecs.get_paginator("list_task_definitions")
        for page in paginator.paginate(familyPrefix=SHADOW_ECS_FAMILY):
            for td_arn in page.get("taskDefinitionArns", []):
                td_tags = ecs.list_tags_for_resource(resourceArn=td_arn).get("tags", [])
                if not _has_demo_tag(td_tags):
                    warnings.append(
                        f"ECS task definition {td_arn} is missing ManagedBy=TruvanAI-Demo tag; skipping deregistration."
                    )
                    continue
                ecs.deregister_task_definition(taskDefinition=td_arn)
                deleted_shadow_resources["ecs_task_defs"] += 1
    except ClientError as exc:
        warnings.append(f"ECS teardown warning: {exc}")

    try:
        iam = session.client("iam")
        for role_name, pol_name in SHADOW_IAM_ROLES.items():
            try:
                role_tags = iam.list_role_tags(RoleName=role_name).get("Tags", [])
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                    warnings.append(f"IAM teardown warning ({role_name}): {exc}")
                continue
            if not _has_demo_tag(role_tags):
                warnings.append(
                    f"IAM role {role_name} is missing ManagedBy=TruvanAI-Demo tag; skipping deletion."
                )
                continue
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
