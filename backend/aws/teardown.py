"""Teardown utility to cleanly remove all TruvanAI-Demo seeded AWS resources."""

from __future__ import annotations

from typing import Any, Dict, List

from botocore.exceptions import ClientError

from backend.aws.seeder import (
    BEHAVIORAL_DNS_CONFIG_NAME,
    BEHAVIORAL_DNS_CW_LOG_GROUP,
    BEHAVIORAL_TRAIL_CW_LOG_GROUP,
    BEHAVIORAL_TRAIL_IAM_POLICY,
    BEHAVIORAL_TRAIL_IAM_ROLE,
    BEHAVIORAL_TRAIL_NAME,
    HARD_MODE_CUSTOMER_POLICY_NAME,
    HARD_MODE_CW_DECOY_LOG_GROUP,
    HARD_MODE_ECS_DECOY_FAMILY,
    HARD_MODE_IAM_ROLES,
    HARD_MODE_IAM_USER,
    HARD_MODE_LAYER_NAME,
    HARD_MODE_NAME_TRAP_LAMBDA,
    HARD_MODE_PHASE_C_ECS,
    HARD_MODE_PHASE_C_LAMBDAS,
    HARD_MODE_PHASE_C_ROLES,
    HARD_MODE_PHASE_C_SFNS,
    HARD_MODE_PLAIN_LAMBDAS,
    HARD_MODE_PLAIN_ROLE,
    REALISTIC_LIVE_AGENTCORE_HARNESS_NAME,
    REALISTIC_LIVE_APIGW_APIS,
    REALISTIC_LIVE_BEDROCK_AGENT_NAME,
    REALISTIC_LIVE_ECS_FAMILY,
    REALISTIC_LIVE_GUARDRAIL_NAME,
    REALISTIC_LIVE_IAM_ROLES,
    REALISTIC_LIVE_LAMBDAS,
    REALISTIC_LIVE_SECRETS,
    SHADOW_CW_LOG_GROUPS,
    SHADOW_ECS_FAMILY,
    SHADOW_IAM_ROLES,
    SHADOW_LAMBDA_NAMES,
    SHADOW_SFN_NAME,
    STEALTH_LIVE_DDB_TABLES,
    STEALTH_LIVE_IAM_ROLES,
    STEALTH_LIVE_LAMBDAS,
    resolve_bucket_name,
    resolve_trail_bucket_name,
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


def _teardown_demo_bucket(s3: Any, bucket_name: str, warnings: List[str]) -> tuple[bool, int]:
    """Empty and delete a demo S3 bucket if it carries ManagedBy=TruvanAI-Demo."""
    deleted_count = 0
    try:
        tag_resp = s3.get_bucket_tagging(Bucket=bucket_name)
        if not _has_demo_tag(tag_resp.get("TagSet", [])):
            warnings.append(
                f"S3 bucket {bucket_name} is missing ManagedBy=TruvanAI-Demo tag; skipping deletion."
            )
            return False, 0
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket_name):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=bucket_name, Delete={"Objects": objs})
                deleted_count += len(objs)
        try:
            ver_paginator = s3.get_paginator("list_object_versions")
            for page in ver_paginator.paginate(Bucket=bucket_name):
                ver_objs = [
                    {"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions", []) + page.get("DeleteMarkers", []))
                    if "Key" in v and "VersionId" in v
                ]
                if ver_objs:
                    s3.delete_objects(Bucket=bucket_name, Delete={"Objects": ver_objs})
                    deleted_count += len(ver_objs)
        except (ClientError, AttributeError, AssertionError):
            pass
        s3.delete_bucket(Bucket=bucket_name)
        return True, deleted_count
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchTagSet":
            warnings.append(
                f"S3 bucket {bucket_name} has no tags (NoSuchTagSet); skipping deletion."
            )
        elif code != "NoSuchBucket":
            warnings.append(f"S3 teardown warning ({bucket_name}): {exc}")
    except (AttributeError, KeyError) as exc:
        warnings.append(f"S3 teardown warning ({bucket_name}): {exc}")
    return False, deleted_count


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

    warnings: List[str] = []
    bucket_deleted, deleted_objects = _teardown_demo_bucket(s3, bucket, warnings)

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
        all_demo_lambdas = (
            list(SHADOW_LAMBDA_NAMES)
            + list(HARD_MODE_PLAIN_LAMBDAS)
            + [HARD_MODE_NAME_TRAP_LAMBDA]
            + list(HARD_MODE_PHASE_C_LAMBDAS)
            + list(REALISTIC_LIVE_LAMBDAS)
            + list(STEALTH_LIVE_LAMBDAS)
        )
        # Also include any scale-svc-* Lambdas tagged ManagedBy=TruvanAI-Demo
        try:
            paginator = lam.get_paginator("list_functions")
            for page in paginator.paginate():
                for fn in page.get("Functions", []):
                    fname = fn.get("FunctionName", "")
                    if fname.startswith("scale-svc-") and fname not in all_demo_lambdas:
                        all_demo_lambdas.append(fname)
        except (ClientError, AttributeError):
            pass
        for fn_name in all_demo_lambdas:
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

        # Delete demo Lambda layer versions (common-libs-v3)
        try:
            lv_resp = lam.list_layer_versions(LayerName=HARD_MODE_LAYER_NAME)
            for lv in lv_resp.get("LayerVersions", []):
                lam.delete_layer_version(
                    LayerName=HARD_MODE_LAYER_NAME,
                    VersionNumber=lv["Version"],
                )
                deleted_shadow_resources["layer_versions"] = (
                    deleted_shadow_resources.get("layer_versions", 0) + 1
                )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                warnings.append(f"Lambda layer teardown warning: {exc}")
        except AttributeError:
            pass
    except ClientError as exc:
        warnings.append(f"Lambda teardown warning: {exc}")

    try:
        sfn = session.client("stepfunctions", region_name=region)
        for sfn_name in [SHADOW_SFN_NAME] + list(HARD_MODE_PHASE_C_SFNS):
            sm_arn = f"arn:aws:states:{region}:{region_acct}:stateMachine:{sfn_name}"
            try:
                sfn.describe_state_machine(stateMachineArn=sm_arn)
                sfn_tags = sfn.list_tags_for_resource(resourceArn=sm_arn).get("tags", [])
                if not _has_demo_tag(sfn_tags):
                    warnings.append(
                        f"StepFunction {sfn_name} is missing ManagedBy=TruvanAI-Demo tag; skipping deletion."
                    )
                else:
                    sfn.delete_state_machine(stateMachineArn=sm_arn)
                    deleted_shadow_resources["step_functions"] += 1
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "StateMachineDoesNotExist":
                    warnings.append(f"StepFunctions teardown warning ({sfn_name}): {exc}")
    except ClientError as exc:
        warnings.append(f"StepFunctions teardown warning: {exc}")

    try:
        ecs = session.client("ecs", region_name=region)
        paginator = ecs.get_paginator("list_task_definitions")
        for ecs_family in [SHADOW_ECS_FAMILY, HARD_MODE_ECS_DECOY_FAMILY, REALISTIC_LIVE_ECS_FAMILY] + list(HARD_MODE_PHASE_C_ECS):
            for page in paginator.paginate(familyPrefix=ecs_family):
                for td_arn in page.get("taskDefinitionArns", []):
                    if f":task-definition/{ecs_family}:" not in td_arn:
                        continue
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
        all_roles: Dict[str, str | None] = {}
        all_roles.update(SHADOW_IAM_ROLES)
        all_roles[HARD_MODE_PLAIN_ROLE] = "PlainLogsOnly"
        all_roles.update(HARD_MODE_IAM_ROLES)
        all_roles.update(HARD_MODE_PHASE_C_ROLES)
        all_roles.update(REALISTIC_LIVE_IAM_ROLES)
        all_roles.update(STEALTH_LIVE_IAM_ROLES)
        all_roles[BEHAVIORAL_TRAIL_IAM_ROLE] = BEHAVIORAL_TRAIL_IAM_POLICY
        for role_name, pol_name in all_roles.items():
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
                attached = iam.list_attached_role_policies(RoleName=role_name).get(
                    "AttachedPolicies", []
                )
                for ap in attached:
                    iam.detach_role_policy(RoleName=role_name, PolicyArn=ap["PolicyArn"])
            except (ClientError, AttributeError):
                pass
            if pol_name:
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

        # Delete customer-managed demo policy
        try:
            pol_arn = f"arn:aws:iam::{region_acct}:policy/{HARD_MODE_CUSTOMER_POLICY_NAME}"
            pol_tags = iam.list_policy_tags(PolicyArn=pol_arn).get("Tags", [])
            if _has_demo_tag(pol_tags):
                iam.delete_policy(PolicyArn=pol_arn)
                deleted_shadow_resources["iam_policies"] = (
                    deleted_shadow_resources.get("iam_policies", 0) + 1
                )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                warnings.append(f"IAM policy teardown warning: {exc}")
        except AttributeError:
            pass

        # Delete demo IAM user (dev-laptop-shadow)
        try:
            user_tags = iam.list_user_tags(UserName=HARD_MODE_IAM_USER).get("Tags", [])
            if _has_demo_tag(user_tags):
                iam.delete_user(UserName=HARD_MODE_IAM_USER)
                deleted_shadow_resources["iam_users"] = (
                    deleted_shadow_resources.get("iam_users", 0) + 1
                )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                warnings.append(f"IAM user teardown warning: {exc}")
        except AttributeError:
            pass
    except ClientError as exc:
        warnings.append(f"IAM teardown warning: {exc}")

    extra_cw_groups = (
        list(SHADOW_CW_LOG_GROUPS)
        + [HARD_MODE_CW_DECOY_LOG_GROUP]
        + [f"/aws/lambda/{fn}" for fn in REALISTIC_LIVE_LAMBDAS]
        + [f"/aws/lambda/{fn}" for fn in STEALTH_LIVE_LAMBDAS]
        + [BEHAVIORAL_TRAIL_CW_LOG_GROUP, BEHAVIORAL_DNS_CW_LOG_GROUP]
    )
    try:
        paginator = logs.get_paginator("describe_log_groups")
        for page in paginator.paginate(logGroupNamePrefix="/app/scale-svc-"):
            for lg in page.get("logGroups", []):
                lg_name = lg["logGroupName"]
                if lg_name.startswith("/app/scale-svc-") and lg_name not in extra_cw_groups:
                    extra_cw_groups.append(lg_name)
    except (ClientError, AttributeError, AssertionError):
        pass

    for lg_name in extra_cw_groups:
        try:
            lg_arn = f"arn:aws:logs:{region}:{region_acct}:log-group:{lg_name}"
            tag_resp = logs.list_tags_for_resource(resourceArn=lg_arn)
            if (tag_resp.get("tags") or {}).get("ManagedBy") == "TruvanAI-Demo":
                logs.delete_log_group(logGroupName=lg_name)
                deleted_shadow_resources["shadow_log_groups"] += 1
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                warnings.append(f"Shadow log group teardown warning ({lg_name}): {exc}")

    # Teardown Bedrock Agent, Guardrail, API Gateway v2 HTTP APIs, and Secrets Manager secrets
    try:
        ba = session.client("bedrock-agent", region_name=region)
        for ag in ba.list_agents(maxResults=50).get("agentSummaries", []) or []:
            if ag.get("agentName") == REALISTIC_LIVE_BEDROCK_AGENT_NAME:
                ag_arn = f"arn:aws:bedrock:{region}:{region_acct}:agent/{ag['agentId']}"
                ag_tags = ba.list_tags_for_resource(resourceArn=ag_arn).get("tags", {})
                if _has_demo_tag(ag_tags):
                    ba.delete_agent(agentId=ag["agentId"], skipResourceInUseCheck=True)
                    deleted_shadow_resources["bedrock_agents"] = deleted_shadow_resources.get("bedrock_agents", 0) + 1
    except (ClientError, AttributeError, KeyError):
        pass

    try:
        ac = session.client("bedrock-agentcore-control", region_name=region)
        for h in ac.list_harnesses(maxResults=50).get("harnesses", []) or []:
            h_name = h.get("harnessName") or h.get("name")
            if h_name == REALISTIC_LIVE_AGENTCORE_HARNESS_NAME:
                h_id = h.get("harnessId") or h.get("id")
                h_arn = h.get("harnessArn") or h.get("arn") or (
                    f"arn:aws:bedrock-agentcore:{region}:{region_acct}:harness/{h_id}" if h_id else ""
                )
                h_tags = {}
                if h_arn and hasattr(ac, "list_tags_for_resource"):
                    try:
                        h_tags = ac.list_tags_for_resource(resourceArn=h_arn).get("tags", {})
                    except ClientError:
                        h_tags = {}
                if not h_tags or _has_demo_tag(h_tags):
                    ac.delete_harness(harnessIdentifier=h_id)
                    deleted_shadow_resources["bedrock_agentcore_harnesses"] = deleted_shadow_resources.get("bedrock_agentcore_harnesses", 0) + 1
    except (ClientError, AttributeError, KeyError):
        pass

    try:
        br = session.client("bedrock", region_name=region)
        for gr in br.list_guardrails(maxResults=50).get("guardrails", []) or []:
            if gr.get("name") == REALISTIC_LIVE_GUARDRAIL_NAME:
                gr_tags = br.list_tags_for_resource(resourceARN=gr["arn"]).get("tags", [])
                if _has_demo_tag(gr_tags):
                    br.delete_guardrail(guardrailIdentifier=gr["id"])
                    deleted_shadow_resources["bedrock_guardrails"] = deleted_shadow_resources.get("bedrock_guardrails", 0) + 1
    except (ClientError, AttributeError, KeyError):
        pass

    try:
        apigw2 = session.client("apigatewayv2", region_name=region)
        for api in apigw2.get_apis(MaxResults="50").get("Items", []) or []:
            if api.get("Name") in REALISTIC_LIVE_APIGW_APIS and _has_demo_tag(api.get("Tags") or {}):
                apigw2.delete_api(ApiId=api["ApiId"])
                deleted_shadow_resources["apigw_apis"] = deleted_shadow_resources.get("apigw_apis", 0) + 1
    except (ClientError, AttributeError, KeyError):
        pass

    try:
        sm = session.client("secretsmanager", region_name=region)
        for sec_name in REALISTIC_LIVE_SECRETS:
            try:
                sec_desc = sm.describe_secret(SecretId=sec_name)
                if _has_demo_tag(sec_desc.get("Tags") or []):
                    sm.delete_secret(SecretId=sec_name, ForceDeleteWithoutRecovery=True)
                    deleted_shadow_resources["secrets"] = deleted_shadow_resources.get("secrets", 0) + 1
            except ClientError as s_exc:
                if s_exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                    warnings.append(f"Secret teardown warning ({sec_name}): {s_exc}")
    except (ClientError, AttributeError, KeyError):
        pass

    # Teardown Phase 1 behavioral telemetry infrastructure (CloudTrail, Trail S3 bucket, Route53 Resolver)
    trail_bucket = resolve_trail_bucket_name(account_id, region)
    deleted_behavioral_resources: Dict[str, Any] = {
        "cloudtrail_trails": 0,
        "trail_bucket": trail_bucket,
        "trail_bucket_deleted": False,
        "trail_bucket_objects": 0,
        "resolver_associations": 0,
        "resolver_query_log_configs": 0,
        "dynamodb_tables": 0,
    }

    try:
        ct = session.client("cloudtrail", region_name=region)
        trails = ct.describe_trails(trailNameList=[BEHAVIORAL_TRAIL_NAME]).get("trailList", [])
        if trails:
            trail_arn = trails[0].get("TrailARN") or f"arn:aws:cloudtrail:{region}:{account_id}:trail/{BEHAVIORAL_TRAIL_NAME}"
            tag_list = ct.list_tags(ResourceIdList=[trail_arn]).get("ResourceTagList", [])
            trail_tags = tag_list[0].get("TagsList", []) if tag_list else []
            if not _has_demo_tag(trail_tags):
                warnings.append(
                    f"CloudTrail {BEHAVIORAL_TRAIL_NAME} is missing ManagedBy=TruvanAI-Demo tag; skipping deletion."
                )
            else:
                try:
                    ct.stop_logging(Name=BEHAVIORAL_TRAIL_NAME)
                except ClientError:
                    pass
                ct.delete_trail(Name=BEHAVIORAL_TRAIL_NAME)
                deleted_behavioral_resources["cloudtrail_trails"] += 1
    except (ClientError, AttributeError, KeyError) as exc:
        if isinstance(exc, ClientError):
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "TrailNotFoundException":
                warnings.append(f"CloudTrail teardown warning: {exc}")

    trail_bkt_deleted, trail_bkt_objs = _teardown_demo_bucket(s3, trail_bucket, warnings)
    deleted_behavioral_resources["trail_bucket_deleted"] = trail_bkt_deleted
    deleted_behavioral_resources["trail_bucket_objects"] = trail_bkt_objs

    try:
        r53r = session.client("route53resolver", region_name=region)
        cfgs = r53r.list_resolver_query_log_configs(
            Filters=[{"Name": "Name", "Values": [BEHAVIORAL_DNS_CONFIG_NAME]}]
        ).get("ResolverQueryLogConfigs", [])
        for rcfg in cfgs:
            cfg_id = rcfg.get("Id")
            cfg_arn = rcfg.get("Arn")
            if not cfg_id or not cfg_arn:
                continue
            r_tags = r53r.list_tags_for_resource(ResourceArn=cfg_arn).get("Tags", [])
            if not _has_demo_tag(r_tags):
                warnings.append(
                    f"Route53 Resolver config {BEHAVIORAL_DNS_CONFIG_NAME} is missing ManagedBy=TruvanAI-Demo tag; skipping deletion."
                )
                continue
            assocs = r53r.list_resolver_query_log_config_associations(
                Filters=[{"Name": "ResolverQueryLogConfigId", "Values": [cfg_id]}]
            ).get("ResolverQueryLogConfigAssociations", [])
            for assoc in assocs:
                res_id = assoc.get("ResourceId")
                if res_id:
                    r53r.disassociate_resolver_query_log_config(
                        ResolverQueryLogConfigId=cfg_id,
                        ResourceId=res_id,
                    )
                    deleted_behavioral_resources["resolver_associations"] += 1
            r53r.delete_resolver_query_log_config(ResolverQueryLogConfigId=cfg_id)
            deleted_behavioral_resources["resolver_query_log_configs"] += 1
    except (ClientError, AttributeError, KeyError) as exc:
        if isinstance(exc, ClientError):
            warnings.append(f"Route53 Resolver teardown warning: {exc}")

    # Teardown Phase 2 stealth live DynamoDB tables
    try:
        ddb = session.client("dynamodb", region_name=region)
        for tbl_name in STEALTH_LIVE_DDB_TABLES:
            try:
                desc = ddb.describe_table(TableName=tbl_name)
                tbl_arn = (desc.get("Table") or {}).get("TableArn") or f"arn:aws:dynamodb:{region}:{account_id}:table/{tbl_name}"
                ddb_tags = ddb.list_tags_of_resource(ResourceArn=tbl_arn).get("Tags", [])
                if not _has_demo_tag(ddb_tags):
                    warnings.append(
                        f"DynamoDB table {tbl_name} is missing ManagedBy=TruvanAI-Demo tag; skipping deletion."
                    )
                    continue
                ddb.delete_table(TableName=tbl_name)
                deleted_behavioral_resources["dynamodb_tables"] += 1
            except ClientError as d_exc:
                if d_exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                    warnings.append(f"DynamoDB teardown warning ({tbl_name}): {d_exc}")
    except (ClientError, AttributeError, KeyError) as exc:
        if isinstance(exc, ClientError):
            warnings.append(f"DynamoDB teardown warning: {exc}")

    return {
        "bucket": bucket,
        "deleted_objects": deleted_objects,
        "bucket_deleted": bucket_deleted,
        "deleted_ssm": deleted_ssm,
        "deleted_log_groups": deleted_logs,
        "eventbridge_rule_deleted": eventbridge_rule_deleted,
        "deleted_shadow_resources": deleted_shadow_resources,
        "deleted_behavioral_resources": deleted_behavioral_resources,
        "warnings": warnings,
    }
