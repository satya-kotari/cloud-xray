"""Collect a security-relevant inventory of every AWS resource that carries one tag.

Read-only: only Describe/Get/List calls. Each enrichment step is isolated so one
missing permission doesn't sink the whole scan; failures are recorded in
inventory["errors"] and passed to the model as context.
"""

from __future__ import annotations

import re
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

ACCOUNT_RE = re.compile(r"\b\d{12}\b")
REDACTED_ACCOUNT = "111122223333"  # AWS documentation example account


def redact_account_ids(obj: Any) -> Any:
    """Replace 12-digit AWS account IDs so screenshots and prompts don't leak them."""
    if isinstance(obj, str):
        return ACCOUNT_RE.sub(REDACTED_ACCOUNT, obj)
    if isinstance(obj, list):
        return [redact_account_ids(v) for v in obj]
    if isinstance(obj, dict):
        return {redact_account_ids(k): redact_account_ids(v) for k, v in obj.items()}
    return obj


def _tags(tag_list: list[dict] | None) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in (tag_list or [])}


def _tagged_arns(session: boto3.Session, region: str, key: str, value: str, types=None) -> list[str]:
    client = session.client("resourcegroupstaggingapi", region_name=region)
    kwargs: dict[str, Any] = {"TagFilters": [{"Key": key, "Values": [value]}]}
    if types:
        kwargs["ResourceTypeFilters"] = types
    arns: list[str] = []
    for page in client.get_paginator("get_resources").paginate(**kwargs):
        arns.extend(m["ResourceARN"] for m in page["ResourceTagMappingList"])
    return arns


def _sg_rules(perms: list[dict]) -> list[dict]:
    rules = []
    for p in perms:
        sources = [r["CidrIp"] for r in p.get("IpRanges", [])]
        sources += [r["CidrIpv6"] for r in p.get("Ipv6Ranges", [])]
        sources += [g["GroupId"] for g in p.get("UserIdGroupPairs", [])]
        sources += [pl["PrefixListId"] for pl in p.get("PrefixListIds", [])]
        rules.append(
            {
                "protocol": p.get("IpProtocol"),
                "from_port": p.get("FromPort"),
                "to_port": p.get("ToPort"),
                "sources": sources,
            }
        )
    return rules


def collect_inventory(tag_key: str, tag_value: str, region: str, profile: str | None = None) -> dict:
    session = boto3.Session(profile_name=profile or None, region_name=region)
    errors: list[str] = []

    def guard(label: str, fn):
        try:
            return fn()
        except (ClientError, BotoCoreError) as e:
            errors.append(f"{label}: {e}")
            return None

    account = guard("sts", lambda: session.client("sts").get_caller_identity()["Account"])
    arns = guard("tagging", lambda: _tagged_arns(session, region, tag_key, tag_value)) or []
    if region != "us-east-1":  # CloudFront is global; its tags live in us-east-1
        arns += guard(
            "tagging-cloudfront",
            lambda: _tagged_arns(session, "us-east-1", tag_key, tag_value, ["cloudfront:distribution"]),
        ) or []

    instance_ids, sg_ids, lb_arns, buckets, dist_ids, other = [], set(), [], [], [], []
    for arn in arns:
        service, resource = arn.split(":")[2], arn.split(":", 5)[5]
        if service == "ec2" and resource.startswith("instance/"):
            instance_ids.append(resource.split("/", 1)[1])
        elif service == "ec2" and resource.startswith("security-group/"):
            sg_ids.add(resource.split("/", 1)[1])
        elif service == "elasticloadbalancing" and resource.startswith("loadbalancer/"):
            lb_arns.append(arn)
        elif service == "s3" and "/" not in resource:
            buckets.append(resource)
        elif service == "cloudfront" and resource.startswith("distribution/"):
            dist_ids.append(resource.split("/", 1)[1])
        else:
            other.append(arn)

    ec2 = session.client("ec2")
    elbv2 = session.client("elbv2")
    s3 = session.client("s3")
    cloudfront = session.client("cloudfront")
    wafv2 = session.client("wafv2")

    instances = []
    if instance_ids:
        resp = guard("ec2:DescribeInstances", lambda: ec2.describe_instances(InstanceIds=instance_ids))
        for res in (resp or {}).get("Reservations", []):
            for i in res["Instances"]:
                groups = [g["GroupId"] for g in i.get("SecurityGroups", [])]
                sg_ids.update(groups)
                instances.append(
                    {
                        "id": i["InstanceId"],
                        "name": _tags(i.get("Tags")).get("Name"),
                        "state": i["State"]["Name"],
                        "type": i.get("InstanceType"),
                        "vpc_id": i.get("VpcId"),
                        "subnet_id": i.get("SubnetId"),
                        "public_ip": i.get("PublicIpAddress"),
                        "security_groups": groups,
                        "imds_http_tokens": i.get("MetadataOptions", {}).get("HttpTokens"),
                        "iam_instance_profile": (i.get("IamInstanceProfile") or {}).get("Arn"),
                    }
                )

    load_balancers = []
    if lb_arns:
        resp = guard("elbv2:DescribeLoadBalancers", lambda: elbv2.describe_load_balancers(LoadBalancerArns=lb_arns))
        for lb in (resp or {}).get("LoadBalancers", []):
            sg_ids.update(lb.get("SecurityGroups", []))
            arn = lb["LoadBalancerArn"]
            listeners = guard(f"elbv2:DescribeListeners {lb['LoadBalancerName']}",
                              lambda: elbv2.describe_listeners(LoadBalancerArn=arn)["Listeners"]) or []
            tgs = guard(f"elbv2:DescribeTargetGroups {lb['LoadBalancerName']}",
                        lambda: elbv2.describe_target_groups(LoadBalancerArn=arn)["TargetGroups"]) or []
            target_groups = []
            for tg in tgs:
                health = guard(f"elbv2:DescribeTargetHealth {tg['TargetGroupName']}",
                               lambda: elbv2.describe_target_health(TargetGroupArn=tg["TargetGroupArn"]))
                target_groups.append(
                    {
                        "name": tg["TargetGroupName"],
                        "protocol": tg.get("Protocol"),
                        "port": tg.get("Port"),
                        "targets": [d["Target"]["Id"] for d in (health or {}).get("TargetHealthDescriptions", [])],
                    }
                )
            attrs = guard(f"elbv2:DescribeLoadBalancerAttributes {lb['LoadBalancerName']}",
                          lambda: elbv2.describe_load_balancer_attributes(LoadBalancerArn=arn)["Attributes"]) or []
            attrs = {a["Key"]: a["Value"] for a in attrs}
            waf = None
            if lb.get("Type") == "application":
                waf = guard(f"wafv2:GetWebACLForResource {lb['LoadBalancerName']}",
                            lambda: wafv2.get_web_acl_for_resource(ResourceArn=arn).get("WebACL"))
            load_balancers.append(
                {
                    "name": lb["LoadBalancerName"],
                    "arn": arn,
                    "type": lb.get("Type"),
                    "scheme": lb.get("Scheme"),
                    "dns_name": lb.get("DNSName"),
                    "vpc_id": lb.get("VpcId"),
                    "security_groups": lb.get("SecurityGroups", []),
                    "listeners": [
                        {
                            "protocol": li.get("Protocol"),
                            "port": li.get("Port"),
                            "ssl_policy": li.get("SslPolicy"),
                            "default_actions": [a["Type"] for a in li.get("DefaultActions", [])],
                        }
                        for li in listeners
                    ],
                    "target_groups": target_groups,
                    "access_logs_enabled": attrs.get("access_logs.s3.enabled") == "true",
                    "deletion_protection": attrs.get("deletion_protection.enabled") == "true",
                    "drop_invalid_header_fields": attrs.get("routing.http.drop_invalid_header_fields.enabled") == "true",
                    "waf_web_acl": (waf or {}).get("Name"),
                }
            )

    security_groups = []
    if sg_ids:
        resp = guard("ec2:DescribeSecurityGroups", lambda: ec2.describe_security_groups(GroupIds=sorted(sg_ids)))
        for sg in (resp or {}).get("SecurityGroups", []):
            security_groups.append(
                {
                    "id": sg["GroupId"],
                    "name": sg.get("GroupName"),
                    "vpc_id": sg.get("VpcId"),
                    "ingress": _sg_rules(sg.get("IpPermissions", [])),
                    "egress": _sg_rules(sg.get("IpPermissionsEgress", [])),
                }
            )

    s3_buckets = []
    for b in buckets:
        pab = guard(f"s3:GetPublicAccessBlock {b}", lambda: s3.get_public_access_block(Bucket=b))
        if pab is None and errors and "NoSuchPublicAccessBlockConfiguration" in errors[-1]:
            errors.pop()  # "not configured" is a finding, not a scan error
        policy_status = guard(f"s3:GetBucketPolicyStatus {b}", lambda: s3.get_bucket_policy_status(Bucket=b))
        if policy_status is None and errors and "NoSuchBucketPolicy" in errors[-1]:
            errors.pop()
        enc = guard(f"s3:GetBucketEncryption {b}", lambda: s3.get_bucket_encryption(Bucket=b))
        ver = guard(f"s3:GetBucketVersioning {b}", lambda: s3.get_bucket_versioning(Bucket=b))
        log = guard(f"s3:GetBucketLogging {b}", lambda: s3.get_bucket_logging(Bucket=b))
        pol = guard(f"s3:GetBucketPolicy {b}", lambda: s3.get_bucket_policy(Bucket=b))
        if pol is None and errors and "NoSuchBucketPolicy" in errors[-1]:
            errors.pop()
        policy_text = (pol or {}).get("Policy", "")
        s3_buckets.append(
            {
                "name": b,
                "public_access_block": (pab or {}).get("PublicAccessBlockConfiguration", "NOT_CONFIGURED"),
                "policy_is_public": ((policy_status or {}).get("PolicyStatus") or {}).get("IsPublic", False),
                "encryption": [
                    r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
                    for r in ((enc or {}).get("ServerSideEncryptionConfiguration") or {}).get("Rules", [])
                ],
                "versioning": (ver or {}).get("Status", "Disabled"),
                "access_logging": bool((log or {}).get("LoggingEnabled")),
                "policy_denies_insecure_transport": "aws:SecureTransport" in policy_text,
                "bucket_policy": policy_text[:4000] or None,
            }
        )

    distributions = []
    for d in dist_ids:
        resp = guard(f"cloudfront:GetDistribution {d}", lambda: cloudfront.get_distribution(Id=d))
        if not resp:
            continue
        cfg = resp["Distribution"]["DistributionConfig"]
        distributions.append(
            {
                "id": d,
                "domain_name": resp["Distribution"]["DomainName"],
                "aliases": cfg.get("Aliases", {}).get("Items", []),
                "origins": [
                    {"id": o["Id"], "domain_name": o["DomainName"],
                     "type": "s3" if "S3OriginConfig" in o else "custom",
                     "origin_access_control": bool(o.get("OriginAccessControlId"))}
                    for o in cfg["Origins"]["Items"]
                ],
                "viewer_protocol_policy": cfg["DefaultCacheBehavior"]["ViewerProtocolPolicy"],
                "minimum_tls": cfg.get("ViewerCertificate", {}).get("MinimumProtocolVersion"),
                "uses_default_certificate": bool(cfg.get("ViewerCertificate", {}).get("CloudFrontDefaultCertificate")),
                "web_acl_id": cfg.get("WebACLId") or None,
                "logging_enabled": cfg.get("Logging", {}).get("Enabled", False),
            }
        )

    return {
        "app": {"tag": f"{tag_key}={tag_value}", "region": region, "account_id": account},
        "resources": {
            "cloudfront_distributions": distributions,
            "load_balancers": load_balancers,
            "ec2_instances": instances,
            "security_groups": security_groups,
            "s3_buckets": s3_buckets,
            "other_tagged_resources": other,
        },
        "errors": errors,
    }


def resource_ids(inventory: dict) -> set[str]:
    """Every identifier a finding may legitimately point at."""
    ids: set[str] = set()
    res = inventory.get("resources", {})
    for d in res.get("cloudfront_distributions", []):
        ids |= {d["id"], d.get("domain_name", "")}
    for lb in res.get("load_balancers", []):
        ids |= {lb["name"], lb.get("arn", "")}
    for i in res.get("ec2_instances", []):
        ids.add(i["id"])
    for sg in res.get("security_groups", []):
        ids.add(sg["id"])
    for b in res.get("s3_buckets", []):
        ids.add(b["name"])
    ids.update(res.get("other_tagged_resources", []))
    ids.discard("")
    return ids


def resource_count(inventory: dict) -> int:
    return sum(len(v) for v in inventory.get("resources", {}).values())
