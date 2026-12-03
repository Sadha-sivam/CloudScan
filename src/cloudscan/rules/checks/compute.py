from __future__ import annotations

from ...models import EbsVolume, Ec2Instance, PublicEc2Artifact, RegionalSetting, SecurityGroup, Vpc
from . import CheckResult, RuleContext, check


@check("ec2_imdsv1")
def ec2_imdsv1(res, ctx: RuleContext):
    if not isinstance(res, Ec2Instance) or res.state in ("terminated", "shutting-down"):
        return None
    if res.imds_v2_required is not False or res.imds_endpoint_enabled is False:
        return None  # IMDSv2 enforced, metadata endpoint disabled, or value unknown
    return CheckResult(
        summary="Instance metadata service accepts IMDSv1 (session tokens are optional)",
        evidence={"instance_id": res.instance_id, "http_tokens": "optional", "has_instance_profile": bool(res.iam_instance_profile_arn),
                  "public_ip": res.public_ip},
        risk_flags={"public_instance": "Instance has a public IP address"} if res.public_ip else {},
    )


@check("ebs_unencrypted")
def ebs_unencrypted(res, ctx: RuleContext):
    if not isinstance(res, EbsVolume) or res.encrypted is not False:
        return None
    return CheckResult(summary="EBS volume is not encrypted",
                       evidence={"volume_id": res.volume_id, "encrypted": False, "state": res.state, "attached_to": res.attached_instance_ids})


@check("ebs_unattached")
def ebs_unattached(res, ctx: RuleContext):
    if not isinstance(res, EbsVolume) or res.state != "available":
        return None
    return CheckResult(summary="EBS volume is not attached to any instance",
                       evidence={"volume_id": res.volume_id, "state": res.state, "encrypted": res.encrypted, "size_gb": res.size_gb},
                       risk_flags={"unencrypted": "Unattached volume is also unencrypted"} if res.encrypted is False else {})


@check("ebs_default_encryption")
def ebs_default_encryption(res, ctx: RuleContext):
    if not isinstance(res, RegionalSetting) or res.setting != "ebs_default_encryption" or res.enabled is not False:
        return None
    return CheckResult(summary=f"EBS encryption by default is disabled in {res.region}", evidence={"region": res.region, "enabled": False})


@check("ec2_public_artifact")
def ec2_public_artifact(res, ctx: RuleContext):
    kind = ctx.params.get("kind")
    if not isinstance(res, PublicEc2Artifact) or res.kind != kind:
        return None
    return CheckResult(summary=f"{'EBS snapshot' if kind == 'snapshot' else 'AMI'} {res.artifact_id} is shared publicly",
                       evidence={"artifact_id": res.artifact_id, "kind": res.kind, "region": res.region})


@check("vpc_flow_logs")
def vpc_flow_logs(res, ctx: RuleContext):
    if not isinstance(res, Vpc) or res.flow_logs_enabled is not False:
        return None
    return CheckResult(summary="VPC has no flow logs", evidence={"vpc_id": res.vpc_id, "is_default": res.is_default, "flow_logs": 0})


@check("ec2_public_ip")
def ec2_public_ip(res, ctx: RuleContext):
    if not isinstance(res, Ec2Instance) or not res.public_ip or res.state not in (None, "running", "pending"):
        return None
    sgs = ctx.lookup("security_group", "group_id")
    world = []
    for gid in res.security_group_ids:
        sg = sgs.get((res.region, gid))
        if sg and any(p.world_sources() for p in sg.ingress):
            world.append(gid)
    return CheckResult(
        summary=f"Instance has public IP {res.public_ip}" + (f" and security group(s) {', '.join(world)} allow ingress from the internet" if world else ""),
        evidence={"instance_id": res.instance_id, "public_ip": res.public_ip, "security_groups": res.security_group_ids, "world_open_security_groups": world},
        risk_flags={"world_open_sg": "A security group on this instance allows ingress from 0.0.0.0/0"} if world else {},
    )


@check("sg_unrestricted_egress")
def sg_unrestricted_egress(res, ctx: RuleContext):
    if not isinstance(res, SecurityGroup) or res.is_default:
        return None
    open_rules = [p.shorthand(p.world_sources()[0]) for p in res.egress if p.all_ports and p.world_sources() and p.protocol in ("-1", "all")]
    if not open_rules:
        return None
    return CheckResult(summary="Security group allows all outbound traffic to the internet",
                       evidence={"group_id": res.group_id, "egress_rules": open_rules, "in_use": res.in_use})
