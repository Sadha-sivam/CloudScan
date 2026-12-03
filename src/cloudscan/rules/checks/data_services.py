from __future__ import annotations

from ...models import (
    EcrRepository,
    EcsService,
    EcsTaskDefinition,
    EksCluster,
    KmsKey,
    LambdaFunction,
    LoadBalancer,
    MessagingResource,
    RdsDatabase,
    RdsSnapshot,
    Secret,
    SsmParameter,
)
from ...netutils import DATABASE_PORTS
from . import CheckResult, RuleContext, check

# Lambda runtimes AWS has deprecated (no security patches). Snapshot of the public deprecation policy; override via rule params.
DEPRECATED_RUNTIMES = {
    "python2.7", "python3.6", "python3.7", "python3.8", "python3.9", "nodejs", "nodejs4.3", "nodejs6.10", "nodejs8.10", "nodejs10.x",
    "nodejs12.x", "nodejs14.x", "nodejs16.x", "nodejs18.x", "dotnetcore1.0", "dotnetcore2.0", "dotnetcore2.1", "dotnetcore3.1",
    "dotnet5.0", "dotnet6", "ruby2.5", "ruby2.7", "go1.x", "java8", "provided",
}


def _world_open_db_sgs(res, ctx: RuleContext, ports: dict[int, str]) -> list[dict]:
    sgs = ctx.lookup("security_group", "group_id")
    hits = []
    for gid in res.security_group_ids:
        sg = sgs.get((res.region, gid))
        if not sg:
            continue
        for p in sg.ingress:
            if p.world_sources() and p.protocol in ("tcp", "-1") and (p.all_ports or any(p.covers_port(x) for x in ports)):
                hits.append({"group_id": gid, "rule": p.shorthand(p.world_sources()[0])})
    return hits


# ---------------------------------------------------------------- RDS
@check("rds_public")
def rds_public(res, ctx):
    if not isinstance(res, RdsDatabase) or res.publicly_accessible is not True:
        return None
    ports = {res.port: "db"} if res.port else DATABASE_PORTS
    open_sgs = _world_open_db_sgs(res, ctx, ports)
    return CheckResult(summary="Database instance is publicly accessible" + (" and its security group allows the internet" if open_sgs else ""),
                       evidence={"publicly_accessible": True, "engine": res.engine, "world_open_security_groups": open_sgs},
                       risk_flags={"world_open_sg": "Attached security group allows ingress from the internet on the DB port"} if open_sgs else {})


@check("rds_unencrypted")
def rds_unencrypted(res, ctx):
    if not isinstance(res, RdsDatabase) or res.storage_encrypted is not False:
        return None
    return CheckResult(summary="Database storage is not encrypted", evidence={"kind": res.kind, "storage_encrypted": False, "engine": res.engine})


@check("rds_backup_retention")
def rds_backup_retention(res, ctx):
    minimum = int(ctx.params.get("min_days", 7))
    if not isinstance(res, RdsDatabase) or res.backup_retention is None or res.backup_retention >= minimum:
        return None
    return CheckResult(summary=("Automated backups are disabled" if res.backup_retention == 0 else f"Backup retention is {res.backup_retention} day(s)")
                       + f" (minimum {minimum})",
                       evidence={"backup_retention_days": res.backup_retention, "minimum_days": minimum},
                       risk_flags={"backups_disabled": "Automated backups are disabled"} if res.backup_retention == 0 else {})


@check("rds_deletion_protection")
def rds_deletion_protection(res, ctx):
    if not isinstance(res, RdsDatabase) or res.deletion_protection is not False:
        return None
    return CheckResult(summary="Deletion protection is disabled", evidence={"deletion_protection": False})


@check("rds_snapshot_unencrypted")
def rds_snapshot_unencrypted(res, ctx):
    if not isinstance(res, RdsSnapshot) or res.encrypted is not False:
        return None
    return CheckResult(summary="Database snapshot is not encrypted", evidence={"snapshot_type": res.snapshot_type, "encrypted": False, "source": res.source_identifier})


@check("rds_snapshot_public")
def rds_snapshot_public(res, ctx):
    if not isinstance(res, RdsSnapshot) or res.public is not True:
        return None
    return CheckResult(summary="Database snapshot is shared publicly (restorable by any AWS account)", evidence={"public": True, "source": res.source_identifier})


@check("rds_open_security_group")
def rds_open_security_group(res, ctx):
    if not isinstance(res, RdsDatabase) or (res.cluster_member and not res.security_group_ids):
        return None
    ports = {res.port: "db"} if res.port else DATABASE_PORTS
    hits = _world_open_db_sgs(res, ctx, ports)
    if not hits or res.publicly_accessible is True:
        return None  # publicly accessible instances are reported by RDS-001 with this context
    return CheckResult(summary="Security group allows the internet to reach the database port (instance is not flagged publicly accessible)",
                       evidence={"world_open_security_groups": hits, "publicly_accessible": res.publicly_accessible})


@check("rds_logging")
def rds_logging(res, ctx):
    if not isinstance(res, RdsDatabase) or res.log_exports != []:
        return None
    return CheckResult(summary="No database logs are exported to CloudWatch Logs", evidence={"enabled_log_exports": []})


# ---------------------------------------------------------------- Lambda
@check("lambda_url_public")
def lambda_url_public(res, ctx):
    if not isinstance(res, LambdaFunction) or not res.url_auth_types or "NONE" not in res.url_auth_types:
        return None
    return CheckResult(summary="Function URL has AuthType NONE (anyone on the internet can invoke it)", evidence={"url_auth_types": res.url_auth_types})


@check("lambda_policy_public")
def lambda_policy_public(res, ctx):
    if not isinstance(res, LambdaFunction):
        return None
    pub = [s for s in res.policy_public_statements if not s["restricted"]]
    if not pub:
        return None
    return CheckResult(summary="Function resource policy allows any principal without a source restriction", evidence={"statements": pub})


@check("lambda_policy_cross_account")
def lambda_policy_cross_account(res, ctx):
    if not isinstance(res, LambdaFunction):
        return None
    ext = [s for s in res.policy_external_statements if not s["org_restricted"] and not set(s["accounts"]) <= ctx.trusted_accounts]
    if not ext:
        return None
    return CheckResult(summary="Function resource policy grants access to other AWS accounts", evidence={"statements": ext},
                       cross_account=True)


@check("lambda_role_excessive")
def lambda_role_excessive(res, ctx):
    if not isinstance(res, LambdaFunction) or not res.role_arn:
        return None
    role = ctx.lookup("iam_role", "resource_id", region_attr=None).get((None, res.role_arn))
    if role is None or not (role.is_admin or role.privesc_methods):
        return None
    return CheckResult(summary="Execution role has " + ("administrator access" if role.is_admin else "privilege-escalation permissions"),
                       evidence={"role": role.name, "is_admin": role.is_admin, "privesc_methods": sorted(role.privesc_methods)})


@check("lambda_env_secrets")
def lambda_env_secrets(res, ctx):
    if not isinstance(res, LambdaFunction) or not res.secret_like_env:
        return None
    return CheckResult(summary=f"{len(res.secret_like_env)} environment variable(s) appear to hold literal secrets",
                       evidence={"variables": res.secret_like_env, "note": "values are never collected or stored"})


@check("lambda_env_no_cmk")
def lambda_env_no_cmk(res, ctx):
    if not isinstance(res, LambdaFunction) or not res.env_var_names or res.kms_key_arn:
        return None
    return CheckResult(summary="Environment variables are encrypted with the AWS-owned key, not a customer-managed KMS key",
                       evidence={"env_var_count": len(res.env_var_names), "kms_key_arn": None})


@check("lambda_runtime_deprecated")
def lambda_runtime_deprecated(res, ctx):
    deprecated = set(ctx.params.get("deprecated_runtimes", DEPRECATED_RUNTIMES))
    if not isinstance(res, LambdaFunction) or res.package_type == "Image" or res.runtime not in deprecated:
        return None
    return CheckResult(summary=f"Function uses deprecated runtime {res.runtime}", evidence={"runtime": res.runtime})


# ---------------------------------------------------------------- KMS
@check("kms_pending_deletion")
def kms_pending_deletion(res, ctx):
    if not isinstance(res, KmsKey) or res.state != "PendingDeletion" or res.manager != "CUSTOMER":
        return None
    return CheckResult(summary="Customer-managed key is scheduled for deletion", evidence={"state": res.state, "deletion_date": res.deletion_date})


@check("kms_rotation")
def kms_rotation(res, ctx):
    if not isinstance(res, KmsKey) or not res.rotation_applicable or res.rotation_enabled is not False:
        return None
    return CheckResult(summary="Automatic key rotation is disabled", evidence={"rotation_enabled": False, "key_spec": res.key_spec})


@check("kms_policy_public")
def kms_policy_public(res, ctx):
    if not isinstance(res, KmsKey):
        return None
    pub = [s for s in res.policy_public_statements if not s["restricted"]]
    if not pub:
        return None
    return CheckResult(summary="Key policy allows any principal without a restricting condition", evidence={"statements": pub})


@check("kms_cross_account")
def kms_cross_account(res, ctx):
    if not isinstance(res, KmsKey):
        return None
    ext = [s for s in res.policy_external_statements if not s["org_restricted"] and not set(s["accounts"]) <= ctx.trusted_accounts]
    if not ext:
        return None
    return CheckResult(summary="Key policy grants access to other AWS accounts", evidence={"statements": ext}, cross_account=True)


@check("kms_external_grants")
def kms_external_grants(res, ctx):
    if not isinstance(res, KmsKey):
        return None
    g = [x for x in res.external_grants if x["account"] not in ctx.trusted_accounts]
    if not g:
        return None
    return CheckResult(summary=f"{len(g)} grant(s) give other AWS accounts use of this key", evidence={"grants": g}, cross_account=True,
                       risk_flags={"unconstrained": "A grant has no encryption-context constraints"} if any(not x["has_constraints"] for x in g) else {})


# ---------------------------------------------------------------- Secrets / SSM
@check("secret_rotation")
def secret_rotation(res, ctx):
    if not isinstance(res, Secret) or res.rotation_enabled is not False or res.is_replica or res.owning_service:
        return None
    return CheckResult(summary="Secret has no automatic rotation configured", evidence={"rotation_enabled": False, "last_accessed": res.last_accessed})


@check("secret_policy_public")
def secret_policy_public(res, ctx):
    if not isinstance(res, Secret):
        return None
    pub = [s for s in res.policy_public_statements if not s["restricted"]]
    if not pub:
        return None
    return CheckResult(summary="Secret resource policy allows any principal", evidence={"statements": pub})


@check("secret_cross_account")
def secret_cross_account(res, ctx):
    if not isinstance(res, Secret):
        return None
    ext = [s for s in res.policy_external_statements if not s["org_restricted"] and not set(s["accounts"]) <= ctx.trusted_accounts]
    if not ext:
        return None
    return CheckResult(summary="Secret resource policy grants access to other AWS accounts", evidence={"statements": ext}, cross_account=True)


@check("ssm_plaintext_sensitive")
def ssm_plaintext_sensitive(res, ctx):
    if not isinstance(res, SsmParameter) or not res.sensitive_name or res.parameter_type == "SecureString":
        return None
    return CheckResult(summary=f"Parameter name suggests a secret ({', '.join(res.matched_terms)}) but its type is {res.parameter_type}, not SecureString",
                       evidence={"type": res.parameter_type, "matched_terms": res.matched_terms, "heuristic": "name-based; the value is never read"},
                       confidence="medium")


# ---------------------------------------------------------------- ECR / ECS / EKS
@check("ecr_scan_disabled")
def ecr_scan_disabled(res, ctx):
    if not isinstance(res, EcrRepository) or res.scan_on_push is not False or res.registry_scanning_covers is not False:
        return None
    return CheckResult(summary="Neither scan-on-push nor a registry scanning rule covers this repository",
                       evidence={"scan_on_push": False, "registry_scanning_covers": False})


@check("ecr_vulnerable_image")
def ecr_vulnerable_image(res, ctx):
    if not isinstance(res, EcrRepository) or not res.latest_image_severity_counts:
        return None
    c = res.latest_image_severity_counts
    if not (c.get("CRITICAL", 0) or c.get("HIGH", 0)):
        return None
    return CheckResult(summary=f"Most recently pushed image has {c.get('CRITICAL', 0)} critical and {c.get('HIGH', 0)} high vulnerabilities",
                       evidence={"image_digest": res.latest_image_digest, "tags": res.latest_image_tags, "severity_counts": c,
                                 "source": "ECR basic scanning summary (Inspector enhanced-scanning results are not read)"},
                       risk_flags={"critical_vulns": "Image has CRITICAL vulnerabilities"} if c.get("CRITICAL", 0) else {})


@check("ecr_policy_public")
def ecr_policy_public(res, ctx):
    if not isinstance(res, EcrRepository):
        return None
    pub = [s for s in res.policy_public_statements if not s["restricted"]]
    if not pub:
        return None
    return CheckResult(summary="Repository policy allows any principal", evidence={"statements": pub})


@check("ecs_task_role_excessive")
def ecs_task_role_excessive(res, ctx):
    if not isinstance(res, EcsTaskDefinition) or not res.task_role_arn:
        return None
    role = ctx.lookup("iam_role", "resource_id", region_attr=None).get((None, res.task_role_arn))
    if role is None or not (role.is_admin or role.privesc_methods):
        return None
    return CheckResult(summary="Task role has " + ("administrator access" if role.is_admin else "privilege-escalation permissions"),
                       evidence={"role": role.name, "is_admin": role.is_admin, "privesc_methods": sorted(role.privesc_methods)})


@check("ecs_secrets_in_env")
def ecs_secrets_in_env(res, ctx):
    if not isinstance(res, EcsTaskDefinition) or not res.secret_like_env:
        return None
    return CheckResult(summary=f"{len(res.secret_like_env)} container environment variable(s) appear to hold literal secrets",
                       evidence={"variables": res.secret_like_env, "note": "values are never collected or stored"})


@check("ecs_privileged")
def ecs_privileged(res, ctx):
    if not isinstance(res, EcsTaskDefinition) or not res.privileged_containers:
        return None
    return CheckResult(summary="Container(s) run in privileged mode: " + ", ".join(res.privileged_containers),
                       evidence={"containers": res.privileged_containers})


@check("ecs_service_public")
def ecs_service_public(res, ctx):
    if not isinstance(res, EcsService) or res.assign_public_ip is not True:
        return None
    sgs = ctx.lookup("security_group", "group_id")
    open_sgs = [g for g in res.security_group_ids if (sg := sgs.get((res.region, g))) and any(p.world_sources() for p in sg.ingress)]
    if not open_sgs:
        return None  # public IP but nothing admits traffic from the internet
    return CheckResult(summary="Tasks get public IPs and a security group allows ingress from the internet",
                       evidence={"assign_public_ip": True, "world_open_security_groups": open_sgs})


@check("eks_public_endpoint")
def eks_public_endpoint(res, ctx):
    if not isinstance(res, EksCluster) or res.endpoint_public is not True:
        return None
    cidrs = res.public_access_cidrs or ["0.0.0.0/0"]
    if not any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
        return None
    return CheckResult(summary="Kubernetes API endpoint is public and open to the internet",
                       evidence={"endpoint_public": True, "public_access_cidrs": cidrs, "endpoint_private": res.endpoint_private})


@check("eks_logging")
def eks_logging(res, ctx):
    if not isinstance(res, EksCluster) or res.enabled_log_types is None:
        return None
    needed = set(ctx.params.get("required_types", ["api", "audit", "authenticator"]))
    missing = sorted(needed - set(res.enabled_log_types))
    if not missing:
        return None
    return CheckResult(summary=f"Control plane log types not enabled: {', '.join(missing)}", evidence={"enabled": res.enabled_log_types, "missing": missing})


@check("eks_secrets_encryption")
def eks_secrets_encryption(res, ctx):
    if not isinstance(res, EksCluster) or res.secrets_encryption is not False:
        return None
    return CheckResult(summary="Kubernetes secrets are not envelope-encrypted with a KMS key", evidence={"secrets_encryption": False})


@check("eks_auth_mode")
def eks_auth_mode(res, ctx):
    if not isinstance(res, EksCluster) or res.auth_mode != "CONFIG_MAP":
        return None
    return CheckResult(summary="Cluster still authenticates only through the aws-auth ConfigMap (no EKS access entries)",
                       evidence={"authentication_mode": res.auth_mode})


# ---------------------------------------------------------------- load balancers / messaging
@check("elb_http_listener")
def elb_http_listener(res, ctx):
    if not isinstance(res, LoadBalancer) or not res.listeners:
        return None
    bad = [ln for ln in res.listeners if ln.get("protocol") == "HTTP" and not ln.get("redirects_to_https")]
    if not bad:
        return None
    return CheckResult(summary=f"{len(bad)} HTTP listener(s) serve traffic without redirecting to HTTPS",
                       evidence={"scheme": res.scheme, "listeners": [{"port": b["port"], "protocol": "HTTP"} for b in bad]},
                       risk_flags={"internet_facing": "Load balancer is internet-facing"} if res.scheme == "internet-facing" else {})


@check("elb_weak_tls")
def elb_weak_tls(res, ctx):
    if not isinstance(res, LoadBalancer) or not res.listeners:
        return None
    weak = []
    for ln in res.listeners:
        protos = ln.get("tls_protocols")
        if protos and any(p in ("TLSv1", "TLSv1.1") for p in protos):
            weak.append({"port": ln["port"], "ssl_policy": ln["ssl_policy"], "protocols": protos})
    if not weak:
        return None
    return CheckResult(summary="Listener TLS policy still permits TLS 1.0/1.1", evidence={"listeners": weak, "scheme": res.scheme})


@check("elb_admin_port_exposed")
def elb_admin_port_exposed(res, ctx):
    if not isinstance(res, LoadBalancer) or res.scheme != "internet-facing" or not res.listeners:
        return None
    from ...netutils import RDP_PORTS, RISKY_SERVICE_PORTS, SSH_PORTS
    sensitive = {**DATABASE_PORTS, **RISKY_SERVICE_PORTS, **SSH_PORTS, **RDP_PORTS}
    bad = [{"port": ln["port"], "service": sensitive[ln["port"]]} for ln in res.listeners if ln.get("port") in sensitive]
    if not bad:
        return None
    return CheckResult(summary="Internet-facing load balancer has listener(s) on administrative/database ports", evidence={"listeners": bad})


@check("msg_policy_public")
def msg_policy_public(res, ctx):
    if not isinstance(res, MessagingResource):
        return None
    pub = [s for s in res.policy_public_statements if not s["restricted"]]
    if not pub:
        return None
    return CheckResult(summary=f"{'Topic' if res.kind == 'sns_topic' else 'Queue'} policy allows any principal without a source restriction",
                       evidence={"kind": res.kind, "statements": pub})


@check("msg_cross_account")
def msg_cross_account(res, ctx):
    if not isinstance(res, MessagingResource):
        return None
    ext = [s for s in res.policy_external_statements if not s["org_restricted"] and not set(s["accounts"]) <= ctx.trusted_accounts]
    if not ext:
        return None
    return CheckResult(summary="Policy grants access to other AWS accounts", evidence={"kind": res.kind, "statements": ext}, cross_account=True)
