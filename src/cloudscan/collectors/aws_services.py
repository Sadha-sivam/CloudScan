"""Collectors for the 2.0 services. Mixed into AWSCollector; every call goes through the read-only client.

Conventions (see normalize.py): a key that is *missing* means the read failed (unknown); ``None`` means the read
succeeded and the feature is not configured. Secret values (Lambda/ECS environment variables) are classified here
and discarded: only names and reasons leave this module.
"""

from __future__ import annotations

import json
from typing import Any

from ..sensitive import classify_env

FAILED: Any = None  # replaced with the real sentinel by AWSCollector (set below to avoid a circular import)


def _json(doc: Any) -> Any:
    if isinstance(doc, str):
        try:
            return json.loads(doc)
        except ValueError:
            return None
    return doc


def _iso(v: Any) -> Any:
    return v.isoformat() if hasattr(v, "isoformat") else v


class ServiceCollectors:
    # ------------------------------------------------------------------ IAM extras
    def _collect_iam_extras(self, iam: Any, out: dict[str, Any]) -> None:
        pw = self._try("iam", "GetAccountPasswordPolicy", lambda: iam.get_account_password_policy(), none_codes=("NoSuchEntity",))
        if pw is not self._FAILED:
            out["password_policy"] = pw["PasswordPolicy"] if pw else None
        roles = self._list_all("iam", "list_roles", "Roles")
        out["roles"] = []
        for r in [] if roles is self._FAILED else roles:
            if r.get("Path", "/").startswith("/aws-service-role/"):
                continue  # AWS-managed service-linked roles: not customer-configurable
            name = r["RoleName"]
            entry: dict[str, Any] = {"RoleName": name, "Arn": r["Arn"], "Path": r.get("Path", "/"), "AssumeRolePolicyDocument": _json(r.get("AssumeRolePolicyDocument"))}
            att = self._list_all("iam", "list_attached_role_policies", "AttachedPolicies", RoleName=name)
            if att is not self._FAILED:
                entry["AttachedPolicies"] = [{"PolicyName": a["PolicyName"], "PolicyArn": a["PolicyArn"]} for a in att]
            names = self._list_all("iam", "list_role_policies", "PolicyNames", RoleName=name)
            if names is not self._FAILED:
                inline = {}
                for pn in names:
                    doc = self._try("iam", "GetRolePolicy", lambda pn=pn, name=name: iam.get_role_policy(RoleName=name, PolicyName=pn), resource=name)
                    if doc is not self._FAILED:
                        inline[pn] = _json(doc["PolicyDocument"])
                entry["InlinePolicies"] = inline
            out["roles"].append(entry)
        # documents of attached AWS-managed policies, needed for privilege-escalation analysis
        wanted: set[str] = set()
        for r in out["roles"]:
            wanted.update(a["PolicyArn"] for a in r.get("AttachedPolicies", []))
        for u in out.get("users", []):
            wanted.update(a["PolicyArn"] for a in u.get("AttachedPolicies", []))
            for g in u.get("Groups", []):
                wanted.update(a["PolicyArn"] for a in g.get("AttachedPolicies", []))
        local = {p["Arn"] for p in out.get("policies", [])}
        wanted = {a for a in wanted if a.startswith("arn:aws:iam::aws:policy/") and not a.endswith("/AdministratorAccess") and a not in local}
        out["managed_policy_documents"] = {}
        if wanted:
            attached = self._list_all("iam", "list_policies", "Policies", Scope="AWS", OnlyAttached=True)
            versions = {p["Arn"]: p["DefaultVersionId"] for p in ([] if attached is self._FAILED else attached)}
            for arn in sorted(wanted & set(versions)):
                ver = self._try("iam", "GetPolicyVersion", lambda arn=arn: iam.get_policy_version(PolicyArn=arn, VersionId=versions[arn]), resource=arn)
                if ver is not self._FAILED:
                    out["managed_policy_documents"][arn] = ver["PolicyVersion"]["Document"]

    # ------------------------------------------------------------------ EC2 extras (per region)
    def _collect_ec2_extras(self, regions: list[str], out: dict[str, Any]) -> None:
        out.update({"instances": [], "volumes": [], "vpcs": [], "public_artifacts": [], "ebs_default_encryption": {}})
        for region in regions:
            ec2 = self._client("ec2", region)
            inst = self._list_all("ec2", "describe_instances", "Reservations", region)
            for resv in [] if inst is self._FAILED else inst:
                for i in resv.get("Instances", []):
                    out["instances"].append({
                        "InstanceId": i["InstanceId"], "Region": region, "State": (i.get("State") or {}).get("Name"),
                        "PublicIpAddress": i.get("PublicIpAddress"), "VpcId": i.get("VpcId"),
                        "SecurityGroupIds": [g["GroupId"] for g in i.get("SecurityGroups", [])],
                        "MetadataOptions": i.get("MetadataOptions") or {}, "IamInstanceProfileArn": (i.get("IamInstanceProfile") or {}).get("Arn"),
                        "Tags": i.get("Tags", [])})
            vols = self._list_all("ec2", "describe_volumes", "Volumes", region)
            for v in [] if vols is self._FAILED else vols:
                out["volumes"].append({"VolumeId": v["VolumeId"], "Region": region, "Encrypted": v.get("Encrypted"), "KmsKeyId": v.get("KmsKeyId"),
                                       "State": v.get("State"), "Attachments": [a["InstanceId"] for a in v.get("Attachments", []) if "InstanceId" in a],
                                       "Size": v.get("Size"), "Tags": v.get("Tags", [])})
            vpcs = self._list_all("ec2", "describe_vpcs", "Vpcs", region)
            flows = self._list_all("ec2", "describe_flow_logs", "FlowLogs", region)
            with_logs = {f.get("ResourceId") for f in ([] if flows is self._FAILED else flows)}
            for v in [] if vpcs is self._FAILED else vpcs:
                e = {"VpcId": v["VpcId"], "Region": region, "IsDefault": bool(v.get("IsDefault")), "Tags": v.get("Tags", [])}
                if flows is not self._FAILED:
                    e["FlowLogsEnabled"] = v["VpcId"] in with_logs
                out["vpcs"].append(e)
            enc = self._try("ec2", "GetEbsEncryptionByDefault", lambda ec2=ec2: ec2.get_ebs_encryption_by_default(), region=region)
            if enc is not self._FAILED:
                out["ebs_default_encryption"][region] = bool(enc.get("EbsEncryptionByDefault"))
            snaps = self._list_all("ec2", "describe_snapshots", "Snapshots", region, OwnerIds=["self"], RestorableByUserIds=["all"])
            for sn in [] if snaps is self._FAILED else snaps:
                attr = self._try("ec2", "DescribeSnapshotAttribute", lambda sid=sn["SnapshotId"], ec2=ec2: ec2.describe_snapshot_attribute(SnapshotId=sid, Attribute="createVolumePermission"),
                                 region=region, resource=sn["SnapshotId"])
                if attr is not self._FAILED and any(p.get("Group") == "all" for p in attr.get("CreateVolumePermissions", [])):  # confirm: never trust the filter alone
                    out["public_artifacts"].append({"Kind": "snapshot", "Id": sn["SnapshotId"], "Region": region})
            imgs = self._list_all("ec2", "describe_images", "Images", region, Owners=["self"])
            for im in [] if imgs is self._FAILED else imgs:
                if im.get("Public") is True:
                    out["public_artifacts"].append({"Kind": "ami", "Id": im["ImageId"], "Region": region})

    # ------------------------------------------------------------------ CloudTrail -> CloudWatch monitoring
    def _collect_monitoring(self, trails: list[dict[str, Any]]) -> dict[str, Any] | None:
        for t in trails:
            lg = t.get("CloudWatchLogsLogGroupArn")
            if not (t.get("IsMultiRegionTrail") and t.get("IsLogging") and lg and f":{self.account_id}:" in t.get("TrailARN", "")):
                continue
            parts = lg.split(":")  # arn:aws:logs:REGION:ACCT:log-group:NAME[:*]
            region, name = parts[3], parts[6]
            filters = self._list_all("logs", "describe_metric_filters", "metricFilters", region, logGroupName=name)
            alarms = self._list_all("cloudwatch", "describe_alarms", "MetricAlarms", region)
            if filters is self._FAILED or alarms is self._FAILED:
                return None
            return {"log_group_arn": lg, "trail_name": t["Name"],
                    "filters": [{"name": f["filterName"], "pattern": f.get("filterPattern", ""), "metric_name": (f.get("metricTransformations") or [{}])[0].get("metricName"),
                                 "namespace": (f.get("metricTransformations") or [{}])[0].get("metricNamespace")} for f in filters],
                    "alarms": [{"name": a["AlarmName"], "metric_name": a.get("MetricName"), "namespace": a.get("Namespace"), "has_actions": bool(a.get("AlarmActions"))} for a in alarms]}
        return None

    # ------------------------------------------------------------------ RDS
    def _collect_rds(self, regions: list[str]) -> dict[str, Any]:
        out: dict[str, Any] = {"instances": [], "clusters": [], "snapshots": []}
        for region in regions:
            rds = self._client("rds", region)
            for key, method, k in (("instances", "describe_db_instances", "DBInstances"), ("clusters", "describe_db_clusters", "DBClusters")):
                items = self._list_all("rds", method, k, region)
                for i in [] if items is self._FAILED else items:
                    i["Region"] = region
                    out[key].append(i)
            for kind, method, k, attr_op, id_key, arn_key in (
                ("instance", "describe_db_snapshots", "DBSnapshots", "describe_db_snapshot_attributes", "DBSnapshotIdentifier", "DBSnapshotArn"),
                ("cluster", "describe_db_cluster_snapshots", "DBClusterSnapshots", "describe_db_cluster_snapshot_attributes", "DBClusterSnapshotIdentifier", "DBClusterSnapshotArn"),
            ):
                snaps = self._list_all("rds", method, k, region)
                for sn in [] if snaps is self._FAILED else snaps:
                    ident = sn[id_key]
                    e = {"Kind": kind, "Region": region, "Identifier": ident, "Arn": sn.get(arn_key), "SnapshotType": sn.get("SnapshotType"),
                         "Encrypted": sn.get("Encrypted"), "SourceIdentifier": sn.get("DBInstanceIdentifier") or sn.get("DBClusterIdentifier")}
                    if sn.get("SnapshotType") == "manual":  # automated snapshots cannot be shared
                        res = self._try("rds", rds._mapping[attr_op], lambda rds=rds, ident=ident, attr_op=attr_op, id_key=id_key: getattr(rds, attr_op)(**{id_key: ident}),
                                        region=region, resource=ident)
                        if res is not self._FAILED:
                            attrs = res.get("DBSnapshotAttributesResult" if kind == "instance" else "DBClusterSnapshotAttributesResult", {})
                            vals = [v for a in attrs.get("DBSnapshotAttributes", attrs.get("DBClusterSnapshotAttributes", [])) if a.get("AttributeName") == "restore" for v in a.get("AttributeValues", [])]
                            e["Public"] = "all" in vals
                    out["snapshots"].append(e)
        return out

    # ------------------------------------------------------------------ Lambda
    def _collect_lambda(self, regions: list[str]) -> dict[str, Any]:
        out: list[dict[str, Any]] = []
        for region in regions:
            lam = self._client("lambda", region)
            fns = self._list_all("lambda", "list_functions", "Functions", region)
            for f in [] if fns is self._FAILED else fns:
                name = f["FunctionName"]
                env = (f.get("Environment") or {}).get("Variables") or {}
                secret_like = [{"name": k, "reason": r} for k, v in env.items() if (r := classify_env(k, v))]
                e: dict[str, Any] = {"FunctionName": name, "FunctionArn": f["FunctionArn"], "Region": region, "Runtime": f.get("Runtime"), "PackageType": f.get("PackageType"),
                                     "Role": f.get("Role"), "KMSKeyArn": f.get("KMSKeyArn"), "EnvVarNames": sorted(env), "SecretLikeEnv": secret_like}
                del env  # values are never retained
                urls = self._try("lambda", "ListFunctionUrlConfigs", lambda lam=lam, name=name: lam.list_function_url_configs(FunctionName=name), region=region, resource=name)
                if urls is not self._FAILED:
                    e["UrlAuthTypes"] = [u["AuthType"] for u in urls.get("FunctionUrlConfigs", [])]
                pol = self._try("lambda", "GetPolicy", lambda lam=lam, name=name: lam.get_policy(FunctionName=name), region=region, resource=name, none_codes=("ResourceNotFoundException",))
                if pol is not self._FAILED:
                    e["Policy"] = _json(pol["Policy"]) if pol else None
                out.append(e)
        return {"functions": out}

    # ------------------------------------------------------------------ KMS
    def _collect_kms(self, regions: list[str]) -> dict[str, Any]:
        out: list[dict[str, Any]] = []
        for region in regions:
            kms = self._client("kms", region)
            keys = self._list_all("kms", "list_keys", "Keys", region)
            for k in [] if keys is self._FAILED else keys:
                kid = k["KeyId"]
                d = self._try("kms", "DescribeKey", lambda kms=kms, kid=kid: kms.describe_key(KeyId=kid), region=region, resource=kid)
                if d is self._FAILED:
                    continue
                m = d["KeyMetadata"]
                e: dict[str, Any] = {"KeyId": kid, "Arn": m["Arn"], "Region": region, "KeyState": m.get("KeyState"), "KeyManager": m.get("KeyManager"),
                                     "Origin": m.get("Origin"), "KeySpec": m.get("KeySpec") or m.get("CustomerMasterKeySpec"), "DeletionDate": _iso(m.get("DeletionDate"))}
                if m.get("KeyManager") == "CUSTOMER":
                    if m.get("KeyState") == "Enabled" and e["KeySpec"] in (None, "SYMMETRIC_DEFAULT") and m.get("Origin", "AWS_KMS") == "AWS_KMS":
                        rot = self._try("kms", "GetKeyRotationStatus", lambda kms=kms, kid=kid: kms.get_key_rotation_status(KeyId=kid), region=region, resource=kid)
                        if rot is not self._FAILED:
                            e["RotationEnabled"] = bool(rot.get("KeyRotationEnabled"))
                    pol = self._try("kms", "GetKeyPolicy", lambda kms=kms, kid=kid: kms.get_key_policy(KeyId=kid, PolicyName="default"), region=region, resource=kid)
                    if pol is not self._FAILED:
                        e["Policy"] = _json(pol["Policy"])
                    if m.get("KeyState") != "PendingDeletion":
                        grants = self._list_all("kms", "list_grants", "Grants", region, KeyId=kid)
                        if grants is not self._FAILED:
                            e["Grants"] = [{"GrantId": g.get("GrantId"), "GranteePrincipal": g.get("GranteePrincipal"), "Operations": g.get("Operations", []),
                                            "Constraints": g.get("Constraints")} for g in grants]
                out.append(e)
        return {"keys": out}

    # ------------------------------------------------------------------ Secrets Manager / SSM
    def _collect_secrets(self, regions: list[str]) -> dict[str, Any]:
        out: list[dict[str, Any]] = []
        for region in regions:
            sm = self._client("secretsmanager", region)
            secrets = self._list_all("secretsmanager", "list_secrets", "SecretList", region)
            for s in [] if secrets is self._FAILED else secrets:  # metadata only: GetSecretValue is never called
                e = {"Name": s["Name"], "ARN": s["ARN"], "Region": region, "RotationEnabled": bool(s.get("RotationEnabled", False)),
                     "OwningService": s.get("OwningService"), "PrimaryRegion": s.get("PrimaryRegion"), "LastAccessedDate": _iso(s.get("LastAccessedDate")), "Tags": s.get("Tags", [])}
                pol = self._try("secretsmanager", "GetResourcePolicy", lambda sm=sm, arn=s["ARN"]: sm.get_resource_policy(SecretId=arn), region=region, resource=s["Name"])
                if pol is not self._FAILED:
                    e["Policy"] = _json(pol.get("ResourcePolicy"))
                out.append(e)
        return {"secrets": out}

    def _collect_ssm(self, regions: list[str]) -> dict[str, Any]:
        out: list[dict[str, Any]] = []
        for region in regions:  # DescribeParameters returns metadata only; parameter values are never read
            params = self._list_all("ssm", "describe_parameters", "Parameters", region)
            out.extend({"Name": p["Name"], "Type": p.get("Type", "String"), "Region": region} for p in ([] if params is self._FAILED else params))
        return {"parameters": out}

    # ------------------------------------------------------------------ containers
    def _collect_ecr(self, regions: list[str]) -> dict[str, Any]:
        repos: list[dict[str, Any]] = []
        reg_scan: dict[str, Any] = {}
        for region in regions:
            ecr = self._client("ecr", region)
            rs = self._try("ecr", "GetRegistryScanningConfiguration", lambda ecr=ecr: ecr.get_registry_scanning_configuration(), region=region)
            if rs is not self._FAILED:
                reg_scan[region] = rs.get("scanningConfiguration", {})
            items = self._list_all("ecr", "describe_repositories", "repositories", region)
            for r in [] if items is self._FAILED else items:
                name = r["repositoryName"]
                e: dict[str, Any] = {"repositoryName": name, "repositoryArn": r["repositoryArn"], "Region": region,
                                     "imageScanningConfiguration": r.get("imageScanningConfiguration", {"scanOnPush": False})}
                pol = self._try("ecr", "GetRepositoryPolicy", lambda ecr=ecr, name=name: ecr.get_repository_policy(repositoryName=name), region=region, resource=name,
                                none_codes=("RepositoryPolicyNotFoundException",))
                if pol is not self._FAILED:
                    e["Policy"] = _json(pol["policyText"]) if pol else None
                imgs = self._list_all("ecr", "describe_images", "imageDetails", region, repositoryName=name)
                if imgs is not self._FAILED:
                    latest = max(imgs, key=lambda i: i.get("imagePushedAt") or 0, default=None)
                    e["LatestImage"] = {k: latest.get(k) for k in ("imageDigest", "imageTags", "imageScanStatus", "imageScanFindingsSummary")} if latest else None
                repos.append(e)
        return {"repositories": repos, "registry_scanning": reg_scan}

    def _collect_ecs(self, regions: list[str]) -> dict[str, Any]:
        tds: list[dict[str, Any]] = []
        svcs: list[dict[str, Any]] = []
        for region in regions:
            ecs = self._client("ecs", region)
            fams = self._list_all("ecs", "list_task_definition_families", "families", region, status="ACTIVE")
            for fam in [] if fams is self._FAILED else fams:
                d = self._try("ecs", "DescribeTaskDefinition", lambda ecs=ecs, fam=fam: ecs.describe_task_definition(taskDefinition=fam), region=region, resource=fam)
                if d is self._FAILED:
                    continue
                t = d["taskDefinition"]
                containers = []
                for c in t.get("containerDefinitions", []):
                    env = {x["name"]: x.get("value", "") for x in c.get("environment", [])}
                    containers.append({"name": c.get("name"), "privileged": bool(c.get("privileged")),
                                       "EnvSecretLike": [{"name": k, "reason": r} for k, v in env.items() if (r := classify_env(k, v))]})
                    del env
                tds.append({"taskDefinitionArn": t["taskDefinitionArn"], "family": t.get("family"), "Region": region, "taskRoleArn": t.get("taskRoleArn"),
                            "executionRoleArn": t.get("executionRoleArn"), "networkMode": t.get("networkMode"), "containerDefinitions": containers})
            clusters = self._list_all("ecs", "list_clusters", "clusterArns", region)
            for c in [] if clusters is self._FAILED else clusters:
                arns = self._list_all("ecs", "list_services", "serviceArns", region, cluster=c)
                arns = [] if arns is self._FAILED else arns
                for i in range(0, len(arns), 10):
                    d = self._try("ecs", "DescribeServices", lambda ecs=ecs, c=c, chunk=arns[i:i + 10]: ecs.describe_services(cluster=c, services=chunk), region=region, resource=c)
                    for s in [] if d is self._FAILED else d.get("services", []):
                        svcs.append({"serviceArn": s["serviceArn"], "serviceName": s.get("serviceName"), "clusterArn": s.get("clusterArn", c), "Region": region,
                                     "launchType": s.get("launchType"), "taskDefinition": s.get("taskDefinition"), "networkConfiguration": s.get("networkConfiguration")})
        return {"task_definitions": tds, "services": svcs}

    def _collect_eks(self, regions: list[str]) -> dict[str, Any]:
        out: list[dict[str, Any]] = []
        for region in regions:
            eks = self._client("eks", region)
            names = self._list_all("eks", "list_clusters", "clusters", region)
            for n in [] if names is self._FAILED else names:
                d = self._try("eks", "DescribeCluster", lambda eks=eks, n=n: eks.describe_cluster(name=n), region=region, resource=n)
                if d is not self._FAILED:
                    c = d["cluster"]
                    out.append({"name": c["name"], "arn": c["arn"], "Region": region, "version": c.get("version"), "resourcesVpcConfig": c.get("resourcesVpcConfig", {}),
                                "logging": c.get("logging", {}), "encryptionConfig": c.get("encryptionConfig", []), "accessConfig": c.get("accessConfig", {})})
        return {"clusters": out}

    # ------------------------------------------------------------------ load balancers / messaging
    def _collect_elbv2(self, regions: list[str]) -> dict[str, Any]:
        lbs: list[dict[str, Any]] = []
        policies: dict[str, Any] = {}
        for region in regions:
            elb = self._client("elbv2", region)
            items = self._list_all("elbv2", "describe_load_balancers", "LoadBalancers", region)
            region_lbs = []
            for lb in [] if items is self._FAILED else items:
                e = {k: lb.get(k) for k in ("LoadBalancerArn", "LoadBalancerName", "Type", "Scheme", "SecurityGroups", "VpcId")}
                e["Region"] = region
                ls = self._list_all("elbv2", "describe_listeners", "Listeners", region, LoadBalancerArn=lb["LoadBalancerArn"])
                if ls is not self._FAILED:
                    e["Listeners"] = [{"Port": x.get("Port"), "Protocol": x.get("Protocol"), "SslPolicy": x.get("SslPolicy"), "DefaultActions": x.get("DefaultActions", [])} for x in ls]
                region_lbs.append(e)
            lbs.extend(region_lbs)
            if any(x.get("SslPolicy") for lb in region_lbs for x in lb.get("Listeners", [])):
                pol = self._try("elbv2", "DescribeSSLPolicies", lambda elb=elb: elb.describe_ssl_policies(), region=region)
                if pol is not self._FAILED:
                    policies[region] = {p["Name"]: p.get("SslProtocols", []) for p in pol.get("SslPolicies", [])}
        return {"load_balancers": lbs, "ssl_policies": policies}

    def _collect_sns(self, regions: list[str]) -> dict[str, Any]:
        out: list[dict[str, Any]] = []
        for region in regions:
            sns = self._client("sns", region)
            topics = self._list_all("sns", "list_topics", "Topics", region)
            for t in [] if topics is self._FAILED else topics:
                arn = t["TopicArn"]
                a = self._try("sns", "GetTopicAttributes", lambda sns=sns, arn=arn: sns.get_topic_attributes(TopicArn=arn), region=region, resource=arn)
                e: dict[str, Any] = {"TopicArn": arn, "Region": region}
                if a is not self._FAILED:
                    e["Policy"] = _json(a["Attributes"].get("Policy"))
                    e["KmsMasterKeyId"] = a["Attributes"].get("KmsMasterKeyId")
                out.append(e)
        return {"topics": out}

    def _collect_sqs(self, regions: list[str]) -> dict[str, Any]:
        out: list[dict[str, Any]] = []
        for region in regions:
            sqs = self._client("sqs", region)
            urls = self._list_all("sqs", "list_queues", "QueueUrls", region)
            for u in [] if urls is self._FAILED else urls:
                a = self._try("sqs", "GetQueueAttributes", lambda sqs=sqs, u=u: sqs.get_queue_attributes(QueueUrl=u, AttributeNames=["Policy", "QueueArn", "KmsMasterKeyId"]),
                              region=region, resource=u)
                if a is self._FAILED:
                    continue
                at = a.get("Attributes", {})
                if "QueueArn" in at:
                    out.append({"QueueArn": at["QueueArn"], "QueueUrl": u, "Region": region, "Policy": _json(at.get("Policy")), "KmsMasterKeyId": at.get("KmsMasterKeyId")})
        return {"queues": out}

    # ------------------------------------------------------------------ regional security services
    def _collect_regional(self, regions: list[str], which: set[str]) -> dict[str, Any]:
        out: dict[str, dict[str, Any]] = {k: {} for k in which}
        for region in regions:
            if "guardduty" in which:
                gd = self._client("guardduty", region)
                ids = self._list_all("guardduty", "list_detectors", "DetectorIds", region)
                if ids is not self._FAILED:
                    if not ids:
                        out["guardduty"][region] = {"enabled": False}
                    else:
                        st = [self._try("guardduty", "GetDetector", lambda gd=gd, i=i: gd.get_detector(DetectorId=i), region=region, resource=i) for i in ids]
                        if all(s is not self._FAILED for s in st):
                            out["guardduty"][region] = {"enabled": any(s.get("Status") == "ENABLED" for s in st)}
            if "securityhub" in which:
                sh = self._client("securityhub", region)
                hub = self._try("securityhub", "DescribeHub", lambda sh=sh: sh.describe_hub(), region=region, none_codes=("InvalidAccessException",))
                if hub is not self._FAILED:
                    out["securityhub"][region] = {"enabled": hub is not None}
            if "config" in which:
                cfg = self._client("config", region)
                recs = self._try("config", "DescribeConfigurationRecorders", lambda cfg=cfg: cfg.describe_configuration_recorders(), region=region)
                stat = self._try("config", "DescribeConfigurationRecorderStatus", lambda cfg=cfg: cfg.describe_configuration_recorder_status(), region=region)
                if recs is not self._FAILED and stat is not self._FAILED:
                    recording = any(s.get("recording") for s in stat.get("ConfigurationRecordersStatus", []))
                    out["config"][region] = {"enabled": recording, "recorders": len(recs.get("ConfigurationRecorders", []))}
            if "backup" in which:
                plans = self._list_all("backup", "list_backup_plans", "BackupPlansList", region)
                if plans is not self._FAILED:
                    out["backup"][region] = {"enabled": len(plans) > 0, "plans": len(plans)}
        return out
