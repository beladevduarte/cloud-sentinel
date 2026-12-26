"""Coleta somente leitura de uma conta AWS para o inventário normalizado.

Precisa só das políticas gerenciadas SecurityAudit e ViewOnlyAccess (o papel em
terraform/audit-role já vem assim). Nenhuma chamada altera a conta. Permissão
negada numa parte não interrompe o resto: vira um aviso no relatório.
"""

from __future__ import annotations

import csv
import io
import time
from collections.abc import Callable
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

UNKNOWN: Any = object()  # a coleta falhou; diferente de None, que é "não existe"
RETRY = Config(retries={"max_attempts": 8, "mode": "adaptive"})


class Collector:
    def __init__(self, session: boto3.Session | None = None, regions: list[str] | None = None):
        self.session = session or boto3.Session()
        self.regions = regions
        self.errors: list[str] = []
        self._policy_cache: dict[str, dict] = {}

    def client(self, service: str, region: str | None = None):
        return self.session.client(service, region_name=region or self.session.region_name or "us-east-1", config=RETRY)

    def safe(self, what: str, fn: Callable[[], Any], default: Any = None) -> Any:
        try:
            return fn()
        except (ClientError, BotoCoreError) as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__)
            self.errors.append(f"{what}: {code}")
            return default

    def _pages(self, what: str, client: Any, operation: str, key: str, default: Any = (), **kwargs) -> Any:
        """Todas as páginas de uma listagem. A maioria das APIs da AWS corta em 100 itens."""
        return self.safe(what, lambda: [item for page in client.get_paginator(operation).paginate(**kwargs)
                                        for item in page[key]], default)

    # ---------------------------------------------------------------------------------------

    def collect(self) -> dict:
        account_id = self.client("sts").get_caller_identity()["Account"]
        regions = self.regions or self.safe(
            "ec2:DescribeRegions",
            lambda: [r["RegionName"] for r in self.client("ec2").describe_regions(AllRegions=False)["Regions"]],
            [self.session.region_name or "us-east-1"])
        inv: dict[str, Any] = {"source": "aws", "account_id": account_id, "regions": regions, "account": {}}
        self._iam(inv)
        self._s3(inv, account_id)
        for key in ("ebs_default_encryption", "access_analyzer", "config"):
            inv["account"][key] = {}
        for k in ("security_groups", "vpcs", "instances", "rds", "kms_keys"):
            inv[k] = []
        for region in regions:
            self._region(inv, region)
        inv["trails"] = self._trails(regions[0] if regions else None)
        inv["errors"] = self.errors
        return inv

    # IAM ------------------------------------------------------------------------------------

    def _doc(self, arn: str) -> dict:
        if arn not in self._policy_cache:
            iam = self.client("iam")

            def fetch():
                version = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
                return iam.get_policy_version(PolicyArn=arn, VersionId=version)["PolicyVersion"]["Document"]

            self._policy_cache[arn] = self.safe(f"iam:GetPolicyVersion {arn}", fetch, {})
        return self._policy_cache[arn]

    def _credential_report(self) -> list[dict]:
        iam = self.client("iam")
        for _ in range(15):
            state = iam.generate_credential_report()["State"]
            if state == "COMPLETE":
                break
            time.sleep(2)
        content = iam.get_credential_report()["Content"]
        text = content.decode() if isinstance(content, bytes) else content
        return list(csv.DictReader(io.StringIO(text)))

    def _iam(self, inv: dict) -> None:
        iam = self.client("iam")
        # Sem permissão a chave fica de fora: None quer dizer que a conta não tem política.
        password = self.safe("iam:GetAccountPasswordPolicy", lambda: self._password_policy(iam), UNKNOWN)
        if password is not UNKNOWN:
            inv["account"]["password_policy"] = password
        summary = self.safe("iam:GetAccountSummary", lambda: iam.get_account_summary()["SummaryMap"], {})
        if summary:
            inv["account"]["root"] = {"mfa": bool(summary.get("AccountMFAEnabled")),
                                      "access_keys": bool(summary.get("AccountAccessKeysPresent"))}

        report = self.safe("iam:GetCredentialReport", self._credential_report, [])
        users = []
        for row in report:
            if row["user"] == "<root_account>":
                continue
            name = row["user"]
            attached = self.safe(f"iam:ListAttachedUserPolicies {name}",
                                 lambda n=name: [p["PolicyArn"] for p in iam.list_attached_user_policies(UserName=n)["AttachedPolicies"]], [])
            inline = self.safe(f"iam:ListUserPolicies {name}", lambda n=name: [
                iam.get_user_policy(UserName=n, PolicyName=p)["PolicyDocument"] for p in iam.list_user_policies(UserName=n)["PolicyNames"]], [])
            group_docs = self.safe(f"iam:ListGroupsForUser {name}", lambda n=name: self._group_docs(n), [])
            keys = []
            for i in ("1", "2"):
                if row.get(f"access_key_{i}_active") == "true":
                    keys.append({"id": f"chave {i}", "active": True,
                                 "created": _val(row.get(f"access_key_{i}_last_rotated")),
                                 "last_used": _val(row.get(f"access_key_{i}_last_used_date"))})
            users.append({
                "name": name, "arn": row["arn"], "created": _val(row.get("user_creation_time")),
                "console": row.get("password_enabled") == "true", "mfa": row.get("mfa_active") == "true",
                "password_last_used": _val(row.get("password_last_used")), "access_keys": keys,
                "attached_policies": attached, "inline_policies": inline, "policy_arns": attached,
                "policy_docs": [self._doc(a) for a in attached] + inline + group_docs,
            })
        inv["users"] = users

        roles = []
        for role in self._pages("iam:ListRoles", iam, "list_roles", "Roles"):
            name = role["RoleName"]
            attached = self.safe(f"iam:ListAttachedRolePolicies {name}",
                                 lambda n=name: [p["PolicyArn"] for p in iam.list_attached_role_policies(RoleName=n)["AttachedPolicies"]], [])
            inline = self.safe(f"iam:ListRolePolicies {name}", lambda n=name: [
                iam.get_role_policy(RoleName=n, PolicyName=p)["PolicyDocument"] for p in iam.list_role_policies(RoleName=n)["PolicyNames"]], [])
            roles.append({
                "name": name, "arn": role["Arn"], "trust": role.get("AssumeRolePolicyDocument") or {},
                "service_linked": role.get("Path", "").startswith("/aws-service-role/"),
                "policy_arns": attached, "policy_docs": [self._doc(a) for a in attached] + inline,
            })
        inv["roles"] = roles

        policies = []
        for p in self._pages("iam:ListPolicies", iam, "list_policies", "Policies", Scope="Local"):
            policies.append({"name": p["PolicyName"], "arn": p["Arn"], "document": self._doc(p["Arn"])})
        inv["policies"] = policies

    @staticmethod
    def _password_policy(iam) -> dict | None:
        try:
            return iam.get_account_password_policy()["PasswordPolicy"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                return None
            raise

    def _group_docs(self, user: str) -> list[dict]:
        iam = self.client("iam")
        docs = []
        for g in iam.list_groups_for_user(UserName=user)["Groups"]:
            name = g["GroupName"]
            docs += [self._doc(p["PolicyArn"]) for p in iam.list_attached_group_policies(GroupName=name)["AttachedPolicies"]]
            docs += [iam.get_group_policy(GroupName=name, PolicyName=p)["PolicyDocument"]
                     for p in iam.list_group_policies(GroupName=name)["PolicyNames"]]
        return docs

    # S3 -------------------------------------------------------------------------------------

    def _s3(self, inv: dict, account_id: str) -> None:
        def account_pab():
            try:
                return self.client("s3control").get_public_access_block(AccountId=account_id)["PublicAccessBlockConfiguration"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                    return {}
                raise

        inv["account"]["public_access_block"] = self.safe("s3:GetAccountPublicAccessBlock", account_pab, None)
        if inv["account"]["public_access_block"] is None:
            del inv["account"]["public_access_block"]

        s3 = self.client("s3")
        buckets = []
        for b in self.safe("s3:ListBuckets", lambda: s3.list_buckets()["Buckets"], []):
            name = b["Name"]
            region = self.safe(f"s3:GetBucketLocation {name}",
                               lambda n=name: s3.get_bucket_location(Bucket=n).get("LocationConstraint") or "us-east-1", "?")
            bucket = {
                "name": name, "arn": f"arn:aws:s3:::{name}", "region": region,
                "public_access_block": self._optional(f"s3:GetPublicAccessBlock {name}",
                                                      lambda n=name: s3.get_public_access_block(Bucket=n)["PublicAccessBlockConfiguration"],
                                                      "NoSuchPublicAccessBlockConfiguration"),
                "policy": self._optional(f"s3:GetBucketPolicy {name}", lambda n=name: s3.get_bucket_policy(Bucket=n)["Policy"],
                                         "NoSuchBucketPolicy"),
                "acl_grants": self.safe(f"s3:GetBucketAcl {name}", lambda n=name: [
                    g["Grantee"].get("URI", "") for g in s3.get_bucket_acl(Bucket=n)["Grants"]], []),
            }
            buckets.append({k: v for k, v in bucket.items() if v is not UNKNOWN})
        inv["buckets"] = buckets

    def _optional(self, what: str, fn: Callable[[], Any], missing_code: str) -> Any:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == missing_code:
                return None
            self.errors.append(f"{what}: {exc.response['Error']['Code']}")
            return UNKNOWN
        except BotoCoreError as exc:
            self.errors.append(f"{what}: {type(exc).__name__}")
            return UNKNOWN

    # Regionais ------------------------------------------------------------------------------

    def _region(self, inv: dict, region: str) -> None:
        ec2 = self.client("ec2", region)
        acc = inv["account"]
        acc["ebs_default_encryption"][region] = self.safe(
            f"ec2:GetEbsEncryptionByDefault {region}", lambda: ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"], True)
        acc["access_analyzer"][region] = self.safe(f"access-analyzer:ListAnalyzers {region}", lambda: any(
            a["status"] == "ACTIVE" for a in self.client("accessanalyzer", region).list_analyzers()["analyzers"]), True)
        acc["config"][region] = self.safe(f"config:DescribeConfigurationRecorderStatus {region}", lambda: any(
            s.get("recording") for s in self.client("config", region).describe_configuration_recorder_status()["ConfigurationRecordersStatus"]), True)

        for sg in self._pages(f"ec2:DescribeSecurityGroups {region}", ec2, "describe_security_groups", "SecurityGroups"):
            inv["security_groups"].append({
                "id": sg["GroupId"], "name": sg.get("GroupName"), "vpc_id": sg.get("VpcId", ""), "region": region,
                "arn": f"arn:aws:ec2:{region}:{inv['account_id']}:security-group/{sg['GroupId']}",
                "default": sg.get("GroupName") == "default",
                "ingress": [_perm(p) for p in sg.get("IpPermissions", [])],
                "egress": [_perm(p) for p in sg.get("IpPermissionsEgress", [])],
            })

        logs = self._pages(f"ec2:DescribeFlowLogs {region}", ec2, "describe_flow_logs", "FlowLogs", None)
        flow = None if logs is None else {f["ResourceId"] for f in logs}
        for v in self._pages(f"ec2:DescribeVpcs {region}", ec2, "describe_vpcs", "Vpcs"):
            inv["vpcs"].append({"id": v["VpcId"], "region": region, "flow_logs": None if flow is None else v["VpcId"] in flow,
                                "arn": f"arn:aws:ec2:{region}:{inv['account_id']}:vpc/{v['VpcId']}"})

        for res in self._pages(f"ec2:DescribeInstances {region}", ec2, "describe_instances", "Reservations"):
            for i in res["Instances"]:
                if i.get("State", {}).get("Name") == "terminated":
                    continue
                inv["instances"].append({"id": i["InstanceId"], "region": region,
                                         "arn": f"arn:aws:ec2:{region}:{inv['account_id']}:instance/{i['InstanceId']}",
                                         "http_tokens": i.get("MetadataOptions", {}).get("HttpTokens", "optional")})

        rds = self.client("rds", region)
        for d in self._pages(f"rds:DescribeDBInstances {region}", rds, "describe_db_instances", "DBInstances"):
            inv["rds"].append({"id": d["DBInstanceIdentifier"], "arn": d.get("DBInstanceArn"), "region": region,
                               "public": bool(d.get("PubliclyAccessible")), "encrypted": bool(d.get("StorageEncrypted"))})

        kms = self.client("kms", region)
        for k in self._pages(f"kms:ListKeys {region}", kms, "list_keys", "Keys"):
            meta = self.safe(f"kms:DescribeKey {k['KeyId']}", lambda k=k: kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"], {})
            if meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState") != "Enabled" or meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT":
                continue
            rotation = self.safe(f"kms:GetKeyRotationStatus {k['KeyId']}",
                                 lambda k=k: kms.get_key_rotation_status(KeyId=k["KeyId"])["KeyRotationEnabled"], None)
            inv["kms_keys"].append({"id": k["KeyId"], "arn": meta.get("Arn"), "region": region, "rotation": rotation})

    def _trails(self, region: str | None) -> list[dict] | None:
        ct = self.client("cloudtrail", region)
        out = []
        found = self.safe("cloudtrail:DescribeTrails", lambda: ct.describe_trails(includeShadowTrails=True)["trailList"], None)
        if found is None:
            return None  # sem permissão não dá para dizer que não há trilha
        for t in found:
            status = self.safe(f"cloudtrail:GetTrailStatus {t['Name']}", lambda t=t: ct.get_trail_status(Name=t["TrailARN"]), {})
            out.append({"name": t["Name"], "arn": t["TrailARN"], "region": t.get("HomeRegion", region or ""),
                        "multi_region": bool(t.get("IsMultiRegionTrail")), "logging": bool(status.get("IsLogging", True)),
                        "log_validation": bool(t.get("LogFileValidationEnabled")), "kms": bool(t.get("KmsKeyId"))})
        return list({t["arn"]: t for t in out}.values())


def _val(v: str | None) -> str | None:
    return None if v in (None, "", "N/A", "no_information", "not_supported") else v


def _perm(p: dict) -> dict:
    return {
        "protocol": str(p.get("IpProtocol", "-1")),
        "from_port": p.get("FromPort"),
        "to_port": p.get("ToPort"),
        "cidr_v4": [r["CidrIp"] for r in p.get("IpRanges", [])],
        "cidr_v6": [r["CidrIpv6"] for r in p.get("Ipv6Ranges", [])],
    }
