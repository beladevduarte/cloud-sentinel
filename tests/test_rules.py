from datetime import UTC, datetime, timedelta

from cloudsentinel.findings import CATALOG, grade, risk_score
from cloudsentinel.rules import evaluate

NOW = datetime(2026, 12, 17, tzinfo=UTC)


def iso(days_ago):
    return (NOW - timedelta(days=days_ago)).isoformat()


def ids(findings):
    return sorted({f.check_id for f in findings})


def test_account_level_checks():
    inv = {"source": "aws", "account_id": "111111111111", "account": {
        "root": {"mfa": False, "access_keys": True},
        "password_policy": {"MinimumPasswordLength": 8, "PasswordReusePrevention": 24},
        "ebs_default_encryption": {"us-east-1": False, "sa-east-1": True},
        "access_analyzer": {"us-east-1": True},
        "config": {"us-east-1": False},
        "public_access_block": {"BlockPublicAcls": True},
    }}
    found = evaluate(inv, NOW)
    assert ids(found) == ["CONFIG-ENABLED", "EC2-EBS-DEFAULT-ENCRYPTION", "IAM-PASSWORD-POLICY",
                          "IAM-ROOT-KEYS", "IAM-ROOT-MFA", "S3-PUBLIC-ACCESS-BLOCK"]
    assert found[0].check_id in ("IAM-ROOT-KEYS", "IAM-ROOT-MFA")  # críticos primeiro
    pw = next(f for f in found if f.check_id == "IAM-PASSWORD-POLICY")
    assert "14" in pw.detail and "24" not in pw.detail.split(";")[0]


def test_missing_password_policy():
    found = evaluate({"account": {"password_policy": None}}, NOW)
    assert ids(found) == ["IAM-PASSWORD-POLICY"]


def test_users_credentials_and_mfa():
    inv = {"users": [{
        "name": "ana", "arn": "arn:aws:iam::1:user/ana", "created": iso(400), "console": True, "mfa": False,
        "password_last_used": iso(60),
        "access_keys": [{"id": "chave 1", "active": True, "created": iso(120), "last_used": iso(2)},
                        {"id": "chave 2", "active": True, "created": iso(50), "last_used": None},
                        {"id": "chave 3", "active": False, "created": iso(900), "last_used": None}],
        "attached_policies": [], "inline_policies": [], "policy_docs": [],
    }]}
    found = evaluate(inv, NOW)
    assert ids(found) == ["IAM-KEY-ROTATION", "IAM-STALE-CREDENTIALS", "IAM-USER-MFA"]
    stale = [f.detail for f in found if f.check_id == "IAM-STALE-CREDENTIALS"]
    assert len(stale) == 2  # senha parada e chave 2 nunca usada


def test_new_user_is_not_stale():
    inv = {"users": [{"name": "novo", "created": iso(3), "console": True, "mfa": True, "password_last_used": None}]}
    assert evaluate(inv, NOW) == []


def test_security_groups():
    inv = {"security_groups": [
        {"id": "sg-1", "name": "web", "ingress": [
            {"protocol": "tcp", "from_port": 0, "to_port": 1024, "cidr_v4": ["0.0.0.0/0"], "cidr_v6": []},
            {"protocol": "tcp", "from_port": 3389, "to_port": 3389, "cidr_v4": [], "cidr_v6": ["::/0"]},
            {"protocol": "tcp", "from_port": 6379, "to_port": 6379, "cidr_v4": ["0.0.0.0/0"], "cidr_v6": []},
            {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_v4": ["10.0.0.0/8"], "cidr_v6": []},
        ]},
        {"id": "sg-2", "name": "tudo", "ingress": [{"protocol": "-1", "cidr_v4": ["0.0.0.0/0"], "cidr_v6": []}]},
        {"id": "sg-3", "name": "default", "default": True, "vpc_id": "vpc-1", "ingress": [], "egress": [{"protocol": "-1"}]},
        {"id": "sg-4", "name": "udp", "ingress": [{"protocol": "udp", "from_port": 22, "to_port": 22, "cidr_v4": ["0.0.0.0/0"], "cidr_v6": []}]},
    ]}
    found = evaluate(inv, NOW)
    assert ids(found) == ["SG-ADMIN-PORTS-V4", "SG-ADMIN-PORTS-V6", "SG-ALL-OPEN", "SG-DB-PORTS-OPEN", "SG-DEFAULT-RULES"]
    assert [f.evidence["port"] for f in found if f.check_id == "SG-ADMIN-PORTS-V4"] == [22]


def test_bucket_account_block_overrides_bucket():
    bucket = {"name": "b", "public_access_block": None, "acl_grants": ["http://acs.amazonaws.com/groups/global/AllUsers"],
              "policy": {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]}}
    open_ = ids(evaluate({"buckets": [bucket]}, NOW))
    assert open_ == ["S3-PUBLIC-ACCESS-BLOCK", "S3-PUBLIC-ACL", "S3-PUBLIC-POLICY", "S3-TLS"]
    all_on = {f: True for f in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
    blocked = ids(evaluate({"account": {"public_access_block": all_on}, "buckets": [bucket]}, NOW))
    assert blocked == ["S3-TLS"]  # a trava da conta neutraliza ACL e política públicas


def test_trails_in_account_vs_plan():
    trail = {"name": "t", "multi_region": False, "logging": True, "log_validation": True, "kms": True}
    assert ids(evaluate({"source": "aws", "trails": []}, NOW)) == ["CT-MULTIREGION"]
    assert ids(evaluate({"source": "aws", "trails": [trail]}, NOW)) == ["CT-MULTIREGION"]
    assert ids(evaluate({"source": "terraform", "trails": []}, NOW)) == []  # plano não fala pela conta toda


def test_service_linked_roles_are_skipped():
    role = {"name": "AWSServiceRoleForX", "service_linked": True,
            "trust": {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]}}
    assert evaluate({"roles": [role]}, NOW) == []


def test_ignore_and_score():
    inv = {"rds": [{"id": "db", "public": True, "encrypted": False}]}
    found = evaluate(inv, NOW)
    assert ids(found) == ["RDS-ENCRYPTION", "RDS-PUBLIC"]
    assert risk_score(found) == 35 and grade(35) == "D"
    assert ids(evaluate(inv, NOW, ignore=["RDS-ENCRYPTION"])) == ["RDS-PUBLIC"]
    assert grade(0) == "A" and grade(100) == "F"


def test_cis_v5_follows_the_security_hub_table():
    # Pares controle -> requisito na v5.0.0, copiados do guia do AWS Security Hub.
    expected = {
        "IAM-ROOT-KEYS": "1.3", "IAM-ROOT-MFA": "1.4", "IAM-PASSWORD-POLICY": "1.7, 1.8", "IAM-USER-MFA": "1.9",
        "IAM-STALE-CREDENTIALS": "1.11", "IAM-KEY-ROTATION": "1.13", "IAM-DIRECT-POLICY": "1.14",
        "IAM-ACCESS-ANALYZER": "1.19", "S3-PUBLIC-ACCESS-BLOCK": "2.1.4", "S3-TLS": "2.1.1",
        "EC2-EBS-DEFAULT-ENCRYPTION": "5.1.1", "EC2-IMDSV2": "5.7", "RDS-ENCRYPTION": "2.2.1", "RDS-PUBLIC": "2.2.3",
        "CT-MULTIREGION": "3.1", "CT-LOG-VALIDATION": "3.2", "CONFIG-ENABLED": "3.3", "CT-KMS": "3.5",
        "KMS-ROTATION": "3.6", "VPC-FLOW-LOGS": "3.7",
        "SG-ADMIN-PORTS-V4": "5.3", "SG-ADMIN-PORTS-V6": "5.4", "SG-DEFAULT-RULES": "5.5",
    }
    assert {cid: CATALOG[cid].cis_v5 for cid in expected} == expected
    assert CATALOG["IAM-PRIVESC"].cis_label == ""
