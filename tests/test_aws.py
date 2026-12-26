"""Coleta contra uma conta simulada pelo moto. Roda no CI (precisa de boto3 e moto)."""

import json

import pytest

boto3 = pytest.importorskip("boto3")
moto = pytest.importorskip("moto")

import botocore.client  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402

from cloudsentinel.aws import Collector  # noqa: E402
from cloudsentinel.rules import evaluate  # noqa: E402

REGION = "us-east-1"


@pytest.fixture
def account(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "teste", "AWS_SECRET_ACCESS_KEY": "teste",
                 "AWS_DEFAULT_REGION": REGION, "AWS_SESSION_TOKEN": "teste"}.items():
        monkeypatch.setenv(k, v)
    # Sem essa opção o moto não conhece as políticas gerenciadas da AWS, como AdministratorAccess.
    with moto.mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
        iam = boto3.client("iam")
        iam.create_user(UserName="deploy-antigo")
        iam.attach_user_policy(UserName="deploy-antigo", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
        iam.create_access_key(UserName="deploy-antigo")
        iam.create_role(RoleName="qualquer-um", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}))
        iam.create_policy(PolicyName="escala", PolicyDocument=json.dumps({"Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["iam:CreatePolicyVersion"], "Resource": "*"}]}))

        s3 = boto3.client("s3")
        s3.create_bucket(Bucket="cs-teste-publico")
        s3.put_bucket_policy(Bucket="cs-teste-publico", Policy=json.dumps({"Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                           "Resource": "arn:aws:s3:::cs-teste-publico/*"}]}))

        ec2 = boto3.client("ec2")
        vpc = ec2.create_vpc(CidrBlock="10.9.0.0/16")["Vpc"]["VpcId"]
        sg = ec2.create_security_group(GroupName="ssh-aberto", Description="t", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        yield


def test_collects_and_flags_real_api_shapes(account):
    inv = Collector(boto3.Session(region_name=REGION), [REGION]).collect()
    assert inv["source"] == "aws"
    assert {u["name"] for u in inv["users"]} == {"deploy-antigo"}
    assert any(b["name"] == "cs-teste-publico" and b["policy"] for b in inv["buckets"])

    found = {f.check_id for f in evaluate(inv)}
    assert {"IAM-ADMIN-POLICY", "IAM-DIRECT-POLICY", "IAM-TRUST-PUBLIC", "S3-PUBLIC-POLICY",
            "SG-ADMIN-PORTS-V4", "VPC-FLOW-LOGS"} <= found
    # A política "escala" não está anexada a ninguém: não vira escalada, mas não é admin.
    assert "IAM-PRIVESC" not in found


def test_denied_permissions_become_notes_not_findings(account, monkeypatch):
    """Sem permissão a resposta é "não sei". Um achado aqui mandaria alguém corrigir o que está certo."""
    denied = {"GetAccountPasswordPolicy", "ListRoles", "DescribeFlowLogs", "DescribeTrails", "GetBucketPolicy",
              "GetPublicAccessBlock"}
    real = botocore.client.BaseClient._make_api_call

    def call(self, operation, kwargs):
        if operation in denied:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "negado"}}, operation)
        return real(self, operation, kwargs)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", call)
    inv = Collector(boto3.Session(region_name=REGION), [REGION]).collect()

    found = {f.check_id for f in evaluate(inv)}
    assert not found & {"IAM-PASSWORD-POLICY", "VPC-FLOW-LOGS", "CT-MULTIREGION", "S3-TLS", "S3-PUBLIC-ACCESS-BLOCK"}
    assert "SG-ADMIN-PORTS-V4" in found  # o resto da auditoria continua
    assert len(inv["errors"]) >= len(denied)


def test_lists_past_the_first_page(account):
    kms = boto3.client("kms")
    for _ in range(105):
        kms.create_key()
    inv = Collector(boto3.Session(region_name=REGION), [REGION]).collect()
    assert len(inv["kms_keys"]) >= 105
