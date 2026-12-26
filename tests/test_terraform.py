import json
from pathlib import Path

from cloudsentinel import report, terraform
from cloudsentinel.rules import evaluate

FIX = Path(__file__).parent / "fixtures"
LAB = Path(__file__).parent.parent / "terraform" / "lab-vulneravel"


def inv():
    return terraform.inventory(terraform.load_plan(FIX / "plan.json"), LAB)


def by_check(findings):
    out = {}
    for f in findings:
        out.setdefault(f.check_id, []).append(f.resource)
    return out


def test_references_link_resources():
    i = inv()
    buckets = {b["name"]: b for b in i["buckets"]}
    assert buckets["cs-lab-relatorios"]["public_access_block"]["BlockPublicAcls"] is False
    assert buckets["cs-lab-relatorios"]["acl_grants"]  # ligado pelo nome literal
    legado = next(s for s in i["security_groups"] if s["name"] == "legado")
    assert legado["ingress"][0]["protocol"] == "-1"
    ci = next(r for r in i["roles"] if r["name"] == "ci-deploy")
    assert ci["policy_arns"] == ["aws_iam_policy.deploy"]


def test_vulnerable_plan_findings():
    found = by_check(evaluate(inv()))
    assert set(found) == {
        "S3-PUBLIC-ACCESS-BLOCK", "S3-PUBLIC-POLICY", "S3-PUBLIC-ACL", "S3-TLS",
        "SG-DEFAULT-RULES", "SG-ADMIN-PORTS-V4", "SG-ADMIN-PORTS-V6", "SG-DB-PORTS-OPEN", "SG-ALL-OPEN",
        "VPC-FLOW-LOGS", "EC2-IMDSV2", "RDS-PUBLIC", "RDS-ENCRYPTION", "KMS-ROTATION",
        "CT-MULTIREGION", "CT-LOG-VALIDATION", "CT-KMS",
        "IAM-TRUST-OIDC-UNSCOPED", "IAM-PRIVESC", "IAM-TRUST-NO-EXTERNALID",
        "IAM-ADMIN-POLICY", "IAM-DIRECT-POLICY",
    }
    assert sorted(found["IAM-ADMIN-POLICY"]) == ["aws_iam_policy.emergencia", "aws_iam_user.relatorios"]
    assert found["S3-TLS"] == ["aws_s3_bucket.relatorios"]  # o bucket com Deny sem TLS não aparece


def test_findings_point_to_file_and_line():
    f = next(x for x in evaluate(inv()) if x.check_id == "RDS-PUBLIC")
    path, _, line = f.location.rpartition(":")
    assert path.endswith("terraform/lab-vulneravel/main.tf")
    text = Path(path).read_text(encoding="utf-8").splitlines()[int(line) - 1]
    assert text.startswith('resource "aws_db_instance" "clientes"')


def test_sarif_is_valid_for_code_scanning():
    found = evaluate(inv())
    meta = report.summary(found, "lab", "plano")
    sarif = json.loads(report.to_sarif(found, meta))
    run = sarif["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert len(rule_ids) == len(set(rule_ids))
    for r in run["results"]:
        assert run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == r["ruleId"]
        assert r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
    assert all(float(r["properties"]["security-severity"]) > 0 for r in run["tool"]["driver"]["rules"])


def test_other_formats_render():
    found = evaluate(inv())
    meta = report.summary(found, "lab", "plano", ["s3:GetBucketPolicy x: AccessDenied"])
    assert meta["grade"] == "F"
    md = report.to_markdown(found, meta)
    assert "| crítica |" in md and "```hcl" in md and "permissão negada" in md
    page = report.to_html(found, meta)
    assert page.count("<article") == len(found)
    assert "<script" not in page
    assert json.loads(report.to_json(found, meta))["findings"][0]["severity"] == "critical"


def test_clean_report():
    meta = report.summary([], "x", "plano")
    assert meta["grade"] == "A"
    assert "Nenhum problema" in report.to_markdown([], meta)


TLS_ONLY = json.dumps({"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*",
                                      "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]})
BLOCK_ALL = {"block_public_acls": True, "ignore_public_acls": True, "block_public_policy": True, "restrict_public_buckets": True}


def bucket_plan(prefix="", index="", policy=TLS_ONLY):
    """Um bucket fechado e só com TLS, dentro de módulo e/ou com índice."""
    def res(kind, values):
        return {"address": f"{prefix}{kind}.b{index}", "type": kind, "values": values}

    resources = [res("aws_s3_bucket", {"bucket": "dados"}), res("aws_s3_bucket_public_access_block", BLOCK_ALL),
                 res("aws_s3_bucket_policy", {"policy": policy} if policy else {})]
    ref = {"bucket": {"references": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]}}
    config = {"resources": [{"address": "aws_s3_bucket.b"},
                            {"address": "aws_s3_bucket_public_access_block.b", "expressions": ref},
                            {"address": "aws_s3_bucket_policy.b", "expressions": ref}]}
    if prefix:
        return {"planned_values": {"root_module": {"child_modules": [{"resources": resources}]}},
                "configuration": {"root_module": {"module_calls": {"storage": {"module": config}}}}}
    return {"planned_values": {"root_module": {"resources": resources}}, "configuration": {"root_module": config}}


def test_references_work_inside_modules_and_with_count():
    for prefix, index in [("", ""), ("module.storage.", ""), ("", "[0]"), ("module.storage[0].", '["a.b"]')]:
        assert evaluate(terraform.inventory(bucket_plan(prefix, index))) == [], (prefix, index)


def test_policy_known_only_after_apply_is_not_judged():
    assert evaluate(terraform.inventory(bucket_plan(policy=None))) == []
