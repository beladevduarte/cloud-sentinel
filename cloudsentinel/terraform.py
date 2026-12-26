"""Plano do Terraform (terraform show -json) para o inventário normalizado.

Roda antes do apply: o problema aparece no pull request, com o arquivo e a
linha do recurso, em vez de aparecer na conta. Recursos ligados por referência
(aws_s3_bucket_policy -> aws_s3_bucket) são resolvidos pela seção
`configuration` do plano, porque no plano o ID ainda é desconhecido.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from cloudsentinel.policy import load

MANAGED = {
    "arn:aws:iam::aws:policy/AdministratorAccess": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
    "arn:aws:iam::aws:policy/IAMFullAccess": {"Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]},
    "arn:aws:iam::aws:policy/PowerUserAccess": {"Statement": [
        {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"}]},
}
CANNED_ACL = {
    "public-read": ["http://acs.amazonaws.com/groups/global/AllUsers"],
    "public-read-write": ["http://acs.amazonaws.com/groups/global/AllUsers"],
    "authenticated-read": ["http://acs.amazonaws.com/groups/global/AuthenticatedUsers"],
}

MODULE_RE = re.compile(r"(?:module\.[\w-]+(?:\[[^\]]*\])?\.)+")
INDEX_RE = re.compile(r"\[[^\]]*\]$")


class Plan:
    def __init__(self, data: dict, tf_dir: Path | None = None):
        self.resources: dict[str, dict] = {}
        self._walk(data.get("planned_values", {}).get("root_module", {}))
        self.refs: dict[str, dict[str, list[str]]] = {}
        self._walk_config(data.get("configuration", {}).get("root_module", {}), "")
        self.lines = _index_sources(tf_dir) if tf_dir else {}

    def _walk(self, module: dict) -> None:
        for r in module.get("resources", []):
            if r.get("mode", "managed") == "managed":
                self.resources[r["address"]] = r
        for child in module.get("child_modules", []):
            self._walk(child)

    def _walk_config(self, module: dict, prefix: str) -> None:
        for r in module.get("resources", []):
            addr = prefix + r["address"]
            self.refs[addr] = {k: v.get("references", []) for k, v in (r.get("expressions") or {}).items()
                               if isinstance(v, dict)}
        for name, call in (module.get("module_calls") or {}).items():
            self._walk_config(call.get("module", {}), f"{prefix}module.{name}.")

    def of_type(self, *types: str) -> list[dict]:
        return [r for r in self.resources.values() if r["type"] in types]

    def _resolve(self, address: str, ref: str) -> str | None:
        """Endereço no plano para uma referência escrita na configuração.

        Dentro de um módulo a referência é relativa ao módulo; com count ou for_each
        ela não traz o índice do recurso.
        """
        module = MODULE_RE.match(address)
        prefix = module.group(0) if module else ""
        index = INDEX_RE.search(address)
        cand = prefix + ref
        while len(cand) > len(prefix):
            for option in (cand, cand + (index.group(0) if index else "")):
                if option in self.resources:
                    return option
            same = [a for a in self.resources if INDEX_RE.sub("", a) == cand]
            if len(same) == 1:
                return same[0]
            cand = cand.rpartition(".")[0]
        return None

    def references(self, address: str, attr: str) -> list[str]:
        # A configuração descreve o bloco uma vez só, sem os índices de cada cópia.
        return self.refs.get(re.sub(r"\[[^\]]*\]", "", address), {}).get(attr, [])

    def target(self, address: str, attr: str, values_key: str | None = None, candidates: list[dict] | None = None) -> str | None:
        """Endereço do recurso que `attr` referencia (por referência ou pelo valor literal)."""
        for ref in self.references(address, attr):
            if found := self._resolve(address, ref):
                return found
        literal = self.resources[address]["values"].get(attr)
        if literal and candidates and values_key:
            for c in candidates:
                if c["values"].get(values_key) == literal:
                    return c["address"]
        return None

    def location(self, address: str) -> str:
        parts = address.split(".")
        if address.startswith("module.") or len(parts) < 2:
            return ""
        key = (parts[-2], re.sub(r"\[.*\]$", "", parts[-1]))
        return self.lines.get(key, "")


def _index_sources(tf_dir: Path) -> dict[tuple[str, str], str]:
    pattern = re.compile(r'^\s*resource\s+"([\w-]+)"\s+"([\w-]+)"')
    found = {}
    for path in sorted(Path(tf_dir).rglob("*.tf")):
        if ".terraform" in path.parts:
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if m := pattern.match(line):
                found[(m.group(1), m.group(2))] = f"{path.as_posix()}:{n}"
    return found


def _doc(value: Any) -> dict:
    try:
        return load(value) if value else {}
    except ValueError:
        return {}


def _first(value: Any) -> dict:
    if isinstance(value, list):
        return value[0] if value and isinstance(value[0], dict) else {}
    return value if isinstance(value, dict) else {}


def _rule(r: dict) -> dict:
    return {
        "protocol": str(r.get("protocol") or r.get("ip_protocol") or "-1"),
        "from_port": r.get("from_port"),
        "to_port": r.get("to_port"),
        "cidr_v4": list(r.get("cidr_blocks") or []) + ([r["cidr_ipv4"]] if r.get("cidr_ipv4") else []),
        "cidr_v6": list(r.get("ipv6_cidr_blocks") or []) + ([r["cidr_ipv6"]] if r.get("cidr_ipv6") else []),
    }


def inventory(plan_data: dict, tf_dir: Path | None = None, account_id: str = "") -> dict:
    p = Plan(plan_data, tf_dir)

    def base(r: dict, **extra) -> dict:
        return {"address": r["address"], "location": p.location(r["address"]), **extra}

    inv: dict[str, Any] = {"source": "terraform", "account_id": account_id, "account": {}}

    # S3
    buckets = {r["address"]: base(r, name=r["values"].get("bucket") or r["address"], region=r["values"].get("region", "global"),
                                  public_access_block=None, policy=None, acl_grants=[])
               for r in p.of_type("aws_s3_bucket")}
    bucket_res = p.of_type("aws_s3_bucket")
    for r in p.of_type("aws_s3_bucket_public_access_block"):
        if (t := p.target(r["address"], "bucket", "bucket", bucket_res)) in buckets:
            v = r["values"]
            buckets[t]["public_access_block"] = {
                "BlockPublicAcls": v.get("block_public_acls"), "IgnorePublicAcls": v.get("ignore_public_acls"),
                "BlockPublicPolicy": v.get("block_public_policy"), "RestrictPublicBuckets": v.get("restrict_public_buckets")}
    for r in p.of_type("aws_s3_bucket_policy"):
        if (t := p.target(r["address"], "bucket", "bucket", bucket_res)) in buckets:
            if r["values"].get("policy"):
                buckets[t]["policy"] = _doc(r["values"]["policy"])
            else:  # só conhecida depois do apply: não dá para dizer o que ela permite
                buckets[t].pop("policy", None)
    for r in p.of_type("aws_s3_bucket_acl"):
        if (t := p.target(r["address"], "bucket", "bucket", bucket_res)) in buckets:
            buckets[t]["acl_grants"] = CANNED_ACL.get(r["values"].get("acl") or "", [])
    for r in p.of_type("aws_s3_account_public_access_block"):
        v = r["values"]
        inv["account"]["public_access_block"] = {
            "BlockPublicAcls": v.get("block_public_acls"), "IgnorePublicAcls": v.get("ignore_public_acls"),
            "BlockPublicPolicy": v.get("block_public_policy"), "RestrictPublicBuckets": v.get("restrict_public_buckets")}
    inv["buckets"] = list(buckets.values())

    # Rede
    sgs = {}
    for r in p.of_type("aws_security_group", "aws_default_security_group"):
        v = r["values"]
        sgs[r["address"]] = base(r, name=v.get("name") or r["address"], default=r["type"] == "aws_default_security_group",
                                 vpc_id=v.get("vpc_id") or "", ingress=[_rule(x) for x in v.get("ingress") or []],
                                 egress=[_rule(x) for x in v.get("egress") or []])
    sg_res = list(p.of_type("aws_security_group"))
    for r in p.of_type("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule", "aws_security_group_rule"):
        if (t := p.target(r["address"], "security_group_id", "id", sg_res)) in sgs:
            kind = r["values"].get("type") or ("egress" if "egress" in r["type"] else "ingress")
            sgs[t][kind].append(_rule(r["values"]))
    inv["security_groups"] = list(sgs.values())

    vpcs = {r["address"]: base(r, name=r["address"], flow_logs=False) for r in p.of_type("aws_vpc")}
    for r in p.of_type("aws_flow_log"):
        if (t := p.target(r["address"], "vpc_id")) in vpcs:
            vpcs[t]["flow_logs"] = True
    inv["vpcs"] = list(vpcs.values())

    inv["instances"] = [base(r, name=r["address"], http_tokens=_first(r["values"].get("metadata_options")).get("http_tokens", "optional"))
                        for r in p.of_type("aws_instance", "aws_launch_template")]
    inv["rds"] = [base(r, name=r["values"].get("identifier") or r["address"], public=bool(r["values"].get("publicly_accessible")),
                       encrypted=bool(r["values"].get("storage_encrypted")))
                  for r in p.of_type("aws_db_instance")]
    inv["kms_keys"] = [base(r, name=r["address"], rotation=bool(r["values"].get("enable_key_rotation")))
                       for r in p.of_type("aws_kms_key")
                       if (r["values"].get("customer_master_key_spec") or "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT"]

    def known(r: dict, attr: str) -> bool:
        return bool(r["values"].get(attr)) or bool(p.references(r["address"], attr))

    inv["trails"] = [base(r, name=r["values"].get("name") or r["address"],
                          multi_region=bool(r["values"].get("is_multi_region_trail")),
                          log_validation=bool(r["values"].get("enable_log_file_validation")),
                          kms=known(r, "kms_key_id"))
                     for r in p.of_type("aws_cloudtrail")]

    # IAM
    policies = {r["address"]: base(r, name=r["values"].get("name") or r["address"], arn=r["address"],
                                   document=_doc(r["values"].get("policy")))
                for r in p.of_type("aws_iam_policy")}

    def attached_doc(r: dict) -> tuple[str, dict]:
        arn = r["values"].get("policy_arn") or ""
        t = p.target(r["address"], "policy_arn")
        if t in policies:
            return t, policies[t]["document"]
        return arn, MANAGED.get(arn, {})

    roles = {}
    for r in p.of_type("aws_iam_role"):
        v = r["values"]
        inline = [_doc(x.get("policy")) for x in v.get("inline_policy") or [] if x.get("policy")]
        roles[r["address"]] = base(r, name=v.get("name") or r["address"], trust=_doc(v.get("assume_role_policy")),
                                   policy_docs=inline, policy_arns=[])
    role_res = p.of_type("aws_iam_role")
    for r in p.of_type("aws_iam_role_policy"):
        if (t := p.target(r["address"], "role", "name", role_res)) in roles:
            roles[t]["policy_docs"].append(_doc(r["values"].get("policy")))
    for r in p.of_type("aws_iam_role_policy_attachment"):
        if (t := p.target(r["address"], "role", "name", role_res)) in roles:
            arn, doc = attached_doc(r)
            roles[t]["policy_docs"].append(doc)
            roles[t]["policy_arns"].append(arn)
    inv["roles"] = list(roles.values())

    users = {r["address"]: base(r, name=r["values"].get("name") or r["address"], attached_policies=[], inline_policies=[],
                                policy_docs=[], policy_arns=[], access_keys=[])
             for r in p.of_type("aws_iam_user")}
    user_res = p.of_type("aws_iam_user")
    for r in p.of_type("aws_iam_user_policy"):
        if (t := p.target(r["address"], "user", "name", user_res)) in users:
            doc = _doc(r["values"].get("policy"))
            users[t]["inline_policies"].append(doc)
            users[t]["policy_docs"].append(doc)
    for r in p.of_type("aws_iam_user_policy_attachment"):
        if (t := p.target(r["address"], "user", "name", user_res)) in users:
            arn, doc = attached_doc(r)
            users[t]["attached_policies"].append(arn)
            users[t]["policy_docs"].append(doc)
            users[t]["policy_arns"].append(arn)
    for r in p.of_type("aws_iam_user_login_profile"):
        if (t := p.target(r["address"], "user", "name", user_res)) in users:
            users[t]["console"] = True
    inv["users"] = list(users.values())
    inv["policies"] = list(policies.values())
    return inv


def load_plan(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
