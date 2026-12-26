"""Verificações sobre um inventário normalizado.

O inventário tem o mesmo formato venha ele da conta AWS (aws.py) ou de um plano
do Terraform (terraform.py). Assim a mesma regra pega o problema antes do
deploy e depois, na conta real.

Campos ausentes significam "não sei" e não geram achado: um plano do Terraform
não diz se o root tem MFA, então essa verificação simplesmente não roda nele.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta

from cloudsentinel import policy
from cloudsentinel.findings import Finding

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
DB_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB",
            6379: "Redis", 9200: "Elasticsearch", 5984: "CouchDB", 11211: "Memcached"}
OPEN_V4 = "0.0.0.0/0"
OPEN_V6 = "::/0"
PUBLIC_ACL_URIS = ("http://acs.amazonaws.com/groups/global/AllUsers",
                   "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")
PAB_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")

Rule = Callable[[dict, datetime], Iterable[Finding]]
RULES: list[Rule] = []


def rule(fn: Rule) -> Rule:
    RULES.append(fn)
    return fn


def _ts(value: str | datetime | None) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _f(check: str, item: dict, detail: str, **evidence) -> Finding:
    resource = item.get("arn") or item.get("address") or item.get("name") or item.get("id", "")
    return Finding(check, resource, detail, item.get("region", "global"), evidence, item.get("location", ""))


# --- conta ---------------------------------------------------------------------------------

@rule
def root_account(inv, now):
    root = inv.get("account", {}).get("root")
    if not root:
        return
    item = {"arn": f"arn:aws:iam::{inv.get('account_id', '')}:root"}
    if root.get("access_keys"):
        yield _f("IAM-ROOT-KEYS", item, "O usuário root tem chave de acesso ativa.")
    if root.get("mfa") is False:
        yield _f("IAM-ROOT-MFA", item, "O usuário root não tem MFA.")


@rule
def password_policy(inv, now):
    account = inv.get("account", {})
    if "password_policy" not in account:
        return
    p = account["password_policy"]
    item = {"name": "política de senha da conta"}
    if p is None:
        yield _f("IAM-PASSWORD-POLICY", item, "A conta não tem política de senha (vale o padrão da AWS, 8 caracteres).")
        return
    problems = []
    if int(p.get("MinimumPasswordLength", 0)) < 14:
        problems.append(f"mínimo de {p.get('MinimumPasswordLength', 0)} caracteres (CIS pede 14)")
    if int(p.get("PasswordReusePrevention", 0)) < 24:
        problems.append(f"impede reutilizar só as últimas {p.get('PasswordReusePrevention', 0)} (CIS pede 24)")
    if problems:
        yield _f("IAM-PASSWORD-POLICY", item, "; ".join(problems).capitalize() + ".", **p)


def _per_region(inv: dict, key: str, check: str, detail: str):
    for region, enabled in (inv.get("account", {}).get(key) or {}).items():
        if not enabled:
            yield Finding(check, f"{key}:{region}", detail, region)


@rule
def regional_switches(inv, now):
    yield from _per_region(inv, "ebs_default_encryption", "EC2-EBS-DEFAULT-ENCRYPTION", "Criptografia padrão do EBS desligada na região.")
    yield from _per_region(inv, "access_analyzer", "IAM-ACCESS-ANALYZER", "Nenhum analisador de acesso externo na região.")
    yield from _per_region(inv, "config", "CONFIG-ENABLED", "AWS Config não está gravando na região.")


# --- IAM -----------------------------------------------------------------------------------

@rule
def users(inv, now):
    for u in inv.get("users", []):
        if u.get("console") and u.get("mfa") is False:
            yield _f("IAM-USER-MFA", u, f"{u['name']} entra no console só com senha.")
        if u.get("attached_policies") or u.get("inline_policies"):
            n = len(u.get("attached_policies", [])) + len(u.get("inline_policies", []))
            yield _f("IAM-DIRECT-POLICY", u, f"{u['name']} tem {n} política(s) direto no usuário.")

        last_login = _ts(u.get("password_last_used"))
        created = _ts(u.get("created"))
        if u.get("console") and created and now - created > timedelta(days=45) and (
                last_login is None or now - last_login > timedelta(days=45)):
            when = f"último login em {last_login:%d/%m/%Y}" if last_login else "nunca entrou"
            yield _f("IAM-STALE-CREDENTIALS", u, f"Senha de {u['name']} sem uso há mais de 45 dias ({when}).")

        for key in u.get("access_keys", []):
            if not key.get("active"):
                continue
            made = _ts(key.get("created"))
            used = _ts(key.get("last_used"))
            if made and now - made > timedelta(days=90):
                yield _f("IAM-KEY-ROTATION", u, f"Chave {key['id']} de {u['name']} tem {(now - made).days} dias.",
                         access_key=key["id"])
            if made and now - made > timedelta(days=45) and (used is None or now - used > timedelta(days=45)):
                yield _f("IAM-STALE-CREDENTIALS", u, f"Chave {key['id']} de {u['name']} sem uso há mais de 45 dias.",
                         access_key=key["id"])

        yield from _identity_policies(u, "usuário")


def _identity_policies(identity: dict, kind: str):
    docs = identity.get("policy_docs", [])
    if any(policy.is_admin(d) for d in docs) and not identity.get("admin_expected"):
        yield _f("IAM-ADMIN-POLICY", identity, f"O {kind} {identity['name']} tem Action * em Resource *.")
    for name, how in policy.privesc(docs):
        yield _f("IAM-PRIVESC", identity, f"O {kind} {identity['name']} pode escalar privilégio ({name}). {how}.",
                 path=name)


@rule
def roles(inv, now):
    for r in inv.get("roles", []):
        if r.get("service_linked"):
            continue
        for check, detail in policy.trust_issues(r.get("trust") or {}, inv.get("account_id", "")):
            yield _f(check, r, f"Papel {r['name']}: {detail}.")
        yield from _identity_policies(r, "papel")


@rule
def unattached_admin_policies(inv, now):
    """Políticas gerenciadas pelo cliente com *:*, mesmo que ainda não anexadas (no Terraform é o caso comum)."""
    seen = {d for x in inv.get("users", []) + inv.get("roles", []) for d in x.get("policy_arns", [])}
    for p in inv.get("policies", []):
        if p.get("arn") in seen:
            continue  # já reportada na identidade
        if policy.is_admin(p.get("document")):
            yield _f("IAM-ADMIN-POLICY", p, f"A política {p['name']} concede Action * em Resource *.")


# --- S3 ------------------------------------------------------------------------------------

@rule
def account_public_access_block(inv, now):
    account = inv.get("account", {})
    if "public_access_block" not in account:
        return
    pab = account["public_access_block"] or {}
    off = [f for f in PAB_FLAGS if not pab.get(f)]
    if off:
        yield Finding("S3-PUBLIC-ACCESS-BLOCK", "conta", f"Block Public Access da conta sem: {', '.join(off)}.")


@rule
def buckets(inv, now):
    account_pab = inv.get("account", {}).get("public_access_block") or {}
    for b in inv.get("buckets", []):
        pab = {f: bool(account_pab.get(f) or (b.get("public_access_block") or {}).get(f)) for f in PAB_FLAGS}
        off = [f for f, on in pab.items() if not on]
        if off and "public_access_block" in b:
            yield _f("S3-PUBLIC-ACCESS-BLOCK", b, f"Bucket {b['name']} sem: {', '.join(off)}.")

        doc = b.get("policy")
        if doc:
            public = policy.public_statements(doc)
            if public and not pab["RestrictPublicBuckets"]:
                actions = sorted({a for s in public for a in policy._list(s.get("Action") or s.get("NotAction"))})
                yield _f("S3-PUBLIC-POLICY", b, f"A política do bucket {b['name']} libera {', '.join(actions)} para qualquer pessoa.")
        if "policy" in b and (not doc or not policy.denies_insecure_transport(doc)):
            yield _f("S3-TLS", b, f"O bucket {b['name']} não nega requisições sem TLS.")

        grants = [g for g in b.get("acl_grants", []) if g in PUBLIC_ACL_URIS]
        if grants and not pab["IgnorePublicAcls"]:
            who = ", ".join(g.rsplit("/", 1)[-1] for g in grants)
            yield _f("S3-PUBLIC-ACL", b, f"A ACL do bucket {b['name']} concede acesso a {who}.")


# --- rede ----------------------------------------------------------------------------------

def _covers(rule_: dict, port: int) -> bool:
    if str(rule_.get("protocol")) in ("-1", "all"):
        return True
    if str(rule_.get("protocol")).lower() not in ("tcp", "6"):
        return False
    lo, hi = rule_.get("from_port"), rule_.get("to_port")
    return lo is not None and hi is not None and int(lo) <= port <= int(hi)


@rule
def security_groups(inv, now):
    for sg in inv.get("security_groups", []):
        label = f"{sg.get('name') or sg.get('id')}"
        if sg.get("default") and (sg.get("ingress") or sg.get("egress")):
            yield _f("SG-DEFAULT-RULES", sg, f"O SG padrão {label} da VPC {sg.get('vpc_id', '?')} tem regras.")
        for r in sg.get("ingress", []):
            v4 = OPEN_V4 in r.get("cidr_v4", [])
            v6 = OPEN_V6 in r.get("cidr_v6", [])
            if not (v4 or v6):
                continue
            everything = str(r.get("protocol")) in ("-1", "all") or (
                r.get("from_port") in (0, None) and r.get("to_port") in (65535, None))
            if everything:
                yield _f("SG-ALL-OPEN", sg, f"{label} libera todo o tráfego da internet.")
                continue
            for port, name in ADMIN_PORTS.items():
                if _covers(r, port):
                    if v4:
                        yield _f("SG-ADMIN-PORTS-V4", sg, f"{label} abre {name} ({port}) para 0.0.0.0/0.", port=port)
                    if v6:
                        yield _f("SG-ADMIN-PORTS-V6", sg, f"{label} abre {name} ({port}) para ::/0.", port=port)
            exposed = [f"{name} ({port})" for port, name in DB_PORTS.items() if _covers(r, port)]
            if exposed:
                yield _f("SG-DB-PORTS-OPEN", sg, f"{label} expõe {', '.join(exposed)} para a internet.")


@rule
def vpcs(inv, now):
    for v in inv.get("vpcs", []):
        if v.get("flow_logs") is False:
            yield _f("VPC-FLOW-LOGS", v, f"A VPC {v.get('id') or v.get('name')} não tem flow logs.")


@rule
def instances(inv, now):
    for i in inv.get("instances", []):
        if i.get("http_tokens", "optional") != "required":
            yield _f("EC2-IMDSV2", i, f"A instância {i.get('id') or i.get('name')} aceita IMDSv1.")


@rule
def databases(inv, now):
    for d in inv.get("rds", []):
        if d.get("public"):
            yield _f("RDS-PUBLIC", d, f"O banco {d.get('id') or d.get('name')} tem endereço público.")
        if d.get("encrypted") is False:
            yield _f("RDS-ENCRYPTION", d, f"O banco {d.get('id') or d.get('name')} não é criptografado em repouso.")


# --- registro ------------------------------------------------------------------------------

@rule
def trails(inv, now):
    trails_ = inv.get("trails")
    if trails_ is None:
        return
    active = [t for t in trails_ if t.get("logging", True)]
    if inv.get("source") == "aws" and not any(t.get("multi_region") for t in active):
        yield Finding("CT-MULTIREGION", "cloudtrail", "Nenhuma trilha multirregião ativa registrando a conta.")
    for t in trails_:
        if inv.get("source") == "terraform" and not t.get("multi_region"):
            yield _f("CT-MULTIREGION", t, f"A trilha {t['name']} registra só uma região.")
        if not t.get("log_validation"):
            yield _f("CT-LOG-VALIDATION", t, f"A trilha {t['name']} não valida a integridade dos logs.")
        if not t.get("kms"):
            yield _f("CT-KMS", t, f"A trilha {t['name']} não usa chave KMS.")


@rule
def kms_keys(inv, now):
    for k in inv.get("kms_keys", []):
        if k.get("rotation") is False:
            yield _f("KMS-ROTATION", k, f"A chave {k.get('id') or k.get('name')} não tem rotação automática.")


def evaluate(inventory: dict, now: datetime | None = None, ignore: Iterable[str] = ()) -> list[Finding]:
    now = now or datetime.now(UTC)
    skip = set(ignore)
    findings = [f for r in RULES for f in r(inventory, now) if f.check_id not in skip]
    return sorted(findings, key=lambda f: (-f.severity, f.check_id, f.resource))
