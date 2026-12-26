"""Leitura de políticas IAM: administração total, escalada de privilégio, confiança e acesso público.

Avaliação simplificada e conservadora: uma permissão com Condition é tratada
como restrita (não gera achado), para o relatório não acusar o que pode estar
protegido. O objetivo é apontar o que é perigoso com certeza.
"""

from __future__ import annotations

import json
import re
from fnmatch import fnmatchcase
from typing import Any

# Caminhos conhecidos de escalada (Rhino Security Labs, "AWS IAM Privilege Escalation").
# Cada um: nome, ações que precisam estar liberadas juntas, como o ataque funciona.
PRIVESC_PATHS: list[tuple[str, tuple[str, ...], str]] = [
    ("nova versão de política", ("iam:CreatePolicyVersion",), "cria versão da própria política com Action * e a define como padrão"),
    ("trocar versão padrão", ("iam:SetDefaultPolicyVersion",), "reativa uma versão antiga e mais permissiva da política"),
    ("chave de outro usuário", ("iam:CreateAccessKey",), "gera chave de acesso para um usuário administrador"),
    ("senha de outro usuário", ("iam:CreateLoginProfile",), "cria senha de console para um usuário que não tinha"),
    ("trocar senha de outro usuário", ("iam:UpdateLoginProfile",), "troca a senha de console de um administrador"),
    ("anexar política ao usuário", ("iam:AttachUserPolicy",), "anexa AdministratorAccess a si mesmo"),
    ("anexar política ao grupo", ("iam:AttachGroupPolicy",), "anexa AdministratorAccess ao próprio grupo"),
    ("anexar política ao papel", ("iam:AttachRolePolicy", "sts:AssumeRole"), "dá admin a um papel e o assume"),
    ("política inline no usuário", ("iam:PutUserPolicy",), "escreve política inline com Action *"),
    ("política inline no grupo", ("iam:PutGroupPolicy",), "escreve política inline no próprio grupo"),
    ("política inline no papel", ("iam:PutRolePolicy", "sts:AssumeRole"), "escreve política no papel e o assume"),
    ("entrar em grupo", ("iam:AddUserToGroup",), "entra no grupo de administradores"),
    ("reescrever confiança", ("iam:UpdateAssumeRolePolicy", "sts:AssumeRole"), "passa a confiar em si mesmo num papel privilegiado"),
    ("PassRole + EC2", ("iam:PassRole", "ec2:RunInstances"), "sobe instância com papel admin e lê a credencial no metadata"),
    ("PassRole + Lambda", ("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"), "cria função com papel admin e a executa"),
    ("alterar código de Lambda", ("lambda:UpdateFunctionCode",), "troca o código de uma função que já roda com papel privilegiado"),
    ("PassRole + CloudFormation", ("iam:PassRole", "cloudformation:CreateStack"), "cria stack que executa com papel admin"),
    ("PassRole + Glue", ("iam:PassRole", "glue:CreateDevEndpoint"), "cria endpoint Glue com papel admin e acessa por SSH"),
]

GITHUB_OIDC = "token.actions.githubusercontent.com"
ACCOUNT_RE = re.compile(r"^(?:arn:aws[\w-]*:iam::)?(\d{12})(?::|$)")


def load(doc: Any) -> dict:
    """Aceita dict, JSON em texto ou JSON URL-encoded (como o boto3 às vezes devolve)."""
    if isinstance(doc, dict):
        return doc
    if not doc:
        return {}
    text = str(doc)
    if text.startswith("%7B"):
        from urllib.parse import unquote

        text = unquote(text)
    return json.loads(text)


def _list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def statements(doc: Any) -> list[dict]:
    return [s for s in _list(load(doc).get("Statement")) if isinstance(s, dict)]


def _match(patterns: list[str], value: str) -> bool:
    return any(fnmatchcase(value.lower(), p.lower()) for p in patterns)


def allowed_actions(doc: Any, *, unconditional: bool = True) -> list[dict]:
    """Statements Allow (opcionalmente só os sem Condition)."""
    return [s for s in statements(doc) if s.get("Effect") == "Allow" and not (unconditional and s.get("Condition"))]


def denies(doc: Any, action: str) -> bool:
    """Deny sem condição que vale para qualquer recurso. Negar só alguns recursos não fecha o caminho."""
    for s in statements(doc):
        if s.get("Effect") != "Deny" or s.get("Condition") or "*" not in _list(s.get("Resource")):
            continue
        if "Action" in s and _match(_list(s["Action"]), action):
            return True
        if "NotAction" in s and not _match(_list(s["NotAction"]), action):
            return True
    return False


def allows(doc: Any, action: str, broad_only: bool = False) -> bool:
    """A política libera `action` sem condição e sem Deny explícito?

    Com `broad_only`, só conta Resource com curinga: PassRole para um único
    papel específico é uma decisão de projeto, não uma escalada.
    """
    if denies(doc, action):
        return False
    for s in allowed_actions(doc):
        if broad_only and not any("*" in str(r) for r in _list(s.get("Resource"))):
            continue
        if "Action" in s and _match(_list(s["Action"]), action):
            return True
        if "NotAction" in s and not _match(_list(s["NotAction"]), action):
            return True
    return False


def is_admin(doc: Any) -> bool:
    for s in allowed_actions(doc):
        resources = _list(s.get("Resource"))
        if "*" not in resources:
            continue
        if {"*", "*:*"} & set(_list(s.get("Action"))):
            return True
    return False


def privesc(docs: list[Any]) -> list[tuple[str, str]]:
    """Caminhos de escalada liberados pela soma das políticas de uma identidade."""
    if any(is_admin(d) for d in docs):
        return []  # já é admin; o achado certo é IAM-ADMIN-POLICY
    found = []
    for name, actions, how in PRIVESC_PATHS:
        # Na AWS um Deny em qualquer política da identidade vence o Allow de todas as outras.
        if any(denies(d, a) for d in docs for a in actions):
            continue
        if all(any(allows(d, a, broad_only=True) for d in docs) for a in actions):
            found.append((name, f"{' + '.join(actions)}: {how}"))
    return found


def is_public_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return any("*" in _list(v) for k, v in principal.items() if k == "AWS")
    return False


def public_statements(doc: Any) -> list[dict]:
    """Allow para Principal "*" sem condição: o recurso fica aberto para a internet."""
    return [s for s in allowed_actions(doc) if is_public_principal(s.get("Principal"))]


def denies_insecure_transport(doc: Any) -> bool:
    for s in statements(doc):
        if s.get("Effect") != "Deny":
            continue
        cond = s.get("Condition") or {}
        for op, pairs in cond.items():
            if op.lower().startswith("bool") and str(pairs.get("aws:SecureTransport", "")).lower() == "false":
                return True
    return False


def _condition_keys(s: dict) -> set[str]:
    return {k.lower() for pairs in (s.get("Condition") or {}).values() for k in pairs}


def _condition_values(s: dict, key: str) -> list[str]:
    out = []
    for pairs in (s.get("Condition") or {}).values():
        for k, v in pairs.items():
            if k.lower() == key.lower():
                out.extend(str(x) for x in _list(v))
    return out


def trust_issues(doc: Any, account_id: str) -> list[tuple[str, str]]:
    """Problemas na política de confiança de um papel: (check_id, detalhe)."""
    issues = []
    for s in statements(doc):
        if s.get("Effect") != "Allow":
            continue
        principal = s.get("Principal") or {}
        if is_public_principal(principal) and not s.get("Condition"):
            issues.append(("IAM-TRUST-PUBLIC", "Principal \"*\" sem condição"))
            continue
        federated = _list(principal.get("Federated")) if isinstance(principal, dict) else []
        if any(GITHUB_OIDC in f for f in federated):
            subs = _condition_values(s, f"{GITHUB_OIDC}:sub")
            if not subs:
                issues.append(("IAM-TRUST-OIDC-UNSCOPED", "OIDC do GitHub sem condição em :sub"))
            elif any(v in ("*", "repo:*") or v.startswith("repo:*") for v in subs):
                issues.append(("IAM-TRUST-OIDC-UNSCOPED", f"condição :sub ampla demais: {', '.join(subs)}"))
        aws = _list(principal.get("AWS")) if isinstance(principal, dict) else []
        for p in aws:
            m = ACCOUNT_RE.match(str(p))
            if m and m.group(1) != account_id and "sts:externalid" not in _condition_keys(s):
                issues.append(("IAM-TRUST-NO-EXTERNALID", f"conta {m.group(1)} pode assumir sem ExternalId"))
    return issues
