"""cloud-sentinel audit | plan | checks"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from cloudsentinel import report, rules, terraform
from cloudsentinel.findings import CATALOG, Finding, Severity


def _write(findings: list[Finding], meta: dict, outputs: list[str]) -> None:
    for spec in outputs:
        fmt, _, path = spec.partition("=")
        if fmt not in report.FORMATS:
            raise SystemExit(f"formato desconhecido: {fmt} (use {', '.join(report.FORMATS)})")
        text = report.FORMATS[fmt](findings, meta)
        if path:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(text, encoding="utf-8")
            print(f"{fmt}: {path}", file=sys.stderr)
        else:
            sys.stdout.write(text)


def _finish(findings: list[Finding], meta: dict, args) -> int:
    _write(findings, meta, args.output or ["md"])
    print(f"{len(findings)} achado(s), nota {meta['grade']}, risco {meta['risk_score']}/100", file=sys.stderr)
    if args.fail_on:
        limit = Severity.parse(args.fail_on)
        if any(f.severity >= limit for f in findings):
            return 2
    return 0


def cmd_audit(args) -> int:
    import boto3

    from cloudsentinel.aws import Collector

    session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
    inv = Collector(session, args.region or None).collect()
    findings = rules.evaluate(inv, ignore=args.ignore)
    meta = report.summary(findings, f"conta {inv['account_id']}", "AWS", inv.get("errors"))
    return _finish(findings, meta, args)


def cmd_plan(args) -> int:
    inv = terraform.inventory(terraform.load_plan(args.plan), Path(args.tf_dir) if args.tf_dir else None)
    findings = rules.evaluate(inv, ignore=args.ignore)
    meta = report.summary(findings, str(args.tf_dir or args.plan), "plano do Terraform")
    return _finish(findings, meta, args)


def cmd_checks(args) -> int:
    for c in sorted(CATALOG.values(), key=lambda c: (-c.severity, c.id)):
        print(f"{c.id:28} {c.severity.label:9} {('CIS ' + c.cis) if c.cis else '':12} {c.title}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cloud-sentinel", description="Auditoria de postura de segurança AWS e de planos do Terraform.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("-o", "--output", action="append", metavar="FORMATO[=ARQUIVO]",
                       help="json, sarif, md ou html; repita para vários (padrão: md na saída)")
        p.add_argument("--fail-on", choices=[s.label for s in Severity], help="sai com código 2 se houver achado nesta severidade ou acima")
        p.add_argument("--ignore", action="append", default=[], metavar="CHECK_ID", help="pula uma verificação (aceito por decisão registrada)")

    a = sub.add_parser("audit", help="audita a conta AWS das credenciais atuais (somente leitura)")
    a.add_argument("--profile")
    a.add_argument("--region", action="append", help="limita às regiões indicadas (padrão: todas habilitadas)")
    common(a)
    a.set_defaults(fn=cmd_audit)

    p = sub.add_parser("plan", help="analisa a saída de 'terraform show -json plano'")
    p.add_argument("plan", type=Path)
    p.add_argument("--tf-dir", help="pasta dos .tf, para apontar arquivo e linha de cada achado")
    common(p)
    p.set_defaults(fn=cmd_plan)

    c = sub.add_parser("checks", help="lista as verificações")
    c.set_defaults(fn=cmd_checks)

    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
