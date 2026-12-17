"""Relatórios: JSON (máquina), SARIF (GitHub code scanning), Markdown (PR) e HTML (gestão)."""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import UTC, datetime

from cloudsentinel import __version__
from cloudsentinel.findings import CATALOG, Finding, Severity, grade, risk_score

AREAS = {"iam": "Identidade e acesso", "storage": "Armazenamento", "network": "Rede",
         "compute": "Computação", "data": "Bancos de dados", "logging": "Registro e monitoramento"}
SEV_PT = {"critical": "crítica", "high": "alta", "medium": "média", "low": "baixa", "info": "info"}
SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
               Severity.LOW: "note", Severity.INFO: "note"}
SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
                     Severity.LOW: "3.0", Severity.INFO: "0.0"}


def summary(findings: list[Finding], target: str, source: str, errors: list[str] | None = None) -> dict:
    score = risk_score(findings)
    return {
        "tool": f"cloud-sentinel {__version__}",
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": target,
        "source": source,
        "risk_score": score,
        "grade": grade(score),
        "by_severity": {s.label: n for s, n in sorted(Counter(f.severity for f in findings).items(), reverse=True)},
        "by_area": dict(Counter(f.check.area for f in findings)),
        "errors": errors or [],
    }


def to_json(findings: list[Finding], meta: dict) -> str:
    return json.dumps({**meta, "findings": [f.to_dict() for f in findings]}, ensure_ascii=False, indent=2)


def to_sarif(findings: list[Finding], meta: dict) -> str:
    used = sorted({f.check_id for f in findings})
    rules = []
    for cid in used:
        c = CATALOG[cid]
        ref = " · ".join(x for x in (f"CIS AWS v3.0.0 {c.cis}" if c.cis else "",
                                    f"Security Hub {c.securityhub}" if c.securityhub else "") if x)
        rules.append({
            "id": cid,
            "name": cid.title().replace("-", ""),
            "shortDescription": {"text": c.title},
            "fullDescription": {"text": c.why},
            "help": {"text": f"{c.fix}\n\n{ref}".strip(),
                     "markdown": f"**Por que importa:** {c.why}\n\n**Como corrigir:** {c.fix}"
                                 + (f"\n\n```hcl\n{c.terraform}\n```" if c.terraform else "") + (f"\n\n{ref}" if ref else "")},
            "defaultConfiguration": {"level": SARIF_LEVEL[c.severity]},
            "properties": {"security-severity": SECURITY_SEVERITY[c.severity], "tags": ["security", "aws", c.area]},
        })
    index = {cid: i for i, cid in enumerate(used)}
    results = []
    for f in findings:
        result = {
            "ruleId": f.check_id,
            "ruleIndex": index[f.check_id],
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f.detail},
            "partialFingerprints": {"resource": f"{f.check_id}:{f.resource}"},
        }
        if f.location:
            path, _, line = f.location.rpartition(":")
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": path},
                                                         "region": {"startLine": int(line or 1)}},
                                    "logicalLocations": [{"name": f.resource, "kind": "resource"}]}]
        else:
            result["locations"] = [{"logicalLocations": [{"name": f.resource, "kind": "resource"}]}]
        results.append(result)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Cloud Sentinel", "version": __version__,
                                "informationUri": "https://github.com/beladevduarte/cloud-sentinel", "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2)


def to_markdown(findings: list[Finding], meta: dict) -> str:
    lines = [f"## Cloud Sentinel: nota {meta['grade']} (risco {meta['risk_score']}/100)", "",
             f"Alvo: `{meta['target']}` · fonte: {meta['source']}", ""]
    if not findings:
        lines.append("Nenhum problema encontrado.")
        return "\n".join(lines) + "\n"
    counts = ", ".join(f"{n} {SEV_PT[s]}" for s, n in meta["by_severity"].items())
    lines += [f"**{len(findings)} achados:** {counts}", "",
              "| Severidade | Verificação | Recurso | Detalhe | CIS |", "| --- | --- | --- | --- | --- |"]
    for f in findings:
        where = f"`{f.resource}`" + (f" ({f.location})" if f.location else "")
        lines.append(f"| {SEV_PT[f.severity.label]} | {f.check.title} | {where} | {f.detail} | {f.check.cis or '—'} |")
    lines += ["", "### Como corrigir", ""]
    for cid in dict.fromkeys(f.check_id for f in findings):
        c = CATALOG[cid]
        lines += [f"**{c.title}** ({cid}). {c.fix}"]
        if c.terraform:
            lines += ["", "```hcl", c.terraform, "```"]
        lines.append("")
    if meta.get("errors"):
        lines += ["<details><summary>Partes não verificadas (permissão negada)</summary>", ""]
        lines += [f"- {e}" for e in meta["errors"]] + ["", "</details>"]
    return "\n".join(lines) + "\n"


def to_html(findings: list[Finding], meta: dict) -> str:
    e = html.escape
    by_area: dict[str, list[Finding]] = {}
    for f in findings:
        by_area.setdefault(f.check.area, []).append(f)
    sections = []
    for area, items in by_area.items():
        rows = []
        for f in items:
            c = f.check
            extra = ""
            if c.cli:
                extra += f"<p class='k'>AWS CLI</p><pre>{e(c.cli)}</pre>"
            if c.terraform:
                extra += f"<p class='k'>Terraform</p><pre>{e(c.terraform)}</pre>"
            refs = " · ".join(x for x in (f"CIS {c.cis}" if c.cis else "", f"Security Hub {c.securityhub}" if c.securityhub else "") if x)
            rows.append(f"""
      <article class="f s-{f.severity.label}">
        <header><span class="sev">{SEV_PT[f.severity.label]}</span><h3>{e(c.title)}</h3><span class="ref">{e(refs)}</span></header>
        <p class="res"><code>{e(f.resource)}</code>{' · ' + e(f.region) if f.region != 'global' else ''}{' · ' + e(f.location) if f.location else ''}</p>
        <p>{e(f.detail)}</p>
        <details><summary>Por que importa e como corrigir</summary><p>{e(c.why)}</p><p><strong>Correção:</strong> {e(c.fix)}</p>{extra}</details>
      </article>""")
        sections.append(f"<section><h2>{e(AREAS.get(area, area))} <small>{len(items)}</small></h2>{''.join(rows)}</section>")
    counts = "".join(f"<li class='s-{s}'><strong>{n}</strong> {SEV_PT[s]}</li>" for s, n in meta["by_severity"].items())
    errors = "".join(f"<li>{e(x)}</li>" for x in meta.get("errors", []))
    body = "".join(sections) or "<p class='ok'>Nenhum problema encontrado.</p>"
    return f"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cloud Sentinel · {e(meta['target'])}</title>
<style>
  body {{ font: 15px/1.5 system-ui, -apple-system, 'Segoe UI', sans-serif; color: #1c2329; background: #f4f5f2; margin: 0; }}
  main {{ max-width: 980px; margin: 0 auto; padding: 2.5rem 1.5rem 4rem; }}
  .top {{ display: flex; justify-content: space-between; gap: 2rem; align-items: flex-end; border-bottom: 2px solid #1c2329; padding-bottom: 1.2rem; }}
  h1 {{ margin: 0; font-size: 1.7rem; }} .meta {{ color: #5b656c; font-size: .85rem; }}
  .grade {{ text-align: right; }} .grade b {{ font-size: 3.4rem; line-height: 1; display: block; }}
  ul.counts {{ list-style: none; padding: 0; display: flex; gap: 1.4rem; margin: 1.2rem 0 2rem; }}
  h2 {{ font-size: 1.1rem; margin: 2.2rem 0 .8rem; }} h2 small {{ color: #5b656c; font-weight: 400; }}
  .f {{ background: #fff; border: 1px solid #d8dcd6; border-left: 4px solid #8a949a; padding: .9rem 1.1rem; margin-bottom: .7rem; border-radius: 3px; }}
  .f header {{ display: flex; gap: .8rem; align-items: baseline; flex-wrap: wrap; }}
  .f h3 {{ font-size: 1rem; margin: 0; flex: 1; }} .ref {{ color: #5b656c; font-size: .78rem; }}
  .sev {{ text-transform: uppercase; font-size: .7rem; font-weight: 700; letter-spacing: .05em; }}
  .res {{ margin: .3rem 0; font-size: .85rem; color: #5b656c; }} code, pre {{ font-family: ui-monospace, Consolas, monospace; }}
  pre {{ background: #f1f2ef; padding: .6rem .8rem; overflow-x: auto; font-size: .8rem; }} .k {{ margin: .6rem 0 .2rem; font-size: .75rem; text-transform: uppercase; color: #5b656c; }}
  summary {{ cursor: pointer; color: #2b5d7c; font-size: .88rem; }}
  .s-critical {{ border-left-color: #9b1c1c; }} .s-critical .sev, li.s-critical {{ color: #9b1c1c; }}
  .s-high {{ border-left-color: #c2410c; }} .s-high .sev, li.s-high {{ color: #c2410c; }}
  .s-medium {{ border-left-color: #a16207; }} .s-medium .sev, li.s-medium {{ color: #a16207; }}
  .ok {{ color: #2f6b3f; font-weight: 600; }} footer {{ margin-top: 3rem; color: #5b656c; font-size: .8rem; }}
</style></head>
<body><main>
  <div class="top">
    <div><h1>Relatório de postura de segurança AWS</h1>
      <div class="meta">Alvo <strong>{e(meta['target'])}</strong> · fonte {e(meta['source'])} · gerado em {e(meta['generated_at'])}</div></div>
    <div class="grade"><b>{meta['grade']}</b>risco {meta['risk_score']}/100</div>
  </div>
  <ul class="counts">{counts}</ul>
  {body}
  {f"<section><h2>Partes não verificadas</h2><ul>{errors}</ul></section>" if errors else ""}
  <footer>{e(meta['tool'])} · referências do CIS AWS Foundations Benchmark v3.0.0 e controles do AWS Security Hub.</footer>
</main></body></html>
"""


FORMATS = {"json": to_json, "sarif": to_sarif, "md": to_markdown, "html": to_html}
