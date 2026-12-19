"""Gerador de laudo pericial legível (Markdown/HTML offline) para Forensic Email.

Transforma um dicionário estruturado de verificação (ex.: saída de
``signed_bundle_verifier`` / ``production_verifier``) em um documento
autocontido, sem rede, com escape HTML completo contra XSS, ``SHA-256``
canônico e seção obrigatória de limites honestos.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import sys
from pathlib import Path
from typing import Any

DEFAULT_HONEST_LIMITS = (
    "A verificação comprova consistência criptográfica interna dos artefatos "
    "apresentados (assinatura, recibo, inclusão Merkle e janela temporal). "
    "Não comprova autoria humana física além da posse da chave nem ausência de "
    "comprometimento prévio do dispositivo do signatário."
)


def _canonical_sha256(payload: dict[str, Any]) -> str:
    raw = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_forensic_summary(verification: dict[str, Any]) -> dict[str, Any]:
    """Normaliza um resultado de verificação em resumo pericial determinístico."""
    if not isinstance(verification, dict):
        raise ValueError("verification deve ser um objeto dict")

    verdict = str(verification.get("verdict") or verification.get("status") or "UNKNOWN").upper()
    raw_checks = verification.get("checks")
    checks: list[dict[str, str]] = []
    if isinstance(raw_checks, dict):
        for name in sorted(raw_checks):
            val = raw_checks[name]
            if isinstance(val, dict):
                status = str(val.get("status", val.get("ok", "UNKNOWN")))
                detail = str(val.get("detail", ""))
            else:
                status = "PASS" if val is True else ("FAIL" if val is False else str(val))
                detail = ""
            checks.append({"name": str(name), "status": status, "detail": detail})
    elif isinstance(raw_checks, list):
        checks.extend(
            {
                "name": str(item.get("name", "check")),
                "status": str(item.get("status", "UNKNOWN")),
                "detail": str(item.get("detail", "")),
            }
            for item in raw_checks
            if isinstance(item, dict)
        )

    raw_limits = verification.get("limitations")
    if isinstance(raw_limits, list) and raw_limits:
        limits = [str(x) for x in raw_limits]
    else:
        limits = [DEFAULT_HONEST_LIMITS]

    core: dict[str, Any] = {
        "schema_version": 1,
        "verdict": verdict,
        "subject_id": str(verification.get("bundle_id") or verification.get("message_id") or "n/d"),
        "checks": checks,
        "limitations": limits,
    }
    return {**core, "report_sha256": _canonical_sha256(core)}


def render_markdown(summary: dict[str, Any]) -> str:
    lines = [
        "# Laudo Técnico de Verificação — Forensic Email",
        "",
        f"- **Veredito:** `{summary['verdict']}`",
        f"- **Identificador do pacote:** `{summary['subject_id']}`",
        f"- **SHA-256 canônico do laudo:** `{summary['report_sha256']}`",
        "",
        "## Etapas Verificadas",
        "",
        "| Etapa | Status | Detalhe |",
        "| --- | --- | --- |",
    ]
    if summary["checks"]:
        lines.extend(
            f"| `{c['name']}` | `{c['status']}` | {c['detail']} |"
            for c in summary["checks"]
        )
    else:
        lines.append("| — | — | Nenhuma etapa discriminada |")
    lines.extend(["", "## Limites Honestos", ""])
    lines.extend(f"- {lim}" for lim in summary["limitations"])
    lines.append("")
    return "\n".join(lines)


def render_html(summary: dict[str, Any]) -> str:
    def esc(val: Any) -> str:
        return html.escape(str(val), quote=True)

    rows = "".join(
        f"<tr><td><code>{esc(c['name'])}</code></td>"
        f"<td><strong>{esc(c['status'])}</strong></td>"
        f"<td>{esc(c['detail'])}</td></tr>"
        for c in summary["checks"]
    ) or "<tr><td colspan=\"3\">Nenhuma etapa discriminada</td></tr>"
    limits_html = "".join(f"<li>{esc(lim)}</li>" for lim in summary["limitations"])
    return (
        "<!DOCTYPE html>\n<html lang=\"pt-BR\"><head><meta charset=\"utf-8\">"
        "<title>Laudo Forensic Email</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:860px;margin:24px auto;"
        "padding:0 16px;line-height:1.5}table{width:100%;border-collapse:collapse}"
        "th,td{border:1px solid #cbd5e1;padding:8px;text-align:left}</style></head><body>"
        f"<h1>Laudo Técnico — Forensic Email</h1>"
        f"<p><strong>Veredito:</strong> <code>{esc(summary['verdict'])}</code> · "
        f"<strong>ID:</strong> <code>{esc(summary['subject_id'])}</code></p>"
        "<h2>Etapas Verificadas</h2>"
        "<table><thead><tr><th>Etapa</th><th>Status</th><th>Detalhe</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"<h2>Limites Honestos</h2><ul>{limits_html}</ul>"
        f"<footer><p>SHA-256 canônico: <code>{esc(summary['report_sha256'])}</code></p></footer>"
        "</body></html>\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera laudo offline (Markdown/HTML) a partir de um JSON de verificação."
    )
    parser.add_argument("input_json", type=Path, help="Arquivo JSON de verificação")
    parser.add_argument("--format", choices=("markdown", "html"), default="markdown")
    args = parser.parse_args(argv)
    try:
        data = json.loads(args.input_json.read_text(encoding="utf-8"))
        summary = build_forensic_summary(data)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2
    print(render_html(summary) if args.format == "html" else render_markdown(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
