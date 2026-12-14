"""Orquestacion: un .eml crudo entra, un informe sale."""

from __future__ import annotations

from pathlib import Path

from . import attachments, auth, identity, links, received
from .headers import findings as header_findings
from .model import Finding, Report, Verdict, verdict_for
from .parse import MailError, looks_like_email, parse_message, read_raw


def analyze_file(path: Path, *, fail_from: Verdict = "malicioso") -> Report:
    """Lee el fichero y lo analiza."""
    return analyze_bytes(read_raw(path), source=str(path), fail_from=fail_from)


def analyze_bytes(
    data: bytes, *, source: str = "<memoria>", fail_from: Verdict = "malicioso"
) -> Report:
    """Analiza bytes de un mensaje ya en memoria."""
    if not data.strip():
        raise MailError(f"{source}: el fichero esta vacio")
    if b"\x00" in data:
        raise MailError(f"{source}: contiene bytes NUL, no parece un correo de texto")
    if not looks_like_email(data):
        raise MailError(f"{source}: no parece un mensaje .eml (sin cabeceras)")

    message = parse_message(data)
    ident = identity.collect(message)
    status = auth.collect(message)
    hops = received.collect(message)
    atts = attachments.collect(message)
    found_links = links.collect(message)

    findings: list[Finding] = [
        *auth.findings(status, ident),
        *identity.findings(ident),
        *received.findings(hops),
        *attachments.findings(atts),
        *links.findings(found_links, ident.from_domain),
        *links.mailto_findings(message, ident.from_domain),
        *header_findings(message, data),
    ]
    score = sum(finding.weight for finding in findings)

    return Report(
        path=source,
        verdict=verdict_for(score),
        score=score,
        findings=tuple(findings),
        authentication=status,
        identity=ident,
        hops=hops,
        attachments=atts,
        links=found_links,
        fail_from=fail_from,
    )
