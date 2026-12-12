"""Orquestacion: un .eml crudo entra, un informe sale."""

from __future__ import annotations

from pathlib import Path

from . import attachments, auth, identity, links, received
from .headers import findings as header_findings
from .model import Finding, Report, verdict_for
from .parse import MailError, looks_like_email, parse_message, read_raw


def analyze_file(path: Path) -> Report:
    """Lee el fichero y lo analiza."""
    return analyze_bytes(read_raw(path), source=str(path))


def analyze_bytes(data: bytes, *, source: str = "<memoria>") -> Report:
    """Analiza bytes de un mensaje ya en memoria."""
    if not looks_like_email(data):
        raise MailError(f"{source}: no parece un mensaje .eml (sin cabeceras)")

    message = parse_message(data)
    ident = identity.collect(message)
    status = auth.collect(message)
    hops = received.collect(message)
    atts = attachments.collect(message)
    found_links = links.collect(message)

    findings: list[Finding] = [
        *auth.findings(status),
        *identity.findings(ident),
        *received.findings(hops),
        *attachments.findings(atts),
        *links.findings(found_links, ident.from_domain),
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
    )
