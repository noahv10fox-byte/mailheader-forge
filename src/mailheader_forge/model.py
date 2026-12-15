"""Tipos, pesos y veredicto.

Los pesos son aditivos: el veredicto sale de la suma de los motivos. El peso
de cada motivo se define una sola vez en ``WEIGHTS`` y se busca por su codigo.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal

from . import __version__

Verdict = Literal["limpio", "sospechoso", "malicioso"]
Severity = Literal["baja", "media", "alta"]

SCHEMA_VERSION: Final = 1
SUSPICIOUS_THRESHOLD: Final = 20
MALICIOUS_THRESHOLD: Final = 70
DEFAULT_WEIGHT: Final = 10

WEIGHTS: Final[dict[str, int]] = {
    # Resultados de autenticacion declarados en las cabeceras.
    "AUTH_SPF_FAIL": 35,
    "AUTH_SPF_SOFTFAIL": 15,
    "AUTH_SPF_PERMERROR": 20,
    "AUTH_SPF_NEUTRAL": 10,
    "AUTH_SPF_NONE": 10,
    "AUTH_SPF_MISSING": 10,
    "AUTH_SPF_TEMPERROR": 10,
    "AUTH_SPF_DOMAIN_MISMATCH": 15,
    "AUTH_DKIM_DOMAIN_MISMATCH": 15,
    "AUTH_DMARC_DOMAIN_MISMATCH": 15,
    "AUTH_DMARC_ALIGNMENT_FAIL": 20,
    "AUTH_CONFLICTING_RESULTS": 20,
    "AUTH_DKIM_FAIL": 25,
    "AUTH_DKIM_PERMERROR": 15,
    "AUTH_DKIM_NONE": 10,
    "AUTH_DKIM_MISSING": 10,
    "AUTH_DKIM_NEUTRAL": 5,
    "AUTH_DKIM_TEMPERROR": 5,
    "AUTH_DMARC_FAIL": 45,
    "AUTH_DMARC_PERMERROR": 20,
    "AUTH_DMARC_NONE": 15,
    "AUTH_DMARC_MISSING": 12,
    "AUTH_DMARC_NEUTRAL": 10,
    "AUTH_DMARC_TEMPERROR": 10,
    # Identidad declarada: Return-Path, Reply-To, Message-ID y duplicados.
    "HEADER_RETURN_PATH_MISMATCH": 20,
    "HEADER_REPLY_TO_MISMATCH": 20,
    "HEADER_MESSAGE_ID_MISMATCH": 20,
    "HEADER_MESSAGE_ID_MALFORMED": 15,
    "HEADER_MESSAGE_ID_MISSING": 10,
    "HEADER_DUPLICATE_FROM": 20,
    "HEADER_DUPLICATE_SUBJECT": 20,
    "HEADER_FROM_SENDER_MISMATCH": 20,
    "HEADER_DISPLAY_NAME_IMPERSONATION": 30,
    "HEADER_DUPLICATE_MESSAGE_ID": 15,
    "HEADER_MALFORMED": 10,
    # Saltos Received.
    "RECEIVED_NONE": 25,
    "RECEIVED_MISSING_ORIGIN": 20,
    "RECEIVED_DATE_ORDER": 20,
    "RECEIVED_BAD_DATE": 20,
    "RECEIVED_CHAIN_MISMATCH": 15,
    "RECEIVED_MISSING_BY": 15,
    # Adjuntos.
    "ATTACHMENT_DANGEROUS": 45,
    "ATTACHMENT_DOUBLE_EXTENSION": 40,
    "ATTACHMENT_ARCHIVE_DANGEROUS": 45,
    "ATTACHMENT_UNREADABLE_ARCHIVE": 15,
    "ATTACHMENT_MIME_MISMATCH": 20,
    # Enlaces del cuerpo.
    "LINK_HOMOGLYPH": 40,
    "LINK_TYPOSQUAT": 35,
    "LINK_DECEPTIVE_SUBDOMAIN": 35,
    "LINK_USERINFO_DECEPTION": 35,
    "LINK_IP_ADDRESS": 20,
    "LINK_SHORTENER": 20,
    "LINK_MAILTO_SUSPICIOUS": 20,
}

VERDICT_ORDER: Final[dict[str, int]] = {"limpio": 0, "sospechoso": 1, "malicioso": 2}


def severity_for(weight: int) -> Severity:
    """Traduce un peso a una severidad legible."""
    if weight >= 40:
        return "alta"
    if weight >= 20:
        return "media"
    return "baja"


def verdict_for(score: int) -> Verdict:
    """Traduce la suma de pesos a un veredicto."""
    if score >= MALICIOUS_THRESHOLD:
        return "malicioso"
    if score >= SUSPICIOUS_THRESHOLD:
        return "sospechoso"
    return "limpio"


def verdict_rank(verdict: str) -> int:
    """Orden del veredicto: limpio < sospechoso < malicioso."""
    return VERDICT_ORDER.get(verdict, 2)


@dataclass(frozen=True)
class Finding:
    """Un motivo concreto con su peso."""

    code: str
    message: str
    detail: str | None = None

    @property
    def weight(self) -> int:
        return WEIGHTS.get(self.code, DEFAULT_WEIGHT)

    @property
    def severity(self) -> Severity:
        return severity_for(self.weight)

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "weight": self.weight,
            "severity": self.severity,
            "message": self.message,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class AuthStatus:
    """Resultado declarado de SPF, DKIM y DMARC."""

    spf: str = "missing"
    dkim: str = "missing"
    dmarc: str = "missing"
    spf_domain: str = ""
    dkim_domain: str = ""
    dmarc_domain: str = ""
    sources: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "spf": self.spf,
            "dkim": self.dkim,
            "dmarc": self.dmarc,
            "spf_domain": self.spf_domain,
            "dkim_domain": self.dkim_domain,
            "dmarc_domain": self.dmarc_domain,
            "sources": list(self.sources),
            "conflicts": list(self.conflicts),
        }


@dataclass(frozen=True)
class Hop:
    """Una cabecera Received ya interpretada."""

    index: int
    from_host: str | None = None
    by_host: str | None = None
    date: datetime | None = None
    date_error: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "from_host": self.from_host,
            "by_host": self.by_host,
            "date": self.date.isoformat() if self.date else None,
            "date_error": self.date_error,
        }


@dataclass(frozen=True)
class Identity:
    """Direcciones y dominios que declara el mensaje."""

    from_name: str = ""
    from_address: str = ""
    from_domain: str = ""
    return_path: str = ""
    return_path_domain: str = ""
    reply_to: str = ""
    reply_to_domain: str = ""
    message_id: str = ""
    message_id_domain: str = ""
    to: str = ""
    subject: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "from_name": self.from_name,
            "from_address": self.from_address,
            "from_domain": self.from_domain,
            "return_path": self.return_path,
            "return_path_domain": self.return_path_domain,
            "reply_to": self.reply_to,
            "reply_to_domain": self.reply_to_domain,
            "message_id": self.message_id,
            "message_id_domain": self.message_id_domain,
            "to": self.to,
            "subject": self.subject,
        }


@dataclass(frozen=True)
class Attachment:
    """Un adjunto con los nombres que lleva dentro, si es un archivo comprimido."""

    filename: str
    content_type: str = ""
    size: int = 0
    members: tuple[str, ...] = ()
    members_known: bool = True

    def to_dict(self) -> dict[str, object]:
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "size": self.size,
            "members": list(self.members),
            "members_known": self.members_known,
        }


@dataclass(frozen=True)
class Link:
    """Un enlace del cuerpo con su host y su dominio registrable."""

    url: str
    host: str = ""
    domain: str = ""
    userinfo: str = ""
    is_ip: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "host": self.host,
            "domain": self.domain,
            "userinfo": self.userinfo,
            "is_ip": self.is_ip,
        }


@dataclass(frozen=True)
class Report:
    """Resultado completo de un analisis."""

    path: str
    verdict: Verdict
    score: int
    findings: tuple[Finding, ...] = ()
    authentication: AuthStatus = AuthStatus()
    identity: Identity = Identity()
    hops: tuple[Hop, ...] = ()
    attachments: tuple[Attachment, ...] = ()
    links: tuple[Link, ...] = ()
    fail_from: Verdict = "malicioso"

    @property
    def exit_code(self) -> int:
        return 1 if verdict_rank(self.verdict) >= verdict_rank(self.fail_from) else 0

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": "mailheader-forge",
            "version": __version__,
            "file": self.path,
            "verdict": self.verdict,
            "score": self.score,
            "exit_code": self.exit_code,
            "fail_from": self.fail_from,
            "thresholds": {
                "suspicious": SUSPICIOUS_THRESHOLD,
                "malicious": MALICIOUS_THRESHOLD,
            },
            "authentication": self.authentication.to_dict(),
            "identity": self.identity.to_dict(),
            "received": {
                "hop_count": len(self.hops),
                "hops": [hop.to_dict() for hop in self.hops],
            },
            "attachments": [attachment.to_dict() for attachment in self.attachments],
            "links": [link.to_dict() for link in self.links],
            "findings": [finding.to_dict() for finding in self.findings],
        }
