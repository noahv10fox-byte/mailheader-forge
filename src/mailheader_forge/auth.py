"""Resultados de SPF, DKIM y DMARC tal como los declaran las cabeceras."""

from __future__ import annotations

import re
from email.message import Message
from typing import Final

from .domains import base_domain
from .model import AuthStatus, Finding
from .parse import header_text

_METHODS: Final[dict[str, str]] = {"spf": "SPF", "dkim": "DKIM", "dmarc": "DMARC"}

_COMMON: Final[dict[str, str]] = {
    "fail": "el receptor lo rechaza",
    "softfail": "el receptor no lo confirma",
    "neutral": "el receptor no opina",
    "none": "el dominio no publica politica para esto",
    "missing": "no hay resultado en las cabeceras",
    "temperror": "error temporal de DNS",
    "permerror": "error permanente de DNS",
    "policy": "la politica del dominio no permite la entrega",
}

_DESCRIPTIONS: Final[dict[str, dict[str, str]]] = {
    "SPF": {
        "fail": "la IP del remitente no esta autorizada por el dominio",
        "softfail": "la IP del remitente no esta confirmada por el dominio",
    },
    "DKIM": {
        "fail": "la firma del mensaje no verifica",
        "none": "el mensaje no va firmado",
        "permerror": "la firma no se puede comprobar",
    },
    "DMARC": {
        "fail": "el mensaje no supera la politica del dominio",
        "none": "el dominio no publica politica DMARC",
    },
}


def collect(msg: Message) -> AuthStatus:
    """Junta SPF, DKIM y DMARC de Authentication-Results y Received-SPF.

    Se queda con la primera aparicion de cada metodo, que es la que el
    receptor que la escribio considero autoritativa.
    """
    found: dict[str, str] = {}
    declared: dict[str, list[str]] = {}
    spf_domain = ""
    dkim_domain = ""
    dmarc_domain = ""
    sources: list[str] = []

    for value in msg.get_all("Authentication-Results") or []:
        sources.append("Authentication-Results")
        for method, result in _parse_authentication_results(str(value)):
            found.setdefault(method, result)
            declared.setdefault(method, []).append(result)
        if not spf_domain:
            match = re.search(r"smtp\.mailfrom=([^;\s]+)", str(value), re.IGNORECASE)
            if match:
                spf_domain = match.group(1).strip().strip("<>").strip()
        if not dkim_domain:
            match = re.search(r"header\.d=([^;\s]+)", str(value), re.IGNORECASE)
            if match:
                dkim_domain = match.group(1).strip().strip("<>").strip()

        if not dmarc_domain:
            match = re.search(r"header\.from=([^;\s]+)", str(value), re.IGNORECASE)
            if match:
                dmarc_domain = match.group(1).strip().strip("<>").strip()

    received_spf = header_text(msg, "Received-SPF")
    if received_spf:
        sources.append("Received-SPF")
        result = _first_token(received_spf)
        if result:
            found.setdefault("spf", result)
            declared.setdefault("spf", []).append(result)
        if not spf_domain:
            match = re.search(r"smtp\.mailfrom=([^;\s]+)", received_spf, re.IGNORECASE)
            if match:
                spf_domain = match.group(1).strip().strip("<>").strip()

    if not dkim_domain:
        signature = header_text(msg, "DKIM-Signature")
        if signature:
            match = re.search(r"(?:^|;)\s*d=([^;\s]+)", signature, re.IGNORECASE)
            if match:
                dkim_domain = match.group(1).strip().strip("<>").strip()

    conflicts: list[str] = []
    for method, label in (("spf", "SPF"), ("dkim", "DKIM"), ("dmarc", "DMARC")):
        values = list(dict.fromkeys(declared.get(method, [])))
        if len(values) > 1:
            conflicts.append(f"{label}: " + ", ".join(values))

    return AuthStatus(
        spf=found.get("spf", "missing"),
        dkim=found.get("dkim", "missing"),
        dmarc=found.get("dmarc", "missing"),
        spf_domain=spf_domain,
        dkim_domain=dkim_domain,
        dmarc_domain=dmarc_domain,
        sources=tuple(dict.fromkeys(sources)),
        conflicts=tuple(conflicts),
    )


def _parse_authentication_results(value: str) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    for segment in value.split(";"):
        parts = segment.strip().split()
        if not parts or "=" not in parts[0]:
            continue
        method, _, raw = parts[0].partition("=")
        method = method.strip().lower()
        if method not in _METHODS:
            continue
        results.append((method, _normalize(raw)))
    return results


def _normalize(raw: str) -> str:
    value = raw.strip().strip("\"'(),").lower()
    if not value:
        return "unknown"
    return value


def _first_token(value: str) -> str:
    for index, char in enumerate(value):
        if char in " (;\t":
            return value[:index].strip().lower()
    return value.strip().lower()


def findings(status: AuthStatus, identity: object = None) -> list[Finding]:
    """Un motivo por cada metodo que no da ``pass``."""
    result: list[Finding] = []
    for method, value in (
        ("SPF", status.spf),
        ("DKIM", status.dkim),
        ("DMARC", status.dmarc),
    ):
        if value == "pass":
            continue
        description = _DESCRIPTIONS.get(method, {}).get(
            value, _COMMON.get(value, "resultado desconocido o no verificable")
        )
        result.append(
            Finding(
                code=f"AUTH_{method}_{value.upper()}",
                message=f"{method}: {description} ({value}).",
            )
        )
    if status.conflicts:
        result.append(
            Finding(
                code="AUTH_CONFLICTING_RESULTS",
                message=(
                    "Las cabeceras declaran resultados distintos para el mismo metodo: "
                    + "; ".join(status.conflicts)
                    + "."
                ),
                detail="; ".join(status.conflicts),
            )
        )
    if (
        status.spf == "pass"
        and status.spf_domain
        and identity is not None
        and getattr(identity, "return_path_domain", "")
        and base_domain(status.spf_domain)
        != base_domain(getattr(identity, "return_path_domain", ""))
    ):
        result.append(
            Finding(
                code="AUTH_SPF_DOMAIN_MISMATCH",
                message=(
                    f"SPF pasa para {status.spf_domain} pero Return-Path es "
                    f"{getattr(identity, 'return_path_domain', '')}: el dominio del "
                    "remitente visible y el del sobre no cuadran."
                ),
            )
        )
    if (
        status.dkim == "pass"
        and status.dkim_domain
        and identity is not None
        and getattr(identity, "from_domain", "")
        and base_domain(status.dkim_domain) != base_domain(getattr(identity, "from_domain", ""))
    ):
        result.append(
            Finding(
                code="AUTH_DKIM_DOMAIN_MISMATCH",
                message=(
                    f"DKIM firma para {status.dkim_domain} pero From es "
                    f"{getattr(identity, 'from_domain', '')}: el dominio firmante y el "
                    "remitente visible no cuadran."
                ),
            )
        )
    if (
        status.dmarc_domain
        and identity is not None
        and getattr(identity, "from_domain", "")
        and base_domain(status.dmarc_domain) != base_domain(getattr(identity, "from_domain", ""))
    ):
        result.append(
            Finding(
                code="AUTH_DMARC_DOMAIN_MISMATCH",
                message=(
                    f"DMARC declara {status.dmarc_domain} pero From es "
                    f"{getattr(identity, 'from_domain', '')}: el dominio de la "
                    "politica y el remitente visible no cuadran."
                ),
            )
        )
    from_domain = str(getattr(identity, "from_domain", "")) if identity is not None else ""
    if status.dmarc == "pass" and from_domain and (status.spf_domain or status.dkim_domain):
        official = base_domain(from_domain)
        spf_aligned = (
            status.spf == "pass"
            and bool(status.spf_domain)
            and base_domain(status.spf_domain) == official
        )
        dkim_aligned = (
            status.dkim == "pass"
            and bool(status.dkim_domain)
            and base_domain(status.dkim_domain) == official
        )
        if not spf_aligned and not dkim_aligned:
            result.append(
                Finding(
                    code="AUTH_DMARC_ALIGNMENT_FAIL",
                    message=(
                        "DMARC pasa pero ni SPF ni DKIM se alinean con From: "
                        "el resultado declarado no cuadra con el remitente visible."
                    ),
                    detail=(
                        f"spf={status.spf_domain or '-'}; dkim={status.dkim_domain or '-'}; "
                        f"from={from_domain}"
                    ),
                )
            )
    return result
