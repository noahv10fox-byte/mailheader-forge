"""Enlaces del cuerpo: dominios parecidos, usuarios en la URL y hosts con IP."""

from __future__ import annotations

import ipaddress
import re
from email.message import Message
from typing import Final, NamedTuple
from urllib.parse import parse_qs, unquote, urlsplit

from .domains import (
    base_domain,
    looks_like_homoglyph,
    looks_like_typosquat,
)
from .model import Finding, Link

_HREF_RE: Final = re.compile(r"""href\s*=\s*["']?\s*([^"'\s>]+)""", re.IGNORECASE)
_URL_RE: Final = re.compile(r"""https?://[^\s<>"'`]+""", re.IGNORECASE)
_SCHEME_RE: Final = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_HOSTLIKE_RE: Final = re.compile(r"^[\w-]+(\.[\w-]+)+", re.IGNORECASE)
_TRAILING: Final = ").,;:!?'\"»”"
MAX_LINKS: Final = 200

SHORTENER_DOMAINS: Final[frozenset[str]] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rebrand.ly",
        "shorturl.at",
    }
)

MAILTO_SUSPICIOUS_TERMS: Final[frozenset[str]] = frozenset(
    {
        "urgent",
        "verify",
        "password",
        "invoice",
        "payment",
        "account",
        "security",
        "reset",
        "confirm",
    }
)


class _HostInfo(NamedTuple):
    host: str
    domain: str
    userinfo: str
    is_ip: bool


def collect(msg: Message) -> tuple[Link, ...]:
    """Extrae enlaces de las partes de texto y calcula host y dominio."""
    urls: list[str] = []
    for part in msg.walk():
        if part.get_content_maintype() != "text":
            continue
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes):
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            text = payload.decode(charset, errors="replace")
        except LookupError:
            text = payload.decode("utf-8", errors="replace")
        html = part.get_content_subtype() == "html"
        for url in extract_links(text, html=html):
            if url not in urls:
                urls.append(url)
            if len(urls) >= MAX_LINKS:
                break

    links: list[Link] = []
    for url in urls[:MAX_LINKS]:
        info = _host(url)
        links.append(
            Link(
                url=url,
                host=info.host,
                domain=info.domain,
                userinfo=info.userinfo,
                is_ip=info.is_ip,
            )
        )
    return tuple(links)


def extract_links(text: str, *, html: bool = False) -> list[str]:
    """Saca URLs de un cuerpo de texto o HTML, sin duplicados."""
    candidates: list[str] = []
    if html:
        candidates.extend(_HREF_RE.findall(text))
    candidates.extend(_URL_RE.findall(text))

    result: list[str] = []
    for raw in candidates:
        url = _clean(raw)
        if url and url not in result:
            result.append(url)
    return result


def _clean(raw: str) -> str:
    value = raw.strip().strip("<>").rstrip(_TRAILING)
    lowered = value.lower()
    if not value or lowered.startswith(("mailto:", "tel:", "javascript:", "data:", "#")):
        return ""
    if value.startswith("//"):
        value = f"https:{value}"
    if not _SCHEME_RE.match(value):
        if not _HOSTLIKE_RE.match(value):
            return ""
        value = f"http://{value}"
    if not value.lower().startswith(("http://", "https://")):
        return ""
    return value


def _host(url: str) -> _HostInfo:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").strip().lower().rstrip(".")
        userinfo = parts.username or ""
        if parts.password:
            userinfo = f"{userinfo}:{parts.password}"
    except ValueError:
        return _HostInfo("", "", "", False)

    if not host:
        return _HostInfo("", "", userinfo, False)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return _HostInfo(host, "", userinfo, True)
    if "." not in host:
        return _HostInfo(host, "", userinfo, False)
    return _HostInfo(host, base_domain(host), userinfo, False)


def findings(links: tuple[Link, ...], official_domain: str) -> list[Finding]:
    """Un motivo por host raro o parecido al dominio oficial del remitente."""
    official = base_domain(official_domain)

    result: list[Finding] = []
    seen: set[str] = set()
    for link in links:
        if not link.host:
            continue
        key = f"{link.userinfo}@{link.host}" if link.userinfo else link.host
        if key in seen:
            continue
        finding = _check(link, official)
        if finding is not None:
            seen.add(key)
            result.append(finding)
    return result


def _check(link: Link, official: str) -> Finding | None:
    if link.userinfo:
        return Finding(
            code="LINK_USERINFO_DECEPTION",
            message=(
                f"El enlace muestra '{link.userinfo}' delante de la arroba, pero el host real "
                f"es {link.host}."
            ),
            detail=link.url,
        )
    if base_domain(link.host) in SHORTENER_DOMAINS:
        return Finding(
            code="LINK_SHORTENER",
            message=f"El enlace usa el acortador {link.host}, que oculta el destino real.",
            detail=link.url,
        )
    if link.is_ip:
        return Finding(
            code="LINK_IP_ADDRESS",
            message=(
                f"El enlace usa la IP {link.host} en vez de un dominio: no se puede comparar "
                "con el remitente."
            ),
            detail=link.url,
        )
    if not official or not link.domain or link.domain == official:
        return None
    if f".{official}." in f".{link.host}.":
        return Finding(
            code="LINK_DECEPTIVE_SUBDOMAIN",
            message=(
                f"El enlace {link.host} pone {official} delante, pero el dominio real es "
                f"{link.domain}."
            ),
            detail=link.url,
        )
    if looks_like_homoglyph(link.domain, official):
        return Finding(
            code="LINK_HOMOGLYPH",
            message=f"El enlace {link.host} imita {official} con digitos o letras parecidas.",
            detail=link.url,
        )
    if looks_like_typosquat(link.domain, official):
        return Finding(
            code="LINK_TYPOSQUAT",
            message=f"El enlace {link.host} se parece mucho a {official}.",
            detail=link.url,
        )
    return None


def _body_text(msg: Message) -> str:
    chunks: list[str] = []
    for part in msg.walk():
        if part.get_content_maintype() != "text":
            continue
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes):
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            chunks.append(payload.decode(charset, errors="replace"))
        except LookupError:
            chunks.append(payload.decode("utf-8", errors="replace"))
    return "\n".join(chunks)


def mailto_findings(msg: Message, official_domain: str) -> list[Finding]:
    """Motivos por enlaces mailto: con asunto sospechoso."""
    result: list[Finding] = []
    seen: set[str] = set()
    for url in re.findall(r"mailto:[^\s\"'<>]+", _body_text(msg), re.IGNORECASE):
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        subject = parse_qs(parts.query).get("subject", [""])[0]
        if not subject:
            continue
        decoded = unquote(subject)
        lowered = decoded.lower()
        if not ("%" in subject or any(term in lowered for term in MAILTO_SUSPICIOUS_TERMS)):
            continue
        key = decoded.strip().lower()
        if key in seen:
            continue
        seen.add(key)
        result.append(
            Finding(
                code="LINK_MAILTO_SUSPICIOUS",
                message=f"El enlace mailto: lleva un asunto sospechoso: {decoded}.",
                detail=url,
            )
        )
    return result
