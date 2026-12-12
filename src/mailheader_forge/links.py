"""Enlaces del cuerpo: dominios parecidos a los oficiales."""

from __future__ import annotations

import re
from email.message import Message
from typing import Final
from urllib.parse import urlsplit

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
        host, domain = _host(url)
        links.append(Link(url=url, host=host, domain=domain))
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


def _host(url: str) -> tuple[str, str]:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return "", ""
    host = host.strip().lower().rstrip(".")
    if "." not in host:
        return host, ""
    return host, base_domain(host)


def findings(links: tuple[Link, ...], official_domain: str) -> list[Finding]:
    """Un motivo por host que se parece al dominio oficial del remitente."""
    official = base_domain(official_domain)
    if not official:
        return []

    result: list[Finding] = []
    seen: set[str] = set()
    for link in links:
        if not link.host or not link.domain or link.domain == official:
            continue
        if link.domain in seen:
            continue
        finding = _check(link, official)
        if finding is not None:
            seen.add(link.domain)
            result.append(finding)
    return result


def _check(link: Link, official: str) -> Finding | None:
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
            message=(f"El enlace {link.host} imita {official} con digitos o letras parecidas."),
            detail=link.url,
        )
    if looks_like_typosquat(link.domain, official):
        return Finding(
            code="LINK_TYPOSQUAT",
            message=f"El enlace {link.host} se parece mucho a {official}.",
            detail=link.url,
        )
    return None
