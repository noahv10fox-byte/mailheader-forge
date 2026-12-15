"""Cabeceras Received: cadena de saltos, fechas y origen."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from email.message import Message
from email.utils import parsedate_to_datetime
from itertools import pairwise
from typing import Final

from .model import Finding, Hop

_FROM_RE: Final = re.compile(r"\bfrom\s+([^\s;()]+)", re.IGNORECASE)
_BY_RE: Final = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
_DATE_TOLERANCE: Final = timedelta(minutes=5)


def collect(msg: Message) -> tuple[Hop, ...]:
    """Interpreta todas las cabeceras Received en el orden del fichero."""
    hops: list[Hop] = []
    for index, value in enumerate(msg.get_all("Received") or [], start=1):
        text = " ".join(str(value).split())
        date, date_error = _received_date(text)
        hops.append(
            Hop(
                index=index,
                from_host=normalize_host(_match(_FROM_RE, text)),
                by_host=normalize_host(_match(_BY_RE, text)),
                date=date,
                date_error=date_error,
            )
        )
    return tuple(hops)


def normalize_host(value: str | None) -> str | None:
    """Deja el host en minusculas, sin corchetes ni punto final."""
    if value is None:
        return None
    host = value.strip().strip("[](),;").lower().rstrip(".")
    if not host or host in {"unknown", "localhost"}:
        return None
    return host


def _match(pattern: re.Pattern[str], text: str) -> str | None:
    found = pattern.search(text)
    return found.group(1) if found else None


def _received_date(text: str) -> tuple[datetime | None, str | None]:
    """Fecha del salto. Devuelve (fecha, texto_raro) cuando no se puede leer."""
    if ";" not in text:
        return None, None
    candidate = text.rsplit(";", 1)[1].strip()
    if not candidate:
        return None, None
    try:
        parsed = parsedate_to_datetime(candidate)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None, candidate
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc), None
    return parsed, None


def _same_host(left: str, right: str) -> bool:
    return left == right or left.endswith(f".{right}") or right.endswith(f".{left}")


def findings(hops: tuple[Hop, ...]) -> list[Finding]:
    """Motivos por saltos raros."""
    if not hops:
        return [
            Finding(
                code="RECEIVED_NONE",
                message="No hay ninguna cabecera Received: no se puede seguir el origen.",
            )
        ]

    result: list[Finding] = []
    chain = list(reversed(hops))  # Del salto mas antiguo al mas reciente.

    bad_dates = [f"#{hop.index} {hop.date_error}" for hop in chain if hop.date_error is not None]
    if bad_dates:
        result.append(
            Finding(
                code="RECEIVED_BAD_DATE",
                message="Hay fechas en Received que no se pueden leer.",
                detail="; ".join(bad_dates[:3]),
            )
        )

    origin = chain[0]
    if origin.from_host is None:
        result.append(
            Finding(
                code="RECEIVED_MISSING_ORIGIN",
                message="El salto mas antiguo no declara de que host vino el mensaje.",
                detail=f"Received #{origin.index} sin 'from'",
            )
        )

    missing_by = [f"#{hop.index}" for hop in chain if hop.by_host is None]
    if missing_by:
        result.append(
            Finding(
                code="RECEIVED_MISSING_BY",
                message="Un salto Received no declara que host lo recibio.",
                detail="Received " + ", ".join(missing_by) + " sin 'by'",
            )
        )

    broken: list[str] = []
    for older, newer in pairwise(chain):
        if older.by_host and newer.from_host and not _same_host(older.by_host, newer.from_host):
            broken.append(
                f"#{older.index} entrega a {older.by_host}, #{newer.index} dice {newer.from_host}"
            )
    if broken:
        result.append(
            Finding(
                code="RECEIVED_CHAIN_MISMATCH",
                message="Los dominios de los saltos Received no encadenan.",
                detail="; ".join(broken),
            )
        )

    reversed_dates: list[str] = []
    for older, newer in pairwise(chain):
        if older.date and newer.date and older.date - newer.date > _DATE_TOLERANCE:
            reversed_dates.append(
                f"#{older.index} {older.date.isoformat()} antes que #{newer.index} "
                f"{newer.date.isoformat()}"
            )
    if reversed_dates:
        result.append(
            Finding(
                code="RECEIVED_DATE_ORDER",
                message="Las fechas de las cabeceras Received van al reves.",
                detail="; ".join(reversed_dates),
            )
        )

    return result
