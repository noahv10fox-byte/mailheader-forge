"""Cabeceras repetidas o mal formadas."""

from __future__ import annotations

from email.message import Message
from email.utils import parseaddr

from .model import Finding
from .parse import header_text, malformed_headers


def findings(msg: Message, raw: bytes) -> list[Finding]:
    """Motivos por From o Message-ID duplicados y por sintaxis rota."""
    result: list[Finding] = []

    senders = set()
    for value in msg.get_all("From") or []:
        _, address = parseaddr(str(value))
        address = address.strip().lower()
        if address:
            senders.add(address)
    if len(senders) > 1:
        result.append(
            Finding(
                code="HEADER_DUPLICATE_FROM",
                message=f"Hay {len(senders)} cabeceras From con direcciones distintas.",
                detail=", ".join(sorted(senders)),
            )
        )

    subjects = [
        str(value).strip() for value in (msg.get_all("Subject") or []) if str(value).strip()
    ]
    if len(subjects) > 1:
        result.append(
            Finding(
                code="HEADER_DUPLICATE_SUBJECT",
                message=f"Hay {len(subjects)} cabeceras Subject.",
                detail=" | ".join(subjects[:3]),
            )
        )

    from_address = ""
    for value in msg.get_all("From") or []:
        _, address = parseaddr(str(value))
        if address.strip():
            from_address = address.strip().lower()
            break
    sender_address = ""
    sender_raw = msg.get("Sender")
    if isinstance(sender_raw, str):
        _, sender_address = parseaddr(sender_raw)
        sender_address = sender_address.strip().lower()
    if from_address and sender_address and from_address != sender_address:
        result.append(
            Finding(
                code="HEADER_FROM_SENDER_MISMATCH",
                message=(
                    f"From es {from_address} y Sender es {sender_address}: el remitente "
                    "declarado no coincide."
                ),
                detail=f"{from_address} != {sender_address}",
            )
        )

    identifiers = {value.strip() for value in msg.get_all("Message-ID") or [] if value.strip()}
    if len(identifiers) > 1:
        result.append(
            Finding(
                code="HEADER_DUPLICATE_MESSAGE_ID",
                message=f"Hay {len(identifiers)} cabeceras Message-ID distintas.",
            )
        )

    problems = malformed_headers(raw)
    if problems:
        result.append(
            Finding(
                code="HEADER_MALFORMED",
                message="Hay lineas que no son cabeceras validas.",
                detail="; ".join(problems[:3]),
            )
        )

    if not header_text(msg, "From"):
        result.append(
            Finding(
                code="HEADER_MALFORMED",
                message="No hay cabecera From legible.",
                detail="From vacio o ilegible",
            )
        )

    return result
