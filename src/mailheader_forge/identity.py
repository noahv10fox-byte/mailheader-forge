"""Identidad declarada: From, Return-Path, Reply-To y Message-ID."""

from __future__ import annotations

import re
from email.message import Message
from email.utils import parseaddr

from .domains import base_domain, host_of_address, same_domain
from .model import Finding, Identity
from .parse import header_text

_EMAIL_IN_NAME_RE = re.compile(r"[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})", re.IGNORECASE)


def collect(msg: Message) -> Identity:
    """Lee las direcciones y sus dominios, sin validar firmas."""
    name, address = parseaddr(header_text(msg, "From"))
    address = address.strip().lower()

    return_path = header_text(msg, "Return-Path").strip().strip("<>").strip()
    reply_to = header_text(msg, "Reply-To")
    if reply_to:
        _, reply_address = parseaddr(reply_to)
        reply_to = reply_address.strip().lower()
    message_id = header_text(msg, "Message-ID").strip().strip("<>").strip()

    return Identity(
        from_name=name.strip(),
        from_address=address,
        from_domain=host_of_address(address),
        return_path=return_path,
        return_path_domain=host_of_address(return_path),
        reply_to=reply_to,
        reply_to_domain=host_of_address(reply_to),
        message_id=message_id,
        message_id_domain=host_of_address(message_id),
        to=header_text(msg, "To"),
        subject=header_text(msg, "Subject"),
    )


def findings(identity: Identity) -> list[Finding]:
    """Motivos de identidad, comparando dominios registrables."""
    result: list[Finding] = []
    official = identity.from_domain

    if (
        official
        and identity.return_path_domain
        and not same_domain(identity.return_path_domain, official)
    ):
        result.append(
            Finding(
                code="HEADER_RETURN_PATH_MISMATCH",
                message=(
                    f"Return-Path es {identity.return_path_domain} y From es "
                    f"{official}: el rebote y el remitente no cuadran."
                ),
            )
        )

    if (
        official
        and identity.reply_to_domain
        and not same_domain(identity.reply_to_domain, official)
    ):
        result.append(
            Finding(
                code="HEADER_REPLY_TO_MISMATCH",
                message=(
                    f"Reply-To es {identity.reply_to_domain} y From es {official}: "
                    "las respuestas van a otro dominio."
                ),
            )
        )

    if official and identity.from_name:
        seen: set[str] = set()
        for match in _EMAIL_IN_NAME_RE.finditer(identity.from_name):
            fake_domain = base_domain(match.group(1))
            if not fake_domain or fake_domain in seen:
                continue
            seen.add(fake_domain)
            if not same_domain(fake_domain, official):
                result.append(
                    Finding(
                        code="HEADER_DISPLAY_NAME_IMPERSONATION",
                        message=(
                            f"El nombre visible menciona {match.group(0)} pero From es "
                            f"{official}: el nombre intenta hacerse pasar por otra direccion."
                        ),
                        detail=identity.from_name,
                    )
                )

    if not identity.message_id:
        result.append(
            Finding(
                code="HEADER_MESSAGE_ID_MISSING",
                message="Falta la cabecera Message-ID.",
            )
        )
    elif not identity.message_id_domain:
        result.append(
            Finding(
                code="HEADER_MESSAGE_ID_MALFORMED",
                message="Message-ID no tiene dominio.",
                detail=identity.message_id,
            )
        )
    elif official and base_domain(identity.message_id_domain) != base_domain(official):
        result.append(
            Finding(
                code="HEADER_MESSAGE_ID_MISMATCH",
                message=(f"Message-ID usa {identity.message_id_domain} y From usa {official}."),
            )
        )

    return result
