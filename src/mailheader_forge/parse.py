"""Lectura y parseo tolerante de mensajes .eml crudos."""

from __future__ import annotations

import email.errors
import email.header
import email.parser
import email.policy
import re
from email.message import Message
from pathlib import Path
from typing import Final

MAX_BYTES: Final = 40 * 1024 * 1024
_HEADER_NAME: Final = re.compile(r"^[!-9;-~]+$")


class MailError(Exception):
    """El fichero no se puede leer o no parece un mensaje .eml."""


def read_raw(path: Path) -> bytes:
    """Lee el fichero crudo, con mensajes de error claros."""
    try:
        if path.is_dir():
            msg = f"{path}: es un directorio, no un fichero .eml"
            raise MailError(msg)
        data = path.read_bytes()
    except FileNotFoundError as exc:
        raise MailError(f"{path}: no existe") from exc
    except PermissionError as exc:
        raise MailError(f"{path}: permiso denegado") from exc
    except OSError as exc:
        raise MailError(f"{path}: no se puede leer ({exc.strerror or exc})") from exc
    if not data.strip():
        raise MailError(f"{path}: el fichero esta vacio")
    if len(data) > MAX_BYTES:
        limit = MAX_BYTES // (1024 * 1024)
        raise MailError(f"{path}: el fichero pasa de {limit} MB")
    return data


def _all_lines(data: bytes) -> list[str]:
    text = data.decode("latin-1")
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def header_lines(data: bytes) -> list[str]:
    """Devuelve las lineas del bloque de cabeceras, sin la linea en blanco."""
    lines: list[str] = []
    for line in _all_lines(data):
        if not line.strip():
            break
        lines.append(line)
    return lines


def looks_like_email(data: bytes) -> bool:
    """Decide si los bytes tienen pinta de mensaje con cabeceras."""
    fields = 0
    for line in header_lines(data):
        if line[0] in " \t":
            continue
        name, sep, _ = line.partition(":")
        if sep and _HEADER_NAME.match(name):
            fields += 1
    # Dos cabeceras validas como minimo: un texto suelto con "Algo:" no cuela.
    return fields >= 2


def malformed_headers(data: bytes) -> list[str]:
    """Lista los problemas de sintaxis del bloque de cabeceras."""
    problems: list[str] = []
    seen_field = False
    for line in header_lines(data):
        if line[0] in " 	":
            if not seen_field:
                problems.append("linea de continuacion sin cabecera previa")
            else:
                stripped = line.strip()
                name, sep, _ = stripped.partition(":")
                if sep and _HEADER_NAME.match(name):
                    problems.append(f"linea plegada que parece cabecera ({name.strip()[:40]!r})")
            continue
        seen_field = True
        name, sep, value = line.partition(":")
        if not sep:
            problems.append(f"linea sin ':' ({line.strip()[:40]!r})")
        elif not _HEADER_NAME.match(name):
            problems.append(f"nombre de cabecera invalido ({name.strip()[:40]!r})")
        elif not value.strip():
            problems.append(f"cabecera sin valor ({name.strip()[:40]!r})")
    return problems


def parse_message(data: bytes) -> Message:
    """Parsea bytes con la politica mas tolerante."""
    try:
        return email.parser.BytesParser(policy=email.policy.compat32).parsebytes(data)
    except Exception as exc:
        raise MailError(f"no se puede parsear el mensaje: {exc}") from exc


def decode_header_value(value: str) -> str:
    """Decodifica una cabecera RFC 2047 y junta los espacios."""
    if "=?" not in value:
        return " ".join(value.split())
    try:
        decoded = email.header.make_header(email.header.decode_header(value))
    except (UnicodeDecodeError, LookupError, email.errors.MessageError):
        return " ".join(value.split())
    return " ".join(str(decoded).split())


def header_text(msg: Message, name: str) -> str:
    """Valor de una cabecera como texto plano, o cadena vacia."""
    value = msg.get(name)
    if not isinstance(value, str):
        return ""
    return decode_header_value(" ".join(value.split()))
