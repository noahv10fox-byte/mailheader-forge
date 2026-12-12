"""Adjuntos: extensiones peligrosas, doble extension y nombres dentro de comprimidos."""

from __future__ import annotations

import io
import tarfile
import zipfile
from email.message import Message
from typing import Final

from .model import Attachment, Finding
from .parse import decode_header_value

DANGEROUS_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        "ade",
        "adp",
        "app",
        "as",
        "bat",
        "chm",
        "cmd",
        "com",
        "cpl",
        "dll",
        "docm",
        "dotm",
        "exe",
        "hta",
        "img",
        "iso",
        "jar",
        "js",
        "jse",
        "lnk",
        "mht",
        "msi",
        "msp",
        "pif",
        "ps1",
        "psm1",
        "reg",
        "scr",
        "sct",
        "shs",
        "sys",
        "url",
        "vb",
        "vbe",
        "vbs",
        "wsf",
        "wsh",
        "xlam",
        "xlsm",
        "xll",
    }
)

DOCUMENT_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        "csv",
        "doc",
        "docx",
        "gif",
        "htm",
        "html",
        "jpeg",
        "jpg",
        "json",
        "odp",
        "ods",
        "odt",
        "pdf",
        "png",
        "ppt",
        "pptx",
        "rtf",
        "svg",
        "txt",
        "xls",
        "xlsx",
        "xml",
    }
)

ARCHIVE_SUFFIXES: Final[tuple[str, ...]] = (
    ".tar",
    ".tar.bz2",
    ".tar.gz",
    ".tar.xz",
    ".tgz",
    ".zip",
)

MAX_MEMBERS: Final = 500


def collect(msg: Message) -> tuple[Attachment, ...]:
    """Recorre las partes con nombre de fichero."""
    result: list[Attachment] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if not filename:
            continue
        name = decode_header_value(str(filename))
        payload = part.get_payload(decode=True)
        data = payload if isinstance(payload, bytes) else b""
        result.append(
            Attachment(
                filename=name,
                content_type=part.get_content_type(),
                size=len(data),
                members=_archive_members(name, data),
            )
        )
    return tuple(result)


def _archive_members(filename: str, data: bytes) -> tuple[str, ...]:
    lower = filename.lower()
    if lower.endswith(".zip"):
        return _zip_names(data)
    if lower.endswith(ARCHIVE_SUFFIXES):
        return _tar_names(data)
    return ()


def _zip_names(data: bytes) -> tuple[str, ...]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()[:MAX_MEMBERS]
    except (zipfile.BadZipFile, OSError, ValueError, EOFError, RuntimeError):
        return ()
    return tuple(name for name in names if not name.endswith("/"))


def _tar_names(data: bytes) -> tuple[str, ...]:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
            members = archive.getmembers()[:MAX_MEMBERS]
    except (tarfile.TarError, OSError, ValueError, EOFError):
        return ()
    return tuple(member.name for member in members if not member.isdir())


def _basename(name: str) -> str:
    return name.replace("\\", "/").rsplit("/", 1)[-1]


def extension_of(name: str) -> str:
    """Extension final en minusculas, sin punto."""
    base = _basename(name)
    if "." not in base:
        return ""
    return base.rpartition(".")[2].strip().lower()


def has_double_extension(name: str) -> bool:
    """Caso ``factura.pdf.exe``: extension de documento y despues peligrosa."""
    parts = [part for part in _basename(name).lower().split(".") if part]
    if len(parts) < 3:
        return False
    return parts[-1] in DANGEROUS_EXTENSIONS and parts[-2] in DOCUMENT_EXTENSIONS


def findings(attachments: tuple[Attachment, ...]) -> list[Finding]:
    """Motivos por adjuntos."""
    result: list[Finding] = []
    for attachment in attachments:
        extension = extension_of(attachment.filename)
        if extension in DANGEROUS_EXTENSIONS:
            result.append(
                Finding(
                    code="ATTACHMENT_DANGEROUS",
                    message=(
                        f"El adjunto {attachment.filename} tiene extension peligrosa .{extension}."
                    ),
                )
            )
        if has_double_extension(attachment.filename):
            result.append(
                Finding(
                    code="ATTACHMENT_DOUBLE_EXTENSION",
                    message=(
                        f"El adjunto {attachment.filename} usa doble extension para ocultar "
                        "el tipo real."
                    ),
                )
            )
        for member in attachment.members:
            member_extension = extension_of(member)
            if member_extension in DANGEROUS_EXTENSIONS:
                result.append(
                    Finding(
                        code="ATTACHMENT_ARCHIVE_DANGEROUS",
                        message=(
                            f"{attachment.filename} contiene {member}, con extension "
                            f"peligrosa .{member_extension}."
                        ),
                        detail=member,
                    )
                )
    return result
