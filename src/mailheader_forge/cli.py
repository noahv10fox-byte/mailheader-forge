"""Interfaz de linea de comandos."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, NoReturn

from . import __version__
from .analyze import analyze_bytes, analyze_file
from .model import MALICIOUS_THRESHOLD, SUSPICIOUS_THRESHOLD, Report, Verdict
from .parse import MailError

if TYPE_CHECKING:
    from collections.abc import Sequence

PROG = "mailheader-forge"
MIN_VERDICTS: tuple[str, ...] = ("sospechoso", "malicioso")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Analiza un correo .eml crudo sin red y da un veredicto con motivos.",
    )
    parser.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    subparsers = parser.add_subparsers(dest="command", metavar="comando")
    analyze = subparsers.add_parser(
        "analyze",
        help="analiza un fichero .eml",
        description="Analiza un fichero .eml crudo y muestra el veredicto.",
    )
    analyze.add_argument("file", metavar="correo.eml", help="ruta del fichero .eml, o - para stdin")
    analyze.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json"),
        default="text",
        help="formato de salida (por defecto: text)",
    )
    analyze.add_argument(
        "--min-verdict",
        dest="min_verdict",
        choices=MIN_VERDICTS,
        default="malicioso",
        help=(
            "desde que veredicto el codigo de salida es 1 "
            "(por defecto: malicioso, que da 0 para sospechoso)"
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Punto de entrada. Devuelve el codigo de salida."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "analyze":
        parser.print_help(sys.stderr)
        return 2

    try:
        report = _analyze(args.file, args.min_verdict)
    except MailError as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"{PROG}: error: no se puede analizar {args.file}: {exc}", file=sys.stderr)
        return 2

    if args.output_format == "json":
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(render_text(report))
    return report.exit_code


def entry() -> NoReturn:
    """Entry point de consola declarado en pyproject.toml."""
    raise SystemExit(main())


def _analyze(target: str, min_verdict: Verdict) -> Report:
    if target == "-":
        return analyze_bytes(_read_stdin(), source="<stdin>", fail_from=min_verdict)
    return analyze_file(Path(target), fail_from=min_verdict)


def _read_stdin() -> bytes:
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is not None:
        return bytes(buffer.read())
    return sys.stdin.read().encode("utf-8", errors="replace")


def render_text(report: Report) -> str:
    """Salida legible, sin acentos, valida en cualquier consola."""
    ident = report.identity
    lines = [
        f"{PROG} {__version__}",
        f"Archivo: {report.path}",
        (
            f"Veredicto: {report.verdict} ({report.score} puntos; sospechoso desde "
            f"{SUSPICIOUS_THRESHOLD}, malicioso desde {MALICIOUS_THRESHOLD})"
        ),
        f"Falla desde: {report.fail_from} (exit 1)",
        (
            f"Autenticacion: SPF={report.authentication.spf} "
            f"DKIM={report.authentication.dkim} DMARC={report.authentication.dmarc}"
        ),
        f"From: {_mailbox(ident.from_name, ident.from_address)}",
        f"Return-Path: {_or_dash(ident.return_path)}",
        f"Reply-To: {_or_dash(ident.reply_to)}",
        f"Message-ID: {_or_dash(ident.message_id)}",
        f"Saltos Received: {len(report.hops)}",
        f"Adjuntos: {_attachments(report)}",
        f"Enlaces: {_links(report)}",
    ]

    if report.findings:
        lines.append("Motivos:")
        for finding in report.findings:
            lines.append(
                f"  - {finding.code} ({finding.weight} puntos, {finding.severity}): "
                f"{finding.message}"
            )
            if finding.detail:
                lines.append(f"    detalle: {finding.detail}")
    else:
        lines.append("Motivos: ninguno")

    return "\n".join(lines)


def _or_dash(value: str) -> str:
    return value if value else "-"


def _mailbox(name: str, address: str) -> str:
    if name and address:
        return f"{name} <{address}>"
    if address:
        return address
    return "-"


def _size(count: int) -> str:
    if count < 1024:
        return f"{count} B"
    if count < 1024 * 1024:
        return f"{count / 1024:.1f} KB"
    return f"{count / (1024 * 1024):.1f} MB"


def _attachments(report: Report) -> str:
    if not report.attachments:
        return "ninguno"
    parts = [f"{item.filename} ({_size(item.size)})" for item in report.attachments[:3]]
    if len(report.attachments) > 3:
        parts.append(f"y {len(report.attachments) - 3} mas")
    total = sum(item.size for item in report.attachments)
    return f"{len(report.attachments)}: " + ", ".join(parts) + f"; total {_size(total)}"


def _links(report: Report) -> str:
    if not report.links:
        return "ninguno"
    hosts = list(dict.fromkeys(link.host for link in report.links if link.host))
    shown = hosts[:3]
    suffix = "" if len(hosts) <= 3 else f", y {len(hosts) - 3} mas"
    return f"{len(report.links)} ({', '.join(shown)}{suffix})"
