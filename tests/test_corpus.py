"""Veredicto, motivos y codigo de salida de cada correo del corpus."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mailheader_forge.cli import main

EMAILS = Path(__file__).parent / "emails"

CASES: list[tuple[str, str, list[tuple[str, int]], int]] = [
    ("clean.eml", "limpio", [], 0),
    ("spf-fail.eml", "sospechoso", [("AUTH_SPF_FAIL", 35)], 0),
    ("dkim-broken.eml", "sospechoso", [("AUTH_DKIM_FAIL", 25)], 0),
    (
        "dmarc-none.eml",
        "sospechoso",
        [("AUTH_DKIM_NONE", 10), ("AUTH_DMARC_NONE", 15)],
        0,
    ),
    (
        "return-path-mismatch.eml",
        "sospechoso",
        [("HEADER_RETURN_PATH_MISMATCH", 20)],
        0,
    ),
    ("reply-to-mismatch.eml", "sospechoso", [("HEADER_REPLY_TO_MISMATCH", 20)], 0),
    ("attachment-zip-exe.eml", "sospechoso", [("ATTACHMENT_ARCHIVE_DANGEROUS", 45)], 0),
    ("lookalike-link.eml", "sospechoso", [("LINK_HOMOGLYPH", 40)], 0),
    ("received-unordered.eml", "sospechoso", [("RECEIVED_DATE_ORDER", 20)], 0),
    (
        "malformed-headers.eml",
        "sospechoso",
        [("HEADER_DUPLICATE_FROM", 20), ("HEADER_MALFORMED", 10)],
        0,
    ),
    (
        "malicious-combo.eml",
        "malicioso",
        [
            ("AUTH_SPF_FAIL", 35),
            ("AUTH_DMARC_FAIL", 45),
            ("HEADER_RETURN_PATH_MISMATCH", 20),
            ("ATTACHMENT_DANGEROUS", 45),
            ("ATTACHMENT_DOUBLE_EXTENSION", 40),
            ("LINK_TYPOSQUAT", 35),
        ],
        1,
    ),
]


def analyze_json(name: str, capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, object]]:
    code = main(["analyze", str(EMAILS / name), "--format", "json"])
    captured = capsys.readouterr()
    assert captured.err == ""
    return code, json.loads(captured.out)


@pytest.mark.parametrize(("name", "verdict", "expected", "exit_code"), CASES)
def test_corpus_verdict_and_reasons(
    name: str,
    verdict: str,
    expected: list[tuple[str, int]],
    exit_code: int,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, payload = analyze_json(name, capsys)

    assert code == exit_code
    assert payload["verdict"] == verdict
    assert payload["exit_code"] == exit_code
    assert payload["score"] == sum(weight for _, weight in expected)
    findings = payload["findings"]
    assert isinstance(findings, list)
    assert [(item["code"], item["weight"]) for item in findings] == expected


def test_corpus_has_all_required_cases() -> None:
    names = {case[0] for case in CASES}
    assert len(names) == len(CASES)
    assert len(list(EMAILS.glob("*.eml"))) >= 10


def test_json_object_is_stable(capsys: pytest.CaptureFixture[str]) -> None:
    _, payload = analyze_json("clean.eml", capsys)

    assert set(payload) == {
        "schema_version",
        "tool",
        "version",
        "file",
        "verdict",
        "score",
        "exit_code",
        "thresholds",
        "authentication",
        "identity",
        "received",
        "attachments",
        "links",
        "findings",
    }
    assert payload["schema_version"] == 1
    assert payload["tool"] == "mailheader-forge"
    assert payload["thresholds"] == {"suspicious": 20, "malicious": 70}
    authentication = payload["authentication"]
    assert isinstance(authentication, dict)
    assert authentication["spf"] == "pass"
    assert authentication["dkim"] == "pass"
    assert authentication["dmarc"] == "pass"


def test_clean_report_has_no_reasons(capsys: pytest.CaptureFixture[str]) -> None:
    _, payload = analyze_json("clean.eml", capsys)

    assert payload["findings"] == []
    assert payload["score"] == 0
    received = payload["received"]
    assert isinstance(received, dict)
    assert received["hop_count"] == 2


def test_text_output_clean(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["analyze", str(EMAILS / "clean.eml")])
    captured = capsys.readouterr()

    assert code == 0
    assert "Veredicto: limpio (0 puntos" in captured.out
    assert "Autenticacion: SPF=pass DKIM=pass DMARC=pass" in captured.out
    assert "Motivos: ninguno" in captured.out
    assert "Adjuntos: ninguno" in captured.out


def test_text_output_malicious(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["analyze", str(EMAILS / "malicious-combo.eml")])
    captured = capsys.readouterr()

    assert code == 1
    assert "Veredicto: malicioso (220 puntos" in captured.out
    for code_name in (
        "AUTH_SPF_FAIL",
        "AUTH_DMARC_FAIL",
        "HEADER_RETURN_PATH_MISMATCH",
        "ATTACHMENT_DANGEROUS",
        "ATTACHMENT_DOUBLE_EXTENSION",
        "LINK_TYPOSQUAT",
    ):
        assert code_name in captured.out
    assert "factura.pdf.exe" in captured.out


def test_all_corpus_files_are_valid_emls() -> None:
    files = sorted(EMAILS.glob("*.eml"))
    assert len(files) == len(CASES)
