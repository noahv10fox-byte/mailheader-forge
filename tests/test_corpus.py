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
            ("AUTH_DKIM_DOMAIN_MISMATCH", 15),
            ("HEADER_RETURN_PATH_MISMATCH", 20),
            ("ATTACHMENT_DANGEROUS", 45),
            ("ATTACHMENT_DOUBLE_EXTENSION", 40),
            ("LINK_TYPOSQUAT", 35),
        ],
        1,
    ),
    # Ronda 2: corpus mas dificil.
    ("body-base64.eml", "limpio", [], 0),
    ("body-quoted-printable.eml", "limpio", [], 0),
    ("folded-rfc2047.eml", "limpio", [], 0),
    ("received-bad-date.eml", "sospechoso", [("RECEIVED_BAD_DATE", 20)], 0),
    (
        "attachment-double-extension.eml",
        "malicioso",
        [
            ("ATTACHMENT_DANGEROUS", 45),
            ("ATTACHMENT_DOUBLE_EXTENSION", 40),
            ("ATTACHMENT_MIME_MISMATCH", 20),
        ],
        1,
    ),
    ("attachment-rar.eml", "limpio", [("ATTACHMENT_UNREADABLE_ARCHIVE", 15)], 0),
    ("link-userinfo.eml", "sospechoso", [("LINK_USERINFO_DECEPTION", 35)], 0),
    ("link-ip.eml", "sospechoso", [("LINK_IP_ADDRESS", 20)], 0),
    ("headers-only.eml", "limpio", [], 0),
    ("header-duplicate-subject.eml", "sospechoso", [("HEADER_DUPLICATE_SUBJECT", 20)], 0),
    ("header-from-sender-mismatch.eml", "sospechoso", [("HEADER_FROM_SENDER_MISMATCH", 20)], 0),
    ("attachment-mime-mismatch.eml", "sospechoso", [("ATTACHMENT_MIME_MISMATCH", 20)], 0),
    ("link-shortener.eml", "sospechoso", [("LINK_SHORTENER", 20)], 0),
    ("link-mailto-suspicious.eml", "sospechoso", [("LINK_MAILTO_SUSPICIOUS", 20)], 0),
    (
        "display-name-impersonation.eml",
        "sospechoso",
        [("HEADER_DISPLAY_NAME_IMPERSONATION", 30)],
        0,
    ),
    (
        "dmarc-domain-mismatch.eml",
        "limpio",
        [("AUTH_DMARC_DOMAIN_MISMATCH", 15)],
        0,
    ),
    (
        "dmarc-alignment-fail.eml",
        "sospechoso",
        [("AUTH_DMARC_ALIGNMENT_FAIL", 20), ("HEADER_RETURN_PATH_MISMATCH", 20)],
        0,
    ),
    (
        "received-missing-by.eml",
        "limpio",
        [("RECEIVED_MISSING_BY", 15)],
        0,
    ),
    (
        "auth-conflicting-results.eml",
        "sospechoso",
        [("AUTH_CONFLICTING_RESULTS", 20)],
        0,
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
        "fail_from",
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
    assert "Veredicto: malicioso (235 puntos" in captured.out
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


def test_folded_headers_and_rfc2047_are_decoded(
    capsys: pytest.CaptureFixture[str],
) -> None:
    _, payload = analyze_json("folded-rfc2047.eml", capsys)
    identity = payload["identity"]
    assert isinstance(identity, dict)

    assert identity["from_name"] == "Facturación"
    assert identity["from_address"] == "facturacion@example.com"
    assert identity["subject"] == "Facturación de noviembre — aviso"


def test_encoded_bodies_are_decoded(capsys: pytest.CaptureFixture[str]) -> None:
    for name in ("body-base64.eml", "body-quoted-printable.eml"):
        _, payload = analyze_json(name, capsys)
        found = payload["links"]
        assert isinstance(found, list)
        assert [link["host"] for link in found] == ["www.example.com"]
        assert found[0]["url"] == "https://www.example.com/pedidos/4411"


def test_headers_only_email_has_no_body(capsys: pytest.CaptureFixture[str]) -> None:
    _, payload = analyze_json("headers-only.eml", capsys)

    assert payload["links"] == []
    assert payload["attachments"] == []
    assert payload["verdict"] == "limpio"


def test_rar_attachment_is_reported_as_unreadable(
    capsys: pytest.CaptureFixture[str],
) -> None:
    _, payload = analyze_json("attachment-rar.eml", capsys)
    attachments = payload["attachments"]
    assert isinstance(attachments, list)

    assert attachments[0]["filename"] == "documentos.rar"
    assert attachments[0]["members_known"] is False


def test_userinfo_link_reports_real_host(capsys: pytest.CaptureFixture[str]) -> None:
    _, payload = analyze_json("link-userinfo.eml", capsys)
    links_found = payload["links"]
    assert isinstance(links_found, list)

    assert links_found[0]["userinfo"] == "example.com"
    assert links_found[0]["host"] == "malo.tld"
    assert payload["findings"][0]["detail"] == "http://example.com@malo.tld/verify?id=7"


def test_ip_link_is_flagged(capsys: pytest.CaptureFixture[str]) -> None:
    _, payload = analyze_json("link-ip.eml", capsys)
    links_found = payload["links"]
    assert isinstance(links_found, list)

    assert links_found[0]["is_ip"] is True
    assert links_found[0]["domain"] == ""


def test_min_verdict_sospechoso_changes_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["analyze", str(EMAILS / "spf-fail.eml"), "--min-verdict", "sospechoso"])
    captured = capsys.readouterr()

    assert code == 1
    assert "Falla desde: sospechoso" in captured.out
