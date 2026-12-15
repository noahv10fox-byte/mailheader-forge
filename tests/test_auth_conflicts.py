"""Conflictos entre resultados de autenticacion declarados en cabeceras."""

from __future__ import annotations

from mailheader_forge import analyze, auth, parse
from mailheader_forge.model import AuthStatus, Identity


def _status(headers: str) -> AuthStatus:
    data = (
        "Return-Path: <a@example.com>\n" + headers + "\nFrom: A <a@example.com>\nSubject: Hola\n"
        "Message-ID: <1@example.com>\n\nTexto\n"
    ).encode("utf-8")
    return auth.collect(parse.parse_message(data))


def test_same_result_from_two_sources_is_not_a_conflict() -> None:
    status = _status(
        "Authentication-Results: mx;\n spf=pass smtp.mailfrom=example.com;\n"
        " dkim=pass header.d=example.com;\n dmarc=pass header.from=example.com\n"
        "Received-SPF: Pass (ok); envelope-from=a@example.com;\n"
    )
    assert status.spf == "pass"
    assert status.conflicts == ()
    assert auth.findings(status, Identity(from_domain="example.com")) == []


def test_received_spf_fail_against_authentication_results_pass() -> None:
    status = _status(
        "Authentication-Results: mx;\n spf=pass smtp.mailfrom=example.com;\n"
        " dkim=pass header.d=example.com;\n dmarc=pass header.from=example.com\n"
        "Received-SPF: Fail (bad); envelope-from=a@example.com;\n"
    )
    assert status.spf == "pass"
    assert status.conflicts == ("SPF: pass, fail",)
    findings = auth.findings(status, Identity(from_domain="example.com"))
    assert [finding.code for finding in findings] == ["AUTH_CONFLICTING_RESULTS"]
    assert findings[0].weight == 20
    assert findings[0].detail == "SPF: pass, fail"


def test_two_authentication_results_headers_disagreeing() -> None:
    status = _status(
        "Authentication-Results: mx1; dkim=pass header.d=example.com; "
        "dmarc=pass header.from=example.com\n"
        "Authentication-Results: mx2; spf=pass smtp.mailfrom=example.com; "
        "dkim=fail header.d=example.com\n"
    )
    assert status.dkim == "pass"
    assert status.conflicts == ("DKIM: pass, fail",)
    findings = auth.findings(status, Identity(from_domain="example.com"))
    assert [finding.code for finding in findings] == ["AUTH_CONFLICTING_RESULTS"]
    assert findings[0].detail == "DKIM: pass, fail"


def test_conflict_values_are_case_insensitive_and_deduped() -> None:
    status = _status(
        "Authentication-Results: mx1; dmarc=pass header.from=example.com; "
        "spf=pass smtp.mailfrom=example.com\n"
        "Authentication-Results: mx2; dmarc=PASS header.from=example.com; "
        "dkim=pass header.d=example.com\n"
    )
    assert status.conflicts == ()


def test_conflict_is_reported_in_json_and_corpus_case() -> None:
    report = analyze.analyze_bytes(
        b"Authentication-Results: mx; spf=pass smtp.mailfrom=example.com; "
        b"dkim=pass header.d=example.com; dmarc=pass header.from=example.com\n"
        b"Received-SPF: Fail (bad); envelope-from=a@example.com;\n"
        b"From: A <a@example.com>\nSubject: Hola\n"
        b"Message-ID: <1@example.com>\n\nTexto\n"
    )
    payload = report.to_dict()
    authentication = payload["authentication"]
    assert isinstance(authentication, dict)
    assert authentication["conflicts"] == ["SPF: pass, fail"]
    findings = payload["findings"]
    assert isinstance(findings, list)
    assert [item["code"] for item in findings] == [
        "AUTH_CONFLICTING_RESULTS",
        "RECEIVED_NONE",
    ]
