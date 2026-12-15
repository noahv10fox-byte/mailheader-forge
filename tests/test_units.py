"""Funciones sueltas: dominios, enlaces, Received, adjuntos y cabeceras."""

from __future__ import annotations

import pytest

from mailheader_forge import (
    analyze,
    attachments,
    auth,
    domains,
    headers,
    identity,
    links,
    parse,
    received,
)
from mailheader_forge.model import (
    WEIGHTS,
    Attachment,
    Finding,
    Report,
    severity_for,
    verdict_for,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Example.COM", "example.com"),
        ("www.example.com", "example.com"),
        ("mail.example.co.uk", "example.co.uk"),
        ("a.b.c.example.co.uk", "example.co.uk"),
        ("<usuario@example.com>", "example.com"),
        ("", ""),
        ("localhost", "localhost"),
    ],
)
def test_base_domain(value: str, expected: str) -> None:
    assert domains.base_domain(value) == expected


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("", "", 0),
        ("", "abc", 3),
        ("abc", "", 3),
        ("example", "example", 0),
        ("exampel", "example", 2),
        ("examp1e", "example", 1),
    ],
)
def test_levenshtein(left: str, right: str, expected: int) -> None:
    assert domains.levenshtein(left, right) == expected


def test_homoglyphs_and_lookalikes() -> None:
    assert domains.homoglyphs("Examp1e") == "example"
    assert domains.homoglyphs("mоdem") == "modem"
    assert domains.looks_like_homoglyph("examp1e.com", "example.com")
    assert domains.looks_like_homoglyph("xn--exmple-cua.com", "example.com")
    assert not domains.looks_like_homoglyph("example.com", "example.com")
    assert domains.looks_like_typosquat("exampel.com", "example.com")
    assert not domains.looks_like_typosquat("otro.com", "example.com")
    assert not domains.looks_like_typosquat("xy.de", "xz.de")
    assert domains.host_of_address("Usuario@Example.COM") == "example.com"
    assert domains.host_of_address("sin-arroba") == ""
    assert domains.same_domain("bounce.example.com", "example.com")
    assert not domains.same_domain("", "example.com")


@pytest.mark.parametrize(
    ("candidate", "official", "code"),
    [
        ("www.example.com.evil.net", "example.com", "LINK_DECEPTIVE_SUBDOMAIN"),
        ("examp1e.com", "example.com", "LINK_HOMOGLYPH"),
        ("exampel.com", "example.com", "LINK_TYPOSQUAT"),
        ("other-site.org", "example.com", None),
    ],
)
def test_link_classification(candidate: str, official: str, code: str | None) -> None:
    link = links.Link(
        url=f"https://{candidate}/x", host=candidate, domain=domains.base_domain(candidate)
    )
    found = links.findings((link,), official)

    assert [finding.code for finding in found] == ([code] if code else [])


def test_link_findings_dedup_and_edges() -> None:
    official = links.Link(url="https://example.com/a", host="example.com", domain="example.com")
    duplicate = (official, official)

    assert links.findings(duplicate, "example.com") == []
    assert links.findings(duplicate, "") == []
    assert links.findings((links.Link(url="https://x/y"),), "example.com") == []


def test_extract_links() -> None:
    text = (
        'Mira https://www.example.com/a y <a href="//evil.test/b">aqui</a>, '
        "mailto:hola@example.com y javascript:void(0). Tambien example.org/c."
    )
    found = links.extract_links(text, html=True)

    assert "https://www.example.com/a" in found
    assert "https://evil.test/b" in found
    assert all("mailto:" not in url for url in found)
    assert links.extract_links("nada que ver") == []
    assert links.extract_links("") == []


def test_collect_links_from_message() -> None:
    data = (
        b"From: a@example.com\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<html><body><a href="https://example.com/x">x</a></body></html>\r\n'
    )
    message = parse.parse_message(data)
    found = links.collect(message)

    assert [(link.host, link.domain) for link in found] == [("example.com", "example.com")]


def test_received_parsing_and_findings() -> None:
    data = (
        b"Received: from a.example.com (a.example.com [192.0.2.1])\r\n"
        b"\tby mx.example.net with ESMTP id 1; Mon, 30 Nov 2026 10:00:00 +0000\r\n"
        b"Received: from b.example.com (b.example.com [192.0.2.2])\r\n"
        b"\tby other.example.org with ESMTP id 2; Mon, 30 Nov 2026 09:00:00 +0000\r\n"
        b"From: a@example.com\r\n\r\n"
    )
    hops = received.collect(parse.parse_message(data))
    codes = [finding.code for finding in received.findings(hops)]

    assert len(hops) == 2
    assert hops[0].by_host == "mx.example.net"
    assert "RECEIVED_CHAIN_MISMATCH" in codes
    assert "RECEIVED_DATE_ORDER" not in codes


def test_received_missing_and_origin() -> None:
    assert [f.code for f in received.findings(())] == ["RECEIVED_NONE"]

    data = b"Received: by mx.example.net with ESMTP id 1; Mon, 30 Nov 2026 10:00:00 +0000\r\n\r\n"
    hops = received.collect(parse.parse_message(data))

    assert [f.code for f in received.findings(hops)] == ["RECEIVED_MISSING_ORIGIN"]


def test_received_missing_by() -> None:
    data = b"Received: from a.example.com by ; Mon, 30 Nov 2026 10:00:00 +0000\r\n\r\n"
    hops = received.collect(parse.parse_message(data))

    assert hops[0].by_host is None
    assert [f.code for f in received.findings(hops)] == ["RECEIVED_MISSING_BY"]
    assert received.normalize_host("Unknown") is None
    assert received.normalize_host("[192.0.2.1]") == "192.0.2.1"
    assert received.normalize_host("mail.example.com.") == "mail.example.com"


def test_received_without_date() -> None:
    data = b"Received: from a.example.com by mx.example.net\r\n\r\n"
    hops = received.collect(parse.parse_message(data))

    assert hops[0].date is None
    assert received.findings(hops) == []


def test_attachment_checks() -> None:
    assert attachments.extension_of("C:\\temp\\FACTURA.EXE") == "exe"
    assert attachments.extension_of("sin-extension") == ""
    assert attachments.has_double_extension("factura.pdf.exe")
    assert not attachments.has_double_extension("factura.pdf")
    assert not attachments.has_double_extension("factura.exe")

    items = (
        Attachment(filename="factura.pdf.exe", size=10),
        Attachment(filename="notas.txt", size=10),
        Attachment(filename="roto.zip", members=()),
        Attachment(filename="paquete.zip", members=("leeme.txt", "instalar.vbs")),
    )
    codes = [finding.code for finding in attachments.findings(items)]

    assert codes == [
        "ATTACHMENT_DANGEROUS",
        "ATTACHMENT_DOUBLE_EXTENSION",
        "ATTACHMENT_ARCHIVE_DANGEROUS",
    ]


def test_broken_archives_do_not_raise() -> None:
    assert attachments._zip_names(b"no soy un zip") is None
    assert attachments._tar_names(b"no soy un tar") is None
    assert attachments._archive_members("x.rar", b"data") is None
    assert attachments._archive_members("x.7z", b"data") is None
    assert attachments._archive_members("x.txt", b"data") == ()


def test_headers_duplicates_and_malformed() -> None:
    data = (
        b"From: a@example.com\r\n"
        b"Message-ID: <1@example.com>\r\n"
        b"From: b@example.net\r\n"
        b"Message-ID: <2@example.com>\r\n"
        b"linea rota\r\n\r\n"
    )
    codes = [finding.code for finding in headers.findings(parse.parse_message(data), data)]

    assert codes == ["HEADER_DUPLICATE_FROM", "HEADER_DUPLICATE_MESSAGE_ID", "HEADER_MALFORMED"]


def test_headers_without_from() -> None:
    data = b"Subject: solo asunto\r\n\r\ncuerpo\r\n"
    codes = [finding.code for finding in headers.findings(parse.parse_message(data), data)]

    assert codes == ["HEADER_MALFORMED"]


def test_identity_variants() -> None:
    data = (
        b"From: Nombre <persona@example.com>\r\n"
        b"Reply-To: persona@sub.example.com\r\n"
        b"Return-Path: <persona@example.com>\r\n"
        b"Message-ID: <sin-dominio>\r\n\r\n"
    )
    ident = identity.collect(parse.parse_message(data))
    codes = [finding.code for finding in identity.findings(ident)]

    assert ident.from_name == "Nombre"
    assert codes == ["HEADER_MESSAGE_ID_MALFORMED"]

    data = b"From: a@example.com\r\n\r\n"
    codes = [f.code for f in identity.findings(identity.collect(parse.parse_message(data)))]

    assert codes == ["HEADER_MESSAGE_ID_MISSING"]


def test_identity_message_id_mismatch() -> None:
    data = b"From: a@example.com\r\nMessage-ID: <x@example.net>\r\n\r\n"
    codes = [f.code for f in identity.findings(identity.collect(parse.parse_message(data)))]

    assert codes == ["HEADER_MESSAGE_ID_MISMATCH"]


def test_header_text_decodes_rfc2047() -> None:
    data = b"From: =?utf-8?q?Jos=C3=A9?= <jose@example.com>\r\n\r\n"
    message = parse.parse_message(data)

    assert parse.header_text(message, "From") == "José <jose@example.com>"
    assert parse.header_text(message, "Subject") == ""


def test_header_text_with_broken_encoding() -> None:
    assert parse.decode_header_value("=?utf-8?q?caf=C3=A9?=") == "café"
    assert isinstance(parse.decode_header_value("=?raro-x?q?hola?="), str)
    assert parse.decode_header_value("normal") == "normal"


def test_analyze_bytes_requires_headers() -> None:
    with pytest.raises(parse.MailError):
        analyze.analyze_bytes(b"solo texto")


def test_findings_weights_and_verdicts() -> None:
    finding = Finding(code="AUTH_SPF_FAIL", message="x")

    assert finding.weight == WEIGHTS["AUTH_SPF_FAIL"]
    assert finding.severity == "media"
    assert Finding(code="CODIGO_NUEVO", message="x").weight == 10
    assert severity_for(45) == "alta"
    assert severity_for(5) == "baja"
    assert verdict_for(0) == "limpio"
    assert verdict_for(20) == "sospechoso"
    assert verdict_for(70) == "malicioso"


def test_report_to_dict_exit_codes() -> None:
    report = Report(path="x.eml", verdict="limpio", score=0)

    assert report.exit_code == 0
    assert report.to_dict()["verdict"] == "limpio"
    assert Report(path="x.eml", verdict="malicioso", score=99).exit_code == 1
    suspicious = Report(path="x.eml", verdict="sospechoso", score=20)
    assert suspicious.exit_code == 0
    assert suspicious.to_dict()["fail_from"] == "malicioso"
    assert (
        Report(path="x.eml", verdict="sospechoso", score=20, fail_from="sospechoso").exit_code == 1
    )


def test_unreadable_archive_gets_its_own_reason() -> None:
    items = (
        Attachment(filename="documentos.rar", members_known=False),
        Attachment(filename="notas.zip", members_known=True),
    )
    codes = [finding.code for finding in attachments.findings(items)]

    assert codes == ["ATTACHMENT_UNREADABLE_ARCHIVE"]


def test_received_bad_date() -> None:
    data = (
        b"Received: from a.example.com (a.example.com [192.0.2.1])\r\n"
        b"\tby mx.example.net with ESMTP id 1; Mon, 31 Feb 2026 25:99:99 +9900\r\n"
        b"Received: from b.example.com (b.example.com [192.0.2.2])\r\n"
        b"\tby a.example.com with ESMTP id 2; Mon, 30 Nov 2026 10:00:00 +0545\r\n"
        b"From: a@example.com\r\n\r\n"
    )
    hops = received.collect(parse.parse_message(data))
    found = received.findings(hops)

    assert hops[0].date is None
    assert hops[0].date_error is not None
    assert hops[1].date is not None
    assert [finding.code for finding in found] == ["RECEIVED_BAD_DATE"]


def test_link_host_parsing() -> None:
    with_userinfo = links._host("http://banco.com@malo.tld/verify")
    assert with_userinfo.host == "malo.tld"
    assert with_userinfo.userinfo == "banco.com"
    assert with_userinfo.is_ip is False

    with_password = links._host("http://user:pass@malo.tld/x")
    assert with_password.userinfo == "user:pass"

    with_ip = links._host("http://198.51.100.9/pago")
    assert with_ip.is_ip is True
    assert with_ip.domain == ""
    assert links._host("http://[::1]/x").is_ip is True
    assert links._host("http://sin-dominio/x").domain == ""
    assert links._host("http://:80/x").host == ""


def test_userinfo_and_ip_findings() -> None:
    userinfo = links.Link(
        url="http://example.com@malo.tld/verify",
        host="malo.tld",
        domain="malo.tld",
        userinfo="example.com",
    )
    assert [f.code for f in links.findings((userinfo,), "example.com")] == [
        "LINK_USERINFO_DECEPTION"
    ]

    ip_link = links.Link(url="http://198.51.100.9/pago", host="198.51.100.9", is_ip=True)
    assert [f.code for f in links.findings((ip_link,), "")] == ["LINK_IP_ADDRESS"]

    unknown = links.Link(url="http://198.51.100.9/pago", host="", is_ip=True)
    assert links.findings((unknown,), "example.com") == []


def test_display_name_impersonation_detected() -> None:
    ident = identity.Identity(
        from_name="soporte@banco.example.com",
        from_address="facturacion@pagos-seguros.test",
        from_domain="pagos-seguros.test",
        message_id="x@pagos-seguros.test",
        message_id_domain="pagos-seguros.test",
    )
    found = identity.findings(ident)
    assert [(f.code, f.weight) for f in found] == [("HEADER_DISPLAY_NAME_IMPERSONATION", 30)]
    assert "soporte@banco.example.com" in found[0].message
    assert found[0].detail == "soporte@banco.example.com"


def test_display_name_same_domain_not_flagged() -> None:
    ident = identity.Identity(
        from_name="facturacion@banco.example.com",
        from_address="soporte@banco.example.com",
        from_domain="banco.example.com",
        message_id="x@banco.example.com",
        message_id_domain="banco.example.com",
    )
    assert identity.findings(ident) == []


def test_display_name_no_email_not_flagged() -> None:
    ident = identity.Identity(
        from_name="Banco Example Seguridad",
        from_address="soporte@banco.example.com",
        from_domain="banco.example.com",
        message_id="x@banco.example.com",
        message_id_domain="banco.example.com",
    )
    assert identity.findings(ident) == []


def test_display_name_impersonation_deduped() -> None:
    ident = identity.Identity(
        from_name="a@evil.test y b@evil.test",
        from_address="user@good.test",
        from_domain="good.test",
        message_id="x@good.test",
        message_id_domain="good.test",
    )
    found = identity.findings(ident)
    assert [f.code for f in found] == ["HEADER_DISPLAY_NAME_IMPERSONATION"]


def test_auth_dmarc_alignment_fail() -> None:
    from mailheader_forge.model import AuthStatus, Identity

    status = AuthStatus(
        spf="pass",
        dkim="pass",
        dmarc="pass",
        spf_domain="mailer.example.net",
        dkim_domain="",
        dmarc_domain="example.com",
    )
    ident = Identity(from_domain="example.com")
    codes = [finding.code for finding in auth.findings(status, ident)]
    assert codes == ["AUTH_DMARC_ALIGNMENT_FAIL"]
    assert auth.findings(status, ident)[0].detail == (
        "spf=mailer.example.net; dkim=-; from=example.com"
    )


def test_auth_dmarc_alignment_ok_when_spf_aligns() -> None:
    from mailheader_forge.model import AuthStatus, Identity

    status = AuthStatus(
        spf="pass",
        dkim="pass",
        dmarc="pass",
        spf_domain="example.com",
        dkim_domain="",
        dmarc_domain="example.com",
    )
    ident = Identity(from_domain="example.com")
    assert auth.findings(status, ident) == []
