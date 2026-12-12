"""CLI: errores, codigos de salida, formatos y entrada de modulo."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mailheader_forge import __version__, cli
from mailheader_forge.cli import main

EMAILS = Path(__file__).parent / "emails"
DATA = Path(__file__).parent / "data"


def test_missing_file_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["analyze", str(tmp_path / "no-existe.eml")])
    captured = capsys.readouterr()

    assert code == 2
    assert "error" in captured.err
    assert "no existe" in captured.err
    assert "Traceback" not in captured.err
    assert captured.out == ""


def test_directory_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["analyze", str(tmp_path)])
    captured = capsys.readouterr()

    assert code == 2
    assert "directorio" in captured.err


def test_empty_file_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    empty = tmp_path / "vacio.eml"
    empty.write_bytes(b"\n\n")
    code = main(["analyze", str(empty)])
    captured = capsys.readouterr()

    assert code == 2
    assert "vacio" in captured.err


def test_not_an_email_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["analyze", str(DATA / "not-an-email.txt")])
    captured = capsys.readouterr()

    assert code == 2
    assert "no parece un mensaje .eml" in captured.err
    assert "Traceback" not in captured.err


def test_file_that_is_too_big_exits_2(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mailheader_forge import parse

    monkeypatch.setattr(parse, "MAX_BYTES", 10)
    code = main(["analyze", str(EMAILS / "clean.eml")])
    captured = capsys.readouterr()

    assert code == 2
    assert "MB" in captured.err


def test_no_subcommand_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    code = main([])
    captured = capsys.readouterr()

    assert code == 2
    assert "analyze" in captured.err


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])

    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_bad_format_value(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["analyze", str(EMAILS / "clean.eml"), "--format", "yaml"])

    assert excinfo.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_json_output_is_parseable(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["analyze", str(EMAILS / "spf-fail.eml"), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)

    assert payload["verdict"] == "sospechoso"
    assert payload["findings"][0]["severity"] == "media"
    assert payload["identity"]["from_domain"] == "example.com"


def test_entry_point_uses_sys_argv(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["mailheader-forge", "analyze", str(EMAILS / "clean.eml")])
    with pytest.raises(SystemExit) as excinfo:
        cli.entry()

    assert excinfo.value.code == 0
    assert "Veredicto: limpio" in capsys.readouterr().out


def test_python_dash_m_entry() -> None:
    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root / "src")
    result = subprocess.run(
        [sys.executable, "-m", "mailheader_forge", "analyze", str(EMAILS / "clean.eml")],
        capture_output=True,
        text=True,
        cwd=root,
        env=env,
        check=False,
    )

    assert result.returncode == 0
    assert "Veredicto: limpio" in result.stdout


def test_malicious_exit_code(tmp_path: Path) -> None:
    assert main(["analyze", str(EMAILS / "malicious-combo.eml")]) == 1


class _FakeStdin:
    def __init__(self, data: bytes) -> None:
        self.buffer = io.BytesIO(data)


def test_stdin_input(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    data = (EMAILS / "clean.eml").read_bytes()
    monkeypatch.setattr(sys, "stdin", _FakeStdin(data))
    code = main(["analyze", "-"])
    captured = capsys.readouterr()

    assert code == 0
    assert "Archivo: <stdin>" in captured.out
    assert "Veredicto: limpio" in captured.out


def test_stdin_json(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    data = (EMAILS / "spf-fail.eml").read_bytes()
    monkeypatch.setattr(sys, "stdin", _FakeStdin(data))
    code = main(["analyze", "-", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)

    assert code == 0
    assert payload["file"] == "<stdin>"
    assert payload["verdict"] == "sospechoso"


def test_stdin_without_buffer(monkeypatch: pytest.MonkeyPatch) -> None:
    data = (EMAILS / "clean.eml").read_text()
    monkeypatch.setattr(sys, "stdin", io.StringIO(data))

    assert main(["analyze", "-"]) == 0


def test_stdin_empty(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sys, "stdin", _FakeStdin(b""))
    code = main(["analyze", "-"])
    captured = capsys.readouterr()

    assert code == 2
    assert "<stdin>" in captured.err
    assert "vacio" in captured.err
    assert "Traceback" not in captured.err


def test_zero_byte_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    empty = tmp_path / "cero.eml"
    empty.write_bytes(b"")
    code = main(["analyze", str(empty)])
    captured = capsys.readouterr()

    assert code == 2
    assert "vacio" in captured.err


def test_crlf_only_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    blank = tmp_path / "solo-crlf.eml"
    blank.write_bytes(b"\r\n\r\n\r\n")
    code = main(["analyze", str(blank)])

    assert code == 2
    assert "vacio" in capsys.readouterr().err


def test_file_with_nul_bytes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    binary = tmp_path / "binario.eml"
    binary.write_bytes(b"From: a@example.com\r\nSubject: x\r\n\r\ncuerpo\x00roto\r\n")
    code = main(["analyze", str(binary)])
    captured = capsys.readouterr()

    assert code == 2
    assert "NUL" in captured.err
    assert "Traceback" not in captured.err


def test_min_verdict_default_keeps_suspicious_at_zero(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["analyze", str(EMAILS / "spf-fail.eml")]) == 0
    assert main(["analyze", str(EMAILS / "spf-fail.eml"), "--min-verdict", "malicioso"]) == 0
    assert main(["analyze", str(EMAILS / "clean.eml"), "--min-verdict", "sospechoso"]) == 0
    capsys.readouterr()


def test_min_verdict_sospechoso_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["analyze", str(EMAILS / "spf-fail.eml"), "--min-verdict", "sospechoso"])

    assert code == 1
    assert "Falla desde: sospechoso" in capsys.readouterr().out


def test_min_verdict_appears_in_json(capsys: pytest.CaptureFixture[str]) -> None:
    main(
        [
            "analyze",
            str(EMAILS / "spf-fail.eml"),
            "--format",
            "json",
            "--min-verdict",
            "sospechoso",
        ]
    )
    payload = json.loads(capsys.readouterr().out)

    assert payload["fail_from"] == "sospechoso"
    assert payload["exit_code"] == 1


def test_bad_min_verdict_value(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["analyze", str(EMAILS / "clean.eml"), "--min-verdict", "limpio"])

    assert excinfo.value.code == 2
    assert "invalid choice" in capsys.readouterr().err
