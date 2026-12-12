"""CLI: errores, codigos de salida, formatos y entrada de modulo."""

from __future__ import annotations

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
