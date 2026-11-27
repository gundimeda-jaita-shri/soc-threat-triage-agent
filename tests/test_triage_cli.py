import json

import scripts.triage_cli as triage_cli
import src.gemini_analyst as gemini_analyst


def test_cli_json_stdout(monkeypatch, capsys):
    monkeypatch.setattr(gemini_analyst, "GEMINI_API_KEY", "")
    exit_code = triage_cli.main([
        "--alert-id",
        "CLI-UNIT-01",
        "--format",
        "json",
        "--log",
        "Process vssadmin.exe delete shadows /all /quiet spawned on HOST-01",
    ])
    assert exit_code == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["alert_id"] == "CLI-UNIT-01"
    assert payload["ml_assessment"]["category"] == "Ransomware"


def test_cli_markdown_file_output(monkeypatch, tmp_path):
    monkeypatch.setattr(gemini_analyst, "GEMINI_API_KEY", "")
    out_file = tmp_path / "dossier.md"
    exit_code = triage_cli.main([
        "--alert-id",
        "CLI-UNIT-02",
        "--format",
        "markdown",
        "--output",
        str(out_file),
        "--log",
        "SIEM Informational Event on SCANNER-OPS-01: Scheduled Nessus enterprise vulnerability assessment completed across internal VLAN 10.24.0.0/22 under approved change ticket CHG-2026-8812.",
    ])
    assert exit_code == 0
    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "CLI-UNIT-02" in content
    assert "Benign Operational" in content


def test_cli_rejects_empty_log():
    exit_code = triage_cli.main(["--log", "   "])
    assert exit_code == 1