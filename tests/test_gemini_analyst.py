import json
from types import SimpleNamespace

import src.gemini_analyst as gemini_analyst


def test_synthesize_fallback_when_api_key_missing(monkeypatch):
    monkeypatch.setattr(gemini_analyst, "GEMINI_API_KEY", "")

    ml_result = {"category": "Ransomware", "severity": "High", "risk_score": 94, "confidence": 96.5}
    iocs = {"ipv4": ["185.220.101.42"], "domains": [], "urls": [], "md5": [], "sha256": [], "cves": []}
    mitre = [{"technique_id": "T1486", "name": "Data Encrypted for Impact", "tactic": "Impact", "mitigation": "Isolate host."}]

    report = gemini_analyst.synthesize_triage_report("Shadow copies deleted", iocs, ml_result, mitre)

    assert report["escalation_required"] is True
    assert "Ransomware" in report["executive_summary"]
    assert len(report["containment_steps"]) >= 2
    assert "Fallback" in report["analysis_mode"]


def test_synthesize_benign_fallback(monkeypatch):
    monkeypatch.setattr(gemini_analyst, "GEMINI_API_KEY", "your_gemini_api_key_here")

    ml_result = {"category": "Benign_Operational", "severity": "Low", "risk_score": 10, "confidence": 91.0}
    report = gemini_analyst.synthesize_triage_report("Scheduled Nessus scan", {}, ml_result, [])

    assert report["escalation_required"] is False
    assert "routine system activity" in report["executive_summary"].lower()


def test_synthesize_mocked_gemini_response(monkeypatch):
    monkeypatch.setattr(gemini_analyst, "GEMINI_API_KEY", "test-valid-key")

    mock_payload = json.dumps({
        "executive_summary": "Confirmed C2 beacon over HTTPS requiring immediate perimeter block.",
        "threat_hypothesis": "Compromised endpoint communicating with external staging server.",
        "containment_steps": ["Block destination IP", "Isolate workstation", "Acquire memory image"],
        "escalation_required": True,
    })

    class DummyModels:
        def generate_content(self, **kwargs):
            return SimpleNamespace(text=mock_payload)

    class DummyClient:
        def __init__(self, api_key: str):
            self.models = DummyModels()

    monkeypatch.setattr(gemini_analyst.genai, "Client", DummyClient)

    ml_result = {"category": "Command_and_Control", "severity": "High", "risk_score": 88, "confidence": 93.0}
    report = gemini_analyst.synthesize_triage_report("Outbound beacon", {}, ml_result, [])

    assert report["executive_summary"] == "Confirmed C2 beacon over HTTPS requiring immediate perimeter block."
    assert report["escalation_required"] is True
    assert len(report["containment_steps"]) == 3
    assert "Gemini AI Synthesis" in report["analysis_mode"]