import src.gemini_analyst as gemini_analyst
from src.pipeline import ThreatTriagePipeline


def test_end_to_end_pipeline_ransomware(monkeypatch):
    monkeypatch.setattr(gemini_analyst, "GEMINI_API_KEY", "")

    pipeline = ThreatTriagePipeline()
    sample_log = (
        "Volume shadow copies deleted via vssadmin.exe followed by outbound SMB lateral movement "
        "and C2 traffic to 185.220.101.42 exploiting CVE-2021-44228."
    )

    dossier = pipeline.run_triage(sample_log, alert_id="TEST-9001")

    assert dossier["alert_id"] == "TEST-9001"
    assert dossier["processing_time_ms"] >= 0.0
    assert dossier["total_iocs"] == 2
    assert "185.220.101.42" in dossier["iocs"]["ipv4"]
    assert "CVE-2021-44228" in dossier["iocs"]["cves"]
    assert dossier["ml_assessment"]["category"] == "Ransomware"
    assert dossier["ml_assessment"]["severity"] == "High"
    assert len(dossier["mitre_techniques"]) >= 2
    assert dossier["synthesis"]["escalation_required"] is True
    assert len(dossier["synthesis"]["containment_steps"]) >= 2


def test_end_to_end_pipeline_benign(monkeypatch):
    monkeypatch.setattr(gemini_analyst, "GEMINI_API_KEY", "")

    pipeline = ThreatTriagePipeline()
    sample_log = "Scheduled vulnerability scanner Nessus authorized sweep completed across internal subnet."

    dossier = pipeline.run_triage(sample_log, alert_id="TEST-9002")

    assert dossier["ml_assessment"]["category"] == "Benign_Operational"
    assert dossier["ml_assessment"]["severity"] == "Low"
    assert dossier["mitre_techniques"] == []
    assert dossier["synthesis"]["escalation_required"] is False