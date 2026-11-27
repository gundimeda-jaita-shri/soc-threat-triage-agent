import json

from src.report_exporter import export_dossier_json, export_dossier_markdown


def test_export_dossier_json_and_markdown_malicious():
    sample_dossier = {
        "alert_id": "INC-2026-0042",
        "timestamp_utc": "2026-11-27 12:00:00 UTC",
        "processing_time_ms": 14.2,
        "raw_log": "Shadow copies deleted via vssadmin.exe; outbound C2 to 185.220.101.42",
        "iocs": {
            "ipv4": ["185.220.101.42"],
            "domains": [],
            "urls": [],
            "md5": [],
            "sha256": [],
            "cves": [],
        },
        "total_iocs": 1,
        "ml_assessment": {
            "category": "Ransomware",
            "severity": "High",
            "risk_score": 92,
            "confidence": 97.4,
        },
        "mitre_techniques": [
            {
                "technique_id": "T1486",
                "name": "Data Encrypted for Impact",
                "tactic": "Impact",
                "mitigation": "Isolate host immediately.",
            }
        ],
        "synthesis": {
            "executive_summary": "Confirmed ransomware pre-encryption behavior.",
            "threat_hypothesis": "Adversary inhibited system recovery prior to payload deployment.",
            "containment_steps": ["Isolate host from network", "Block 185.220.101.42 at firewall"],
            "escalation_required": True,
            "analysis_mode": "Deterministic Offline Fallback",
        },
    }

    json_output = export_dossier_json(sample_dossier)
    parsed = json.loads(json_output)
    assert parsed["alert_id"] == "INC-2026-0042"
    assert parsed["ml_assessment"]["risk_score"] == 92

    md_output = export_dossier_markdown(sample_dossier)
    assert "# SOC INCIDENT TRIAGE DOSSIER: INC-2026-0042" in md_output
    assert "`185.220.101.42`" in md_output
    assert "| `T1486` | Data Encrypted for Impact | Impact | Isolate host immediately. |" in md_output
    assert "YES - IMMEDIATE TIER-3 ESCALATION" in md_output


def test_export_dossier_markdown_empty_indicators():
    benign_dossier = {
        "alert_id": "INC-2026-0043",
        "timestamp_utc": "2026-11-27 12:05:00 UTC",
        "processing_time_ms": 4.1,
        "raw_log": "Authorized Nessus vulnerability scan completed.",
        "iocs": {"ipv4": [], "domains": [], "urls": [], "md5": [], "sha256": [], "cves": []},
        "total_iocs": 0,
        "ml_assessment": {
            "category": "Benign_Operational",
            "severity": "Low",
            "risk_score": 12,
            "confidence": 94.0,
        },
        "mitre_techniques": [],
        "synthesis": {
            "executive_summary": "Routine authorized scan.",
            "threat_hypothesis": "Benign administrative activity.",
            "containment_steps": [],
            "escalation_required": False,
            "analysis_mode": "Deterministic Offline Fallback",
        },
    }

    md_output = export_dossier_markdown(benign_dossier)
    assert "No observable network, host, or vulnerability indicators extracted." in md_output
    assert "No adversarial MITRE ATT&CK techniques mapped." in md_output
    assert "NO - STANDARD QUEUE" in md_output