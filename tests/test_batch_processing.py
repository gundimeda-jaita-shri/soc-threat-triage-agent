from pathlib import Path

import pandas as pd

import src.gemini_analyst as gemini_analyst
from src.pipeline import ThreatTriagePipeline


def test_sample_batch_csv_end_to_end(monkeypatch):
    monkeypatch.setattr(gemini_analyst, "GEMINI_API_KEY", "")
    csv_path = Path("data/sample_batch_alerts.csv")
    assert csv_path.exists(), "data/sample_batch_alerts.csv must exist"

    df = pd.read_csv(csv_path)
    assert "alert_id" in df.columns
    assert "log_text" in df.columns
    assert len(df) == 6

    pipeline = ThreatTriagePipeline()
    results = []
    for _, row in df.iterrows():
        dossier = pipeline.run_triage(str(row["log_text"]), alert_id=str(row["alert_id"]))
        results.append(dossier)

    assert len(results) == 6
    assert results[0]["alert_id"] == "BATCH-2026-01"
    assert results[0]["ml_assessment"]["category"] == "Ransomware"
    assert results[-1]["ml_assessment"]["category"] == "Benign_Operational"