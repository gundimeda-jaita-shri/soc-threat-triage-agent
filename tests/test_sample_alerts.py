import src.gemini_analyst as gemini_analyst
from src.pipeline import ThreatTriagePipeline
from src.sample_alerts import SAMPLE_ALERTS, get_alert_by_label


def test_sample_alerts_structure_and_lookup():
    assert len(SAMPLE_ALERTS) >= 5
    first = SAMPLE_ALERTS[0]
    fetched = get_alert_by_label(first["label"])
    assert fetched["id"] == first["id"]

    fallback = get_alert_by_label("Non-Existent Preset Label")
    assert fallback["id"] == first["id"]


def test_all_sample_alerts_run_through_pipeline(monkeypatch):
    monkeypatch.setattr(gemini_analyst, "GEMINI_API_KEY", "")
    pipeline = ThreatTriagePipeline()

    for alert in SAMPLE_ALERTS:
        dossier = pipeline.run_triage(alert["log_text"], alert_id=alert["id"])
        assert dossier["alert_id"] == alert["id"]
        assert dossier["ml_assessment"]["category"] == alert["category"]