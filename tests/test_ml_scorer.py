from src.ml_scorer import ThreatMLScorer


def test_predict_high_severity_ransomware():
    scorer = ThreatMLScorer()
    sample = "Volume shadow copies deleted via vssadmin.exe followed by mass encryption with .locked extension."
    result = scorer.predict_threat(sample, ioc_count=2)

    assert result["category"] == "Ransomware"
    assert result["severity"] == "High"
    assert result["risk_score"] >= 75
    assert 0.0 < result["confidence"] <= 100.0


def test_predict_benign_operational():
    scorer = ThreatMLScorer()
    sample = "Routine Windows Update service downloaded signed cumulative patch from official Microsoft CDN."
    result = scorer.predict_threat(sample, ioc_count=0)

    assert result["category"] == "Benign_Operational"
    assert result["severity"] == "Low"
    assert result["risk_score"] < 40


def test_predict_empty_input():
    scorer = ThreatMLScorer()
    result = scorer.predict_threat("")

    assert result["risk_score"] == 0
    assert result["severity"] == "Low"
    assert result["class_probabilities"] == {}