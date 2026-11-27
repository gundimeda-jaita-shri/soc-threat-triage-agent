from typing import Any, Dict

import joblib

from src.config import CLASSIFIER_PATH, VECTORIZER_PATH

CATEGORY_BASE_RISK = {
    "Ransomware": 92,
    "Command_and_Control": 85,
    "Vulnerability_Exploit": 82,
    "Credential_Harvesting": 78,
    "Phishing": 58,
    "Benign_Operational": 12,
}


class ThreatMLScorer:
    def __init__(self) -> None:
        if not VECTORIZER_PATH.exists() or not CLASSIFIER_PATH.exists():
            raise FileNotFoundError(
                "Trained ML artifacts missing. Run 'python -m scripts.train_classifier' first."
            )
        self.vectorizer = joblib.load(VECTORIZER_PATH)
        self.classifier = joblib.load(CLASSIFIER_PATH)

    def predict_threat(self, log_text: str, ioc_count: int = 0) -> Dict[str, Any]:
        if not log_text or not log_text.strip():
            return {
                "category": "Benign_Operational",
                "confidence": 0.0,
                "risk_score": 0,
                "severity": "Low",
                "class_probabilities": {},
            }

        features = self.vectorizer.transform([log_text])
        probabilities = self.classifier.predict_proba(features)[0]
        classes = self.classifier.classes_

        prob_map = {
            str(label): round(float(prob), 4)
            for label, prob in sorted(zip(classes, probabilities), key=lambda item: item[1], reverse=True)
        }

        top_category = next(iter(prob_map))
        top_confidence = prob_map[top_category]

        base_score = CATEGORY_BASE_RISK.get(top_category, 50)
        ioc_bonus = min(ioc_count * 3, 12) if top_category != "Benign_Operational" else 0
        adjusted_score = min(100, max(0, int(round(base_score * (0.7 + 0.3 * top_confidence) + ioc_bonus))))

        if adjusted_score >= 75:
            severity = "High"
        elif adjusted_score >= 40:
            severity = "Medium"
        else:
            severity = "Low"

        return {
            "category": top_category,
            "confidence": round(top_confidence * 100, 1),
            "risk_score": adjusted_score,
            "severity": severity,
            "class_probabilities": prob_map,
        }