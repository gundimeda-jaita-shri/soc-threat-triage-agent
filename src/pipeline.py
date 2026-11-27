import time
from datetime import datetime, timezone
from typing import Any, Dict

from src.gemini_analyst import synthesize_triage_report
from src.ioc_extractor import count_total_iocs, extract_iocs
from src.mitre_mapper import map_mitre_techniques
from src.ml_scorer import ThreatMLScorer


class ThreatTriagePipeline:
    def __init__(self) -> None:
        self.scorer = ThreatMLScorer()

    def run_triage(self, log_text: str, alert_id: str = "MANUAL-001") -> Dict[str, Any]:
        start_time = time.perf_counter()
        cleaned_log = (log_text or "").strip()

        iocs = extract_iocs(cleaned_log)
        total_iocs = count_total_iocs(iocs)

        ml_result = self.scorer.predict_threat(cleaned_log, ioc_count=total_iocs)
        mitre_techniques = map_mitre_techniques(ml_result["category"], cleaned_log)
        ai_synthesis = synthesize_triage_report(
            log_text=cleaned_log,
            iocs=iocs,
            ml_result=ml_result,
            mitre_techniques=mitre_techniques,
        )

        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 1)

        return {
            "alert_id": alert_id,
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "processing_time_ms": elapsed_ms,
            "raw_log": cleaned_log,
            "iocs": iocs,
            "total_iocs": total_iocs,
            "ml_assessment": ml_result,
            "mitre_techniques": mitre_techniques,
            "synthesis": ai_synthesis,
        }