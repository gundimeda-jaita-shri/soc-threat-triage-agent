import json
from typing import Any, Dict, List

from google import genai
from google.genai import types

from src.config import GEMINI_API_KEY, GEMINI_MODEL

SYSTEM_INSTRUCTION = """You are a senior Tier-3 Security Operations Center (SOC) Incident Commander.
Analyze the provided security alert, extracted Indicators of Compromise (IOCs), statistical ML classification, and MITRE ATT&CK mappings.
Produce a concise, objective, government-grade triage assessment without speculation, filler, or emojis.
Return strictly valid JSON matching the requested schema."""


def _build_fallback_analysis(
    ml_result: Dict[str, Any],
    iocs: Dict[str, List[str]],
    mitre_techniques: List[Dict[str, Any]],
) -> Dict[str, Any]:
    category = ml_result.get("category", "Unknown")
    severity = ml_result.get("severity", "Low")
    risk_score = ml_result.get("risk_score", 0)

    if category == "Benign_Operational":
        return {
            "executive_summary": "Alert telemetry aligns with authorized administrative or routine system activity. No malicious indicators require immediate containment.",
            "threat_hypothesis": "Routine operational baseline event with low adversarial likelihood.",
            "containment_steps": [
                "Verify change management ticket or scheduled maintenance window if applicable.",
                "Close alert as benign operational baseline in SIEM.",
            ],
            "escalation_required": False,
            "analysis_mode": "Deterministic Offline Fallback",
        }

    mitigations = [t["mitigation"] for t in mitre_techniques if t.get("mitigation")]
    ioc_actions = []
    if iocs.get("ipv4") or iocs.get("domains") or iocs.get("urls"):
        ioc_actions.append("Block extracted network indicators (IPs, domains, URLs) at perimeter firewall and secure web gateway.")
    if iocs.get("md5") or iocs.get("sha256"):
        ioc_actions.append("Push extracted file hashes to EDR quarantine blocklist across all endpoints.")

    steps = ioc_actions + mitigations
    if not steps:
        steps = [
            "Isolate affected host from production network segments pending forensic acquisition.",
            "Preserve volatile memory and endpoint security logs for Tier-3 investigation.",
        ]

    return {
        "executive_summary": (
            f"Detected high-confidence {category.replace('_', ' ')} activity "
            f"(Severity: {severity}, Risk Score: {risk_score}/100). Immediate triage and containment controls are advised."
        ),
        "threat_hypothesis": f"Adversarial activity consistent with {category.replace('_', ' ')} tradecraft observed in endpoint/network telemetry.",
        "containment_steps": steps[:5],
        "escalation_required": severity == "High",
        "analysis_mode": "Deterministic Offline Fallback",
    }


def synthesize_triage_report(
    log_text: str,
    iocs: Dict[str, List[str]],
    ml_result: Dict[str, Any],
    mitre_techniques: List[Dict[str, Any]],
) -> Dict[str, Any]:
    if not GEMINI_API_KEY or GEMINI_API_KEY == "your_gemini_api_key_here":
        return _build_fallback_analysis(ml_result, iocs, mitre_techniques)

    prompt_payload = {
        "raw_alert_log": log_text,
        "ml_risk_assessment": {
            "predicted_category": ml_result.get("category"),
            "confidence_percent": ml_result.get("confidence"),
            "risk_score": ml_result.get("risk_score"),
            "severity": ml_result.get("severity"),
        },
        "extracted_iocs": iocs,
        "mapped_mitre_techniques": [
            {"id": t["technique_id"], "name": t["name"], "tactic": t["tactic"]}
            for t in mitre_techniques
        ],
    }

    prompt_text = (
        "Analyze this SOC telemetry package and respond with a JSON object containing exact keys:\n"
        '- "executive_summary" (string, 2-3 sentences)\n'
        '- "threat_hypothesis" (string, 1-2 sentences)\n'
        '- "containment_steps" (array of 3-5 concrete, ordered action strings)\n'
        '- "escalation_required" (boolean)\n\n'
        f"Telemetry:\n{json.dumps(prompt_payload, indent=2)}"
    )

    try:
        client = genai.Client(api_key=GEMINI_API_KEY)
        response = client.models.generate_content(
            model=GEMINI_MODEL,
            contents=prompt_text,
            config=types.GenerateContentConfig(
                system_instruction=SYSTEM_INSTRUCTION,
                temperature=0.2,
                response_mime_type="application/json",
            ),
        )

        parsed = json.loads(response.text)
        return {
            "executive_summary": str(parsed.get("executive_summary", "")).strip(),
            "threat_hypothesis": str(parsed.get("threat_hypothesis", "")).strip(),
            "containment_steps": [str(step).strip() for step in parsed.get("containment_steps", []) if str(step).strip()],
            "escalation_required": bool(parsed.get("escalation_required", ml_result.get("severity") == "High")),
            "analysis_mode": f"Gemini AI Synthesis ({GEMINI_MODEL})",
        }
    except Exception as exc:
        fallback = _build_fallback_analysis(ml_result, iocs, mitre_techniques)
        fallback["analysis_mode"] = f"Fallback Mode (API Unavailable: {type(exc).__name__})"
        return fallback