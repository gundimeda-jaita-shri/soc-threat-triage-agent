import json
from typing import Any, Dict


def export_dossier_json(dossier: Dict[str, Any]) -> str:
    return json.dumps(dossier, indent=2, ensure_ascii=False)


def export_dossier_markdown(dossier: Dict[str, Any]) -> str:
    alert_id = dossier.get("alert_id", "UNKNOWN")
    timestamp = dossier.get("timestamp_utc", "N/A")
    latency = dossier.get("processing_time_ms", 0)
    raw_log = dossier.get("raw_log", "")

    ml = dossier.get("ml_assessment", {})
    category = str(ml.get("category", "Unknown")).replace("_", " ")
    severity = ml.get("severity", "Low")
    risk_score = ml.get("risk_score", 0)
    confidence = ml.get("confidence", 0.0)

    synthesis = dossier.get("synthesis", {})
    exec_summary = synthesis.get("executive_summary", "No summary available.")
    hypothesis = synthesis.get("threat_hypothesis", "No hypothesis available.")
    containment_steps = synthesis.get("containment_steps", [])
    escalation = "YES - IMMEDIATE TIER-3 ESCALATION" if synthesis.get("escalation_required") else "NO - STANDARD QUEUE"
    analysis_mode = synthesis.get("analysis_mode", "Standard")

    iocs = dossier.get("iocs", {})
    mitre_techniques = dossier.get("mitre_techniques", [])

    lines = [
        f"# SOC INCIDENT TRIAGE DOSSIER: {alert_id}",
        "",
        "## 1. Alert Metadata & Risk Classification",
        f"- **Timestamp (UTC):** {timestamp}",
        f"- **Processing Latency:** {latency} ms",
        f"- **Predicted Threat Category:** {category}",
        f"- **Severity Level:** {severity}",
        f"- **Composite Risk Score:** {risk_score} / 100",
        f"- **Model Confidence:** {confidence}%",
        f"- **Escalation Status:** {escalation}",
        f"- **Synthesis Engine:** {analysis_mode}",
        "",
        "## 2. Executive Incident Brief",
        exec_summary,
        "",
        "### Threat Hypothesis",
        hypothesis,
        "",
        "## 3. Prioritized Containment Playbook",
    ]

    if containment_steps:
        for idx, step in enumerate(containment_steps, start=1):
            lines.append(f"{idx}. {step}")
    else:
        lines.append("No immediate containment actions required.")

    lines.extend([
        "",
        "## 4. Extracted Indicators of Compromise (IOCs)",
    ])

    has_iocs = False
    for ioc_type, values in iocs.items():
        if values:
            has_iocs = True
            formatted_vals = ", ".join(f"`{v}`" for v in values)
            lines.append(f"- **{ioc_type.upper()}:** {formatted_vals}")
    if not has_iocs:
        lines.append("- No observable network, host, or vulnerability indicators extracted.")

    lines.extend([
        "",
        "## 5. MITRE ATT&CK Framework Mapping",
    ])

    if mitre_techniques:
        lines.append("| Technique ID | Technique Name | Tactic | Recommended Mitigation |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for tech in mitre_techniques:
            tid = tech.get("technique_id", "")
            name = tech.get("name", "")
            tactic = tech.get("tactic", "")
            mitigation = tech.get("mitigation", "")
            lines.append(f"| `{tid}` | {name} | {tactic} | {mitigation} |")
    else:
        lines.append("- No adversarial MITRE ATT&CK techniques mapped.")

    lines.extend([
        "",
        "## 6. Raw Telemetry Evidence",
        "```text",
        raw_log,
        "```",
        "",
    ])

    return "\n".join(lines)
