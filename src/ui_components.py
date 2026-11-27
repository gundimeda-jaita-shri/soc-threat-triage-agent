import html
from typing import Any, Dict, List

import pandas as pd
import streamlit as st

from src.report_exporter import export_dossier_json, export_dossier_markdown


def render_header(title: str, subtitle: str) -> None:
    safe_title = html.escape(title)
    safe_subtitle = html.escape(subtitle)
    st.markdown(
        f"""
        <div class="soc-header-card">
            <div class="soc-classification-bar">OFFICIAL // SECURITY OPERATIONS TRIAGE WORKBENCH</div>
            <h1 class="soc-main-title">{safe_title}</h1>
            <p class="soc-subtitle">{safe_subtitle}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _severity_badge_html(severity: str) -> str:
    normalized = severity.strip().lower()
    badge_class = {
        "high": "badge-high",
        "medium": "badge-medium",
        "low": "badge-low",
    }.get(normalized, "badge-low")
    return f'<span class="soc-badge {badge_class}">{html.escape(severity.upper())}</span>'


def render_kpi_strip(dossier: Dict[str, Any]) -> None:
    ml = dossier.get("ml_assessment", {})
    synthesis = dossier.get("synthesis", {})

    category = str(ml.get("category", "Unknown")).replace("_", " ")
    severity = str(ml.get("severity", "Low"))
    risk_score = ml.get("risk_score", 0)
    confidence = ml.get("confidence", 0.0)
    total_iocs = dossier.get("total_iocs", 0)
    latency = dossier.get("processing_time_ms", 0.0)
    escalation = "REQUIRED" if synthesis.get("escalation_required") else "STANDARD"

    col1, col2, col3, col4, col5 = st.columns(5)

    with col1:
        st.markdown(
            f"""
            <div class="soc-kpi-card">
                <div class="soc-kpi-label">THREAT CLASSIFICATION</div>
                <div class="soc-kpi-value">{html.escape(category)}</div>
                <div class="soc-kpi-meta">Confidence: {confidence}%</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col2:
        st.markdown(
            f"""
            <div class="soc-kpi-card">
                <div class="soc-kpi-label">SEVERITY POSTURE</div>
                <div class="soc-kpi-value">{_severity_badge_html(severity)}</div>
                <div class="soc-kpi-meta">Escalation: {escalation}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col3:
        st.markdown(
            f"""
            <div class="soc-kpi-card">
                <div class="soc-kpi-label">COMPOSITE RISK SCORE</div>
                <div class="soc-kpi-value">{risk_score} / 100</div>
                <div class="soc-kpi-meta">ML + IOC Weighted</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col4:
        st.markdown(
            f"""
            <div class="soc-kpi-card">
                <div class="soc-kpi-label">EXTRACTED IOCS</div>
                <div class="soc-kpi-value">{total_iocs}</div>
                <div class="soc-kpi-meta">Normalized Artifacts</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col5:
        st.markdown(
            f"""
            <div class="soc-kpi-card">
                <div class="soc-kpi-label">TRIAGE LATENCY</div>
                <div class="soc-kpi-value">{latency} ms</div>
                <div class="soc-kpi-meta">End-to-End Pipeline</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def render_executive_brief(dossier: Dict[str, Any]) -> None:
    synthesis = dossier.get("synthesis", {})
    summary = html.escape(synthesis.get("executive_summary", ""))
    hypothesis = html.escape(synthesis.get("threat_hypothesis", ""))
    mode = html.escape(synthesis.get("analysis_mode", ""))
    steps: List[str] = synthesis.get("containment_steps", [])

    st.markdown("### Executive Incident Assessment")
    st.markdown(
        f"""
        <div class="soc-panel">
            <div class="soc-panel-meta">SYNTHESIS ENGINE: {mode} | ALERT ID: {html.escape(dossier.get("alert_id", ""))} | {html.escape(dossier.get("timestamp_utc", ""))}</div>
            <p class="soc-body-text"><strong>Executive Summary:</strong> {summary}</p>
            <p class="soc-body-text"><strong>Threat Hypothesis:</strong> {hypothesis}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("### Prioritized Containment Playbook")
    if steps:
        for idx, step in enumerate(steps, start=1):
            st.markdown(f"**{idx}.** {step}")
    else:
        st.info("No immediate containment actions required for this event.")


def render_ioc_table(iocs: Dict[str, List[str]]) -> None:
    st.markdown("### Extracted Indicators of Compromise (IOCs)")
    rows = []
    label_map = {
        "ipv4": "IPv4 Address",
        "domains": "Domain Name",
        "urls": "URL / URI",
        "md5": "MD5 File Hash",
        "sha256": "SHA-256 File Hash",
        "cves": "CVE Identifier",
    }
    for key, display_name in label_map.items():
        for value in iocs.get(key, []):
            rows.append({"Indicator Type": display_name, "Normalized Value": value, "Status": "Refanged & Validated"})

    if rows:
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.caption("No network, file hash, or CVE indicators detected in telemetry.")


def render_mitre_table(techniques: List[Dict[str, Any]]) -> None:
    st.markdown("### MITRE ATT&CK Framework Mapping")
    if techniques:
        rows = [
            {
                "Technique ID": t.get("technique_id", ""),
                "Technique Name": t.get("name", ""),
                "Tactic": t.get("tactic", ""),
                "Recommended Mitigation": t.get("mitigation", ""),
            }
            for t in techniques
        ]
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.caption("No adversarial MITRE ATT&CK techniques mapped for this alert.")


def render_export_controls(dossier: Dict[str, Any]) -> None:
    st.markdown("### Incident Dossier Export")
    alert_id = dossier.get("alert_id", "INCIDENT").replace(" ", "_")

    col1, col2 = st.columns(2)
    with col1:
        st.download_button(
            label="Download Incident Dossier (Markdown)",
            data=export_dossier_markdown(dossier),
            file_name=f"{alert_id}_triage_dossier.md",
            mime="text/markdown",
            use_container_width=True,
        )
    with col2:
        st.download_button(
            label="Download Structured Telemetry (JSON)",
            data=export_dossier_json(dossier),
            file_name=f"{alert_id}_triage_dossier.json",
            mime="application/json",
            use_container_width=True,
        )