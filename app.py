import pandas as pd
import streamlit as st

from src.config import GEMINI_API_KEY
from src.pipeline import ThreatTriagePipeline
from src.sample_alerts import SAMPLE_ALERTS, get_alert_by_label
from src.theme import get_custom_css
from src.ui_components import (
    render_executive_brief,
    render_export_controls,
    render_header,
    render_ioc_table,
    render_kpi_strip,
    render_mitre_table,
)

st.set_page_config(
    page_title="Autonomous SOC Threat Triage Agent",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def load_pipeline() -> ThreatTriagePipeline:
    return ThreatTriagePipeline()


def main() -> None:
    if "dossier" not in st.session_state:
        st.session_state["dossier"] = None

    with st.sidebar:
        st.markdown("### Workbench Controls")
        theme_mode = st.radio("Interface Theme", options=["Dark", "Light"], index=0, horizontal=True)

        st.divider()
        st.markdown("### Telemetry Preset")
        preset_labels = ["Custom Manual Entry"] + [a["label"] for a in SAMPLE_ALERTS]
        selected_preset = st.selectbox("Load Sample Incident", options=preset_labels, index=1)

        st.divider()
        st.markdown("### System Status")
        ai_configured = bool(GEMINI_API_KEY and GEMINI_API_KEY != "your_gemini_api_key_here")
        st.caption(f"ML Scoring Engine: Active")
        st.caption(f"MITRE Mapper: Active")
        st.caption(f"Synthesis Mode: {'Gemini API Live' if ai_configured else 'Offline Deterministic Fallback'}")

    st.markdown(get_custom_css(theme_mode), unsafe_allow_html=True)

    render_header(
        title="Autonomous SOC Threat Triage Agent",
        subtitle="Hybrid ML Risk Scoring, IOC Extraction, MITRE ATT&CK Enrichment, and Executive Incident Synthesis",
    )

    pipeline = load_pipeline()

    tab_single, tab_batch = st.tabs(["Single Alert Triage", "Batch Log Triage (CSV)"])

    with tab_single:
        if selected_preset == "Custom Manual Entry":
            default_id = "INC-2026-MANUAL"
            default_text = ""
        else:
            preset_obj = get_alert_by_label(selected_preset)
            default_id = preset_obj["id"]
            default_text = preset_obj["log_text"]

        col_id, col_btn = st.columns([3, 1])
        with col_id:
            alert_id_input = st.text_input("Incident / Alert Identifier", value=default_id)
        with col_btn:
            st.markdown("<div style='height: 1.75rem;'></div>", unsafe_allow_html=True)
            run_clicked = st.button("Execute Threat Triage", type="primary", use_container_width=True)

        log_input = st.text_area(
            "Raw Security Telemetry / SIEM Alert Log",
            value=default_text,
            height=135,
            placeholder="Paste raw EDR, firewall, Sysmon, WAF, or SIEM alert text here...",
        )

        if run_clicked:
            if not log_input.strip():
                st.warning("Provide raw security telemetry before executing triage.")
            else:
                with st.spinner("Executing multi-stage threat triage pipeline..."):
                    st.session_state["dossier"] = pipeline.run_triage(
                        log_text=log_input,
                        alert_id=alert_id_input.strip() or "MANUAL-001",
                    )

        dossier = st.session_state.get("dossier")
        if dossier:
            st.divider()
            render_kpi_strip(dossier)
            st.divider()
            render_executive_brief(dossier)
            st.divider()
            col_left, col_right = st.columns(2)
            with col_left:
                render_ioc_table(dossier.get("iocs", {}))
            with col_right:
                render_mitre_table(dossier.get("mitre_techniques", []))
            st.divider()
            render_export_controls(dossier)

    with tab_batch:
        st.markdown("### Batch Alert Queue Processing")
        st.caption("Upload a CSV file containing a `log_text` column (and optional `alert_id` column) for automated bulk triage.")
        uploaded_file = st.file_uploader("Upload SIEM Alert CSV", type=["csv"])

        if uploaded_file is not None:
            try:
                df_in = pd.read_csv(uploaded_file)
                if "log_text" not in df_in.columns:
                    st.error("CSV must include a `log_text` column.")
                else:
                    if st.button("Run Batch Triage", type="primary"):
                        results = []
                        progress = st.progress(0)
                        total_rows = len(df_in)
                        for idx, row in df_in.iterrows():
                            aid = str(row.get("alert_id", f"BATCH-{idx + 1:03d}"))
                            res = pipeline.run_triage(str(row["log_text"]), alert_id=aid)
                            results.append({
                                "Alert ID": res["alert_id"],
                                "Category": res["ml_assessment"]["category"],
                                "Severity": res["ml_assessment"]["severity"],
                                "Risk Score": res["ml_assessment"]["risk_score"],
                                "Confidence (%)": res["ml_assessment"]["confidence"],
                                "IOCs": res["total_iocs"],
                                "Escalation": "Yes" if res["synthesis"]["escalation_required"] else "No",
                                "Executive Summary": res["synthesis"]["executive_summary"],
                            })
                            progress.progress((idx + 1) / max(total_rows, 1))

                        df_out = pd.DataFrame(results)
                        st.dataframe(df_out, use_container_width=True, hide_index=True)
                        st.download_button(
                            label="Download Batch Triage Results (CSV)",
                            data=df_out.to_csv(index=False),
                            file_name="batch_triage_results.csv",
                            mime="text/csv",
                        )
            except Exception as exc:
                st.error(f"Failed to parse uploaded CSV: {exc}")


if __name__ == "__main__":
    main()