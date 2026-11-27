# Autonomous SOC Threat Triage Agent

An institutional-grade Security Operations Center (SOC) alert triage workbench that combines deterministic lexical Indicator of Compromise (IOC) extraction, supervised machine learning threat classification, MITRE ATT&CK technique mapping, and structured Gemini AI synthesis with deterministic offline fallback.

---

## System Architecture

The triage pipeline processes raw endpoint, firewall, email gateway, and authentication telemetry through four deterministic and probabilistic stages:

1. **Lexical IOC Extraction (`src/ioc_extractor.py`)**
   - Extracts and deduplicates strict IPv4 addresses, domains, URLs, MD5 hashes, SHA-256 hashes, and CVE identifiers.
   - Automatically normalizes defanged analyst notation (`hxxp://`, `[.]`) while filtering RFC 1918 private address ranges and loopback addresses.
2. **Supervised Threat Scoring (`src/ml_scorer.py`)**
   - Evaluates telemetry using a trained TF-IDF vectorizer and multi-class Logistic Regression classifier (`models/`).
   - Outputs primary threat category (`Ransomware`, `Command_and_Control`, `Credential_Harvesting`, `Phishing`, `Vulnerability_Exploit`, or `Benign_Operational`), class probability distribution, calibrated `0–100` risk score, and severity tier.
3. **MITRE ATT&CK Enrichment (`src/mitre_mapper.py`)**
   - Maps classified threat categories and extracted telemetry indicators to relevant MITRE ATT&CK technique IDs, tactics, and actionable containment controls.
4. **Structured AI Triage Synthesis (`src/gemini_analyst.py`)**
   - Uses `google-genai` structured JSON output (`gemini-2.5-flash`) to generate an executive summary, threat hypothesis, prioritized containment steps, and escalation recommendation.
   - Automatically falls back to a deterministic rule-based synthesis engine when `GEMINI_API_KEY` is unset or offline.

---

## Repository Structure

```text
soc-threat-triage-agent/
├── .github/workflows/ci.yml       # Automated GitHub Actions pytest pipeline
├── .streamlit/config.toml         # Institutional dark slate theme & server config
├── data/
│   └── sample_batch_alerts.csv    # Sample multi-alert telemetry batch for CSV triage
├── models/                        # Serialized TF-IDF vectorizer & classifier artifacts
├── scripts/
│   ├── generate_dataset.py        # Synthetic SOC telemetry dataset generator
│   ├── train_classifier.py        # Model training and evaluation script
│   └── triage_cli.py              # Headless command-line triage runner
├── src/
│   ├── config.py                  # Centralized paths, thresholds, and model settings
│   ├── gemini_analyst.py          # Gemini structured synthesis + offline fallback
│   ├── ioc_extractor.py           # Defanged/strict IOC parser
│   ├── mitre_mapper.py            # MITRE ATT&CK technique and mitigation mapper
│   ├── ml_scorer.py               # Real-time ML inference and risk calibration
│   ├── pipeline.py                # End-to-end ThreatTriagePipeline orchestrator
│   ├── report_exporter.py         # JSON and Markdown incident dossier exporters
│   ├── sample_alerts.py           # Curated realistic SOC alert presets
│   ├── theme.py                   # Government-grade light/dark CSS tokens
│   └── ui_components.py           # Modular Streamlit workbench components
├── tests/                         # Automated unit & integration test suite (22 tests)
├── app.py                         # Main Streamlit SOC Triage Workbench
├── CONTRIBUTING.md                # Development, testing, and UI standards
├── Dockerfile                     # Containerized production deployment
├── pyproject.toml                 # Pytest path and project configuration
├── requirements.txt               # Pinned Python dependencies
└── SECURITY.md                    # Secret management and IOC handling policy