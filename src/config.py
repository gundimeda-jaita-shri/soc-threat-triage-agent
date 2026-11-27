import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODEL_DIR = BASE_DIR / "models"

DATA_PATH = DATA_DIR / "sample_threats.csv"
VECTORIZER_PATH = MODEL_DIR / "tfidf_vectorizer.joblib"
CLASSIFIER_PATH = MODEL_DIR / "threat_classifier.joblib"

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()

APP_TITLE = "Autonomous SOC Threat Triage Workbench"
APP_SUBTITLE = "Deterministic IOC Extraction, Statistical Risk Scoring, MITRE ATT&CK Enrichment, and Executive Incident Synthesis"