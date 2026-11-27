import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_PATH = BASE_DIR / "data" / "sample_threats.csv"
MODEL_DIR = BASE_DIR / "models"
VECTORIZER_PATH = MODEL_DIR / "tfidf_vectorizer.joblib"
CLASSIFIER_PATH = MODEL_DIR / "threat_classifier.joblib"

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY") or os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL = os.getenv("MODEL_NAME", "gemini-3.5-flash-lite")

APP_TITLE = "National Cyber Threat Triage & SOC Analysis Portal"
APP_SUBTITLE = "Automated Indicator Extraction, Statistical Risk Scoring, and Incident Containment"