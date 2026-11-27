from pathlib import Path
import re


ROOT_DIR = Path(__file__).resolve().parent.parent


def test_required_repository_artifacts_exist():
    required_paths = [
        "app.py",
        "Dockerfile",
        ".dockerignore",
        ".env.example",
        ".github/workflows/ci.yml",
        ".streamlit/config.toml",
        "CONTRIBUTING.md",
        "README.md",
        "SECURITY.md",
        "requirements.txt",
        "pyproject.toml",
        "data/sample_batch_alerts.csv",
        "models/threat_classifier.joblib",
        "models/tfidf_vectorizer.joblib",
        "scripts/triage_cli.py",
    ]
    for rel_path in required_paths:
        assert (ROOT_DIR / rel_path).exists(), f"Missing required repository artifact: {rel_path}"


def test_env_example_contains_no_real_api_key():
    env_example = (ROOT_DIR / ".env.example").read_text(encoding="utf-8")
    for line in env_example.splitlines():
        stripped = line.strip()
        if stripped.startswith("GEMINI_API_KEY="):
            value = stripped.split("=", 1)[1].strip()
            assert value == "", "GEMINI_API_KEY in .env.example must be blank to prevent secret leaks"


def test_ui_modules_contain_zero_emojis():
    emoji_pattern = re.compile(
        "["
        "\U0001F300-\U0001F9FF"
        "\U00002600-\U000027BF"
        "]+",
        flags=re.UNICODE,
    )
    ui_files = [
        ROOT_DIR / "app.py",
        ROOT_DIR / "src" / "theme.py",
        ROOT_DIR / "src" / "ui_components.py",
        ROOT_DIR / "README.md",
    ]
    for path in ui_files:
        content = path.read_text(encoding="utf-8")
        assert not emoji_pattern.search(content), f"Emoji detected in {path.name}"