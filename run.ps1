$ErrorActionPreference = "Stop"

if (-not (Test-Path ".venv") -and -not (Test-Path "venv")) {
    python -m venv venv
}

$VenvPython = if (Test-Path ".\venv\Scripts\python.exe") { ".\venv\Scripts\python.exe" } else { ".\.venv\Scripts\python.exe" }

& $VenvPython -m pip install --upgrade pip -q
& $VenvPython -m pip install -r requirements.txt -q
& $VenvPython -m streamlit run app.py