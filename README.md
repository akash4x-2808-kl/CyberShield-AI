# CyberShield AI
**Tagline:** Detect the Threat Before You Trust.

An explainable, multilingual phishing-URL awareness prototype built with Python and Streamlit.

## Features
- URL feature extraction without opening the submitted link
- Random Forest classification and 0–100 model-estimated risk score
- Human-readable caution reasons
- Awareness tips in English, Hindi and Odia
- Session history and risk chart

## Windows 11 + VS Code setup
Open this folder in VS Code, then open Terminal (PowerShell):

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python train_model.py
streamlit run app.py
```

If PowerShell blocks activation, use Command Prompt:
```bat
.venv\Scripts\activate.bat
```

## Use a real dataset before making accuracy claims
Place a properly sourced and licensed CSV at `data/urls.csv` with columns:
- `url`: the URL string
- `label`: `0` for legitimate and `1` for phishing

Then run `python train_model.py` again. Keep a separate untouched test set for final evaluation, and report precision, recall, F1-score, confusion matrix, dataset source/date, and limitations. Do not use the synthetic demo model's score as evidence of real-world accuracy.

## Safety and limitations
- The app never visits or opens submitted URLs.
- A low score does not prove a URL is safe.
- HTTPS does not prove legitimacy.
- This is an educational prototype, not a production security product.
