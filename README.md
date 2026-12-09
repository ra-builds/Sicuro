# Sicuro? 🛡️

Free, bilingual (Italian/English) web app that helps people check whether a link or an SMS is a scam before clicking.

**Status: beta.** It can be wrong and does not replace common sense.

## How it works
- Paste a link or a whole message. The app finds the links inside it.
- Only the links (never the message text) are checked with VirusTotal.
- Result: 🔴 dangerous, 🟡 unknown or hidden destination, 🟢 no known problems (never a guarantee).

## Limitations
- Brand-new scam sites are often unknown to VirusTotal, so a 🟡 result is common.
- A 🟢 result does NOT mean a site is safe.
- It does not check phone numbers, IBANs or images yet.
- Free VirusTotal API: 4 requests/minute, 500/day. Non-commercial use only.

## Run locally
    python -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    cp .streamlit/secrets.toml.example .streamlit/secrets.toml
    (edit secrets.toml and put your own key)
    streamlit run app.py

## Tests
    pip install pytest
    python -m pytest -q
    python tests/run_testset.py

## Secrets
The VirusTotal key lives ONLY in .streamlit/secrets.toml (local) or in the Streamlit Cloud "Secrets" settings. Never commit it.
