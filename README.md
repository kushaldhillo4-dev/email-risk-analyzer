# Email Risk Analyzer

A rule-based phishing/scam email checker written in pure Python (no dependencies to run).

## Setup (VS Code)
1. Open this folder in VS Code (File > Open Folder).
2. Terminal > New Terminal, then:
   python -m venv .venv
   .venv\Scripts\activate        (Windows)   |   source .venv/bin/activate   (Mac/Linux)
   pip install -r requirements.txt           (only needed for tests)
3. Run:  python main.py
4. Test: pytest

## Usage
python main.py                    paste an email, finish with END
python main.py --file mail.eml    analyze a downloaded email (Gmail: ⋮ > Download message)
python main.py --file mail.txt --json

## What it checks
- Urgency, sensitive-info, payment, verification, prize and generic-greeting language (whole-word matching)
- Links: http, raw IPs, shorteners, risky domain endings, '@' tricks, punycode, brand look-alikes
- Link text vs real destination mismatch (HTML emails)
- Sender: From vs Reply-To, SPF/DKIM/DMARC failures (.eml files)
- Attachments: risky/archive extensions

## Roadmap
1. Web UI (Streamlit or Flask)
2. Save scan history in SQLite
3. Check URLs with Google Safe Browsing / VirusTotal APIs
4. Scan your inbox over IMAP
5. Train a scikit-learn model on a phishing dataset and combine it with the rules
6. Package it as a Chrome extension or Telegram bot
