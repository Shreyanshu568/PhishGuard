# PhishGuard — Phishing URL & Message Forensics Tool

PhishGuard is a modular Python-based cybersecurity tool that analyzes suspicious URLs, shortened links, and email/SMS messages to identify phishing indicators. It produces an explainable **0–100 risk score** mapped to **MITRE ATT&CK T1566 (Phishing)** through both a CLI interface and a FastAPI-powered dark-mode web UI.

## Features

- **IP & Obfuscation Checks:** Flags raw IPv4 hosts, unencrypted `http://` links, high-risk TLDs (e.g., `.xyz`, `.top`), and `@` symbol redirection tricks.
- **Typosquatting Detection:** Compares target domains against trusted banking and enterprise domains using `difflib.SequenceMatcher` similarity scoring.
- **Live Redirect Tracing:** Expands shortened URLs (e.g., `bit.ly`) via `requests` HEAD redirects to inspect the true destination.
- **Message & Keyword Analysis:** Extracts embedded URLs from raw SMS/email text using regex and detects social-engineering urgency phrases.
- **Dual Interface:** Use it directly in the terminal (`main.py`) or via the custom vanilla HTML/CSS/JS web dashboard (`app.py`).

## Project Structure

```text
PhishGuard/
├── scanner.py
├── main.py
├── app.py
├── index.html
├── style.css
├── script.js
├── requirements.txt
└── .gitignore
```

## Setup & Usage

1. **Clone the repository and install dependencies:**
   ```bash
   git clone <your-repo-url>
   cd PhishGuard
   pip install -r requirements.txt
   ```

2. **Run the Web UI (FastAPI):**
   ```bash
   uvicorn app:app --reload
   ```
   Open `http://127.0.0.1:8000` in your browser.

3. **Run the CLI Tool:**
   ```bash
   python main.py
   ``` 