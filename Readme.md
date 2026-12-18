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
   git clone https://github.com/Shreyanshu568/PhishGuard.git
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

## Screenshots

### 1. Dashboard Overview & Detection Modules

<img width="1896" height="910" alt="Screenshot 2026-12-19 011822" src="https://github.com/user-attachments/assets/fae57162-91f3-44e1-8f6b-13dac3dd1115" />


### 2. URL Scan Report

<img width="1897" height="902" alt="Screenshot 2026-12-19 012000" src="https://github.com/user-attachments/assets/8e60472d-e9a3-448a-92dd-05a64fbd3727" />


### 3. SMS / Message Scan Report

<img width="1896" height="901" alt="Screenshot 2026-12-19 012044" src="https://github.com/user-attachments/assets/f26df579-2349-4147-b6ea-dc03d427ec83" />
