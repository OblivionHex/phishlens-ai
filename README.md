# PhishLens AI

**Autonomous Cyber Forensics & Threat Engine** — a web application that analyzes suspicious SMS messages, emails, job offers, invoices, and URLs using a hybrid **Gemini AI + deterministic heuristics** pipeline.

- **Live App:** [phishlens-ai.embarko.app](https://phishlens-ai.embarko.app)
- **Repository:** [github.com/OblivionHex/phishlens-ai](https://github.com/OblivionHex/phishlens-ai)

## Features

- **Forensic Threat Scanner:** Evaluates pasted messages and URLs for phishing indicators, urgency triggers, brand impersonation, and suspicious domains, returning a `0–100` risk score, executive threat summary, detected red flags, and URL X-Ray domain assessments.
- **Hybrid Neural + Heuristic Engine:** Uses the Google GenAI SDK (`@google/genai`) with structured JSON output for contextual threat analysis and automatically falls back to `heuristics.js` if the API is unavailable or no key is configured.
- **60s Blitz Mode:** Interactive timed phishing-spotting challenge backed by SQLite scenario cards.
- **Live Telemetry & Leaderboard:** Tracks total scans, blocked threats, blitz runs, and top player scores in SQLite.

## Project Structure

```text
phishlens-ai/
├── server.js          # Express server, Gemini AI integration, and REST endpoints
├── heuristics.js      # Deterministic rule-based phishing & URL fallback analyzer
├── schema.sql         # SQLite schema and initial seed data
├── public/            # Frontend UI (Scanner, 60s Blitz, and Leaderboard views)
├── package.json       # Node.js dependencies and start script
├── embarko.json       # Embarko deployment configuration
└── .embarko-base      # Live deployment version tracker
```

## Local Setup

1. **Clone the repository and install dependencies:**
   ```bash
   git clone [https://github.com/OblivionHex/phishlens-ai.git](https://github.com/OblivionHex/phishlens-ai.git)
   cd phishlens-ai
   npm install
   ```

2. **Configure your Gemini API key:**
   Set `GEMINI_API_KEY` in your environment (or a local `.env` file, which is excluded by `.gitignore`). Without `GEMINI_API_KEY`, the server runs using the deterministic heuristics fallback engine.
   ```bash
   export GEMINI_API_KEY="your_gemini_api_key"
   ```

3. **Start the server:**
   ```bash
   npm start
   ```
   The server initializes the SQLite database from `schema.sql` automatically on startup.

## Deployment

Hosted on **Embarko** at [https://phishlens-ai.embarko.app](https://phishlens-ai.embarko.app) with `GEMINI_API_KEY` stored in Embarko project secrets.

## Disclaimer

PhishLens AI is an independent educational and research project demonstrating hybrid AI and heuristic phishing analysis. Verdicts and risk scores are informational estimates only and do not constitute guaranteed security, legal, or financial advice. Do not submit real OTPs, passwords, PINs, or sensitive personal data.