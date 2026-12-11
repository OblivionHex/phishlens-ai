// server.js - PhishLens AI Backend
const express = require('express');
const { DatabaseSync } = require('node:sqlite');
const fs = require('fs');
const path = require('path');
const { GoogleGenAI } = require('@google/genai');
const { runHeuristicScan } = require('./heuristics');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Ensure data directory exists
const dataDir = process.env.DATA_DIR || path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

// Initialize SQLite database using built-in node:sqlite DatabaseSync
const dbPath = path.join(dataDir, 'phishlens.db');
const db = new DatabaseSync(dbPath);

// Run schema.sql to initialize tables and seed data
try {
  const schemaSql = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
  db.exec(schemaSql);
  console.log('Database initialized and seeded successfully.');
} catch (err) {
  console.error('Error initializing database schema:', err);
}

// Initialize Gemini Client if API key is present
let ai = null;
if (process.env.GEMINI_API_KEY) {
  try {
    ai = new GoogleGenAI();
    console.log('GoogleGenAI client initialized.');
  } catch (err) {
    console.error('Failed to initialize GoogleGenAI:', err);
  }
}

// Helper to get meta values
function getMeta(key, defaultVal) {
  const stmt = db.prepare('SELECT value FROM meta WHERE key = ?');
  const row = stmt.get(key);
  return row ? row.value : defaultVal;
}

// Helper to increment meta values
function incrementMeta(key, amount = 1) {
  const current = parseInt(getMeta(key, '0'), 10);
  const updated = current + amount;
  const stmt = db.prepare('INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)');
  stmt.run(key, updated.toString());
  return updated;
}

// Post-processing calibration: fuse heuristics and prevent false positives on passive alerts
function calibrateResult(text, result, heuristicResult) {
  // Ensure any URLs caught by heuristics appear in url_xray
  if ((!Array.isArray(result.url_xray) || result.url_xray.length === 0) && heuristicResult.url_xray.length > 0) {
    result.url_xray = heuristicResult.url_xray;
  }

  // Strip masked account numbers and NEFT/IMPS/UPI reference IDs before checking for callback phone numbers
  const strippedForPhone = text
    .replace(/\bA\/c\s*[X*\d]+/gi, '')
    .replace(/\b(?:NEFT|IMPS|RTGS|UPI)\/[A-Z0-9]+/gi, '');

  const hasUrl = (result.url_xray && result.url_xray.length > 0) || /(https?:\/\/|www\.|\.[a-z]{2,}\/)/i.test(text);
  const hasPhone = /(?:\+?\d[\d\s-]{8,}\d)/.test(strippedForPhone);
  const hasActionDemand = /\b(otp|pin|cvv|password|kyc|suspend|suspended|blocked|verify|click|link|install|apk|update now|call|customer care|claim|refund|prize|airdrop|challan|penalty)\b/i.test(text);

  // If deterministic heuristics found a high-confidence threat (e.g., dynamic DNS or UPI PIN), enforce floor
  if (heuristicResult.risk_score >= 85 && result.risk_score < heuristicResult.risk_score) {
    result.risk_score = heuristicResult.risk_score;
    result.verdict = 'HIGH-RISK SCAM';
  }

  // If message has NO URL, NO callback phone number, and NO action/credential demand, cap as SAFE
  if (!hasUrl && !hasPhone && !hasActionDemand && result.risk_score > 20) {
    result.risk_score = 10;
    result.verdict = 'SAFE';
    result.highlights = [];
    result.summary = 'Passive informational notification with no URLs, callback numbers, or credential/action requests. No phishing attack vector present.';
  }

  return result;
}

// API: Get Global Stats
app.get('/api/stats', (req, res) => {
  try {
    const total_scans = parseInt(getMeta('total_scans', '1428'), 10);
    const threats_blocked = parseInt(getMeta('threats_blocked', '912'), 10);
    const blitz_runs = parseInt(getMeta('blitz_runs', '350'), 10);
    res.json({ total_scans, threats_blocked, blitz_runs });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// API: Scan text / URL with Gemini + Heuristic Hybrid Calibration
app.post('/api/scan', async (req, res) => {
  const { text } = req.body;
  if (!text || typeof text !== 'string' || text.trim() === '') {
    return res.status(400).json({ error: 'Input text is required for analysis.' });
  }

  const heuristicResult = runHeuristicScan(text);
  let result = null;
  let usedGemini = false;

  if (ai && process.env.GEMINI_API_KEY) {
    try {
      const prompt = `You are PhishLens AI, an objective cybersecurity forensic scanner and threat intelligence engine.
Evaluate the following message or URL to determine whether it is benign/legitimate or a phishing, smishing, or social-engineering threat.

CALIBRATION & FALSE-POSITIVE RULES:
- Legitimate transactional alerts (bank credit/debit SMS, NEFT/IMPS/UPI confirmations, order receipts) routinely include masked account numbers (e.g., XXXXXXXX4528), bank signatures, and clearing/UTR reference IDs. Do NOT classify standard transactional metadata as "Authority Impersonation" or "False Urgency" on its own.
- A phishing/smishing attack requires an actionable attack vector: a suspicious URL/domain, a callback phone number, a request to share an OTP/PIN/CVV/KYC details, or pressure to click, install, or pay immediately.
- If a message is a passive notification with NO URLs, NO callback phone numbers, and NO call to action requesting user input or payment, classify it as SAFE with a risk_score between 0 and 15 and an empty highlights array.

Message / URL:
"""
${text}
"""

Return a JSON object (strictly valid JSON, no markdown code blocks outside JSON or explanatory text) with the following structure:
{
  "risk_score": <integer between 0 and 100>,
  "verdict": "<SAFE or SUSPICIOUS or HIGH-RISK SCAM>",
  "summary": "<concise professional executive summary of findings>",
  "highlights": [
    {
      "exact_substring": "<exact text fragment from message that is suspicious>",
      "trigger": "<category like Spoofed Domain, False Urgency, Credential Harvesting, Authority Impersonation, Unrealistic Incentive>",
      "explanation": "<detailed reason why this fragment is dangerous>"
    }
  ],
  "url_xray": [
    {
      "url": "<extracted url>",
      "hostname": "<hostname>",
      "status": "<SAFE or SUSPICIOUS or MALICIOUS>",
      "reason": "<forensic analysis of the URL>"
    }
  ]
}`;

      const response = await ai.models.generateContent({
        model: 'gemini-3.5-flash-lite',
        contents: prompt,
        config: {
          responseMimeType: 'application/json'
        }
      });

      const responseText = response.text;
      const parsed = JSON.parse(responseText);
      if (parsed && typeof parsed.risk_score === 'number') {
        result = calibrateResult(text, parsed, heuristicResult);
        usedGemini = true;
      }
    } catch (err) {
      console.warn('Gemini AI analysis failed, falling back to heuristic engine:', err.message);
    }
  }

  if (!result) {
    result = heuristicResult;
  }

  try {
    const stmt = db.prepare(`
      INSERT INTO scans (input_text, risk_score, verdict, summary, raw_response)
      VALUES (?, ?, ?, ?, ?)
    `);
    stmt.run(
      text,
      result.risk_score,
      result.verdict,
      result.summary,
      JSON.stringify(result)
    );

    incrementMeta('total_scans', 1);
    if (result.risk_score >= 50) {
      incrementMeta('threats_blocked', 1);
    }
  } catch (err) {
    console.error('Failed to save scan record:', err);
  }

  res.json({
    ...result,
    engine: usedGemini ? 'Gemini 2.5 Flash + Heuristics' : 'Deterministic Heuristics Engine'
  });
});

// API: Get 60s Blitz Cards
app.get('/api/blitz/cards', (req, res) => {
  try {
    const stmt = db.prepare('SELECT * FROM blitz_cards ORDER BY RANDOM()');
    const cards = stmt.all();
    res.json(cards);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// API: Submit Blitz Score to Leaderboard
app.post('/api/blitz/submit', (req, res) => {
  const { handle, score, accuracy } = req.body;
  if (!handle || score === undefined || accuracy === undefined) {
    return res.status(400).json({ error: 'Handle, score, and accuracy are required.' });
  }

  try {
    const cleanHandle = String(handle).trim().substring(0, 30) || 'Anonymous Defender';
    const numScore = parseInt(score, 10) || 0;
    const numAcc = parseFloat(accuracy) || 0.0;

    const stmt = db.prepare(`
      INSERT INTO leaderboard (handle, score, accuracy)
      VALUES (?, ?, ?)
    `);
    stmt.run(cleanHandle, numScore, numAcc);

    incrementMeta('blitz_runs', 1);

    const lbStmt = db.prepare(`
      SELECT handle, score, accuracy, created_at
      FROM leaderboard
      ORDER BY score DESC, accuracy DESC, created_at ASC
      LIMIT 10
    `);
    const leaderboard = lbStmt.all();
    res.json({ success: true, leaderboard });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// API: Get Leaderboard
app.get('/api/leaderboard', (req, res) => {
  try {
    const stmt = db.prepare(`
      SELECT handle, score, accuracy, created_at
      FROM leaderboard
      ORDER BY score DESC, accuracy DESC, created_at ASC
      LIMIT 10
    `);
    const leaderboard = stmt.all();
    res.json(leaderboard);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`PhishLens AI server running at http://0.0.0.0:${PORT}`);
});