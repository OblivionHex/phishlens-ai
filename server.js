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

// API: Scan text / URL with Gemini + Heuristic Fallback
app.post('/api/scan', async (req, res) => {
  const { text } = req.body;
  if (!text || typeof text !== 'string' || text.trim() === '') {
    return res.status(400).json({ error: 'Input text is required for analysis.' });
  }

  let result = null;
  let usedGemini = false;

  // Try Gemini AI if available
  if (ai && process.env.GEMINI_API_KEY) {
    try {
      const prompt = `You are PhishLens AI, an advanced cybersecurity forensic scanner and threat intelligence engine.
Analyze the following suspicious message or URL for phishing, social engineering, credential harvesting, fake invoices, malicious URLs, and brand impersonation.

Message / URL:
"""
${text}
"""

Return a JSON object (strictly valid JSON, no markdown code blocks outside JSON or explanatory text) with the following structure:
{
  "risk_score": <integer between 0 and 100>,
  "verdict": "<SAFE or SUSPICIOUS or HIGH-RISK SCAM>",
  "summary": "<concise professional executive summary of threats detected>",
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
        result = parsed;
        usedGemini = true;
      }
    } catch (err) {
      console.warn('Gemini AI analysis failed, falling back to heuristic engine:', err.message);
    }
  }

  // Fallback to heuristic scan if Gemini failed or key not present
  if (!result) {
    result = runHeuristicScan(text);
  }

  // Save scan to database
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

    // Return updated leaderboard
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

