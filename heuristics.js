// heuristics.js - Deterministic Cyber-Forensics Scanner for PhishLens AI

const SUSPICIOUS_TLDS = new Set([
  'vip', 'xyz', 'cc', 'top', 'support', 'tk', 'ml', 'cf', 'gq', 'ga',
  'click', 'live', 'work', 'rest', 'ru', 'buzz', 'site', 'tech', 'space',
  'link', 'online', 'loan', 'fun', 'cam', 'date', 'icu', 'cn', 'bid'
]);

const DYNAMIC_DNS_DOMAINS = [
  'duckdns.org', 'ddns.net', 'no-ip.com', 'no-ip.org', 'hopto.org',
  'zapto.org', 'sytes.net', 'ngrok-free.app', 'ngrok.io',
  'trycloudflare.com', 'workers.dev', 'pages.dev'
];

const TRUSTED_DOMAINS = new Set([
  'google.com', 'accounts.google.com', 'apple.com', 'amazon.com',
  'uber.com', 'help.uber.com', 'netflix.com', 'paypal.com',
  'slack.com', 'linkedin.com', 'github.com', 'microsoft.com',
  'delta.com', 'hdfcbank.com', 'icicibank.com', 'sbi.co.in',
  'idfcfirstbank.com', 'chase.com', 'parivahan.gov.in', 'echallan.parivahan.gov.in'
]);

const BRAND_KEYWORDS = [
  { name: 'USPS', regex: /\b(usps|postal|post office)\b/i },
  { name: 'India Post', regex: /\b(india post|indiapost)\b/i },
  { name: 'FedEx', regex: /\b(fedex|fedx)\b/i },
  { name: 'DHL', regex: /\b(dhl)\b/i },
  { name: 'HDFC', regex: /\b(hdfc)\b/i },
  { name: 'ICICI', regex: /\b(icici)\b/i },
  { name: 'IDFC', regex: /\b(idfc)\b/i },
  { name: 'SBI', regex: /\b(sbi|state bank)\b/i },
  { name: 'Chase', regex: /\b(chase)\b/i },
  { name: 'PayPal', regex: /\b(paypal|paypa1)\b/i },
  { name: 'Apple', regex: /\b(apple|icloud|appleid)\b/i },
  { name: 'Amazon', regex: /\b(amazon|arnazon)\b/i },
  { name: 'Netflix', regex: /\b(netflix|netfIix)\b/i },
  { name: 'IRS', regex: /\b(irs|internal revenue service)\b/i },
  { name: 'Vahan / eChallan', regex: /\b(vahan|parivahan|echallan|e-challan|traffic challan|rto)\b/i },
  { name: 'Binance', regex: /\b(binance)\b/i },
  { name: 'WhatsApp', regex: /\b(whatsapp|wa gold)\b/i }
];

const TRIGGER_PATTERNS = [
  {
    trigger: 'Credential Harvesting',
    regex: /(enter upi pin|enter pin|verify password|submit documents|mandatory pan kyc|update kyc|kyc suspended|update payment info|direct deposit details|unlock identity|verify your apple id|connect your (trust)?wallet|download apk|verify account to avoid lock)/i,
    explanation: 'Attempts to coax sensitive credentials, banking PINs, or KYC details out of the recipient.'
  },
  {
    trigger: 'False Urgency',
    regex: /(immediately|within 12h|within 24 hours|within 24h|account is (blocked|suspended|on hold)|prevent termination|avoid penalty|unauthorized login attempts|action required|expires in 10 minutes|unclaimed federal tax refund|challan.*generated)/i,
    explanation: 'Creates an artificial time crunch or legal/financial penalty threat to induce hasty clicks.'
  },
  {
    trigger: 'Authority Impersonation',
    regex: /(usps alert|amazon hr team|hdfc netbanking|payment alert: you have received|internal revenue service|apple support alert|chase fraud alert|geeksquad invoice|binance notification|exclusive binance|traffic challan|vahan.*challan)/i,
    explanation: 'Misuses a recognized enterprise or government identity to establish counterfeit trust.'
  },
  {
    trigger: 'Unrealistic Incentive',
    regex: /(earn \$\d+[\s\S]*daily|won 0\.\d+ btc|cash prize from|unclaimed.*tax refund of \$\d+|exclusive.*airdrop|won \$\d+)/i,
    explanation: 'Promises unearned cash prizes, cryptocurrency airdrops, or easy high-paying tasks.'
  }
];

const LEGIT_CUES = [
  /never share (your )?code/i,
  /will never (call or )?message to ask/i,
  /if this was you, no action is needed/i,
  /if not done by you, forward this sms/i,
  /review your recent active sessions/i,
  /in the amazon app/i,
  /in the uber app/i,
  /in the fly delta app/i,
  /(credited with|debited from|debited with)\s*(rs\.?|inr|\$)/i,
  /\ba\/c\s*[x*\d]{4,}\b/i,
  /\b(neft|imps|rtgs|upi)\/[a-z0-9]+/i,
  /\b(new|avl|available)\s*bal(ance)?\s*:/i
];

function extractUrls(text) {
  const urlRegex = /(?:https?:\/\/|www\.)[^\s<>"'{}|\\^`]+|\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|vip|xyz|cc|top|site|tech|buzz|gov|online|link|app|io|co|in|dev)(?:\/[^\s<>"'{}|\\^`]*)?\b/gi;
  const matches = text.match(urlRegex) || [];
  return [...new Set(matches.map(m => m.replace(/[.,;:!?)]+$/, '')))];
}

function analyzeUrl(rawUrl, text) {
  let cleanUrl = rawUrl;
  if (!cleanUrl.startsWith('http://') && !cleanUrl.startsWith('https://')) {
    cleanUrl = 'http://' + cleanUrl;
  }

  let hostname = '';
  try {
    const parsed = new URL(cleanUrl);
    hostname = parsed.hostname.toLowerCase();
  } catch {
    hostname = cleanUrl.replace(/https?:\/\//i, '').split('/')[0].toLowerCase();
  }

  const parts = hostname.split('.');
  const tld = parts[parts.length - 1];

  let status = 'SAFE';
  let reason = 'Standard legitimate web link';

  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname)) {
    status = 'MALICIOUS';
    reason = 'Raw IP address host bypassing DNS inspection';
    return { url: rawUrl, hostname, status, reason };
  }

  const isTrusted = Array.from(TRUSTED_DOMAINS).some(
    trusted => hostname === trusted || hostname.endsWith('.' + trusted)
  );

  // Check abused dynamic DNS / free subdomain hosting providers
  const matchedDynDns = DYNAMIC_DNS_DOMAINS.find(
    d => hostname === d || hostname.endsWith('.' + d)
  );
  if (matchedDynDns && !isTrusted) {
    status = 'MALICIOUS';
    reason = `Free dynamic DNS or disposable subdomain provider (${matchedDynDns}) commonly abused in smishing campaigns`;
  }

  if (SUSPICIOUS_TLDS.has(tld) && !isTrusted) {
    status = 'MALICIOUS';
    reason = `High-risk abusive top-level domain (.${tld}) commonly used in phishing kits`;
  }

  const brandMentioned = BRAND_KEYWORDS.find(b => b.regex.test(text));
  if (brandMentioned && !isTrusted) {
    const brandName = brandMentioned.name.toLowerCase();
    const domainContainsBrand =
      hostname.includes(brandName) ||
      hostname.includes('vahan') ||
      hostname.includes('echalan') ||
      hostname.includes('echallan') ||
      hostname.includes('parivahan') ||
      hostname.includes('netfiix') ||
      hostname.includes('paypa1') ||
      hostname.includes('arnazon') ||
      hostname.includes('fedx');

    if (domainContainsBrand) {
      status = 'MALICIOUS';
      reason = `Spoofed lookalike domain impersonating ${brandMentioned.name} (${hostname})`;
    }
  }

  if (rawUrl.toLowerCase().includes('.apk')) {
    status = 'MALICIOUS';
    reason = 'Direct link to unverified Android Application Package (potential mobile trojan)';
  }

  if (/bit\.ly|tinyurl\.com|t\.me|wa\.me|goo\.gl|cutt\.ly/i.test(hostname)) {
    if (status !== 'MALICIOUS') {
      status = 'SUSPICIOUS';
      reason = 'URL shortener obscuring final destination and payload';
    }
  }

  if (isTrusted && status !== 'MALICIOUS') {
    status = 'SAFE';
    reason = `Verified official domain (${hostname})`;
  }

  return { url: rawUrl, hostname, status, reason };
}

function runHeuristicScan(text) {
  if (!text || typeof text !== 'string') {
    text = '';
  }

  const urls = extractUrls(text);
  const urlXray = urls.map(u => analyzeUrl(u, text));
  const highlights = [];
  let riskScore = 10;

  urlXray.forEach(x => {
    if (x.status === 'MALICIOUS') {
      riskScore += 55;
      highlights.push({
        exact_substring: x.url,
        trigger: 'Spoofed Domain',
        explanation: x.reason
      });
    } else if (x.status === 'SUSPICIOUS') {
      riskScore += 25;
      highlights.push({
        exact_substring: x.url,
        trigger: 'Spoofed Domain',
        explanation: x.reason
      });
    }
  });

  TRIGGER_PATTERNS.forEach(rule => {
    const match = text.match(rule.regex);
    if (match) {
      const exactSubstring = match[0];
      if (!highlights.some(h => h.exact_substring.toLowerCase() === exactSubstring.toLowerCase())) {
        highlights.push({
          exact_substring: exactSubstring,
          trigger: rule.trigger,
          explanation: rule.explanation
        });
      }

      if (rule.trigger === 'Credential Harvesting') riskScore += 35;
      if (rule.trigger === 'False Urgency') riskScore += 25;
      if (rule.trigger === 'Authority Impersonation') riskScore += 20;
      if (rule.trigger === 'Unrealistic Incentive') riskScore += 30;
    }
  });

  const phoneMatch = text.match(/\+?1?[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/);
  if (phoneMatch && /geeksquad|invoice|renewed|charge|call.*desk/i.test(text)) {
    riskScore += 40;
    if (!highlights.some(h => h.exact_substring === phoneMatch[0])) {
      highlights.push({
        exact_substring: phoneMatch[0],
        trigger: 'Authority Impersonation',
        explanation: 'Phantom support telephone desk designed to install Remote Access Trojans.'
      });
    }
  }

  let legitCueCount = 0;
  LEGIT_CUES.forEach(cue => {
    if (cue.test(text)) {
      legitCueCount++;
      riskScore -= 15;
    }
  });

  // Passive transactional receipts with no URLs and no credential demands are safe
  if (urls.length === 0 && legitCueCount > 0 && !/upi pin|otp|kyc|password|cvv/i.test(text)) {
    riskScore = Math.min(riskScore, 12);
    highlights.length = 0;
  }

  if (/upi pin/i.test(text)) {
    riskScore = Math.max(riskScore, 95);
  }

  riskScore = Math.max(2, Math.min(98, riskScore));

  let verdict = 'SAFE';
  if (riskScore >= 70) {
    verdict = 'HIGH-RISK SCAM';
  } else if (riskScore >= 35) {
    verdict = 'SUSPICIOUS';
  }

  let summary = '';
  if (verdict === 'HIGH-RISK SCAM') {
    summary = `Forensic analysis identified high-risk indicators: ${highlights.map(h => h.trigger).filter((v, i, a) => a.indexOf(v) === i).join(', ') || 'anomalous patterns'}. Do not click links or provide credentials.`;
  } else if (verdict === 'SUSPICIOUS') {
    summary = 'Message displays elevated caution flags such as urgency or unverified external links. Verify independently with official channels before proceeding.';
  } else {
    summary = 'No phishing URLs, credential requests, or actionable social-engineering traps detected. Standard informational message.';
  }

  return {
    risk_score: riskScore,
    verdict,
    summary,
    highlights,
    url_xray: urlXray
  };
}

module.exports = {
  runHeuristicScan,
  extractUrls,
  analyzeUrl
};