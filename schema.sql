-- PhishLens AI SQLite Database Schema

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  input_text TEXT NOT NULL,
  risk_score INTEGER NOT NULL,
  verdict TEXT NOT NULL,
  summary TEXT,
  raw_response TEXT
);

CREATE TABLE IF NOT EXISTS blitz_cards (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender TEXT NOT NULL,
  category TEXT NOT NULL,
  message TEXT NOT NULL,
  is_scam INTEGER NOT NULL,
  explanation TEXT NOT NULL,
  red_flag TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS leaderboard (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  handle TEXT NOT NULL,
  score INTEGER NOT NULL,
  accuracy REAL NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Initialize global scan stats if not present
INSERT OR IGNORE INTO meta (key, value) VALUES ('total_scans', '1428');
INSERT OR IGNORE INTO meta (key, value) VALUES ('threats_blocked', '912');
INSERT OR IGNORE INTO meta (key, value) VALUES ('blitz_runs', '350');

-- Pre-seed Blitz Cards (20 Realistic Mobile Scenarios)
INSERT OR IGNORE INTO blitz_cards (id, sender, category, message, is_scam, explanation, red_flag) VALUES
(1, 'USPS-Track', 'DELIVERY', 'USPS Alert: Package US92819 cannot be delivered due to incomplete street address and unpaid $2.15 customs fee. Update within 12h: http://usps-redelivery-portal.vip/track', 1, 'Impersonates USPS with an urgent fee request and links to an unofficial .vip domain.', 'Fake urgent fee + Lookalike domain .vip'),
(2, 'Google-Auth', 'LEGIT_OTP', 'G-829104 is your Google verification code. Never share your code with anyone. Google employees will never call or message to ask for this code.', 0, 'Standard legitimate 2FA verification message with clear anti-phishing warning.', 'Official security warning included'),
(3, 'HDFC-Alert', 'BANK', 'URGENT: Your HDFC NetBanking is blocked due to non-submission of Mandatory PAN KYC. Submit documents immediately at http://hdfc-kyc-verify-portal.net to avoid penalty.', 1, 'Banks never threaten immediate account suspension via SMS or use unofficial .net portals.', 'High urgency + Unofficial bank domain'),
(4, 'Telegram-HR', 'JOB', 'Amazon HR Team: We have part-time remote product review positions! Earn $300-$800 daily working 25 mins from home. Add manager on Telegram: @AmazonRecruit2026', 1, 'Classic task-scam / advance-fee job fraud luring victims to Telegram.', 'Unrealistic salary + Recruiter redirects to Telegram'),
(5, 'SBI-UPI', 'BANK', 'Payment Alert: You have received Rs 4,999 cash prize from GPay Rewards. To deposit into your bank account, click link and enter UPI PIN: http://upi-reward-instant.cc', 1, 'Receiving money NEVER requires entering your UPI PIN. Entering PIN will deduct money.', 'Requests UPI PIN to receive money'),
(6, 'Starbucks-Pay', 'TRANSACTION', 'Rs 340.00 debited from A/C XX8821 on 10-DEC at Starbucks Bandra. Available Bal: Rs 18,420. If not done by you, forward this SMS to 567676 to block card.', 0, 'Legitimate transactional debit alert containing masked account number and bank shortcode.', 'Masked account info + Legitimate shortcode'),
(7, 'Netflix-Support', 'SUBSCRIPTION', 'Netflix Notice: We could not process your latest monthly payment. Your account is on hold. Update payment info at http://netfIix-secure-account.com to prevent termination.', 1, 'Lookalike domain uses capital "I" instead of "l" (netfIix) to harvest credit card details.', 'Typosquatting domain + Account termination threat'),
(8, 'Binance-Promo', 'CRYPTO', 'Exclusive Binance VIP Airdrop: You qualified for 0.45 BTC! Claim bonus directly to TrustWallet within 24 hours: http://binance-airdrop-claim.xyz/bonus', 1, 'Fake crypto giveaway requiring users to connect wallets to drain contracts.', 'Unsolicited cryptocurrency giveaway on .xyz domain'),
(9, 'Uber-Rides', 'RECEIPT', 'Your Thursday morning trip with Uber was $16.50. View receipt or rate your driver in the Uber app. Help: help.uber.com', 0, 'Legitimate ride receipt with no phishing link or urgent call to action.', 'References official app and verified help domain'),
(10, 'IRS-Treasury', 'GOV', 'Internal Revenue Service: You have an unclaimed federal tax refund of $1,420.50 pending. Verify direct deposit details immediately: http://irs-tax-refund-gov.com', 1, 'IRS never contacts taxpayers via SMS or text message to issue refunds.', 'Government impersonation via SMS + Fake .com domain'),
(11, 'Slack-Security', 'SECURITY', 'A new sign-in was detected on Slack for user alex@company.com from Chrome on Windows (192.168.1.1). If this was you, no action is needed.', 0, 'Standard informational security alert with no suspicious URLs or credential requests.', 'Informational alert with no pressure to click links'),
(12, 'WhatsApp-Update', 'TECH', 'WhatsApp Gold VIP Edition released! Get animated themes, voice-changer, and view deleted chats. Download APK upgrade now: http://wa-gold-update.buzz/apk', 1, 'Well-known malware campaign disguising trojans as WhatsApp Gold.', 'Encourages downloading sideloaded APK from untrusted source'),
(13, 'Apple-ID', 'ACCOUNT', 'Apple Support Alert: Your Apple ID was locked due to unauthorized login attempts from Moscow, Russia. Unlock identity immediately at http://appleid-support-icloud.tech', 1, 'Scare tactic citing foreign country login and directing to unofficial .tech domain.', 'Scare tactic + Unofficial Apple domain'),
(14, 'PayPal-Auth', 'LEGIT_OTP', 'PayPal: Your security code is 639102. It expires in 10 minutes. Do not share this code with anyone.', 0, 'Legitimate time-bound one-time passcode with clean security advisory.', 'Standard concise OTP message'),
(15, 'GeekSquad-Billing', 'INVOICE', 'GeekSquad Invoice #GS-9921: Your Annual PC Total Defense renewal of $499.00 has been charged. To dispute or cancel, call our toll-free desk immediately: +1-888-555-0182', 1, 'Refund/invoice scam tricking victims into calling fake support agents who install RATs.', 'Phantom invoice designed to trigger urgent phone calls'),
(16, 'Amazon-Shipment', 'DELIVERY', 'Amazon: Your order #114-829103 has shipped. Arriving tomorrow by 8 PM. Track your package in the Amazon app.', 0, 'Official order notification directing user safely to their official mobile app.', 'Directs user to official app with no external links'),
(17, 'FedEx-Notice', 'DELIVERY', 'FedEx Tracking: Parcel delivery rescheduled. Sender requires signature and $1.99 handling fee. Pay fee: http://fedx-express-delivery.site/pay', 1, 'Typosquatted domain ("fedx") asking for credit card payment for a parcel delivery.', 'Misspelled brand name + Fee extortion'),
(18, 'LinkedIn-Alert', 'SECURITY', 'LinkedIn Security: We noticed a new login to your account. If this was not you, review your recent active sessions under Account Settings.', 0, 'Safe educational security notice directing user to internal account settings.', 'No external credential links provided'),
(19, 'Chase-Fraud', 'BANK', 'CHASE FRAUD ALERT: Did you authorize $2,840.00 at Apple Store? Reply NO or immediately verify account to avoid lock: http://chase-security-verify.cc', 1, 'Fake high-value transaction alert designed to panic user into entering credentials on .cc domain.', 'Fabricated high-value charge + Fake verification link'),
(20, 'Delta-Flights', 'TRAVEL', 'Delta Flight DL 482 is on time. Gate B14, boarding starts at 15:40. View mobile boarding pass in the Fly Delta app.', 0, 'Standard travel status notification without phishing components.', 'Standard travel alert with app-based check-in');

-- Pre-seed some realistic leaderboard scores for competition
INSERT OR IGNORE INTO leaderboard (id, handle, score, accuracy, created_at) VALUES
(1, 'CyberSentry_99', 1800, 100.0, datetime('now', '-2 hours')),
(2, 'ZeroDayHunter', 1600, 95.0, datetime('now', '-5 hours')),
(3, 'PhishBuster_X', 1500, 90.0, datetime('now', '-1 day')),
(4, 'ByteDefend', 1300, 85.0, datetime('now', '-1 day')),
(5, 'HexShield', 1100, 80.0, datetime('now', '-2 days'));
