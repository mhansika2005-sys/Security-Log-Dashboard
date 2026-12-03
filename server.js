const express = require('express');
const multer = require('multer');
const fs = require('fs');

const app = express();
const upload = multer({ dest: 'uploads/', limits: { fileSize: 5 * 1024 * 1024 } });

app.use(express.static('public'));

// Accept both "ip=1.2.3.4" and "IP:1.2.3.4" (any letter case)
const IP_REGEX = /\bip\s*[=:]\s*((?:\d{1,3}\.){3}\d{1,3})/i;
const USER_REGEX = /\buser\s*[=:]\s*(\S+)/i;
const EVENT_REGEX = /\b([A-Z]+_[A-Z_]+)\b/;
const BRUTE_THRESHOLD = 3; // failures before a later success counts as suspicious

// Map event names to a severity. Add more as you find them in your logs.
const SEVERITY = {
  LOGIN_FAILED: 'WARN',
  ACCOUNT_LOCKED: 'WARN',
  FIREWALL_BLOCK: 'WARN',
  USB_CONNECTED: 'WARN',
  DATA_EXPORT: 'WARN',
  PRIVILEGE_ESCALATION: 'ERROR',
  MALWARE_DETECTED: 'ERROR',
  LOGIN_SUCCESS: 'INFO',
  FILE_ACCESS: 'INFO',
  PASSWORD_CHANGE: 'INFO'
};

const riskLevel = (n) => (n >= 5 ? 'HIGH' : n >= 3 ? 'MEDIUM' : 'LOW');

app.post('/upload', upload.single('logfile'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

  const lines = fs.readFileSync(req.file.path, 'utf8').split(/\r?\n/).filter(Boolean);

  const levels = { ERROR: 0, WARN: 0, INFO: 0 };
  const eventCounts = {};
  const failuresByIp = {};
  const failedLines = [];
  const compromises = [];

  for (const line of lines) {
    const event = (line.match(EVENT_REGEX) || [])[1] || 'OTHER';
    const ip = (line.match(IP_REGEX) || [])[1];
    const user = (line.match(USER_REGEX) || [])[1] || 'unknown';

    eventCounts[event] = (eventCounts[event] || 0) + 1;

    let sev = SEVERITY[event];
    if (!sev) sev = /error/i.test(line) ? 'ERROR' : /warn/i.test(line) ? 'WARN' : 'INFO';
    levels[sev]++;

    if (event === 'LOGIN_FAILED' || /denied|unauthorized/i.test(line)) {
      failedLines.push(line);
      if (ip) failuresByIp[ip] = (failuresByIp[ip] || 0) + 1;
    }

    // Success after repeated failures from the same IP = possible brute-force success
    if (event === 'LOGIN_SUCCESS' && ip && (failuresByIp[ip] || 0) >= BRUTE_THRESHOLD) {
      compromises.push({ ip, user, failuresBefore: failuresByIp[ip], line });
    }
  }

  const compromisedIps = new Set(compromises.map(c => c.ip));

  const ipRisk = Object.entries(failuresByIp)
    .sort((a, b) => b[1] - a[1])
    .map(([ip, count]) => ({
      ip,
      count,
      risk: riskLevel(count),
      compromised: compromisedIps.has(ip)
    }));

  fs.unlink(req.file.path, () => {}); // don't keep uploaded files around

  res.json({
    totalLines: lines.length,
    levels,
    eventCounts,
    failedCount: failedLines.length,
    ipRisk,
    compromises,
    recentFailures: failedLines.slice(-10)
  });
});

app.listen(3000, () => console.log('Running at http://localhost:3000'));