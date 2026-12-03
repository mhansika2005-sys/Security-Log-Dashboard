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
const TIME_REGEX = /(\d{4}-\d{2}-\d{2})[ T](\d{2}):\d{2}/;
const BRUTE_THRESHOLD = 3; // failures before a later success counts as suspicious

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

const riskLevel = (n) => (n >= 5 ? 'HIGH' : n >= 3 ? 'MEDIUM' : n >= 1 ? 'LOW' : 'NONE');

app.post('/upload', upload.single('logfile'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

  const lines = fs.readFileSync(req.file.path, 'utf8').split(/\r?\n/).filter(Boolean);

  const levels = { ERROR: 0, WARN: 0, INFO: 0 };
  const eventCounts = {};
  const failuresByIp = {};
  const ipStats = {};
  const userFailures = {};
  const users = new Set();
  const hourly = {};
  const failedLines = [];
  const compromises = [];

  for (const line of lines) {
    const event = (line.match(EVENT_REGEX) || [])[1] || 'OTHER';
    const ip = (line.match(IP_REGEX) || [])[1];
    const userMatch = (line.match(USER_REGEX) || [])[1];
    const user = userMatch || 'unknown';
    const time = line.match(TIME_REGEX);

    if (userMatch) users.add(userMatch);
    eventCounts[event] = (eventCounts[event] || 0) + 1;

    let sev = SEVERITY[event];
    if (!sev) sev = /error/i.test(line) ? 'ERROR' : /warn/i.test(line) ? 'WARN' : 'INFO';
    levels[sev]++;

    if (ip && !ipStats[ip]) ipStats[ip] = { failures: 0, successes: 0, events: 0 };
    if (ip) ipStats[ip].events++;

    const isFailure = event === 'LOGIN_FAILED' || /denied|unauthorized/i.test(line);

    if (isFailure) {
      failedLines.push(line);
      if (ip) {
        failuresByIp[ip] = (failuresByIp[ip] || 0) + 1;
        ipStats[ip].failures++;
      }
      if (userMatch) userFailures[userMatch] = (userFailures[userMatch] || 0) + 1;
      if (time) {
        const key = `${time[1]} ${time[2]}:00`;
        hourly[key] = (hourly[key] || 0) + 1;
      }
    }

    if (event === 'LOGIN_SUCCESS' && ip) {
      ipStats[ip].successes++;
      // Success after repeated failures from the same IP = possible brute-force success
      if ((failuresByIp[ip] || 0) >= BRUTE_THRESHOLD) {
        compromises.push({ ip, user, failuresBefore: failuresByIp[ip], line });
      }
    }
  }

  const compromisedIps = new Set(compromises.map(c => c.ip));

  const ipTable = Object.entries(ipStats)
    .map(([ip, s]) => {
      const logins = s.failures + s.successes;
      return {
        ip,
        failures: s.failures,
        successes: s.successes,
        failureRate: logins ? +(s.failures / logins * 100).toFixed(1) : 0,
        risk: riskLevel(s.failures),
        compromised: compromisedIps.has(ip)
      };
    })
    .sort((a, b) => b.failures - a.failures || b.successes - a.successes);

  const ipRisk = ipTable
    .filter(r => r.failures > 0)
    .map(r => ({ ip: r.ip, count: r.failures, risk: r.risk, compromised: r.compromised }));

  const timeline = Object.entries(hourly)
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([hour, failures]) => ({ hour, failures }));

  const topUsers = Object.entries(userFailures)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([user, failures]) => ({ user, failures }));

  const loginSuccess = eventCounts.LOGIN_SUCCESS || 0;
  const loginFailed = failedLines.length;
  const loginTotal = loginSuccess + loginFailed;
  const peak = timeline.slice().sort((a, b) => b.failures - a.failures)[0];

  const stats = {
    uniqueIps: Object.keys(ipStats).length,
    uniqueUsers: users.size,
    loginSuccess,
    loginFailed,
    failureRate: loginTotal ? +(loginFailed / loginTotal * 100).toFixed(1) : 0,
    peakHour: peak ? peak.hour : 'N/A',
    peakCount: peak ? peak.failures : 0,
    topAttacker: ipRisk[0] ? ipRisk[0].ip : 'None'
  };

  fs.unlink(req.file.path, () => {}); // don't keep uploaded files around

  res.json({
    totalLines: lines.length,
    levels,
    eventCounts,
    failedCount: failedLines.length,
    stats,
    ipTable,
    ipRisk,
    timeline,
    topUsers,
    compromises,
    recentFailures: failedLines.slice(-10)
  });
});

app.listen(3000, () => console.log('Running at http://localhost:3000'));