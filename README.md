# 🔐 Security Log Dashboard

A web-based security log analysis and threat detection dashboard built with Node.js, Express.js, Multer, JavaScript, HTML, and CSS.

## 📌 Project Overview

Security Log Dashboard lets users upload security log files and instantly analyze them. It classifies events by severity, scores IP addresses by risk, and flags possible account compromises, where a login succeeds after repeated failed attempts from the same IP.

## ✨ Features

- Upload a log file (`.log` or `.txt`, up to 5 MB) through a web interface.
- Severity summary: Errors, Warnings, and Info counts.
- Events by type, shown as a text bar chart.
- IP risk levels based on failed login counts:
  - **HIGH:** 5 or more failures
  - **MEDIUM:** 3 or 4 failures
  - **LOW:** 1 or 2 failures
- **Possible compromise detection:** flags an IP with 3 or more failed logins followed by a successful login.
- Download the analysis as a text report (`.txt`) or an IP risk table (`.csv`).
- Uploaded files are deleted from the server right after analysis.

## 🛠️ Technologies Used

- **Node.js** – Backend runtime environment.
- **Express.js** – Web application framework.
- **Multer** – File upload handling.
- **JavaScript** – Application logic.
- **HTML & CSS** – Frontend structure and styling.

## 📂 Project Structure

```text
Security-Log-Dashboard/
│
├── public/
│   ├── index.html
│   └── style.css
│
├── screenshots/
│   └── compromise-alert.jpg
│
├── server.js
├── package.json
├── package-lock.json
├── sample.txt
├── test-attack.log
├── .gitignore
└── README.md
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/mhansika2005-sys/Security-Log-Dashboard.git
```

### 2. Navigate to the project directory

```bash
cd Security-Log-Dashboard
```

### 3. Install dependencies

```bash
npm install
```

### 4. Start the application

```bash
node server.js
```

### 5. Open the application

Visit [http://localhost:3000](http://localhost:3000) in your browser.

## 📄 Supported Log Formats

Both styles are supported:

```text
2026-06-01 08:15:30 LOGIN_FAILED user=root ip=45.67.89.101
2026-08-01 09:03 LOGIN_FAILED User:admin IP:10.10.10.5
```

Each line should contain an event name in capitals with an underscore (for example `LOGIN_FAILED`, `LOGIN_SUCCESS`, `MALWARE_DETECTED`) and a `user` and an `ip` field.

## 🧪 Try It

- **`sample.txt`** – mixed security events; flags three IPs with repeated failed logins.
- **`test-attack.log`** – a brute-force scenario where `10.10.10.5` fails 8 times and then logs in successfully, which triggers the compromise alert.

![Compromise alert](screenshots/compromise-alert.jpg)

![Charts and statistics](screenshots/charts.jpg)

## 🔧 Customizing Detection

In `server.js`:

- `SEVERITY` maps event names to ERROR, WARN, or INFO.
- `BRUTE_THRESHOLD` sets how many failures must come before a success is flagged.
- `riskLevel()` sets the HIGH, MEDIUM, and LOW cut-offs.

## ⚠️ Limitations

- Detection is rule-based and depends on the event names and field formats above.
- Timestamps are not parsed, so "after repeated failures" means earlier in the file.
- Built for learning and demonstration, not production monitoring.

## 🎯 Project Objective

To develop a security log analysis application that monitors login activity, summarizes authentication events, and highlights suspicious patterns such as brute-force attacks and compromised accounts.

## 👩‍💻 Developed By

**M Hamsika**

- **GitHub:** [mhansika2005-sys](https://github.com/mhansika2005-sys)
- **LinkedIn:** [hamsika-reddy](https://www.linkedin.com/in/hamsika-reddy/)
- **Email:** [m.hansika2005@gmail.com](mailto:m.hansika2005@gmail.com)