# 🔐 Security Log Dashboard

A web-based security log monitoring and analysis application developed using Node.js, Express.js, JavaScript, HTML, and Multer.

## 📌 Project Overview

Security Log Dashboard is a web application that allows users to upload security log files and analyze login activities.

It counts successful and failed login attempts and identifies possible brute-force activity based on repeated failed login attempts.

## ✨ Features

- Upload security log files through a web interface.
- Process uploaded log files.
- Count successful login attempts.
- Count failed login attempts.
- Identify possible brute-force activity when failed login attempts reach five or more.
- Display login statistics and threat alerts.

## 🛠️ Technologies Used

- **Node.js** – Backend runtime environment.
- **Express.js** – Web application framework.
- **Multer** – File upload handling.
- **JavaScript** – Application logic.
- **HTML** – Frontend structure.

## 📂 Project Structure

```text
Security-Log-Dashboard/
│
├── public/
│   └── index.html
│
├── server.js
├── package.json
├── package-lock.json
├── sample.txt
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

### 4. Create the uploads folder

```bash
mkdir uploads
```

### 5. Start the application

```bash
node server.js
```

### 6. Open the application

Open your browser and visit:

```text
http://localhost:3000
```

## 🧪 Sample Log Analysis

The project includes sample security log data containing:

- Successful login events.
- Failed login events.
- User information.
- IP addresses.
- Timestamps.

## 🎯 Project Objective

To develop a simple security log analysis application that monitors login activities, summarizes authentication events, and highlights potentially suspicious login patterns.

## 👩‍💻 Developed By

**M Hamsika**

- **GitHub:** [mhansika2005-sys](https://github.com/mhansika2005-sys)
- **LinkedIn:** [hamsika-reddy](https://www.linkedin.com/in/hamsika-reddy/)
- **Email:** [m.hansika2005@gmail.com](mailto:m.hansika2005@gmail.com)
