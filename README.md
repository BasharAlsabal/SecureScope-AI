# SecureScope AI

**SecureScope AI** is an AI-powered web security assessment platform designed to help users scan websites they own or have permission to test.

The platform checks website security configuration, attack surface exposure, SSL/TLS status, cookies, headers, technologies, open ports, subdomains, and generates a security score with AI-based recommendations.

---

## Features

* Security Headers Analysis
* Cookie Security Analysis
* SSL/TLS Certificate Inspection
* Technology Detection
* Vulnerability Risk Indicators
* Discovery Scanner
* DNS Security Analysis
* Subdomain Discovery
* Open Port Detection
* AI Security Analyst
* Security Score Engine
* SQLite Scan History
* Statistics Dashboard
* PDF Report Export

---

## Tech Stack

### Frontend

* Next.js
* TypeScript
* Tailwind CSS

### Backend

* Python
* FastAPI
* Uvicorn
* SQLite
* SQLAlchemy

### Security Modules

* HTTP Header Scanner
* Cookie Scanner
* SSL/TLS Scanner
* Technology Fingerprinting
* Discovery Scanner
* DNS Scanner
* Subdomain Scanner
* Port Scanner
* AI Risk Analysis

---

## System Architecture

```text
User
  ↓
Next.js Frontend
  ↓
FastAPI Backend
  ↓
Scanner Services
  ├── Security Headers
  ├── Cookies
  ├── SSL/TLS
  ├── Technologies
  ├── Vulnerability Indicators
  ├── Discovery Scanner
  ├── DNS Analysis
  ├── Subdomains
  └── Open Ports
  ↓
SQLite Database
  ↓
Dashboard + PDF Reports
```

---

## How It Works

1. The user enters a website URL.
2. The frontend sends the URL to the FastAPI backend.
3. The backend runs multiple safe security checks.
4. Findings are analyzed and scored.
5. Results are saved in SQLite.
6. The dashboard displays the scan result.
7. Users can download a PDF report.

---
## Screenshots

### Dashboard

![Dashboard](screenshots/Screenshot%20(1466).png)

### Full Scan Results

![Results](screenshots/Screenshot%20(1467).png)

### Discovery Scanner

![Discovery](screenshots/Screenshot%20(1468).png)

### Open Ports

![Ports](screenshots/Screenshot%20(1469).png)


## Installation

### 1. Clone the repository

```bash
git clone https://github.com/BasharAlsabal/SecureScope-AI.git
cd SecureScope-AI
```

---

## Backend Setup

```bash
cd backend
python -m venv venv
```

Activate virtual environment:

### Windows

```bash
venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run backend:

```bash
python -m uvicorn app.main:app --reload
```

Backend API:

```text
http://127.0.0.1:8000/docs
```

---

## Frontend Setup

Open a new terminal:

```bash
cd frontend
npm install
npm run dev
```

Frontend:

```text
http://localhost:3000
```

---

## Main API Endpoints

```text
GET  /api/v1/health
POST /api/v1/scan/full
POST /api/v1/scan/report
GET  /api/v1/history
GET  /api/v1/statistics
POST /api/v1/scan/headers
POST /api/v1/scan/cookies
POST /api/v1/scan/ssl
POST /api/v1/scan/technologies
POST /api/v1/scan/vulnerabilities
POST /api/v1/scan/discovery
POST /api/v1/scan/dns
POST /api/v1/scan/subdomains
POST /api/v1/scan/ports
```

---

## Security Score

SecureScope AI calculates a security score based on:

* Missing security headers
* Cookie weaknesses
* SSL/TLS status
* Technology exposure
* Vulnerability indicators
* Discovery findings
* Open ports and exposed services

Example:

```text
Security Score: 66/100
Risk Level: Weak
```

---

## AI Security Analyst

The AI analyst generates:

* Executive summary
* Business impact
* Key findings
* Priority recommendations

This helps non-technical users understand the security risks.

---

## PDF Reports

SecureScope AI can export a PDF report containing:

* Target URL
* Security score
* Risk level
* Technical findings
* AI recommendations
* Security observations

---

## Ethical Use Disclaimer

This project is intended only for authorized security testing.

Use SecureScope AI only on:

* Websites you own
* Systems you manage
* Targets where you have explicit written permission

Do not use this tool for unauthorized scanning or malicious activity.

---

## Project Purpose

This project was built as a cybersecurity portfolio project to demonstrate:

* Full-stack web development
* FastAPI backend development
* Security assessment automation
* Web security knowledge
* Dashboard design
* Report generation
* Ethical cybersecurity practice

---

## Future Improvements

* Authentication system
* Docker deployment
* Better PDF report design
* More advanced charts
* Scheduled scans
* Email report delivery
* OWASP ZAP integration for authorized testing
* Improved AI risk prioritization

---

## Author

**Bashar Alsabal**
Information Security Systems Student
GitHub: [BasharAlsabal](https://github.com/BasharAlsabal)
