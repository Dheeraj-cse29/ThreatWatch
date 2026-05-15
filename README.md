# ThreatWatch – Intelligent Network Recon & Alert System

ThreatWatch is a Python-based cybersecurity reconnaissance and threat monitoring tool developed for detecting open ports, identifying active services, analyzing risky ports, and generating automated security reports.

---

## Features

- Multithreaded TCP Port Scanning
- Service Detection
- Risk Analysis & Threat Alerts
- CSV Security Report Generation
- Alert Logging System
- Concurrent Network Scanning
- Performance & Scan Time Measurement

---

## Technologies Used

- Python
- Socket Programming
- Threading
- CSV
- Linux / Kali Linux

---

## Project Structure

ThreatWatch/
│
├── main.py
├── services.py
├── alerts.py
│
├── reports/
│ └── scan_report.csv
│
└── logs/
└── alerts.log

---

## How to Run

```bash
python main.py