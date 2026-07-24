<p align="center">
  <img src="logo.png" width="220">
</p>

<h1 align="center">PHRONSIS SIEM</h1>

<p align="center">
AI-Powered Security Information and Event Management System
</p>

---

# Overview

PHRONSIS SIEM is a AI-Powered Security Information and Event Management (SIEM) system developed in Python for learning and research purposes.

The project combines File Integrity Monitoring (FIM), Face Recognition Authentication, Intruder Detection, Evidence Collection, and Security Monitoring into a single dashboard.

It continuously monitors a protected directory and generates alerts whenever unauthorized activities are detected.

---

# Features

- File Integrity Monitoring (SHA-256)
- Real-Time Directory Monitoring
- Face Recognition Authentication
- Two-Factor Authentication (2FA)
- Unauthorized Login Detection
- Intruder Image Capture
- Desktop Screenshot Collection
- Alert Management Dashboard
- Security Event Logging
- HTML/PDF Report Generation
- Admin Portal
- Client Portal

---

# Technologies Used

- Python
- Streamlit
- OpenCV
- MediaPipe
- Watchdog
- Pandas
- NumPy
- SHA-256 Hashing

---

# Project Structure

```
Phronsis-AI-SIEM-Engine
│
├── app.py
├── config.py
├── requirements.txt
├── README.md
├── logo.png
│
├── core
│   ├── alert_system.py
│   ├── face_rec.py
│   ├── monitor.py
│   ├── utils.py
│   └── __init__.py
│
├── dataset
│
├── evidence
│
├── captured_alerts
│
├── monitored_directory
│   └── passwords.txt
│
└── .gitignore
```

---

# Installation

## 1 Clone Repository

```bash
git clone https://github.com/muhammadashraf181/Phronsis-AI-SIEM-Engine.git
```

---

## 2 Open Project

```bash
cd Phronsis-AI-SIEM-Engine
```

---

## 3 Create Virtual Environment

Windows

```bash
python -m venv .venv
```

---

## 4 Activate Virtual Environment

### CMD

```cmd
.venv\Scripts\activate
```

### PowerShell

```powershell
.\.venv\Scripts\Activate.ps1
```

---

## 5 Upgrade pip

```bash
python -m pip install --upgrade pip
```

---

## 6 Install Dependencies

```bash
pip install -r requirements.txt
```

---

## 7 Run the Application

```bash
streamlit run app.py
```

---

# First-Time Setup

When running the application for the first time:

1. Register an Admin account.
2. Create a secure password.
3. Capture the Admin face dataset.
4. Wait until all face samples are collected.
5. Login using:
   - Username
   - Password
   - Face Verification

---

# How It Works

## Admin Authentication

- Username & Password
- Face Recognition Verification
- Multi-Factor Authentication

---

## File Integrity Monitoring

The system continuously watches the monitored directory.

Whenever a protected file is modified:

- SHA-256 hash is calculated
- Previous hash is compared
- Face verification is performed
- Security alert is generated (if unauthorized)

---

## Evidence Collection

During an attack the system automatically collects:

- Desktop Screenshot
- Intruder Photo
- File Details
- Timestamp
- Network Information

---

## Reports

Generated reports include:

- Alert Type
- Timestamp
- Target File
- SHA-256 Hash
- IP Address
- MAC Address
- Evidence
- Screenshots

---

# Folder Description

| Folder | Purpose |
|---------|----------|
| core | Main SIEM modules |
| dataset | Registered Admin Face Dataset |
| monitored_directory | Files under protection |
| captured_alerts | Screenshots captured during alerts |
| evidence | Intruder photos |
| requirements.txt | Python dependencies |

---

# Requirements

- Python 3.10+
- Webcam
- Windows 10/11

---

# Future Improvements

- Email Alerts
- SMS Notifications
- Malware Detection
- Threat Intelligence Integration
- Wazuh Integration
- SIEM Log Correlation
- AI Threat Classification


---

# License

This project is intended for educational and research purposes only.
