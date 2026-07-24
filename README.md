# Phronsis SIEM

Phronsis SIEM is a Python-based AI powered Security Information and Event Management (SIEM) project designed for learning and research purposes.

The project monitors files, detects suspicious activities, performs face recognition, and generates alerts for security monitoring.

---

## Features

- Real-time directory monitoring
- Alert generation
- Face recognition support
- Evidence storage
- Captured alert management
- Modular Python architecture

---

## Project Structure

```
Phronsis_SIEM/
│
├── app.py
├── config.py
├── requirements.txt
│
├── core/
│   ├── alert_system.py
│   ├── monitor.py
│   ├── face_rec.py
│   └── utils.py
│
├── monitored_directory/
├── captured_alerts/
├── evidence/
└── dataset/
```

---

## Installation

Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/Phronsis_SIEM.git
```

Move into the project

```bash
cd Phronsis_SIEM
```

Create a virtual environment

### Windows

```bash
python -m venv .venv
```

Activate it

```bash
.venv\Scripts\activate
```

Install dependencies

```bash
pip install -r requirements.txt
```

Run the project

```bash
python app.py
```

---

## Technologies Used

- Python
- OpenCV
- File System Monitoring
- Face Recognition
- OS Module
