# SignalMesh - Community Scam Intelligence Network

SignalMesh is an AI-assisted scam intelligence platform designed to help users identify suspicious messages, recognise potential social engineering tactics, and examine recurring scam indicators.

Users can submit suspicious messages, URLs, or descriptions for preliminary analysis using locally running AI and rule-based detection.

## Key Features

- AI-powered analysis using a locally hosted Ollama model.
- Rule-based detection of suspicious language patterns.
- Combined AI and rule-based risk assessment.
- Evidence-based findings with supporting text.
- Threat intelligence and suspicious indicator analysis.
- Interactive demonstration of relationships between sample scam indicators.
- Investigation dashboard and report analytics.

## Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | React, TypeScript, Vite |
| Backend | Python, FastAPI |
| Database | SQLite |
| AI Integration | Ollama, Phi-3 |
| Styling | CSS |
| Version Control | Git, GitHub |

## System Architecture

```text
              USER
                |
                v
       React + TypeScript
           Frontend
                |
          HTTP Requests
                |
                v
             FastAPI
             Backend
            /       \
           v         v
     Rule-Based    Ollama
     Detection     Phi-3
           \         /
            \       /
             v     v
        Combined Analysis
                |
                v
         Risk Assessment
        + Supporting Evidence
                |
                v
           SQLite Database
```

AI analysis and report submission are separate operations. Analysing content does not automatically save a report.

## Project Structure

```text
SignalMesh/
├── backend/
│   └── main.py
├── frontend/
│   ├── src/
│   │   ├── App.tsx
│   │   └── App.css
│   └── package.json
├── sample_data/
├── documentation/
├── .gitignore
└── README.md
```

## Getting Started

### Prerequisites

- Python 3.12
- Node.js and npm
- Git
- Ollama

### 1. Clone the Repository

```bash
git clone https://github.com/Rajashree-Workspace/SignalMesh.git
cd SignalMesh
```

### 2. Backend Setup

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install fastapi uvicorn pydantic
uvicorn main:app --reload
```

Backend URL: `http://127.0.0.1:8000`

API documentation: `http://127.0.0.1:8000/docs`

### 3. Frontend Setup

Open another terminal from the project root:

```powershell
cd frontend
npm install
npm run dev
```

Frontend URL: `http://localhost:5173`

### 4. Local AI Setup

Install Ollama and download the model:

```bash
ollama pull phi3:latest
```

Ensure Ollama is running before using AI analysis.

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | API information |
| GET | `/health` | Backend health check |
| GET | `/api/info` | Application information |
| POST | `/api/analyze` | Analyse content without saving |
| POST | `/api/reports` | Save a report |
| GET | `/api/reports` | Retrieve saved reports |
| GET | `/api/reports/{report_id}` | Retrieve a specific report |
| GET | `/api/indicators` | Retrieve suspicious indicators |
| GET | `/api/investigations` | Retrieve investigation data |
| GET | `/api/dashboard` | Dashboard statistics |
| GET | `/api/ai/status` | Check local AI connection |

## How AI Analysis Works

1. A user submits suspicious content.
2. Rule-based detection checks predefined language patterns.
3. The backend sends the content to the locally running Ollama model.
4. AI assesses possible manipulation tactics and supporting evidence.
5. AI and rule-based findings are combined.
6. SignalMesh displays a preliminary risk assessment.
7. The user can choose whether to save the report.

## Responsible Use and Limitations

- Results are preliminary assessments, not definitive fraud verification.
- AI findings may contain incorrect interpretations.
- A high-risk result does not prove fraud.
- Submitted URLs are not opened or visited.
- Screenshot analysis currently uses text descriptions rather than direct image uploads.
- The Threat Graph uses illustrative sample data, not live threat intelligence.
- Local AI availability depends on Ollama and system resources.
- Avoid submitting passwords, OTPs, account numbers, or sensitive personal information.

## Future Improvements

- OCR-based screenshot analysis.
- URL and domain reputation analysis.
- Similarity detection across community reports.
- Relationship discovery between recurring scam indicators.
- Advanced threat graph visualisation.
- Improved AI evaluation and false-positive reduction.

## Project Status

**Active Development - Portfolio Project**

SignalMesh is an independent learning and portfolio project exploring Artificial Intelligence, cybersecurity, and application development.

---

**SignalMesh - Community Scam Intelligence Network**

*Analyse suspicious activity. Understand patterns. Build safer digital communities.*
