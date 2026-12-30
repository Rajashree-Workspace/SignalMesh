
import json
import re
import sqlite3
import uuid
import urllib.request
import urllib.error

from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field


# ==========================================
# SIGNALMESH API
# ==========================================

app = FastAPI(
    title="SignalMesh API",
    description="AI-Assisted Community Scam Intelligence Network",
    version="2.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DATABASE_PATH = Path(__file__).with_name("signalmesh.db")

OLLAMA_URL = "http://localhost:11434/api/generate"
AI_MODEL = "phi3:latest"


# ==========================================
# DATABASE
# ==========================================

def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                type TEXT NOT NULL,
                content TEXT NOT NULL,
                context TEXT,
                risk TEXT NOT NULL,
                status TEXT NOT NULL,
                date TEXT NOT NULL,
                analysis TEXT NOT NULL
            )
        """)
        connection.commit()


initialize_database()


# ==========================================
# REQUEST MODEL
# ==========================================

class ReportSubmission(BaseModel):
    type: Literal["Message", "URL", "Screenshot"]
    content: str = Field(min_length=1, max_length=10000)
    context: str = Field(default="", max_length=2000)


# ==========================================
# RULE-BASED ANALYSIS
# ==========================================

def analyze_rules(content: str, report_type: str):

    text = content.lower()
    signals = []

    suspicious_phrases = [
        "urgent",
        "immediately",
        "verify your account",
        "account suspended",
        "account blocked",
        "click here",
        "claim your prize",
        "limited time",
        "send otp",
        "share otp",
        "password",
        "bank details",
        "payment required",
        "act now",
        "won a prize",
        "free gift"
    ]

    for phrase in suspicious_phrases:
        if phrase in text:
            signals.append({
                "signal": "Suspicious language",
                "evidence": f"Matched phrase: '{phrase}'",
                "source": "Rule-based"
            })

    if re.search(r"\b\d{4,8}\b", text) and (
        "otp" in text or "verification" in text
    ):
        signals.append({
            "signal": "Possible verification-code request",
            "evidence": (
                "A numeric code appears alongside "
                "verification-related wording."
            ),
            "source": "Rule-based"
        })

    if report_type == "URL":

        if re.search(r"https?://", text):
            signals.append({
                "signal": "External link submitted",
                "evidence": "The submitted content contains a web address.",
                "source": "Rule-based"
            })

        if re.search(
            r"https?://\d{1,3}(?:\.\d{1,3}){3}",
            text
        ):
            signals.append({
                "signal": "IP-based web address",
                "evidence": (
                    "The submitted URL appears to use an IP address."
                ),
                "source": "Rule-based"
            })

        if "@" in text:
            signals.append({
                "signal": "URL contains an @ symbol",
                "evidence": (
                    "The submitted URL contains an @ symbol, "
                    "which can be misleading in some URLs."
                ),
                "source": "Rule-based"
            })

    if len(signals) >= 3:
        risk = "High"
    elif signals:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "risk": risk,
        "signals": signals,
        "signal_count": len(signals)
    }


# ==========================================
# LOCAL AI ANALYSIS - OLLAMA
# ==========================================

def analyze_with_ai(content: str, report_type: str):

    prompt = f"""
You are the scam analysis engine of SignalMesh.

Analyse the following user-submitted content.

Report type: {report_type}

CONTENT:
{content}

Identify:
1. Suspicious intent and social engineering.
2. Urgency, fear, threats or pressure.
3. Impersonation of banks, companies or authorities.
4. Requests for passwords, OTPs, money or personal information.
5. Suspicious instructions or deceptive links.
6. Any other relevant manipulation tactics.

IMPORTANT RULES:
- Analyse only the supplied content.
- Never invent facts, links, organisations or evidence.
- Every evidence item must be an exact quotation from the supplied content.
- Do not claim a link is malicious without verification.
- Do not assume that a message is fraudulent merely because it contains a link.
- Distinguish suspicious indicators from proof of fraud.
- If there is insufficient evidence, say so.
- Return valid JSON only.

Use exactly this structure:

{{
  "risk": "High, Medium, or Low",
  "confidence": 0,
  "summary": "Short explanation",
  "tactics": [
    {{
      "name": "Name of manipulation tactic",
      "evidence": "Exact quotation from the content"
    }}
  ]
}}

Confidence must be an integer from 0 to 100.
"""

    payload = {
        "model": AI_MODEL,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {
            "temperature": 0.1
        }
    }

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json"
        },
        method="POST"
    )

    with urllib.request.urlopen(request, timeout=90) as response:
        result = json.loads(response.read().decode("utf-8"))

    ai_result = json.loads(result["response"])

    risk = ai_result.get("risk", "Low")

    if risk not in ["High", "Medium", "Low"]:
        risk = "Low"

    confidence = ai_result.get("confidence", 0)

    try:
        confidence = max(0, min(100, int(confidence)))
    except (ValueError, TypeError):
        confidence = 0

    summary = str(ai_result.get("summary", ""))[:1000]

    if not summary:
        summary = "AI analysis completed."

    tactics = []

    for tactic in ai_result.get("tactics", []):

        if not isinstance(tactic, dict):
            continue

        name = str(tactic.get("name", "")).strip()
        evidence = str(tactic.get("evidence", "")).strip()

        # Accept only evidence actually present in the submission.
        if (
            name
            and evidence
            and evidence.casefold() in content.casefold()
        ):
            tactics.append({
                "name": name[:150],
                "evidence": evidence[:500]
            })

    return {
        "status": "completed",
        "model": AI_MODEL,
        "risk": risk,
        "confidence": confidence,
        "summary": summary,
        "tactics": tactics
    }


# ==========================================
# COMBINED INTELLIGENCE ENGINE
# ==========================================

def analyze_content(content: str, report_type: str):

    rule_result = analyze_rules(content, report_type)

    try:
        ai_result = analyze_with_ai(content, report_type)

        # Combine findings without duplicating identical evidence.
        signals = list(rule_result["signals"])

        existing = {
            (item["signal"].casefold(), item["evidence"].casefold())
            for item in signals
        }

        for tactic in ai_result["tactics"]:

            key = (
                tactic["name"].casefold(),
                tactic["evidence"].casefold()
            )

            if key not in existing:
                signals.append({
                    "signal": tactic["name"],
                    "evidence": tactic["evidence"],
                    "source": "AI"
                })
                existing.add(key)

        severity = {
            "Low": 1,
            "Medium": 2,
            "High": 3
        }

        # Keep the more cautious assessment from the two engines.
        final_risk = max(
            rule_result["risk"],
            ai_result["risk"],
            key=lambda value: severity[value]
        )

        return {
            "risk": final_risk,
            "signals": signals,
            "signal_count": len(signals),
            "summary": ai_result["summary"],
            "ai_analysis": ai_result,
            "rule_analysis": {
                "risk": rule_result["risk"],
                "signal_count": rule_result["signal_count"]
            },
            "disclaimer": (
                "This is an AI-assisted preliminary assessment, "
                "not proof of fraud. AI output may contain errors. "
                "Review the supporting evidence before taking action. "
                "Submitted URLs are not opened or visited."
            )
        }

    except Exception as error:

        # Preserve existing functionality if local AI is unavailable.
        return {
            "risk": rule_result["risk"],
            "signals": rule_result["signals"],
            "signal_count": rule_result["signal_count"],
            "summary": (
                "Rule-based analysis completed. "
                "AI analysis is currently unavailable."
            ),
            "ai_analysis": {
                "status": "unavailable",
                "model": AI_MODEL,
                "error": str(error)[:300]
            },
            "rule_analysis": {
                "risk": rule_result["risk"],
                "signal_count": rule_result["signal_count"]
            },
            "disclaimer": (
                "This is a preliminary rule-based assessment, "
                "not proof of fraud. Submitted URLs are not "
                "opened or visited."
            )
        }


# ==========================================
# DATABASE HELPERS
# ==========================================

def format_report(row):

    report = dict(row)
    report["analysis"] = json.loads(report["analysis"])

    return report


def fetch_all_reports():

    with get_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM reports ORDER BY date DESC"
        ).fetchall()

    return [format_report(row) for row in rows]


# ==========================================
# BASIC ROUTES
# ==========================================

@app.get("/")
def home():

    return {
        "message": "Welcome to SignalMesh API",
        "status": "running"
    }


@app.get("/health")
def health_check():

    return {
        "status": "healthy",
        "application": "SignalMesh"
    }


@app.get("/api/info")
def project_info():

    return {
        "project": "SignalMesh",
        "purpose": "AI-Assisted Community Scam Intelligence Network",
        "version": "2.0.0",
        "ai_model": AI_MODEL
    }


@app.get("/api/ai/status")
def ai_status():

    try:
        payload = json.dumps({
            "model": AI_MODEL,
            "prompt": "Reply with the word OK.",
            "stream": False
        }).encode("utf-8")

        request = urllib.request.Request(
            OLLAMA_URL,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST"
        )

        with urllib.request.urlopen(request, timeout=15) as response:
            result = json.loads(response.read().decode("utf-8"))

        return {
            "status": "connected",
            "provider": "Ollama",
            "model": AI_MODEL,
            "available": bool(result.get("response"))
        }

    except Exception as error:

        return {
            "status": "unavailable",
            "provider": "Ollama",
            "model": AI_MODEL,
            "available": False,
            "error": str(error)[:300]
        }


# ==========================================
# SUBMIT REPORT
# ==========================================

@app.post("/api/reports")
def submit_report(report: ReportSubmission):

    content = report.content.strip()

    if not content:
        raise HTTPException(
            status_code=400,
            detail="Report content cannot be empty."
        )

    analysis = analyze_content(content, report.type)

    report_id = "RPT-" + uuid.uuid4().hex[:8].upper()

    now = datetime.now(timezone.utc)
    created_at = now.isoformat()
    display_date = now.strftime("%d %b %Y")

    title = content[:48]

    with get_connection() as connection:

        connection.execute("""
            INSERT INTO reports (
                id, title, type, content, context,
                risk, status, date, analysis
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            report_id,
            title,
            report.type,
            content,
            report.context.strip(),
            analysis["risk"],
            "Submitted",
            display_date,
            json.dumps(analysis)
        ))

        connection.commit()

    return {
        "message": "Report submitted successfully.",
        "report": {
            "id": report_id,
            "title": title,
            "type": report.type,
            "risk": analysis["risk"],
            "status": "Submitted",
            "date": display_date,
            "created_at": created_at,
            "analysis": analysis
        }
    }


# ==========================================
# GET ALL REPORTS
# ==========================================

@app.get("/api/reports")
def get_reports():

    reports = fetch_all_reports()

    return {
        "total": len(reports),
        "reports": reports
    }


# ==========================================
# GET SINGLE REPORT
# ==========================================

@app.get("/api/reports/{report_id}")
def get_report(report_id: str):

    with get_connection() as connection:

        row = connection.execute(
            "SELECT * FROM reports WHERE id = ?",
            (report_id,)
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=404,
            detail="Report not found."
        )

    return format_report(row)


# ==========================================
# ANALYZE CONTENT
# ==========================================

@app.post("/api/analyze")
def analyze_report(report: ReportSubmission):

    result = analyze_content(
        report.content.strip(),
        report.type
    )

    return {
        "analysis": result
    }


# ==========================================
# THREAT INDICATORS
# ==========================================

@app.get("/api/indicators")
def get_indicators():

    reports = fetch_all_reports()

    indicator_counts = {}

    for report in reports:

        for signal in report["analysis"].get("signals", []):

            name = signal["signal"]

            indicator_counts[name] = (
                indicator_counts.get(name, 0) + 1
            )

    indicators = [
        {
            "name": name,
            "count": count,
            "category": "Suspicious activity"
        }
        for name, count in indicator_counts.items()
    ]

    return {
        "total": len(indicators),
        "indicators": indicators
    }


# ==========================================
# INVESTIGATION QUEUE
# ==========================================

@app.get("/api/investigations")
def get_investigations():

    reports = fetch_all_reports()

    investigations = [
        report
        for report in reports
        if report["risk"] in ["High", "Medium"]
    ]

    return {
        "total": len(investigations),
        "investigations": investigations
    }


# ==========================================
# DASHBOARD SUMMARY
# ==========================================

@app.get("/api/dashboard")
def dashboard_summary():

    reports = fetch_all_reports()

    return {
        "total_reports": len(reports),

        "high_risk": sum(
            1 for report in reports
            if report["risk"] == "High"
        ),

        "medium_risk": sum(
            1 for report in reports
            if report["risk"] == "Medium"
        ),

        "low_risk": sum(
            1 for report in reports
            if report["risk"] == "Low"
        ),

        "under_investigation": sum(
            1 for report in reports
            if report["risk"] in ["High", "Medium"]
        )
    }
