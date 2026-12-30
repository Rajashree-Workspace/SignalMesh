
import json
import re
import sqlite3
import uuid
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
    description="Community Scam Intelligence Network",
    version="1.0.0"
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


# ==========================================
# DATABASE SETUP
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
# REPORT REQUEST MODEL
# ==========================================

class ReportSubmission(BaseModel):
    type: Literal["Message", "URL", "Screenshot"]
    content: str = Field(min_length=1, max_length=10000)
    context: str = Field(default="", max_length=2000)


# ==========================================
# SUSPICIOUS CONTENT ANALYSIS
# ==========================================

def analyze_content(content: str, report_type: str):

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
                "evidence": f"Matched phrase: '{phrase}'"
            })

    if re.search(r"\b\d{4,8}\b", text) and (
        "otp" in text or "verification" in text
    ):
        signals.append({
            "signal": "Possible verification-code request",
            "evidence": "A numeric code appears alongside verification-related wording."
        })

    if report_type == "URL":

        if re.search(r"https?://", text):
            signals.append({
                "signal": "External link submitted",
                "evidence": "The submitted content contains a web address."
            })

        if re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", text):
            signals.append({
                "signal": "IP-based web address",
                "evidence": "The submitted URL appears to use an IP address."
            })

        if "@" in text:
            signals.append({
                "signal": "URL contains an @ symbol",
                "evidence": "The submitted URL contains an @ symbol, which can be misleading in some URLs."
            })

    if len(signals) >= 3:
        risk = "High"
    elif len(signals) >= 1:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "risk": risk,
        "signals": signals,
        "signal_count": len(signals),
        "summary": (
            "Multiple suspicious indicators were identified."
            if risk == "High"
            else "Some suspicious indicators were identified."
            if risk == "Medium"
            else "No matching indicators were identified by these basic checks."
        ),
        "disclaimer": (
            "This is a preliminary rule-based assessment, not an AI verdict "
            "or proof of fraud. Review the evidence before taking action. "
            "Submitted URLs are not opened or visited."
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
        "purpose": "Community Scam Intelligence Network",
        "version": "1.0.0"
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

    created_at = datetime.now(timezone.utc).isoformat()
    display_date = datetime.now().strftime("%d %b %Y")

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
