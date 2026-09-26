"""
main.py
---------
FastAPI backend for SuRakshaNet — AI-Based Fake Government Scheme Website
Detector (PRJ_4). Serves the Chrome extension's real-time analysis calls.

Run (dev):
    uvicorn main:app --reload --port 8000
"""

from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from predictor import analyze

app = FastAPI(
    title="SuRakshaNet API",
    description="Real-time detection of fake government scheme websites — "
                 "URL pattern ML + NLP page-content analysis + visual similarity.",
    version="2.0.0",
)

# The extension calls this API from content pages served on arbitrary
# domains, so CORS must allow browser extension origins.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory history (swap for a real DB — SQLite/Postgres — for production)
_history: list[dict] = []
_MAX_HISTORY = 500


class AnalyzeRequest(BaseModel):
    url: str
    page_text: Optional[str] = None
    screenshot_base64: Optional[str] = None


class ReportRequest(BaseModel):
    url: str
    reason: Optional[str] = "User-flagged suspicious"


@app.get("/")
def root():
    return {
        "name": "SuRakshaNet API",
        "status": "ok",
        "endpoints": ["/api/analyze", "/api/history", "/api/report", "/api/health"],
    }


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/analyze")
def api_analyze(req: AnalyzeRequest):
    result = analyze(req.url, page_text=req.page_text, screenshot_b64=req.screenshot_base64)
    _history.append({
        "url": result["url"],
        "prediction": result["prediction"],
        "trust_score": result["trust_score"],
        "risk_level": result["risk_level"],
    })
    if len(_history) > _MAX_HISTORY:
        del _history[: len(_history) - _MAX_HISTORY]
    return result


@app.get("/api/history")
def api_history(limit: int = 50):
    return list(reversed(_history[-limit:]))


@app.post("/api/report")
def api_report(req: ReportRequest):
    # Prototype: log to memory. Wire up a real DB table for production use.
    _history.append({
        "url": req.url, "prediction": "Reported", "trust_score": None,
        "risk_level": "Reported", "reason": req.reason,
    })
    return {"status": "received", "url": req.url}
