from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from backend.app.engine import SCENARIOS, run_scenario

app = FastAPI(
    title="Adversarial Nexus",
    description="AI-driven security validation platform",
    version="0.2.0"
)

class ScenarioRequest(BaseModel):
    scenario: str

@app.get("/")
def root():
    return {
        "project": "Adversarial Nexus",
        "version": "0.2.0",
        "mode": "Controlled security lab"
    }

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "agents": 3,
        "engine": "LangGraph",
        "ml": "IsolationForest"
    }

@app.get("/api/scenarios")
def scenarios():
    return SCENARIOS

@app.post("/api/run")
def execute(request: ScenarioRequest):
    if request.scenario not in SCENARIOS:
        raise HTTPException(
            status_code=400,
            detail="Invalid lab scenario"
        )

    return run_scenario(request.scenario)

@app.post("/api/run-all")
def execute_all():
    results = [
        run_scenario(scenario)
        for scenario in SCENARIOS
    ]

    detected = sum(
        result["detection"]["status"] == "DETECTED"
        for result in results
    )

    return {
        "total_scenarios": len(results),
        "detected": detected,
        "detection_coverage": round(
            detected / len(results) * 100, 2
        ),
        "results": results
    }

from backend.app.ai_analysis import analyze_evidence

@app.post("/api/analyze")
def analyze(request: ScenarioRequest):
    if request.scenario not in SCENARIOS:
        raise HTTPException(
            status_code=400,
            detail="Invalid lab scenario"
        )

    result = run_scenario(request.scenario)

    return {
        "run_id": result["run_id"],
        "analysis": analyze_evidence(result),
        "evidence": result
    }

from pathlib import Path
from fastapi.responses import FileResponse

PROJECT_ROOT = Path(__file__).resolve().parents[2]

@app.get("/dashboard", include_in_schema=False)
def dashboard():
    return FileResponse(
        PROJECT_ROOT / "frontend" / "index.html"
    )

from backend.app.benchmark import benchmark
from backend.app.storage import save_run, analytics, history

@app.get("/api/benchmark")
def run_benchmark():
    return benchmark()

from backend.app.log_benchmark import log_benchmark

@app.get("/api/benchmark/logs")
def run_log_benchmark():
    return log_benchmark()

@app.get("/api/analytics")
def security_analytics():
    return analytics()

@app.get("/api/history")
def execution_history():
    return history()

from backend.app.llm_eval import evaluate_llm

@app.post("/api/llm-evaluation")
def llm_evaluation():
    return evaluate_llm()

import json

@app.get("/api/llm-report")
def llm_report():
    path = PROJECT_ROOT / "reports" / "llm-evaluation.json"

    if not path.exists():
        raise HTTPException(
            status_code=404,
            detail="Evaluation report unavailable"
        )

    return {
        "source": "Recorded local LLM evaluation",
        "report": json.loads(path.read_text(encoding="utf-8"))
    }

# Public demonstration security controls
import os
from fastapi.responses import JSONResponse

@app.middleware("http")
async def public_demo_security(request, call_next):
    public_demo = os.getenv("PUBLIC_DEMO", "false").lower() == "true"

    if public_demo and request.url.path.rstrip("/") == "/api/llm-evaluation":
        return JSONResponse(
            status_code=403,
            content={"detail": "Live LLM evaluation is disabled in public mode"}
        )

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response
