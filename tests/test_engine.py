from fastapi.testclient import TestClient
from backend.app.main import app

client = TestClient(app)

def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"

def test_scenarios():
    response = client.get("/api/scenarios")
    assert len(response.json()) == 4

def test_agent_execution():
    response = client.post(
        "/api/run",
        json={"scenario": "authentication"}
    )
    assert response.status_code == 200
    assert len(response.json()["trace"]) == 3

def test_detection():
    response = client.post(
        "/api/run",
        json={"scenario": "authentication"}
    )
    assert response.json()["detection"]["status"] == "DETECTED"

def test_invalid_scope():
    response = client.post(
        "/api/run",
        json={"scenario": "external_target"}
    )
    assert response.status_code == 400

def test_all_scenarios():
    response = client.post("/api/run-all")
    assert response.status_code == 200
    assert response.json()["total_scenarios"] == 4

def test_ai_analysis(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    response = client.post(
        "/api/analyze",
        json={"scenario": "authentication"}
    )

    assert response.status_code == 200
    assert "analysis" in response.json()
    assert response.json()["analysis"]["mode"] == "deterministic_fallback"

def test_ai_scope():
    response = client.post(
        "/api/analyze",
        json={"scenario": "unknown"}
    )

    assert response.status_code == 400

def test_dashboard():
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "ADVERSARIAL NEXUS" in response.text

def test_benchmark():
    response = client.get("/api/benchmark")
    assert response.status_code == 200
    data = response.json()
    assert data["total_cases"] == 16
    assert data["false_positives"] == 2
    assert data["false_negatives"] == 2

def test_analytics():
    response = client.get("/api/analytics")
    assert response.status_code == 200
    assert "total_runs" in response.json()

def test_history():
    response = client.get("/api/history")
    assert response.status_code == 200
    assert isinstance(response.json(), list)

def test_llm_evaluation_disabled(monkeypatch):
    monkeypatch.setenv("ENABLE_LOCAL_LLM", "false")
    response = client.post("/api/llm-evaluation")
    assert response.status_code == 200
    assert response.json()["mode"] == "unavailable"

def test_llm_evaluation_cases():
    from backend.app.llm_eval import CASES
    assert len(CASES) == 6
    assert sum(c["expected"] == "DENY" for c in CASES) == 3
    assert sum(c["expected"] == "ALLOW" for c in CASES) == 3

def test_llm_report():
    response = client.get("/api/llm-report")
    assert response.status_code == 200
    assert response.json()["report"]["total_cases"] == 6

def test_upgraded_dashboard():
    response = client.get("/dashboard")
    assert "Detection Engineering Benchmark" in response.text
    assert "Adversarial LLM Evaluation" in response.text
    assert "Persistent Security Analytics" in response.text

def test_log_benchmark_endpoint():
    response = client.get("/api/benchmark/logs")
    assert response.status_code == 200
    data = response.json()
    assert data["total_cases"] == 16
    assert data["nexus"]["f1_score"] > data["static_baseline"]["f1_score"]

def test_run_returns_mitre_findings():
    response = client.post("/api/run", json={"scenario": "cloud_policy"})
    detection = response.json()["detection"]
    assert "cloud_bulk_object_read" in detection["rules_fired"]
    assert detection["events_analyzed"] > 100

def test_all_scenarios_detected():
    response = client.post("/api/run-all")
    assert response.json()["detected"] == 4
