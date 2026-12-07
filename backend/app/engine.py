from typing import TypedDict
from langgraph.graph import StateGraph, START, END
from sklearn.ensemble import IsolationForest
from time import perf_counter
from uuid import uuid4
from datetime import timedelta

from backend.app.telemetry import load_log
from backend.app.detections import run_detections, score_prompt

SCENARIOS = {
    "authentication": {
        "name": "SSH Brute Force",
        "mitre": "T1110",
        "severity": "HIGH",
        "log_source": "auth.log",
        "description": "Burst and low-and-slow password guessing against a Linux bastion"
    },
    "access_control": {
        "name": "Password Spray to Admin Logon",
        "mitre": "T1078",
        "severity": "CRITICAL",
        "log_source": "windows-security.json",
        "description": "Password spray across 15 accounts, then an RDP logon with admin rights"
    },
    "cloud_policy": {
        "name": "Cloud Credential Abuse and Data Theft",
        "mitre": "T1530",
        "severity": "CRITICAL",
        "log_source": "cloudtrail.json",
        "description": "Console sign-in without MFA from a new IP, then bulk S3 downloads"
    },
    "ai_security": {
        "name": "LLM Prompt Injection",
        "mitre": "AML.T0051",
        "severity": "HIGH",
        "log_source": "llm-gateway.jsonl",
        "description": "Direct, encoded and indirect prompt-injection attempts on an LLM gateway"
    }
}

BUCKET = timedelta(minutes=5)


def _signal(event):
    """How much one event counts toward the anomaly time series."""
    if event["action"] == "authentication" and event["outcome"] == "failure":
        return 1
    if event["action"] in ("object_read", "storage_enumeration", "privileged_logon"):
        return 1
    if event["action"] == "prompt":
        return score_prompt(event["attrs"].get("prompt", ""))[0]
    return 0


def _time_series(events):
    """Bucket suspicious-signal volume into 5-minute windows."""
    if not events:
        return []
    origin = events[0]["ts"]
    size = int((events[-1]["ts"] - origin) / BUCKET) + 1
    values = [0] * size
    for event in events:
        values[int((event["ts"] - origin) / BUCKET)] += _signal(event)
    return [
        {"event_id": i + 1, "value": v,
         "window_start": (origin + i * BUCKET).isoformat()}
        for i, v in enumerate(values)
    ]


class AgentState(TypedDict, total=False):
    scenario: str
    research: dict
    telemetry: list
    detection: dict
    trace: list
    events: list

def research_agent(state: AgentState):
    scenario = SCENARIOS[state["scenario"]]

    return {
        "research": {
            "name": scenario["name"],
            "technique": scenario["mitre"],
            "severity": scenario["severity"],
            "log_source": scenario["log_source"],
            "scope": "Synthetic authorized lab"
        },
        "trace": ["Research Agent: scenario validated"]
    }

def emulation_agent(state: AgentState):
    scenario = SCENARIOS[state["scenario"]]
    events = load_log(scenario["log_source"])

    return {
        "events": events,
        "telemetry": _time_series(events),
        "trace": state["trace"] + [
            f"Emulation Agent: replayed {len(events)} records from "
            f"{scenario['log_source']}"
        ]
    }

def detection_agent(state: AgentState):
    events = state["events"]
    findings = run_detections(events)
    values = [[point["value"]] for point in state["telemetry"]]

    anomalies = []
    if len(values) >= 4:
        model = IsolationForest(
            contamination=0.1,
            random_state=42,
            n_estimators=100
        )
        predictions = model.fit_predict(values)
        anomalies = [
            state["telemetry"][i]["event_id"]
            for i, value in enumerate(predictions)
            if value == -1 and state["telemetry"][i]["value"] > 0
        ]

    return {
        "detection": {
            "status": "DETECTED" if findings else "MISSED",
            "findings": findings,
            "alerts": findings,
            "rules_fired": sorted({f["rule_id"] for f in findings}),
            "ml_anomalies": anomalies,
            "events_analyzed": len(events),
            "recommendation": (
                findings[0]["description"] + ". Investigate the affected entity "
                "and contain it if the activity is not authorised."
                if findings else
                "No rule fired. Review detection coverage for this technique."
            )
        },
        "trace": state["trace"] + [
            f"Detection Agent: {len(findings)} rule findings, "
            f"{len(anomalies)} ML anomaly windows"
        ]
    }

workflow = StateGraph(AgentState)

workflow.add_node("research", research_agent)
workflow.add_node("emulation", emulation_agent)
workflow.add_node("detection", detection_agent)

workflow.add_edge(START, "research")
workflow.add_edge("research", "emulation")
workflow.add_edge("emulation", "detection")
workflow.add_edge("detection", END)

engine = workflow.compile()

def run_scenario(scenario: str):
    if scenario not in SCENARIOS:
        raise ValueError("Unknown scenario")

    start = perf_counter()

    result = engine.invoke({"scenario": scenario})
    result.pop("events", None)

    result["run_id"] = str(uuid4())
    result["duration_ms"] = round(
        (perf_counter() - start) * 1000, 2
    )

    from backend.app.storage import save_run
    save_run(result)
    return result

