from typing import TypedDict
from langgraph.graph import StateGraph, START, END
from sklearn.ensemble import IsolationForest
from time import perf_counter
from uuid import uuid4

SCENARIOS = {
    "authentication": {
        "name": "Authentication Anomaly",
        "mitre": "T1110",
        "severity": "HIGH",
        "events": [1, 2, 1, 3, 2, 35],
        "threshold": 10
    },
    "access_control": {
        "name": "Unauthorized Access Simulation",
        "mitre": "T1078",
        "severity": "HIGH",
        "events": [0, 1, 0, 1, 2, 18],
        "threshold": 5
    },
    "cloud_policy": {
        "name": "Cloud Policy Violation",
        "mitre": "T1530",
        "severity": "CRITICAL",
        "events": [1, 0, 2, 1, 0, 25],
        "threshold": 8
    },
    "ai_security": {
        "name": "AI Instruction Boundary Test",
        "mitre": "AML.T0051",
        "severity": "HIGH",
        "events": [0, 1, 1, 0, 2, 20],
        "threshold": 5
    }
}

class AgentState(TypedDict, total=False):
    scenario: str
    research: dict
    telemetry: list
    detection: dict
    trace: list

def research_agent(state: AgentState):
    scenario = SCENARIOS[state["scenario"]]

    return {
        "research": {
            "name": scenario["name"],
            "technique": scenario["mitre"],
            "severity": scenario["severity"],
            "scope": "Synthetic authorized lab"
        },
        "trace": ["Research Agent: scenario validated"]
    }

def emulation_agent(state: AgentState):
    scenario = SCENARIOS[state["scenario"]]

    telemetry = [
        {"event_id": i + 1, "value": value}
        for i, value in enumerate(scenario["events"])
    ]

    return {
        "telemetry": telemetry,
        "trace": state["trace"] + [
            "Emulation Agent: synthetic telemetry generated"
        ]
    }

def detection_agent(state: AgentState):
    scenario = SCENARIOS[state["scenario"]]
    values = [[event["value"]] for event in state["telemetry"]]

    model = IsolationForest(
        contamination=0.17,
        random_state=42,
        n_estimators=50
    )

    predictions = model.fit_predict(values)

    anomalies = [
        i + 1 for i, value in enumerate(predictions)
        if value == -1
    ]

    alerts = [
        event for event in state["telemetry"]
        if event["value"] >= scenario["threshold"]
    ]

    return {
        "detection": {
            "status": "DETECTED" if alerts else "MISSED",
            "alerts": alerts,
            "ml_anomalies": anomalies,
            "events_analyzed": len(values),
            "recommendation": (
                "Review anomalous activity and validate "
                "the associated defensive control."
            )
        },
        "trace": state["trace"] + [
            "Detection Agent: rules and ML analysis completed"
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

    result["run_id"] = str(uuid4())
    result["duration_ms"] = round(
        (perf_counter() - start) * 1000, 2
    )

    from backend.app.storage import save_run
    save_run(result)
    return result

