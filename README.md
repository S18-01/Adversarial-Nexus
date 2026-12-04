# Adversarial Nexus

AI-powered adversarial security research and defensive validation platform.

## Overview

Adversarial Nexus combines agentic workflows, controlled adversarial emulation, machine learning, generative AI and SQL-based security analytics in an authorized synthetic research environment.

## Architecture

Research Agent
    |
Emulation Agent
    |
Detection Agent
    |
Security Evidence and AI Analysis
    |
SQLite Analytics

## Core Capabilities

- LangGraph multi-agent orchestration
- MITRE ATT&CK and ATLAS technique mapping
- Controlled synthetic adversarial scenarios
- Isolation Forest anomaly detection
- Rule-based detection engineering
- LLM security policy evaluation
- Local Llama 3.2 inference through Ollama
- SQL-based security telemetry analytics
- Interactive 3D Intelligence Engine
- JSON security evidence exports
- Automated testing and static security analysis

## Validation Results

| Metric | Result |
|---|---|
| Automated tests | 16 passed |
| Predefined scenarios detected | 4/4 |
| Synthetic scenario coverage | 100% |
| Threshold benchmark accuracy | 75% |
| Benchmark precision | 77.78% |
| Benchmark recall | 77.78% |
| Benchmark F1 score | 77.78% |
| Recorded local LLM policy tests | 6/6 passed |
| Bandit medium/high findings | 0 |

Results are based on controlled synthetic experiments and do not represent general real-world detection effectiveness.

## Technology Stack

Python, FastAPI, LangGraph, LangChain, Ollama, Llama 3.2,
Scikit-learn, SQLite, JavaScript, HTML5 Canvas, GitHub Actions.

## Local Setup

    python -m venv .venv
    pip install -r requirements.txt
    python -m uvicorn backend.app.main:app --port 8055

Dashboard: http://127.0.0.1:8055/dashboard

API Documentation: http://127.0.0.1:8055/docs

## Security Scope

All experiments use predefined synthetic scenarios.
No external systems are targeted.
The public demo is intended to operate without live LLM inference.
Recorded LLM evaluation results are distinguished from live inference.

## Author

Siddharth Muragundla

GitHub: https://github.com/S18-01
