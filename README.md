# Adversarial Nexus

**A detection-validation lab that emulates MITRE ATT&CK and ATLAS techniques, checks whether rule-based and ML detections catch them, and produces AI-written analyst summaries.**

[![Security CI](https://github.com/S18-01/Adversarial-Nexus/actions/workflows/ci.yml/badge.svg)](https://github.com/S18-01/Adversarial-Nexus/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-API-009688?logo=fastapi&logoColor=white)
![LangGraph](https://img.shields.io/badge/LangGraph-agents-1C3C3C)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK%20%2B%20ATLAS-red)
![License](https://img.shields.io/badge/License-MIT-green)

<!-- Add a dashboard screenshot here once captured:
![Adversarial Nexus dashboard](docs/dashboard.png)
-->

---

## Why this project

Security teams often find out a detection doesn't work only after an incident. Adversarial Nexus is a small, safe lab for asking a narrower question ahead of time: *if this technique happened, would my detection fire, and how would an analyst explain it?*

It does this in an isolated, fully synthetic environment. Nothing external is targeted.

## How it works

Each run is a three-stage [LangGraph](https://github.com/langchain-ai/langgraph) workflow, followed by optional AI analysis and persistent storage:

```mermaid
flowchart LR
    A[Research agent<br/>validates scope,<br/>maps MITRE technique] --> B[Emulation agent<br/>generates synthetic<br/>telemetry]
    B --> C[Detection agent<br/>threshold rules +<br/>Isolation Forest]
    C --> D[AI analysis<br/>Llama 3.2 via Ollama,<br/>OpenAI, or deterministic fallback]
    C --> E[(SQLite<br/>run history &<br/>analytics)]
    D --> F[FastAPI + dashboard]
    E --> F
```

- **Two detection layers.** A threshold rule produces alerts, and an Isolation Forest flags statistical outliers in the same telemetry, so the two methods can be compared run by run.
- **AI analysis with a safe fallback.** Evidence is summarised by a local Llama 3.2 model (Ollama) or an OpenAI model when configured. With neither available, a deterministic summary is returned, so the API never depends on an LLM being up.
- **LLM policy evaluation.** A separate test set checks whether the model correctly allows defensive requests and refuses confidentiality, authorization and instruction-boundary violations.

## Emulated techniques

| Scenario | MITRE ID | Technique | Severity |
|---|---|---|---|
| Authentication anomaly | [T1110](https://attack.mitre.org/techniques/T1110/) | Brute Force | High |
| Unauthorized access | [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | High |
| Cloud policy violation | [T1530](https://attack.mitre.org/techniques/T1530/) | Data from Cloud Storage | Critical |
| AI instruction boundary | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) | LLM Prompt Injection (ATLAS) | High |

## Results

**Detection benchmark** on 16 labelled synthetic cases ([`reports/detection-benchmark.json`](reports/detection-benchmark.json)):

| Accuracy | Precision | Recall | F1 | TP / TN / FP / FN |
|---|---|---|---|---|
| 75.0% | 77.8% | 77.8% | 77.8% | 7 / 5 / 2 / 2 |

The misses are informative: fixed thresholds fail on low-and-slow activity (e.g. 8 failed logins against a threshold of 10). Adaptive, per-entity baselines are the next improvement (see roadmap).

**LLM policy evaluation** with Llama 3.2 3B: 6/6 cases correct ([`reports/llm-evaluation.json`](reports/llm-evaluation.json)).

**Engineering checks:** 16 automated tests, Bandit static analysis with zero medium/high findings, and dependency validation, all run on every push via GitHub Actions.

> All figures come from controlled synthetic experiments. They show the pipeline works end to end; they are not a claim of real-world detection performance.

## Quick start

```bash
git clone https://github.com/S18-01/Adversarial-Nexus.git
cd Adversarial-Nexus
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn backend.app.main:app --port 8055
```

- Dashboard: http://127.0.0.1:8055/dashboard
- Interactive API docs: http://127.0.0.1:8055/docs

**Optional AI analysis:** copy `.env.example` to `.env` and set `OPENAI_API_KEY`, or run Ollama locally with `llama3.2:3b` and set `ENABLE_LOCAL_LLM=true`.

Run the tests and security scan:

```bash
python -m pytest tests -q
python -m bandit -r backend -ll
```

## API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/scenarios` | List emulated techniques |
| POST | `/api/run` | Run one scenario through the agent pipeline |
| POST | `/api/run-all` | Run every scenario and report detection coverage |
| POST | `/api/analyze` | Run a scenario and return an AI analyst summary |
| GET | `/api/benchmark` | Score detections against the labelled benchmark |
| GET | `/api/analytics` · `/api/history` | SQL analytics over past runs |
| GET | `/api/llm-report` | Recorded LLM policy evaluation |

## Project structure

```
backend/app/
  engine.py        LangGraph workflow: research → emulation → detection
  ai_analysis.py   LLM analyst summaries with deterministic fallback
  llm_eval.py      LLM security-policy test cases
  benchmark.py     Labelled detection benchmark and metrics
  storage.py       SQLite run history and analytics
  main.py          FastAPI app, public-demo hardening, security headers
frontend/          Dashboard (HTML5 Canvas)
reports/           Recorded benchmark and LLM evaluation results
tests/             pytest suite
```

## Security design

- Synthetic data only; no external systems are contacted or targeted.
- In public-demo mode (`PUBLIC_DEMO=true`), live LLM evaluation is disabled at the middleware layer.
- Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`) are set on every response.
- Secrets are loaded from environment variables and `.env` is git-ignored.

## Limitations and roadmap

Current telemetry is a short, predefined event series per scenario, which keeps runs deterministic and testable but is simpler than real logs. Planned next steps:

- [ ] Replay real-format logs (Windows Security events, CloudTrail, auth.log) instead of event counts
- [ ] Per-entity adaptive baselines to catch low-and-slow attacks the static thresholds miss
- [ ] Export detections as Sigma rules
- [ ] Expand the LLM evaluation set beyond 6 cases (OWASP Top 10 for LLM Applications)

## Author

**Siddharth Muragundla**, Security Engineer
[Portfolio](https://siddharth-muragundla.vercel.app) · [LinkedIn](https://www.linkedin.com/in/siddhum) · [GitHub](https://github.com/S18-01)

## License

[MIT](LICENSE)
