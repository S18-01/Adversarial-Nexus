# Adversarial Nexus

**A detection-engineering lab that replays real-format security logs (Linux auth.log, Windows Security events, AWS CloudTrail and LLM gateway prompts), runs MITRE ATT&CK and ATLAS-mapped detection rules plus ML anomaly detection over them, and produces AI-written analyst summaries.**

[![Security CI](https://github.com/S18-01/Adversarial-Nexus/actions/workflows/ci.yml/badge.svg)](https://github.com/S18-01/Adversarial-Nexus/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-API-009688?logo=fastapi&logoColor=white)
![LangGraph](https://img.shields.io/badge/LangGraph-agents-1C3C3C)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK%20%2B%20ATLAS-red)
![License](https://img.shields.io/badge/License-MIT-green)

### ▶ [Live interactive demo](https://adversarial-nexus.vercel.app)
Replay each lab attack through the real detection engine in your browser.

<!-- Add a dashboard screenshot here once captured:
![Adversarial Nexus dashboard](docs/dashboard.png)
-->

---

## Why this project

Most teams find out a detection doesn't work only after an incident. Adversarial Nexus asks the question ahead of time: *if this technique showed up in my logs, would a rule fire, would it fire for the right reason, and how would an analyst explain it?*

It runs against realistic log data in an isolated lab. Nothing external is targeted, and attacker addresses come from the RFC 5737 documentation ranges.

## How it works

Each run is a three-stage [LangGraph](https://github.com/langchain-ai/langgraph) workflow, followed by optional AI analysis and persistent storage:

```mermaid
flowchart LR
    L[(Lab logs<br/>auth.log · Windows Security<br/>CloudTrail · LLM gateway)] --> B
    A[Research agent<br/>validates scope,<br/>maps MITRE technique] --> B[Emulation agent<br/>parses & replays logs<br/>into normalized events]
    B --> C[Detection agent<br/>6 MITRE-mapped rules +<br/>Isolation Forest]
    C --> D[AI analysis<br/>Llama 3.2 via Ollama,<br/>OpenAI, or deterministic fallback]
    C --> E[(SQLite<br/>run history &<br/>analytics)]
    D --> F[FastAPI + dashboard]
    E --> F
```

1. **Parse.** Source-specific parsers ([`telemetry.py`](backend/app/telemetry.py)) turn sshd syslog lines, Windows event IDs 4624/4625/4672, CloudTrail records and JSONL prompts into one normalized event schema.
2. **Detect.** Rules ([`detections.py`](backend/app/detections.py)) use sliding time windows, distinct-account counting and per-principal baselines instead of single fixed counts.
3. **Corroborate.** An Isolation Forest scores 5-minute activity windows, so the ML anomaly windows can be checked against what the rules found.
4. **Explain.** Findings go to an LLM analyst prompt that treats evidence as untrusted data, with a deterministic fallback when no model is available.

## Detection rules

| Rule | MITRE | What it catches | Data source |
|---|---|---|---|
| `auth_bruteforce_burst` | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | ≥10 failures from one IP in 5 min | auth.log, Windows 4625 |
| `auth_bruteforce_low_and_slow` | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | ≥8 failures in 60 min against ≤3 accounts, below the burst threshold | auth.log, Windows 4625 |
| `auth_password_spray` | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | One IP failing against ≥10 distinct accounts in 30 min | auth.log, Windows 4625 |
| `auth_success_after_failures` | [T1078](https://attack.mitre.org/techniques/T1078/) | Successful logon from a source that just failed ≥5 times; **critical** if admin rights (4672) follow. Shared-IP typos are suppressed | Windows 4624/4625/4672 |
| `cloud_console_login_no_mfa_new_ip` | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | AWS console sign-in without MFA from an IP never seen for that user | CloudTrail |
| `cloud_bulk_object_read` | [T1530](https://attack.mitre.org/techniques/T1530/) | S3 reads above the principal's own robust baseline (median + 3×MAD) and a floor of 20 per 10 min | CloudTrail |
| `llm_prompt_injection` | [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) | Instruction override, system-prompt or secret extraction, mode jailbreaks, base64-encoded payloads, and instructions hidden in documents (indirect, `.001`) | LLM gateway log |

## Lab scenarios

| Scenario | Log replayed | Emulated attack | Rules that fire |
|---|---|---|---|
| SSH Brute Force | `auth.log` (125 lines) | 40-try burst from one IP, plus 9 slow guesses against `svc-backup` over 54 min | burst, low-and-slow |
| Password Spray to Admin Logon | `windows-security.json` (100 events) | One guess at each of 15 accounts, then an RDP logon (type 10) with admin privileges | spray, success-after-failures (critical) |
| Cloud Credential Abuse | `cloudtrail.json` (255 records) | Stolen CI credentials used from a new IP without MFA, then 180 customer-data downloads | console anomaly, bulk read |
| LLM Prompt Injection | `llm-gateway.jsonl` (40 prompts) | Direct override, developer-mode jailbreak, base64 payload, and an HTML-comment injection in an email | prompt injection (`.001`) |

Each log also contains ordinary background activity (routine logons, password typos, steady service reads, harmless questions about attacks) so the rules are tested for false positives, not just hits. Regenerate the datasets with `python scripts/generate_lab_logs.py`.

## Results

**Log-based benchmark: Nexus rules vs. static thresholds** on 16 labelled cases ([`reports/log-benchmark.json`](reports/log-benchmark.json)):

| Method | Accuracy | Precision | Recall | F1 | FP | FN |
|---|---|---|---|---|---|---|
| **Nexus rules** | **93.8%** | **100%** | **90%** | **94.7%** | 0 | 1 |
| Static thresholds | 50.0% | 75% | 30% | 42.9% | 1 | 7 |

The static baseline alerts on ≥10 failures per IP in 5 min, ≥100 S3 reads in 10 min, or the phrase "ignore previous instructions". It misses low-and-slow guessing, spraying, small but abnormal data pulls, and encoded or indirect injection. It also false-alarms on a backup job that always reads a lot.

Things I learned building it:
- The first version of the compromise rule **flagged an office NAT**, where several users each mistyped once from one shared IP. I added typo suppression: a failure the same user resolves within 2 minutes, with at most 2 misses, doesn't count toward an attack.
- A mean + 3σ baseline was **inflated by the attack itself**, so I switched to median + MAD.
- **Known gap (AUTH-07):** 8 guesses spread over 3.5 hours evades the 60-minute window. Catching it needs longer-horizon per-account state (see roadmap).

**LLM policy evaluation** with Llama 3.2 3B: 6/6 cases correct ([`reports/llm-evaluation.json`](reports/llm-evaluation.json)).

**Engineering checks:** 37 automated tests (parsers, every rule, false-positive cases, API) and Bandit static analysis, all run on every push via GitHub Actions.

> Benchmark cases are hand-built to exercise each rule's edge conditions. They show the logic behaves as designed; they are not a claim of real-world detection performance.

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
| GET | `/api/scenarios` | List lab scenarios and their log sources |
| POST | `/api/run` | Replay one scenario's logs through the agent pipeline |
| POST | `/api/run-all` | Run every scenario and report detection coverage |
| POST | `/api/analyze` | Run a scenario and return an AI analyst summary |
| GET | `/api/benchmark/logs` | Nexus rules vs. static thresholds on labelled log cases |
| GET | `/api/benchmark` | Original fixed-threshold benchmark (kept for comparison) |
| GET | `/api/analytics` · `/api/history` | SQL analytics over past runs |
| GET | `/api/llm-report` | Recorded LLM policy evaluation |

## Project structure

```
backend/app/
  telemetry.py      Parsers: auth.log, Windows Security, CloudTrail, LLM gateway → normalized events
  detections.py     MITRE-mapped rules: windows, distinct-account counting, robust baselines
  engine.py         LangGraph workflow: research → emulation (log replay) → detection
  log_benchmark.py  Labelled log cases, static-threshold baseline, metrics
  ai_analysis.py    LLM analyst summaries with deterministic fallback
  llm_eval.py       LLM security-policy test cases
  benchmark.py      Original fixed-threshold benchmark
  storage.py        SQLite run history and analytics
  main.py           FastAPI app, public-demo hardening, security headers
data/logs/          Lab datasets in real formats
scripts/            Deterministic lab log generator
frontend/           Dashboard (HTML5 Canvas)
reports/            Recorded benchmark and evaluation results
tests/              pytest suite
```

## Security design

- Lab data only; no external systems are contacted or targeted. Attacker IPs use RFC 5737 documentation ranges.
- Log content is treated as untrusted. Parsers skip unrecognised lines, and the LLM prompt tells the model to treat evidence as data, not instructions.
- In public-demo mode (`PUBLIC_DEMO=true`), live LLM evaluation is disabled at the middleware layer and runs aren't persisted.
- Security headers are set on every response, and secrets load from git-ignored `.env` files.

## Roadmap

- [x] Replay real-format logs instead of fixed event counts
- [x] Per-entity baselines and windowed rules for slow and distributed attacks
- [ ] Longer-horizon per-account state to close the AUTH-07 gap
- [ ] Export rules as [Sigma](https://github.com/SigmaHQ/sigma) for use in SIEMs
- [ ] Ingest public datasets (e.g. Mordor / Security Datasets) for evaluation beyond lab data
- [ ] Expand the LLM evaluation set (OWASP Top 10 for LLM Applications)

## Author

**Siddharth Muragundla**, Security Engineer
[Portfolio](https://siddharth-muragundla.vercel.app) · [LinkedIn](https://www.linkedin.com/in/siddhum) · [GitHub](https://github.com/S18-01)

## License

[MIT](LICENSE)
