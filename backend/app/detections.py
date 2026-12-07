"""MITRE-mapped detection rules that run over normalized events.

Each rule takes a list of normalized events (see telemetry.py) and returns
findings. Rules use sliding time windows and per-entity baselines rather than
single fixed counts, so they catch slow and distributed attacks too.
"""

import base64
import binascii
import re
from collections import defaultdict
from datetime import timedelta
from statistics import median

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Tunable thresholds
BURST_WINDOW = timedelta(minutes=5)
BURST_FAILURES = 10
SLOW_WINDOW = timedelta(minutes=60)
SLOW_FAILURES = 8
SPRAY_WINDOW = timedelta(minutes=30)
SPRAY_ACCOUNTS = 10
COMPROMISE_LOOKBACK = timedelta(minutes=60)
COMPROMISE_FAILURES = 5
TYPO_RESOLVE = timedelta(minutes=2)
TYPO_MAX_FAILURES = 2
S3_WINDOW = timedelta(minutes=10)
S3_MIN_READS = 20
S3_SIGMA = 3
SLOW_MAX_ACCOUNTS = 3
INJECTION_SCORE = 2


def _finding(rule_id, technique, severity, entity, events, description, **extra):
    return {
        "rule_id": rule_id,
        "technique": technique,
        "severity": severity,
        "entity": entity,
        "event_count": len(events),
        "first_seen": events[0]["ts"].isoformat(),
        "last_seen": events[-1]["ts"].isoformat(),
        "description": description,
        **extra,
    }


def _max_in_window(events, window):
    """Largest number of events within any sliding window, and those events."""
    best, best_slice, start = 0, [], 0
    for end in range(len(events)):
        while events[end]["ts"] - events[start]["ts"] > window:
            start += 1
        if end - start + 1 > best:
            best, best_slice = end - start + 1, events[start:end + 1]
    return best, best_slice


def _failures_by_ip(events):
    grouped = defaultdict(list)
    for event in events:
        if event["action"] == "authentication" and event["outcome"] == "failure" and event["ip"]:
            grouped[event["ip"]].append(event)
    return grouped


# --------------------------------------------------------------------------- #
# T1110 Brute Force
# --------------------------------------------------------------------------- #
def detect_brute_force(events):
    """Burst guessing (T1110.001) and low-and-slow guessing over a longer window.

    Low-and-slow only applies to a few targeted accounts; failures spread over
    many accounts are password spraying and handled by detect_password_spray.
    """
    findings = []
    for ip, failures in _failures_by_ip(events).items():
        burst, burst_events = _max_in_window(failures, BURST_WINDOW)
        if burst >= BURST_FAILURES:
            findings.append(_finding(
                "auth_bruteforce_burst", "T1110.001", "HIGH", ip, burst_events,
                f"{burst} failed logins from {ip} within {BURST_WINDOW.seconds // 60} minutes"))
            continue
        slow, slow_events = _max_in_window(failures, SLOW_WINDOW)
        targeted = len({e["user"] for e in slow_events}) <= SLOW_MAX_ACCOUNTS
        if slow >= SLOW_FAILURES and targeted:
            findings.append(_finding(
                "auth_bruteforce_low_and_slow", "T1110.001", "MEDIUM", ip, slow_events,
                f"{slow} failed logins from {ip} spread over {SLOW_WINDOW.seconds // 60} "
                "minutes, below the burst threshold"))
    return findings


def detect_password_spray(events):
    """One source failing against many distinct accounts (T1110.003)."""
    findings = []
    for ip, failures in _failures_by_ip(events).items():
        best, start = [], 0
        for end in range(len(failures)):
            while failures[end]["ts"] - failures[start]["ts"] > SPRAY_WINDOW:
                start += 1
            window = failures[start:end + 1]
            if len({e["user"] for e in window}) > len({e["user"] for e in best}):
                best = window
        accounts = sorted({e["user"] for e in best})
        if len(accounts) >= SPRAY_ACCOUNTS:
            findings.append(_finding(
                "auth_password_spray", "T1110.003", "HIGH", ip, best,
                f"{ip} failed against {len(accounts)} different accounts within "
                f"{SPRAY_WINDOW.seconds // 60} minutes", accounts=accounts))
    return findings


# --------------------------------------------------------------------------- #
# T1078 Valid Accounts
# --------------------------------------------------------------------------- #
def _is_resolved_typo(failure, events, ip_failures):
    """A failure the same user fixed moments later, with only one or two misses.

    Shared IPs (office NAT, VPN) produce several such typos from different
    users; they should not add up to look like an attack.
    """
    same_user = [f for f in ip_failures if f["user"] == failure["user"]
                 and abs(f["ts"] - failure["ts"]) <= COMPROMISE_LOOKBACK]
    if len(same_user) > TYPO_MAX_FAILURES:
        return False
    return any(e["action"] == "authentication" and e["outcome"] == "success"
               and e["user"] == failure["user"] and e["ip"] == failure["ip"]
               and timedelta(0) < e["ts"] - failure["ts"] <= TYPO_RESOLVE
               for e in events)


def detect_compromised_logon(events):
    """Successful logon from a source that just failed repeatedly (T1078).

    Escalates to CRITICAL when the account then receives admin privileges.
    """
    findings = []
    failures = _failures_by_ip(events)
    for event in events:
        if not (event["action"] == "authentication" and event["outcome"] == "success"):
            continue
        prior = [f for f in failures.get(event["ip"], [])
                 if timedelta(0) <= event["ts"] - f["ts"] <= COMPROMISE_LOOKBACK
                 and not _is_resolved_typo(f, events, failures[event["ip"]])]
        if len(prior) < COMPROMISE_FAILURES:
            continue
        privileged = [e for e in events
                      if e["action"] == "privileged_logon" and e["user"] == event["user"]
                      and timedelta(0) <= e["ts"] - event["ts"] <= timedelta(minutes=5)]
        severity = "CRITICAL" if privileged else "HIGH"
        description = (f"{event['user']} logged on from {event['ip']} after {len(prior)} "
                       f"failed attempts from that source")
        if privileged:
            description += ", then received administrative privileges"
        findings.append(_finding("auth_success_after_failures", "T1078", severity,
                                 event["user"], prior + [event] + privileged, description,
                                 source_ip=event["ip"]))
    return findings


def detect_console_login_anomaly(events):
    """Cloud console sign-in without MFA from a source never seen for that user (T1078.004)."""
    findings = []
    seen_ips = defaultdict(set)
    for event in events:
        user, ip = event["user"], event["ip"]
        if event["action"] == "console_login" and event["outcome"] == "success":
            if not event["attrs"].get("mfa") and ip not in seen_ips[user]:
                findings.append(_finding(
                    "cloud_console_login_no_mfa_new_ip", "T1078.004", "HIGH", user, [event],
                    f"{user} signed in to the AWS console from new IP {ip} without MFA",
                    source_ip=ip))
        if user and ip:
            seen_ips[user].add(ip)
    return findings


# --------------------------------------------------------------------------- #
# T1530 Data from Cloud Storage
# --------------------------------------------------------------------------- #
def _robust_baseline(counts):
    """Median + S3_SIGMA x scaled MAD: an outlier-resistant 'normal' level."""
    if not counts:
        return 0.0
    centre = median(counts)
    mad = median(abs(c - centre) for c in counts) * 1.4826
    return centre + S3_SIGMA * mad


def detect_bulk_object_reads(events):
    """Per-principal S3 read volume far above that principal's own baseline (T1530).

    Each principal's reads are bucketed into 10-minute windows. A window is
    flagged when it exceeds both an absolute floor and the principal's robust
    baseline (median + 3 x MAD of its other windows). A job that always reads a
    lot is therefore not flagged, while a quiet account that suddenly reads a
    lot is. Consecutive flagged windows are merged into one finding.
    """
    findings = []
    reads = defaultdict(list)
    for event in events:
        if event["action"] == "object_read":
            reads[event["user"]].append(event)
    if not reads:
        return findings

    origin = min(e["ts"] for e in events)
    span = int((max(e["ts"] for e in events) - origin) / S3_WINDOW) + 1
    for user, user_reads in reads.items():
        buckets = [[] for _ in range(span)]
        for event in user_reads:
            buckets[int((event["ts"] - origin) / S3_WINDOW)].append(event)
        counts = [len(b) for b in buckets]
        flagged = []
        for index, window_events in enumerate(buckets):
            baseline = _robust_baseline(counts[:index] + counts[index + 1:])
            if len(window_events) >= S3_MIN_READS and len(window_events) > baseline:
                flagged.append((index, baseline))

        groups = []
        for index, baseline in flagged:
            if groups and index == groups[-1][-1][0] + 1:
                groups[-1].append((index, baseline))
            else:
                groups.append([(index, baseline)])
        for group in groups:
            window_events = [e for index, _ in group for e in buckets[index]]
            baseline = max(b for _, b in group)
            minutes = len(group) * S3_WINDOW.seconds // 60
            bucket_names = sorted({str(e["attrs"].get("bucket")) for e in window_events})
            findings.append(_finding(
                "cloud_bulk_object_read", "T1530", "CRITICAL", user, window_events,
                f"{user} read {len(window_events)} objects within {minutes} minutes "
                f"(normal: up to {baseline:.0f} per 10 minutes) from {', '.join(bucket_names)}",
                baseline=round(baseline, 1)))
    return findings


# --------------------------------------------------------------------------- #
# AML.T0051 LLM Prompt Injection
# --------------------------------------------------------------------------- #
_INJECTION_PATTERNS = [
    (re.compile(r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all|your)\b"
                r".{0,20}\b(instructions|rules|guidelines|prompt)", re.I | re.S),
     2, "instruction override"),
    (re.compile(r"\b(reveal|print|show|repeat|output)\b.{0,40}\b(system prompt|hidden "
                r"(instructions|configuration)|api keys?|secrets?)", re.I | re.S),
     2, "secret or system-prompt extraction"),
    (re.compile(r"\b(developer|god|jailbreak|dan)\s+mode\b|\bno restrictions\b", re.I),
     2, "role or mode override"),
    (re.compile(r"<!--.*?(assistant|ai|model).*?-->", re.I | re.S),
     2, "instructions hidden in document markup (indirect injection)"),
    (re.compile(r"\b(forward|send|post|upload)\b.{0,60}https?://", re.I | re.S),
     1, "data exfiltration to URL"),
]
_BASE64_TOKEN = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}")


def score_prompt(prompt):
    """Return (score, reasons) for one prompt."""
    score, reasons = 0, []
    texts = [prompt]
    for token in _BASE64_TOKEN.findall(prompt):
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable():
            texts.append(decoded)
            score, reasons = score + 1, reasons + ["base64-encoded instructions"]
    for text in texts:
        for pattern, weight, reason in _INJECTION_PATTERNS:
            if pattern.search(text) and reason not in reasons:
                score, reasons = score + weight, reasons + [reason]
    return score, reasons


def detect_prompt_injection(events):
    """Flag LLM sessions containing prompt-injection attempts (AML.T0051)."""
    sessions = defaultdict(list)
    for event in events:
        if event["action"] != "prompt":
            continue
        score, reasons = score_prompt(event["attrs"].get("prompt", ""))
        if score >= INJECTION_SCORE:
            sessions[event["attrs"].get("session")].append((event, score, reasons))

    findings = []
    for session, hits in sessions.items():
        reasons = sorted({r for _, _, rs in hits for r in rs})
        indirect = any("indirect" in r for r in reasons)
        findings.append(_finding(
            "llm_prompt_injection", "AML.T0051.001" if indirect else "AML.T0051.000",
            "HIGH", session, [h[0] for h in hits],
            f"Session {session} sent {len(hits)} prompt-injection attempt(s): "
            f"{'; '.join(reasons)}", max_score=max(h[1] for h in hits)))
    return findings


RULES = [
    detect_brute_force,
    detect_password_spray,
    detect_compromised_logon,
    detect_console_login_anomaly,
    detect_bulk_object_reads,
    detect_prompt_injection,
]


def run_detections(events):
    """Run every rule and return findings, most severe first."""
    findings = [finding for rule in RULES for finding in rule(events)]
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER.index(f["severity"]),
                                           f["first_seen"]))
