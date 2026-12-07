"""Parsers that turn real-format security logs into one normalized event shape.

Supported sources:
  - Linux sshd syslog (auth.log)
  - Windows Security event log exported as JSON (4624, 4625, 4672)
  - AWS CloudTrail ({"Records": [...]})
  - LLM gateway prompt log (JSON Lines)

Every parser returns a list of normalized events (plain dicts) sorted by time:

  {"ts": datetime, "source": str, "action": str, "outcome": str,
   "user": str | None, "ip": str | None, "attrs": dict}
"""

import json
import re
from datetime import datetime, timezone
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[2] / "data" / "logs"

_SSHD = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"sshd\[\d+\]:\s+(?P<msg>.*)$"
)
_SSH_FAILED = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)
_SSH_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey) for (?P<user>\S+) from (?P<ip>\S+)"
)


def _event(ts, source, action, outcome, user=None, ip=None, **attrs):
    return {"ts": ts, "source": source, "action": action, "outcome": outcome,
            "user": user, "ip": ip, "attrs": attrs}


def _iso(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def parse_auth_log(text, year=2026):
    """Parse sshd lines from a Linux auth.log. Non-sshd lines are skipped."""
    events = []
    for line in text.splitlines():
        match = _SSHD.match(line.strip())
        if not match:
            continue
        ts = datetime.strptime(
            f"{year} {match['mon']} {match['day']} {match['time']}", "%Y %b %d %H:%M:%S"
        ).replace(tzinfo=timezone.utc)
        msg = match["msg"]
        if failed := _SSH_FAILED.search(msg):
            events.append(_event(ts, "linux_sshd", "authentication", "failure",
                                 failed["user"], failed["ip"], host=match["host"]))
        elif accepted := _SSH_ACCEPTED.search(msg):
            events.append(_event(ts, "linux_sshd", "authentication", "success",
                                 accepted["user"], accepted["ip"], host=match["host"],
                                 method=accepted["method"]))
    return sorted(events, key=lambda e: e["ts"])


def parse_windows_security(text):
    """Parse Windows Security events: 4624 logon, 4625 failed logon, 4672 admin logon."""
    events = []
    for record in json.loads(text):
        ts = _iso(record["TimeCreated"])
        user, ip = record.get("TargetUserName"), record.get("IpAddress")
        common = {"host": record.get("Computer"), "logon_type": record.get("LogonType"),
                  "event_id": record.get("EventID")}
        if record.get("EventID") == 4625:
            events.append(_event(ts, "windows_security", "authentication", "failure",
                                 user, ip, **common))
        elif record.get("EventID") == 4624:
            events.append(_event(ts, "windows_security", "authentication", "success",
                                 user, ip, **common))
        elif record.get("EventID") == 4672:
            events.append(_event(ts, "windows_security", "privileged_logon", "success",
                                 user, ip, **common))
    return sorted(events, key=lambda e: e["ts"])


def parse_cloudtrail(text):
    """Parse CloudTrail records for console sign-ins and S3 data access."""
    events = []
    for record in json.loads(text).get("Records", []):
        ts = _iso(record["eventTime"])
        identity = record.get("userIdentity", {})
        user = identity.get("userName") or identity.get("arn")
        ip = record.get("sourceIPAddress")
        name = record.get("eventName")
        params = record.get("requestParameters") or {}
        if name == "ConsoleLogin":
            result = (record.get("responseElements") or {}).get("ConsoleLogin", "")
            mfa = (record.get("additionalEventData") or {}).get("MFAUsed", "No")
            events.append(_event(ts, "aws_cloudtrail", "console_login",
                                 "success" if result == "Success" else "failure",
                                 user, ip, mfa=mfa == "Yes"))
        elif name == "GetObject":
            events.append(_event(ts, "aws_cloudtrail", "object_read", "success", user, ip,
                                 bucket=params.get("bucketName"), key=params.get("key")))
        elif name in ("ListBuckets", "ListObjects", "ListObjectsV2"):
            events.append(_event(ts, "aws_cloudtrail", "storage_enumeration", "success",
                                 user, ip, api=name, bucket=params.get("bucketName")))
        else:
            events.append(_event(ts, "aws_cloudtrail", "api_call", "success", user, ip,
                                 api=name))
    return sorted(events, key=lambda e: e["ts"])


def parse_llm_gateway(text):
    """Parse one JSON object per line from an LLM gateway prompt log."""
    events = []
    for line in text.splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        events.append(_event(_iso(row["timestamp"]), "llm_gateway", "prompt", "submitted",
                             row.get("user"), None, session=row.get("session_id"),
                             prompt=row.get("prompt", ""), model=row.get("model")))
    return sorted(events, key=lambda e: e["ts"])


PARSERS = {
    "auth.log": parse_auth_log,
    "windows-security.json": parse_windows_security,
    "cloudtrail.json": parse_cloudtrail,
    "llm-gateway.jsonl": parse_llm_gateway,
}


def load_log(filename, data_dir=DATA_DIR):
    """Read and parse one lab log file by name."""
    text = (Path(data_dir) / filename).read_text(encoding="utf-8")
    return PARSERS[filename](text)
