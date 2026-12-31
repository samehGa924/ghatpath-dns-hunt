"""Helpers for the Ghatpath DNS hunt (Torodo Cyber Security, Task 3)."""
from __future__ import annotations
import csv
import gzip
import json
import math
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

UTC = timezone.utc
IST = timezone(timedelta(hours=5, minutes=30))


def open_text(path):
    path = str(path)
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, encoding="utf-8")


def parse_hq_line(line: str) -> Optional[dict]:
    """Parse one HQ JSON line; HQ timestamps are UTC."""
    try:
        r = json.loads(line)
        ts = datetime.strptime(r["ts"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
        return {"ts": ts, "client": r["client"], "qname": r["qname"], "qtype": r["qtype"],
                "rcode": r["rcode"], "answers": list(r.get("answers", [])),
                "resp_len": int(r["resp_len"]), "source": "hq"}
    except (ValueError, KeyError, TypeError):
        return None


def parse_depot_line(line: str) -> Optional[dict]:
    """Parse depot key=value lines; appliance timestamps are local IST."""
    try:
        m = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})\s+(.*)$", line.strip())
        if not m:
            return None
        ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=IST).astimezone(UTC)
        fields = {}
        for token in m.group(2).split():
            if "=" not in token:
                return None
            key, value = token.split("=", 1)
            if not key or not value or key in fields:
                return None
            fields[key] = value
        required = ("client", "qtype", "qname", "rcode", "ancount", "resp_len")
        if any(k not in fields for k in required):
            return None
        return {"ts": ts, "client": fields["client"], "qname": fields["qname"],
                "qtype": fields["qtype"], "rcode": fields["rcode"], "answers": [],
                "ancount": int(fields["ancount"]), "resp_len": int(fields["resp_len"]), "source": "depot"}
    except (ValueError, TypeError):
        return None


def read_log(path, parser: Callable[[str], Optional[dict]]) -> tuple[list[dict], int]:
    records, damaged = [], 0
    with open_text(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            rec = parser(line)
            if rec is None:
                damaged += 1
            else:
                records.append(rec)
    return records, damaged


def normalise_qname(qname: str) -> str:
    """Normalize DNS case and trailing root dot."""
    return qname.strip().rstrip(".").lower()


def registered_domain(qname: str) -> str:
    """Last two labels; valid for this sanitized .example/.gcl.internal dataset."""
    parts = qname.rstrip(".").lower().split(".")
    return ".".join(parts[-2:])


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


class Leases:
    """Resolve an IP to its device at a given timezone-aware event time."""
    def __init__(self, leases_csv, assets_csv):
        self.static: dict[str, str] = {}
        self.leases: dict[str, list[tuple[datetime, datetime, str]]] = {}
        with open(assets_csv, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                if r["ip_assignment"] == "static" and r["static_ip"]:
                    self.static[r["static_ip"]] = r["hostname"]
        with open(leases_csv, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                s = datetime.strptime(r["lease_start_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                e = datetime.strptime(r["lease_end_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                self.leases.setdefault(r["ip"], []).append((s, e, r["hostname"]))

    def host_at(self, ip: str, ts: datetime) -> Optional[str]:
        if ip in self.static:
            return self.static[ip]
        ts_utc = ts.astimezone(UTC)
        for start, end, hostname in self.leases.get(ip, []):
            if start <= ts_utc < end:
                return hostname
        return None
