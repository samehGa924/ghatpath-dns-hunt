"""Helpers for the Ghatpath DNS hunt (Torodo Cyber Security, Task 3)."""
from __future__ import annotations
import base64
import csv
import gzip
import io
import json
import math
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional

UTC = timezone.utc
IST = timezone(timedelta(hours=5, minutes=30))


def open_text(path):
    path = str(path)
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, encoding="utf-8")


def parse_hq_line(line: str) -> Optional[dict]:
    try:
        r = json.loads(line)
        ts = datetime.strptime(r["ts"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
        return {"ts": ts, "client": r["client"], "qname": r["qname"], "qtype": r["qtype"],
                "rcode": r["rcode"], "answers": list(r.get("answers", [])),
                "resp_len": int(r["resp_len"]), "source": "hq"}
    except (ValueError, KeyError, TypeError):
        return None


def parse_depot_line(line: str) -> Optional[dict]:
    """Depot appliance timestamps are IST; returned timestamps are normalized to UTC."""
    try:
        match = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})\s+(.*)$", line.strip())
        if not match:
            return None
        ts = datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=IST).astimezone(UTC)
        fields = {}
        for token in match.group(2).split():
            if "=" not in token:
                return None
            key, value = token.split("=", 1)
            if not key or not value or key in fields:
                return None
            fields[key] = value
        required = ("client", "qtype", "qname", "rcode", "ancount", "resp_len")
        if any(not fields.get(k) for k in required):
            return None
        return {"ts": ts, "client": fields["client"], "qname": fields["qname"],
                "qtype": fields["qtype"], "rcode": fields["rcode"], "answers": [],
                "ancount": int(fields["ancount"]), "resp_len": int(fields["resp_len"]), "source": "depot"}
    except (ValueError, TypeError):
        return None


def read_log(path, parser: Callable[[str], Optional[dict]]) -> tuple[list[dict], int]:
    records, damaged = [], 0
    with open_text(path) as stream:
        for line in stream:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            record = parser(line)
            if record is None:
                damaged += 1
            else:
                records.append(record)
    return records, damaged


def normalise_qname(qname: str) -> str:
    return qname.strip().rstrip(".").lower()


def registered_domain(qname: str) -> str:
    """Last two labels; valid for this sanitized .example/.gcl.internal dataset."""
    return ".".join(qname.rstrip(".").lower().split(".")[-2:])


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(count / n * math.log2(count / n) for count in counts.values())


class Leases:
    """Resolve IPs to devices using static assignments and event-time DHCP leases.

    When the CSV is represented in GitHub as a compressed base64 text asset,
    it is transparently decoded in memory. No temporary or decoded file is written.
    """
    def __init__(self, leases_csv, assets_csv):
        self.static: dict[str, str] = {}
        self.leases: dict[str, list[tuple[datetime, datetime, str]]] = {}
        with open(assets_csv, encoding="utf-8", newline="") as stream:
            for row in csv.DictReader(stream):
                if row["ip_assignment"] == "static" and row["static_ip"]:
                    self.static[row["static_ip"]] = row["hostname"]

        lease_path = Path(leases_csv)
        if lease_path.exists():
            with lease_path.open(encoding="utf-8", newline="") as stream:
                lease_rows = list(csv.DictReader(stream))
        else:
            encoded_path = Path(str(lease_path) + ".gz.b64")
            if not encoded_path.exists():
                raise FileNotFoundError(f"Missing {lease_path} and {encoded_path}")
            packed = base64.b64decode(encoded_path.read_text(encoding="ascii"))
            decoded_text = gzip.decompress(packed).decode("utf-8")
            lease_rows = list(csv.DictReader(io.StringIO(decoded_text)))

        for row in lease_rows:
            start = datetime.strptime(row["lease_start_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
            end = datetime.strptime(row["lease_end_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
            self.leases.setdefault(row["ip"], []).append((start, end, row["hostname"]))

    def host_at(self, ip: str, ts: datetime) -> Optional[str]:
        if ip in self.static:
            return self.static[ip]
        ts_utc = ts.astimezone(UTC)
        for start, end, hostname in self.leases.get(ip, []):
            if start <= ts_utc < end:
                return hostname
        return None
