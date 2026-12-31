#!/usr/bin/env python3
"""Offline, reproducible DNS hunt. Put the supplied compressed logs in logs/."""
from __future__ import annotations
import base64, collections, csv, gzip, hashlib, io, json, statistics, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "starter"))
import dnshunt


def read_dedup(path: Path, parser):
    seen, records, damaged, duplicates = set(), [], 0, 0
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        for raw in stream:
            if not raw.strip():
                continue
            if raw in seen:
                duplicates += 1
                continue
            seen.add(raw)
            record = parser(raw.rstrip("\n"))
            if record is None:
                damaged += 1
            else:
                records.append(record)
    return records, damaged, duplicates


def load():
    hq, hq_bad, hq_dup = read_dedup(ROOT / "logs/dns-hq.jsonl.gz", dnshunt.parse_hq_line)
    depot, depot_bad, depot_dup = read_dedup(ROOT / "logs/dns-depots.log.gz", dnshunt.parse_depot_line)
    leases = dnshunt.Leases(ROOT / "network/dhcp_leases.csv", ROOT / "network/assets.csv")
    assets = {r["hostname"]: r for r in csv.DictReader(open(ROOT / "network/assets.csv", encoding="utf-8"))}
    known = {r["domain"] for r in csv.DictReader(open(ROOT / "network/known_services.csv", encoding="utf-8"))}
    records, unmapped = [], []
    for record in hq + depot:
        record["qname"] = dnshunt.normalise_qname(record["qname"])
        record["domain"] = dnshunt.registered_domain(record["qname"])
        record["hostname"] = leases.host_at(record["client"], record["ts"])
        record["ist"] = record["ts"].astimezone(dnshunt.IST)
        if record["hostname"] is None:
            unmapped.append(record)
        else:
            records.append(record)
    return records, assets, known, {
        "hq_valid": len(hq), "hq_damaged": hq_bad, "hq_exact_duplicates": hq_dup,
        "depot_valid": len(depot), "depot_damaged": depot_bad, "depot_exact_duplicates": depot_dup,
        "unmapped": len(unmapped), "clean_attributed_records": len(records),
    }


def host_domain(records):
    groups = collections.defaultdict(list)
    for r in records:
        groups[(r["hostname"], r["domain"])].append(r)
    return groups


def detection_counts(records, known, assets):
    groups = host_domain(records)

    def matches_documented_service_pattern(host, domain, rows):
        """Suppress only documented host/query patterns, never a domain globally."""
        if domain not in known:
            return False
        if domain == "ghatpath.example":
            return (host.endswith("-KSK-01") and
                    all(r["qname"].startswith("api.ghatpath.example") for r in rows))
        if domain == "paysetu.example":
            return host in {"HQ-SRV-BKG01", "HQ-SRV-BKG02"}
        if domain == "vaultbox.example":
            return host == "HQ-SRV-FILE01"
        if domain == "avshield.example":
            return all(
                (r["qtype"] != "TXT" or
                 (".rep.avshield.example" in r["qname"] and
                  len(r["qname"].split(".rep.avshield.example")[0]) == 32 and
                  all(c in "0123456789abcdef" for c in r["qname"].split(".rep.avshield.example")[0])))
                for r in rows
            )
        return False

    h1 = []
    for (host, domain), rows in groups.items():
        if len(rows) < 100 or matches_documented_service_pattern(host, domain, rows):
            continue
        rows = sorted(rows, key=lambda r: r["ts"])
        gaps = [(rows[i]["ts"] - rows[i-1]["ts"]).total_seconds() for i in range(1, len(rows))]
        if not gaps:
            continue
        median = statistics.median(gaps)
        mean = statistics.mean(gaps)
        cv = statistics.pstdev(gaps) / mean if mean else 99
        if 240 <= median <= 360 and cv <= 0.15:
            h1.append((host, domain, len(rows), median, cv))

    buckets = collections.defaultdict(list)
    for r in records:
        if r["rcode"] == "NXDOMAIN":
            buckets[(r["hostname"], int(r["ts"].timestamp() // 600))].append(r)
    h2 = [(host, bucket, len(set(r["qname"] for r in rows)))
          for (host, bucket), rows in buckets.items()
          if len(set(r["qname"] for r in rows)) >= 20]

    h3 = []
    for (host, domain), rows in groups.items():
        txt_rows = [r for r in rows if r["qtype"] == "TXT"]
        long_labels = []
        for r in txt_rows:
            labels = r["qname"].split(".")[:-2]
            long_labels.extend(label for label in labels if len(label) >= 40)
        if (len(txt_rows) >= 50 and len(long_labels) >= 40
                and len(set(long_labels)) / len(long_labels) >= 0.80):
            h3.append((host, domain, len(txt_rows), len(long_labels), len(set(long_labels))))
    return h1, h2, h3


def payload_metadata(records):
    """Reassemble Base32 chunks in memory; emit metadata only, never payload contents."""
    rows = [r for r in records if r["hostname"] == "HQ-SRV-RPT01"
            and r["domain"] == "cloudsync-backup.example" and r["qtype"] == "TXT"]
    rows.sort(key=lambda r: r["ts"])
    by_sequence, conflicts = {}, set()
    for r in rows:
        labels = r["qname"].split(".")
        sequence = int(labels[-5])
        chunk = "".join(labels[:-5])
        if sequence in by_sequence and by_sequence[sequence] != chunk:
            conflicts.add(sequence)
        by_sequence.setdefault(sequence, chunk)
    missing = sorted(set(range(max(by_sequence) + 1)) - set(by_sequence))
    encoded = "".join(by_sequence[i] for i in sorted(by_sequence))
    data = base64.b32decode(encoded.upper() + "=" * ((-len(encoded)) % 8))
    parsed = list(csv.reader(io.StringIO(data.decode("utf-8-sig"))))
    return {
        "txt_queries": len(rows), "unique_sequences": len(by_sequence),
        "sequence_retransmissions": len(rows) - len(by_sequence),
        "conflicting_sequence_ids": sorted(conflicts), "missing_sequence_ids": missing,
        "decoded_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "format": "CSV", "columns": len(parsed[0]) if parsed else 0,
        "data_rows": max(0, len(parsed) - 1),
        "first_seen_ist": rows[0]["ist"].strftime("%Y-%m-%d %H:%M:%S"),
        "last_seen_ist": rows[-1]["ist"].strftime("%Y-%m-%d %H:%M:%S"),
    }


def main():
    records, assets, known, hygiene = load()
    groups = host_domain(records)
    h1, h2, h3 = detection_counts(records, known, assets)
    payload = payload_metadata(records)
    type_counts = collections.Counter(assets[r["hostname"]]["device_type"] for r in records)
    rcode_counts = collections.Counter(r["rcode"] for r in records)
    qtype_counts = collections.Counter(r["qtype"] for r in records)
    report = {
        "hygiene": hygiene, "device_type_queries": dict(type_counts.most_common()),
        "rcode_queries": dict(rcode_counts), "qtype_queries": dict(qtype_counts),
        "h1_alerts": h1, "h2_alert_windows": len(h2),
        "h2_alert_hosts": dict(collections.Counter(x[0] for x in h2)),
        "h3_alerts": h3, "payload_metadata": payload,
        "distinct_host_domain_pairs": len(groups),
    }
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
