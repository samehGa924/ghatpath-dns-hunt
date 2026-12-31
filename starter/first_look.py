"""First-look summary of the HQ and depot DNS streams."""
import sys
from collections import Counter
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT / "starter"))
from dnshunt import IST, open_text, parse_hq_line, read_log, registered_domain

LOGS = [KIT / "logs" / "dns-hq.jsonl.gz", KIT / "logs" / "dns-depots.log.gz"]
FIELDS = ("client", "qname", "qtype", "rcode")


def read_hq(path):
    records, damaged = read_log(path, parse_hq_line)
    return [{"time": f"{r['ts'].astimezone(IST):%Y-%m-%d %H:%M:%S}",
             **{k: r[k] for k in FIELDS}} for r in records], damaged


def read_depots(path):
    rows, damaged = [], 0
    with open_text(path) as stream:
        for line in stream:
            words = line.split()
            if not words:
                continue
            values = dict(w.split("=", 1) for w in words if "=" in w)
            if all(values.get(k) for k in FIELDS):
                rows.append({"time": f"{words[0]} {words[1][:8]}",
                             **{k: values[k] for k in FIELDS}})
            else:
                damaged += 1
    return rows, damaged


rows = []
for path in [Path(p) for p in sys.argv[1:]] or LOGS:
    found, damaged = (read_hq if ".json" in path.name else read_depots)(path)
    print(f"{path.name}: {len(found)} records, {damaged} damaged lines")
    if found:
        print(f"  first: {found[0]['time']}  last: {found[-1]['time']} (IST)")
    rows += found

print("\nTop 20 domains:")
for dom, n in Counter(registered_domain(r["qname"]) for r in rows).most_common(20):
    print(f"  {n:7d}  {dom}")
print("\nTop 10 devices (by IP address):")
for ip, n in Counter(r["client"] for r in rows).most_common(10):
    print(f"  {n:7d}  {ip}")
print("\nQueries by record type and result:")
for (qt, rc), n in sorted(Counter((r["qtype"], r["rcode"]) for r in rows).items()):
    print(f"  {qt:5s} {rc:9s} {n}")
print("\nQueries per hour of the day (IST):")
by_hour = Counter(int(r["time"][11:13]) for r in rows)
for hour in range(24):
    print(f"  {hour:02d}:00  {'#' * (by_hour[hour] // 400)} {by_hour[hour]}")
