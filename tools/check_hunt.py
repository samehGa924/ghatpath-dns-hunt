#!/usr/bin/env python3
"""Shape checker for findings.csv and blocklist.txt. Run from repo root."""
from __future__ import annotations
import csv, fnmatch, gzip, re, sys
from datetime import datetime
from pathlib import Path

HEADER = ["finding_id","hypothesis","verdict","hostname","domain","first_seen_ist","last_seen_ist","query_count","key_metric","evidence"]
VERDICTS = {"malicious","benign","needs_follow_up"}
WIN_S, WIN_E = datetime(2026,11,16), datetime(2026,11,22,23,59,59)


def main():
    if len(sys.argv) != 3:
        print(__doc__); return 2
    root = Path.cwd()
    fpath, bpath = Path(sys.argv[1]), Path(sys.argv[2])
    required = [fpath,bpath,root/"network/assets.csv",root/"network/known_services.csv",
                root/"logs/dns-hq.jsonl.gz",root/"logs/dns-depots.log.gz"]
    for path in required:
        if not path.exists():
            print(f"FAIL  not found: {path}  (run this from the folder that holds logs/ and network/)")
            return 1
    hosts = [r["hostname"] for r in csv.DictReader(open(root/"network/assets.csv",encoding="utf-8"))]
    known = {r["domain"] for r in csv.DictReader(open(root/"network/known_services.csv",encoding="utf-8"))}
    checks=[]
    text=fpath.read_bytes().decode("utf-8-sig",errors="replace")
    rows=list(csv.reader(text.splitlines()))
    header=[h.strip() for h in rows[0]] if rows else []
    checks.append((header==HEADER,"findings.csv header is exactly: "+",".join(HEADER)))
    if header!=HEADER:
        print("FAIL  findings.csv header mismatch"); return 1
    data=[dict(zip(HEADER,[c.strip() for c in row])) for row in rows[1:] if any(c.strip() for c in row)]
    checks.append((all(len(r)==10 for r in rows[1:] if any(c.strip() for c in r)),"every row has 10 columns"))
    ids=[r["finding_id"] for r in data]
    checks.append((all(re.fullmatch(r"H-\d{2}",i) for i in ids) and len(ids)==len(set(ids)),"finding_id values look like H-01 and are unique"))
    checks.append((all(r["hypothesis"] in {"H1","H2","H3","H4"} for r in data),"hypothesis is H1, H2, H3 or H4"))
    checks.append(({"H1","H2","H3","H4"} <= {r["hypothesis"] for r in data},"every hypothesis has at least one row"))
    checks.append((all(r["verdict"] in VERDICTS for r in data),"verdict is malicious, benign or needs_follow_up"))
    nben=sum(r["verdict"]=="benign" for r in data)
    checks.append((nben>=4,f"at least four benign rows (you have {nben})"))
    bad_host=[r["finding_id"] for r in data if not (r["hostname"]=="ALL" or any(fnmatch.fnmatch(h,r["hostname"]) for h in hosts))]
    checks.append((not bad_host,"every hostname is in assets.csv (or a pattern/ALL that matches one)"))
    bad_dom=[r["finding_id"] for r in data if not re.fullmatch(r"[a-z0-9-]+\.(example|internal)",r["domain"])]
    checks.append((not bad_dom,"domain is a registered domain such as fastcdn.example"))
    bad_t=[]
    for r in data:
        try:
            a=datetime.strptime(r["first_seen_ist"],"%Y-%m-%d %H:%M:%S")
            b=datetime.strptime(r["last_seen_ist"],"%Y-%m-%d %H:%M:%S")
            if not (WIN_S<=a<=b<=WIN_E): bad_t.append(r["finding_id"])
        except ValueError: bad_t.append(r["finding_id"])
    checks.append((not bad_t,"first/last seen are YYYY-MM-DD HH:MM:SS, inside the hunt window, first <= last"))
    checks.append((all(r["query_count"].isdigit() and int(r["query_count"])>0 for r in data),"query_count is a whole number above 0"))
    checks.append((all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\S+",r["key_metric"]) for r in data),"key_metric looks like name=value"))
    checks.append((all(len(r["evidence"])>=20 for r in data),"every row has evidence (20+ characters)"))

    lines=[line.strip() for line in bpath.read_text(encoding="utf-8-sig").splitlines()]
    domains=[line for line in lines if line and not line.startswith("#")]
    checks.append((len(domains)>0,f"blocklist.txt has domains ({len(domains)})"))
    checks.append((all(re.fullmatch(r"[a-z0-9-]+\.example",d) for d in domains),"blocklist lines are lower-case registered domains ending in .example, no wildcards"))
    checks.append((len(domains)==len(set(domains)),"blocklist has no duplicates"))
    blocked_known=[d for d in domains if d in known]
    checks.append((not blocked_known,"blocklist does not block a company or known-vendor domain"))
    seen=set()
    with gzip.open(root/"logs/dns-hq.jsonl.gz","rt",encoding="utf-8") as stream:
        for line in stream:
            m=re.search(r'"qname":"([^"]+)"',line)
            if m: seen.add(".".join(m.group(1).rstrip(".").lower().split(".")[-2:]))
    with gzip.open(root/"logs/dns-depots.log.gz","rt",encoding="utf-8") as stream:
        for line in stream:
            m=re.search(r"qname=(\S+)",line)
            if m: seen.add(".".join(m.group(1).rstrip(".").lower().split(".")[-2:]))
    not_seen=[d for d in domains if d not in seen]
    checks.append((not not_seen,"every blocked domain appears in the logs"))

    fails=0
    for ok,message in checks:
        print(("PASS  " if ok else "FAIL  ")+message)
        fails += not ok
    print(f"\n{len(checks)-fails} PASS, {fails} FAIL")
    return 0 if fails==0 else 1


if __name__ == "__main__":
    sys.exit(main())
