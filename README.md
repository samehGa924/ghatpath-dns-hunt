# Ghatpath DNS Threat Hunt — Task 3 (Full Version)

Offline DNS threat-hunt deliverables for the synthetic 16–22 November 2026 exercise.

## Deliverables
- `findings.csv`: H1–H4 findings in the required schema, including benign look-alikes.
- `blocklist.txt`: assessed malicious registered domains only.
- `detections.md`: H1/H2/H3 logic, thresholds, replay counts and false alarms.
- `HUNT-REPORT.md`: methodology, device timelines, data-transfer metadata, benign explanations and recommendations.
- `starter/dnshunt.py`: completed parser, normalizer and event-time DHCP/static hostname attribution.
- `analysis/hunt_analysis.py`: reproducible offline aggregation, detector replay and H3 metadata reconstruction.
- `tools/check_hunt.py`: supplied output-shape checker.
- `network/`: asset inventory, DHCP leases, known services and change log used by analysis.

## Data handling
The original `logs/dns-hq.jsonl.gz` and `logs/dns-depots.log.gz` are deliberately not committed because the exercise prohibits uploading its logs. Obtain the original kit locally and place both files in `logs/` beside this README. The `logs/` directory is git-ignored. Do not publish extracted payloads or raw DNS records.

## Re-run
From the repository root, with the original logs locally present:
```bash
python starter/first_look.py
python starter/test_dnshunt.py -v
python analysis/hunt_analysis.py
python tools/check_hunt.py findings.csv blocklist.txt
```
Python 3.9+ and the standard library are sufficient. The analysis never resolves, pings, browses, scans or externally looks up event domains/IPs. H3 reconstruction is in memory and emits metadata only.

## Validation
Starter tests: **8 passed, 0 failed**.

Checker: **18 PASS, 0 FAIL** (requires the original local `logs/` folder because the supplied checker checks its presence). The checker validates format, not whether an analyst's conclusions are correct. See `HUNT-REPORT.md` for reasoning, limitations and event attribution.
