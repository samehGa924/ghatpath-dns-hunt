# Threat hunt brief: DNS, 16 to 22 November 2026

**From:** Security lead, Ghatpath Coach Lines (fictional) · **Classification:** internal

## Context
Belagavi counter PC BGM-CTR-02 was reported slow and restarted under CHG-2026-121. The ISP also warned that one head-office public address contacted a threat-listed domain on 19 November. No endpoint security tool is deployed; the hunt uses DNS logs, DHCP history and asset inventory.

## Hypotheses
- **H1 Beaconing:** repeated queries to one domain from one device, with near-regular gaps, including overnight.
- **H2 DGA:** bursts of different random-looking NXDOMAIN names from one device, with one name in the burst resolving.
- **H3 DNS tunnelling:** long random-looking labels, many unique subnames, unusual TXT volume and unusual device behaviour.
- **H4 Rare/new domains:** a domain seen from one device only, particularly a brand look-alike or one visited shortly before other suspicious activity.

Every result must identify a hostname, not just an IP.

## Rules of engagement
Use only the supplied files and work offline. Never resolve, ping, browse, scan or look up any logged domain/IP. Do not upload raw logs. Recommend blocks; do not make network changes. If decoding data, describe type, size, row count and time window; do not publish the decoded content.

## Required deliverables

### findings.csv
Header:
```
finding_id,hypothesis,verdict,hostname,domain,first_seen_ist,last_seen_ist,query_count,key_metric,evidence
```
Use finding IDs H-01 etc.; hypothesis H1-H4; verdict malicious, benign or needs_follow_up; registered domain; IST timestamps; query counts after exact-duplicate removal; one key metric; concise evidence. Include at least four benign rows.

### blocklist.txt
One registered domain per line, lowercase, no wildcards; comments may start with #. Do not block required services.

### detections.md
At least H1/H2/H3 rules. Describe logic, thresholds, allow-list, pseudo-code, weekly alert counts, affected devices and false alarms.

### HUNT-REPORT.md
Include a <=5-line summary; one section per hypothesis; device timelines in IST; any data leaving the network; benign look-alikes; log quality/timezone handling; recommendations.

## Scope and date
Synthetic hunt window: Monday 16 November 2026 00:00 IST through Sunday 22 November 2026 23:59 IST.