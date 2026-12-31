# DNS Threat Hunt Report — Ghatpath Coach Lines

**Hunt window:** 16–22 November 2026 · **All report timestamps:** IST (UTC+05:30) · **Classification:** Internal / synthetic training data

## Executive summary

- Four hypotheses were tested against 120,605 clean, hostname-attributed DNS events.
- H1 beaconing confirmed on BGM-CTR-02; H2 DGA-like activity confirmed on HQ-LT-ACC07; H3 DNS tunnelling confirmed on HQ-SRV-RPT01.
- H4 found a likely brand-lookalike on BGM-CTR-02; a second newly seen domain on HQ-LT-ACC07 needs endpoint follow-up.
- The H3 stream reconstructs to 72,677 bytes of CSV-like booking data (1,200 data rows, 8 columns); decoded content is intentionally not included.
- Recommend preserving endpoint evidence, investigating all three devices, and blocking the six malicious domains in blocklist.txt after owner approval.

## Dataset hygiene and method

The HQ JSONL resolver timestamps are UTC (Z); depot appliance timestamps are local IST. DHCP lease boundaries are UTC. All event timestamps were parsed as timezone-aware datetimes and converted to IST only for reporting. Therefore a depot timestamp of **06:10:00 is IST**, equivalent to **00:40:00 UTC**.

Exact raw lines were deduplicated before parsing and counting. Results:

| Source | Valid unique records | Damaged lines | Exact duplicate lines removed |
|---|---:|---:|---:|
| HQ resolver | 82,834 | 3 | 0 |
| Depot resolver | 37,771 | 2 | 57 |
| **Total** | **120,605** | **5** | **57** |

Every retained record mapped to a hostname at query time; **0 records were left unattributed**. DHCP mapping uses lease_start_utc <= event_time < lease_end_utc; fixed assets use assets.csv. This distinction matters: 10.23.0.42 belonged to BGM-CTR-02 until 20 Nov 06:09:40 IST, then was reassigned to BGM-OFF-01 later that morning. BGM-CTR-02 moved to 10.23.0.57 from 20 Nov 06:13:55 IST. Beacon activity after the restart is therefore still attributed to the counter PC, not to the later holder of .42.

HQ-LT-ACC07 used four DHCP addresses during the week (10.10.1.112, 10.10.1.189, 10.10.1.37, and 10.10.1.64). The hunt joins each event to the lease history instead of assigning a hostname to an IP for the entire week. The relevant lease history was: .189 on 16–18 Nov; .37 on 19 Nov; .112 on 20 Nov; and .64 on 21 Nov. The suspicious H2 activity therefore remains attributed to HQ-LT-ACC07 across address changes.

The logs are event streams, not packet captures or endpoint telemetry. The HQ stream spans 16–22 Nov; the depot stream has equivalent local-time coverage. There are no explicit sequence numbers or completeness watermark in either log, so a period with no query from a host cannot by itself prove a logging outage. A clear host-level interruption occurs around the documented BGM counter restart: its beacon pauses from 06:05:10 to 06:15:55 IST on 20 Nov, then resumes under the new DHCP address. Five malformed lines were discarded and counted; no attempt was made to repair them by guessing missing fields.

## Baseline: what normal looks like

After exact-line de-duplication, the combined event stream has 102,974 A, 4,365 AAAA, 3,208 SRV and 10,058 TXT queries; responses include 114,132 NOERROR and 6,473 NXDOMAIN records. These totals are over all retained qtypes and response codes, not only successful A records. The largest registered-domain volumes are ghatpath.example (24,670), gcl.internal (22,003), fastcdn.example (17,483), avshield.example (10,333), and officecloud.example (8,646). These are consistent with the known services inventory: booking traffic, internal directory lookups, browser content, antivirus reputation checks and office productivity.

Activity peaks during business hours (roughly 10:00–17:00 IST), but legitimate overnight traffic exists: backup jobs and infrastructure services are documented. Baselines were therefore assessed per hostname and domain, not by a single network-wide threshold.

## H1 — Beaconing

**Verdict: confirmed malicious.**

The hunt grouped queries by hostname and registered domain, sorted each series by event time, and measured inter-query gaps. BGM-CTR-02 made **1,562 A/NOERROR requests** to cdn-mirror-sync.example between 17 Nov 14:25:07 and 22 Nov 23:59:12 IST. The median gap is **297.108 seconds**; the mean is 298.811 seconds and the gap coefficient of variation is 0.091. The timing is consistent with a roughly five-minute beacon over several days, including outside normal counter hours. The domain does not appear in known_services.csv.

The company kiosk heartbeat is an important benign look-alike: ticket kiosks query ghatpath.example every five minutes after change CHG-2026-109. Those requests are from *-KSK-01 assets and target the company's known booking API; the suspicious beacon is from a ticket counter PC and uses a separate unapproved domain. The BGM PC's slow-performance report and restart (CHG-2026-121) add operational context but do not explain the remote domain or the resumed cadence.

**Device timeline (IST):**

| Time | Event |
|---|---|
| 17 Nov 14:18:52 | Two lookups for ghatpaht-refunds.example, a likely transposition of the company name. |
| 17 Nov 14:25:07 | First observed beacon query to cdn-mirror-sync.example. |
| 17–20 Nov 06:05:10 | Beacon continues under DHCP address 10.23.0.42. |
| 20 Nov 06:09:40 | Lease for .42 ends; the device is restarted under CHG-2026-121. |
| 20 Nov 06:13:55 | BGM-CTR-02 receives 10.23.0.57; beacon resumes at 06:15:55. |
| 20–22 Nov | Beacon continues to 22 Nov 23:59:12. |

**Detection replay:** one host/domain alert; zero false alarms after behavior-specific known-service handling.

## H2 — Domain generation (DGA)

**Verdict: confirmed malicious.**

HQ-LT-ACC07 generated repeated bursts of random-looking, previously unapproved single-label domains. In epoch-aligned ten-minute windows, the device produced as many as **31 distinct NXDOMAIN names**. Across the hunt week, the H2 detector fired **52 buckets**, all attributed to this same hostname. On three consecutive days, one generated-looking domain in the activity repeatedly resolved while the surrounding names failed:

| Day (IST) | Resolving domain | Successful queries | Observed interval |
|---|---|---:|---|
| 19 Nov | bzd4oepvbncride.example | 25 | 10:02:06–18:01:50 |
| 20 Nov | vxecauqwrzert.example | 27 | 09:49:04–18:28:19 |
| 21 Nov | ijskfrgluefp.example | 13 | 09:53:50–13:55:35 |

The repeated NXDOMAIN bursts plus a resolving candidate are materially different from the known printer WPAD behaviour. Printers query the same internal wpad.gcl.internal name every 15 minutes and receive NXDOMAIN due to a documented configuration issue (INC-2291); they do not rotate through dozens of unrelated names. The same laptop's earlier two lookups for invoice-viewer-pro.example occur about four minutes before the first large 19 Nov burst and are separately recorded under H4 for follow-up.

**Device timeline (IST):**

- 19 Nov 09:58:14 — two queries for invoice-viewer-pro.example and its cdn subdomain.
- 19 Nov 10:02 onward — recurring DGA-like NXDOMAIN bursts; bzd4oepvbncride.example resolves repeatedly.
- 20 Nov 09:49 onward — same burst behaviour, with vxecauqwrzert.example resolving.
- 21 Nov 09:53 onward — same pattern, with ijskfrgluefp.example resolving.

**Detection replay:** 52 alert buckets on HQ-LT-ACC07; zero false alarms in this week's dataset.

## H3 — DNS tunnelling / data leaving the network

**Verdict: confirmed malicious.**

HQ-SRV-RPT01 contacted cloudsync-backup.example at 01:11:41 IST on 21 Nov to resolve the base domain, then issued **1,062 TXT queries** from 01:12:03 to 02:35:17 IST. The query names contain long, high-entropy labels with sequence numbers. The domain is not the approved vaultbox.example backup service used by HQ-SRV-FILE01; the approved backup pattern cannot explain TXT chunks under this unrelated domain.

The encoded labels were reconstructed offline in memory. Sequence numbers 00000–01038 yielded **1,039 unique chunks**; 23 TXT queries were repeated sequence submissions, including one sequence ID with conflicting chunk content. The reconstruction used the first observed chunk for that ID and records the conflict for follow-up. The resulting Base32 decode is **72,677 bytes**, identified structurally as a CSV-like November bookings export: the stream includes a bookings_nov2026.csv file marker and parses into **8 columns and 1,200 data rows** (the marker is concatenated with the first header field in the recovered stream); no passenger rows or decoded records are reproduced in this report or repository. The byte count is the reconstructed stream after sequence de-duplication, not the raw sum of DNS query lengths.

**Device timeline (IST):**

| Time | Event |
|---|---|
| 21 Nov 01:11:41 | Initial A lookup of cloudsync-backup.example. |
| 21 Nov 01:12:03 | First ordered TXT chunk (00000). |
| 21 Nov 01:12–02:35 | 1,062 TXT requests transport encoded chunks and retries. |
| 21 Nov 02:35:17 | Last observed TXT chunk (01038). |

**Detection replay:** one host/domain alert; zero false alarms. The AV vendor's known TXT reputation checks are short hexadecimal hash labels under avshield.example, have different structure, and are not classified as tunnelling.

## H4 — Rare and new domains

**Verdict: one likely malicious look-alike; one needs follow-up.**

BGM-CTR-02 made two successful lookups for ghatpaht-refunds.example and www.ghatpaht-refunds.example at 14:18:52–14:18:53 IST on 17 Nov. The name differs from the company brand by a character transposition, is not in the known-services inventory, and is followed approximately seven minutes later by the H1 beacon from that same device. This is a strong suspicious association, but DNS evidence alone does not reveal what content was returned or whether a user entered credentials.

HQ-LT-ACC07 made two successful lookups for invoice-viewer-pro.example at 09:58:14 IST on 19 Nov, shortly before the first observed DGA-like burst. It is not an approved service and is temporally close to H2, but the logs do not prove a file download or execution. It is therefore marked needs_follow_up, not asserted as a confirmed compromise indicator.

The data also contains many low-volume consumer/news/travel domains visited by only one or a few devices. A single-device domain is not automatically malicious: the H4 review treated rarity as a pivot for context, not as a block decision. Known payment partner paysetu.example is a benign example: it appears only on HQ-SRV-BKG01 and HQ-SRV-BKG02, and remains approved for refunds under CHG-2026-118 until 31 Dec 2026.

## Benign look-alikes explicitly ruled out

1. **Five-minute kiosk heartbeat:** *-KSK-01 → ghatpath.example; the known service description and CHG-2026-109 explain the 300-second cadence.
2. **Printer NXDOMAIN:** printers → wpad.gcl.internal; the repeated internal WPAD failure is documented as INC-2291, unlike DGA's many distinct public names.
3. **Antivirus TXT checks:** avshield.example; approved reputation queries use hexadecimal labels shorter than 32 characters. They do not match the long chunked TXT stream.
4. **Legacy payment traffic:** paysetu.example on the two booking servers remains approved for refunds until 31 Dec 2026 under CHG-2026-118.
5. **Backup checks:** HQ-SRV-FILE01 → vaultbox.example; hourly checks and the nightly 01:00–04:00 upload are documented. This does not explain HQ-SRV-RPT01 → cloudsync-backup.example TXT traffic.

A known domain is not inherently safe: a compromised vendor account or an abused approved service could hide inside normal traffic. These are ruled benign for the observed pattern because their host, record type, label shape, cadence and change context match the documented expected behaviour.

## Recommendations

1. Preserve and investigate BGM-CTR-02, HQ-LT-ACC07 and HQ-SRV-RPT01 before rebuilding them. Collect endpoint triage, browser/download history, scheduled tasks, process execution, persistence and authentication evidence; correlate the HQ-SRV-RPT01 access to booking data with authorization and data-handling records.
2. Request the ISP's full threat-intelligence notice for the 19 Nov head-office event and correlate it against the HQ resolver, NAT and firewall logs. The notice as supplied is too vague to identify a source device by itself.
3. After incident-owner approval, block the six confirmed malicious registered domains in blocklist.txt at both resolvers and add alerting for attempted access. Keep invoice-viewer-pro.example under investigation pending endpoint evidence.
4. Retain full query names, qtype, response code, response sizes, resolver identity, source IP, and event timestamps with explicit timezone metadata. Export immutable DHCP lease history and preserve a time-synchronized asset inventory.
5. Add DNS analytics for periodicity, distinct NXDOMAIN names per device/burst, long/unique labels, TXT volume, rare domains and deviations within allow-listed services. Log decisions and false-positive suppressions rather than silently allow-listing whole domains.

## Reproduction and limitations

Run python starter/test_dnshunt.py -v, then python analysis/hunt_analysis.py and python tools/check_hunt.py findings.csv blocklist.txt from the repository root. The original compressed logs are deliberately not committed; keep them locally under logs/ from the supplied kit to rerun the analysis. This repository contains the completed parser, lease mapper, analysis code, findings and metadata-only report; it does not contain raw logs or the decoded payload. The shape checker validates output format, not the correctness of threat attribution.
