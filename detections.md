# DNS detection rules

All rules operate on normalized registered domains and hostname-at-event-time attribution. The alert counts below are based on the deduplicated week of 16–22 November 2026. The allow-list uses network/known_services.csv, but suppresses only a documented host/query pattern, never a domain globally.

## H1 — periodic beaconing

**Logic.** Group by hostname and registered domain. Require at least 100 queries during the hunt window, a median inter-query gap from 240 to 360 seconds, and a population coefficient of variation (standard deviation / mean gap) no greater than 0.15. Suppress only a pattern that matches its documented host/query behaviour, such as the five-minute company API heartbeat from *-KSK-01. Raise one alert per host/domain pair.

**Pseudo-code.**

    for (host, domain), events in group_by_host_domain(events):
        if len(events) < 100:
            continue
        if matches_documented_host_and_query_pattern(host, domain, events):
            continue
        gaps = seconds_between_consecutive_sorted_events(events)
        if 240 <= median(gaps) <= 360 and pstdev(gaps) / mean(gaps) <= 0.15:
            alert(host, domain)

**Replay result.** 1 alert: BGM-CTR-02 → cdn-mirror-sync.example (1,562 queries; median gap 297.108 s; CV 0.0911). False alarms after the behavior-specific allow-list: **0**. The kiosk heartbeat is suppressed only when both the host class (*-KSK-01) and expected API qname match the known-service description; a different host or unexpected qname under that domain remains eligible for alerting.

## H2 — DGA / NXDOMAIN burst

**Logic.** In epoch-aligned ten-minute buckets, group NXDOMAIN events by hostname and count distinct normalized query names. Alert at 20 or more distinct names per bucket. The repeated printer WPAD NXDOMAIN pattern does not meet the distinct-name threshold; do not suppress all NXDOMAINs or all traffic to an internal domain.

**Pseudo-code.**

    for (host, ten_minute_bucket), events in group_nxdomain_by_host_and_10m(events):
        names = {e.qname for e in events}
        if len(names) >= 20:
            alert(host, ten_minute_bucket, len(names))

**Replay result.** **52 alert buckets**, all on HQ-LT-ACC07, across 19–21 November. The top observed burst sizes were 23, 31 and 17 distinct names in representative buckets; the daily resolving candidates were bzd4oepvbncride.example (19 Nov), vxecauqwrzert.example (20 Nov), and ijskfrgluefp.example (21 Nov). False alarms: **0**. Printer WPAD is regular, internal, and documented; it does not reach the distinct-name threshold.

## H3 — DNS TXT tunnelling / encoded labels

**Logic.** Group by hostname and registered domain. Alert when a domain has at least 50 TXT queries, at least 40 labels of 40 or more characters, and at least 80% uniqueness among those long labels. Approved avshield.example reputation-check labels are hexadecimal and at most 32 characters, so they do not meet the 40-character threshold. No whole-domain suppression is required.

**Pseudo-code.**

    for (host, domain), events in group_by_host_domain(events):
        txt = [e for e in events if e.qtype == "TXT"]
        long = labels_at_least_40_chars(txt)
        if len(txt) >= 50 and len(long) >= 40 and unique_ratio(long) >= 0.80:
            alert(host, domain)

**Replay result.** **1 alert**: HQ-SRV-RPT01 → cloudsync-backup.example (1,062 TXT requests, 2,120 long-label instances; 2,076 unique instances). False alarms: **0**. Approved AV reputation requests use short fixed-size hex labels and do not meet the length threshold.

## Threshold caveats

These thresholds are tuned to this one synthetic week and should be baselined before production use. Attackers can slow down beaconing, spread queries across domains or hosts, pad labels, or mimic an approved service. Keep per-host baselines, preserve query-type and response-code fields, and alert on deviations within allow-listed services rather than silently allow-listing whole domains.
