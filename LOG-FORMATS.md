# Log and file formats

The synthetic hunt window is 16–22 November 2026, 00:00–23:59 IST.

## Sanitization
Public domains end in .example; treat the final two labels as the registered domain. Internal names end in .gcl.internal. Public IPs use documentation ranges; internal addresses use 10.0.0.0/8. Do not query any of them.

## Resolvers
HQ resolver dns-hq serves head office (10.10.0.0/16). Its compressed JSONL log has UTC timestamps with Z suffix, client, qname, qtype, rcode, answers and resp_len.

Depot resolver dns-depots serves Kolhapur, Pune, Belagavi and Panaji depots. Its compressed text log has key=value fields; its timestamps are local IST with no timezone marker. It includes client, qtype, qname, rcode, ancount and resp_len. Query names may vary in case or trailing dot.

## Network files
- dhcp_leases.csv: lease_start_utc and lease_end_utc are UTC; a device holds the IP for start <= event time < end. DHCP IPs can be reused.
- assets.csv: hostname, MAC, site, device_type, used_by, ip_assignment, static_ip, dns_resolver. Fixed IPs are assigned here.
- known_services.csv: expected domains, owners, users and behaviour. A listed domain may still be abused if the observed behaviour differs.
- change_log.csv: maintenance and service changes, with event times in IST.

For comparisons, convert all timestamps to aware datetimes; convert HQ UTC events to IST for reporting and compare depot events by converting their IST times to UTC.