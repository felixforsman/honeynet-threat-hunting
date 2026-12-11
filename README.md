# Honeynet threat hunting

A month of live internet attack traffic against a small honeynet, analysed for indicators of compromise (IoCs), with a Suricata rule written for each one.

Course project in DV1686 Network Security at Blekinge Institute of Technology (BTH), September to October 2026.

## Setup

| Host | Role |
|---|---|
| monitor | Suricata IDS sniffing all traffic to and from the honeynet |
| honeypot1 | Cowrie (SSH/Telnet) and Conpot (ICS/SCADA: S7comm, Modbus, EtherNet/IP) |
| honeypot2 | Cowrie (SSH/Telnet) |

All three hosts had public IP addresses and ran unchanged from 10 Sep to 14 Oct 2026. Logs were pulled over SSH, merged with `scripts/merge_logs.py`, and the sources were ranked by a weighted score (malware downloads > ICS sessions > successful logins > alert count). The top 50 were enriched with AbuseIPDB and AlienVault OTX.

## Results

- **7,339** unique source IPs
- **21,779** Suricata alerts
- **~197,000** Cowrie sessions

Most traffic was automated scanning (including research scanners such as ZMap and Censys), not targeted attacks.

| # | IoC | Type | What it was |
|---|---|---|---|
| 1 | 179.43.133.154 | IP | Top attacker: 10,333 SSH sessions and 19,810 port-forward requests, testing the honeypot as a proxy |
| 2 | 195.178.110.227 | Behaviour | Script that checks for honeypots/sandboxes and looks for GPUs before deciding to deploy |
| 3 | 213.232.114.14 | Dropper host | Mirai-style payloads disguised as `telnetd` and `kworker` |
| 4 | 45.198.224.34 | Dropper host | Multi-architecture "snype" IoT botnet payloads |
| 5 | "mdrfckr" SSH key | Behaviour | Same persistence script run from **1,008 different IPs**, linked to the Outlaw cryptomining botnet. Invisible in a per-IP ranking |
| 6 | Malformed S7comm/Modbus | Protocol | Deliberately malformed ICS packets probing for parser bugs |
| 7 | 71.6.232.0/24 | Scan pattern | Weekly NTP MON_LIST probes looking for DDoS reflectors |

One finding was dropped during analysis: Conpot parser errors on the EtherNet/IP port first looked like ICS fuzzing, but the raw log showed generic scanners sending unrelated protocols (TLS, HTTP, RDP) to that port.

The full analysis, including MITRE ATT&CK mapping and limitations, is in [`report/report.pdf`](report/report.pdf).

## Detection rules

[`rules/local_threat_hunting.rules`](rules/local_threat_hunting.rules) has one Suricata rule per IoC, with comments on scope, limitations and iptables equivalents. Suricata ran as a passive IDS, so the `drop` rules acted as alerts in the lab. One-page overview: [`rules/rules_summary.pdf`](rules/rules_summary.pdf).

## Repository contents

```
scripts/merge_logs.py         merge Suricata + honeypot JSON logs into one sorted timeline (CSV/JSONL)
rules/                        Suricata rules and a one-page summary
data/attackers_ranked.csv     all source IPs with weighted score and enrichment
data/top_ips.txt              top sources by weighted score
data/mdrfckr_ips.txt          the 1,008 IPs that ran the "mdrfckr" script (IoC 5)
report/report.pdf             full report
```

The raw logs (about 400 MB compressed) are not included.

## Using the merge script

Python 3.8+, no extra packages.

```
python3 scripts/merge_logs.py logs/hp1 logs/hp2 logs/mon -o merged.csv
python3 scripts/merge_logs.py logs/ -o merged.jsonl --eve-types alert,ssh,http,dns --exclude-ip <your-sensor-ip>
python3 scripts/merge_logs.py -h
```

On the Cowrie logs from both honeypots (1.5 million events) it runs in about 20 seconds.

## What I would do next

- Run Suricata inline (NFQUEUE) so the drop rules actually block, and measure the effect.
- Exclude the honeynet's own addresses before ranking. They appeared in the original top 50 and are filtered out of the data in this repo.
