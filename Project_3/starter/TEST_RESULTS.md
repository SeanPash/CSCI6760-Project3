# Detector test results

Tested with Python 3 against the five unchanged practice captures. Each command-line run printed JSON only, and `check_alerts.py` reported `Format OK: 1 alert(s)`.

| Trace | Frames | Runtime (seconds, local run) | Alert | Source | Destination |
|---|---:|---:|---|---|---|
| A | 6,659 | 0.114 | port_scan | 57.244.103.95 | 10.95.194.80 |
| B | 21,320 | 0.222 | syn_flood, spoofed=true | spoofed | 10.88.89.80 |
| C | 6,790 | 0.116 | dns_tunnel | 10.101.112.21 | edge-cpxskw.com |
| D | 5,398 | 0.090 | arp_spoof | a4:83:e7:ca:f7:3a | 10.226.247.1 |
| E | 5,635 | 0.090 | suspicious_sni | 10.44.54.18 | null |

An offline mixed synthetic `Packet` list produced six expected alerts: a non-spoofed SYN flood from a changed address and port, vertical and horizontal port scans, generated SNI names, long DNS queries, and a conflicting ARP mapping. This exercised changed addresses, ports, names, timing, and simultaneous incidents. The hidden trace is unavailable and has not been tested.

Reproduce the practice tests from `Project_3/starter`:

```bash
for f in traces/*.pcap; do
    python3 detect.py "$f" | python3 check_alerts.py
done
```
