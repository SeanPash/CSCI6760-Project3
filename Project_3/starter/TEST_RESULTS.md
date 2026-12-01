# Detector test results

Tested with Python 3 against the five unchanged practice captures. Each command-line run printed JSON only, and `check_alerts.py` reported `Format OK: 1 alert(s)`.

| Trace | Frames | Runtime (seconds, local run) | Alert | Source | Destination |
|---|---:|---:|---|---|---|
| A | 6,659 | 0.137 | port_scan | 57.244.103.95 | 10.95.194.80 |
| B | 21,320 | 0.259 | syn_flood, spoofed=true | spoofed | 10.88.89.80 |
| C | 6,790 | 0.147 | dns_tunnel | 10.101.112.21 | edge-cpxskw.com |
| D | 5,398 | 0.124 | arp_spoof | a4:83:e7:ca:f7:3a | 10.226.247.1 |
| E | 5,635 | 0.124 | suspicious_sni | 10.44.54.18 | null |

Temporary offline `Packet` tests produced two separate alerts for two single-source floods, one spoofed alert for a flood with changed source addresses, and one alert for a 20-port scan paced at one probe every ten seconds. A 120-client burst with completed three-way handshakes produced no flood alert. Twenty-five completed connections to different ports produced no scan alert. Two separate 12-port probe runs produced no combined scan alert. An ACK before its SYN and an ACK without a server SYN-ACK did not complete a handshake; an ordered SYN, SYN-ACK, ACK did. A legitimate ARP request established a baseline and repeated conflicting replies produced one spoof alert, while an ARP probe from `0.0.0.0` did not add an alert. Twenty-five long queries under `evil.co.uk` were grouped under that full domain. The earlier mixed synthetic test produced six expected alerts across attack types.

Trace C has 429 long queries to `edge-cpxskw.com`. The previous detector output counted only 219 because 210 queries were split into one-query groups by a short encoded label. The corrected repeated-suffix rule reports all 429. Trace D still reports one incident despite paired forged claims for the gateway and victim IPs.

For a performance check, 106,600 in-memory packets were made by copying the 21,320-frame B capture five times with shifted timestamps. All five spoofed incidents were reported. Detector execution took 0.137 seconds in the final local run. This is an in-memory benchmark, not a 100,000-frame PCAP read benchmark. The hidden trace is unavailable and has not been tested.

Reproduce the practice tests from `Project_3/starter`:

```bash
for f in traces/*.pcap; do
    python3 detect.py "$f" | python3 check_alerts.py
done
```
