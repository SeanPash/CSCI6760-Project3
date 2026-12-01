# Detector test results

Tested with Python 3 against the five unchanged practice captures. Each command-line run printed JSON only, and `check_alerts.py` reported `Format OK: 1 alert(s)`.

| Trace | Frames | Runtime (seconds, local run) | Alert | Source | Destination |
|---|---:|---:|---|---|---|
| A | 6,659 | 0.101 | port_scan | 57.244.103.95 | 10.95.194.80 |
| B | 21,320 | 0.212 | syn_flood, spoofed=true | spoofed | 10.88.89.80 |
| C | 6,790 | 0.114 | dns_tunnel | 10.101.112.21 | edge-cpxskw.com |
| D | 5,398 | 0.089 | arp_spoof | a4:83:e7:ca:f7:3a | 10.226.247.1 |
| E | 5,635 | 0.091 | suspicious_sni | 10.44.54.18 | null |

Temporary offline `Packet` tests produced two separate alerts for two single-source floods, one spoofed alert for a flood with changed source addresses, and one alert for a 20-port scan paced at one probe every ten seconds. A 120-client burst with completed three-way handshakes produced no flood alert. Twenty-five completed connections to different ports produced no scan alert. Two separate 12-port probe runs produced no combined scan alert. A spoofing MAC that sent 20 claims after five baseline ARP claims was correctly reported. Twenty-five long queries under `evil.co.uk` were grouped under that full domain. The earlier mixed synthetic test produced six expected alerts across attack types.

For a performance check, 106,600 in-memory packets were made by copying the 21,320-frame B capture five times with shifted timestamps. All five spoofed incidents were reported. Detector execution took 0.088 seconds in this local run; creating the copies took another 0.291 seconds. This is an in-memory benchmark, not a 100,000-frame PCAP read benchmark. The hidden trace is unavailable and has not been tested.

Reproduce the practice tests from `Project_3/starter`:

```bash
for f in traces/*.pcap; do
    python3 detect.py "$f" | python3 check_alerts.py
done
```
