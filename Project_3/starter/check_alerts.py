#!/usr/bin/env python3
"""Check that your detector's output has the required format.

    python3 detect.py traces/trace_A.pcap | python3 check_alerts.py

This checks the format only. It does not tell you whether an alert is correct.
"""
import json
import sys

TYPES = {"syn_flood", "port_scan", "suspicious_sni", "dns_tunnel", "arp_spoof"}


def problems(alerts):
    if not isinstance(alerts, list):
        return ["the output must be a JSON array"]
    found = []
    for i, a in enumerate(alerts):
        where = "alert %d: " % i
        if not isinstance(a, dict):
            found.append(where + "must be an object")
            continue
        for field in ("type", "src", "dst", "start", "end", "evidence"):
            if field not in a:
                found.append(where + "missing '%s'" % field)
        if a.get("type") not in TYPES:
            found.append(where + "unknown type %r" % a.get("type"))
        if not all(isinstance(a.get(f), (int, float)) for f in ("start", "end")):
            found.append(where + "start and end must be numbers (seconds since the epoch)")
        elif a["end"] < a["start"]:
            found.append(where + "end is before start")
        if a.get("type") == "syn_flood" and not isinstance(a.get("spoofed"), bool):
            found.append(where + "syn_flood needs \"spoofed\": true or false")
    return found


def main():
    try:
        alerts = json.load(sys.stdin)
    except json.JSONDecodeError as err:
        sys.exit("Not valid JSON: %s" % err)
    found = problems(alerts)
    for line in found:
        print(line)
    if found:
        sys.exit(1)
    print("Format OK: %d alert(s)" % len(alerts))


if __name__ == "__main__":
    main()
