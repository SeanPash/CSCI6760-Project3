#!/usr/bin/env python3
"""Project 3 detector: python3 detect.py <trace.pcap> prints a JSON array of alerts.

Fill in the five functions. Each returns a list of alerts made with alert().
Print nothing else to stdout (use stderr for debugging).
"""
import json
import sys
from collections import defaultdict

from pcaputil import ACK, FIN, PSH, RST, SYN, read_pcap


def alert(kind, src, dst, start, end, evidence, spoofed=None):
    """One alert per incident. See the handout for what src and dst mean per type."""
    record = {"type": kind, "src": src, "dst": dst, "start": start, "end": end,
              "evidence": evidence}
    if spoofed is not None:
        record["spoofed"] = spoofed
    return record


def detect_syn_flood(packets):
    groups = defaultdict(list)
    for p in packets:
        if p.has_flags(SYN) and not p.has_flags(ACK):
            groups[(p.ip_dst, p.dport)].append(p)
    found = []
    for (dst, port), syns in groups.items():
        bins = defaultdict(list)
        for p in syns:
            bins[int(p.time // 5)].append(p)
        busy = [p for group in bins.values() if len(group) >= 30 for p in group]
        if len(busy) < 100:
            continue
        sources = {p.ip_src for p in busy}
        spoofed = len(sources) >= 20 and len(sources) * 2 >= len(busy)
        if not spoofed:
            source_counts = defaultdict(int)
            for p in busy:
                source_counts[p.ip_src] += 1
            src = max(source_counts, key=source_counts.get)
            if source_counts[src] < 100:
                continue
        else:
            src = "spoofed"
        found.append(alert("syn_flood", src, dst, busy[0].time, busy[-1].time,
                           "%d SYNs to port %s from %d sources in busy intervals" %
                           (len(busy), port, len(sources)), spoofed))
    return found


def detect_port_scan(packets):
    probes = defaultdict(list)
    for p in packets:
        if p.has_flags(SYN) and not p.has_flags(ACK):
            probes[p.ip_src].append(p)
    found = []
    for src, syns in probes.items():
        targets = defaultdict(set)
        for p in syns:
            targets[p.ip_dst].add(p.dport)
        dst = max(targets, key=lambda x: len(targets[x]))
        if len(targets[dst]) >= 20:
            used = [p for p in syns if p.ip_dst == dst]
        elif len(targets) >= 20:
            dst, used = "*", syns
        else:
            continue
        found.append(alert("port_scan", src, dst, used[0].time, used[-1].time,
                           "%d probes across %d ports and %d destination hosts" %
                           (len(used), len({p.dport for p in used}), len({p.ip_dst for p in used}))))
    return found


def detect_suspicious_sni(packets):
    groups = defaultdict(list)
    for p in packets:
        if not p.tls_sni:
            continue
        label = p.tls_sni.split('.')[0].lower()
        if len(label) >= 13 and label.isalnum() and len(set(label)) >= 7:
            groups[p.ip_src].append(p)
    return [alert("suspicious_sni", src, None, ps[0].time, ps[-1].time,
                  "%d TLS connections used distinct long names" % len(ps))
            for src, ps in groups.items() if len({p.tls_sni for p in ps}) >= 5]


def detect_dns_tunnel(packets):
    groups = defaultdict(list)
    for p in packets:
        if not p.dns_qname or p.dns_is_response:
            continue
        labels = p.dns_qname.lower().split('.')
        if len(labels) < 4 or len(p.dns_qname) < 70 or max(map(len, labels[:-2])) < 30:
            continue
        domain = '.'.join(labels[-2:])
        groups[(p.ip_src, domain)].append(p)
    return [alert("dns_tunnel", src, domain, ps[0].time, ps[-1].time,
                  "%d long DNS queries with encoded-looking labels" % len(ps))
            for (src, domain), ps in groups.items()
            if len({p.dns_qname for p in ps}) >= 20]


def detect_arp_spoof(packets):
    claims = defaultdict(lambda: defaultdict(list))
    for p in packets:
        if p.arp_op == 2 and p.arp_sender_ip and p.arp_sender_mac:
            claims[p.arp_sender_ip][p.arp_sender_mac].append(p)
    found = []
    for ip, macs in claims.items():
        if len(macs) < 2:
            continue
        for mac, ps in macs.items():
            if len(ps) < 3:
                continue
            other = sum(len(v) for m, v in macs.items() if m != mac)
            if other <= len(ps):
                continue
            found.append(alert("arp_spoof", mac, ip, ps[0].time, ps[-1].time,
                               "%d ARP replies conflict with another MAC for this IP" % len(ps)))
    return found


def main():
    packets = list(read_pcap(sys.argv[1]))
    alerts = []
    for detector in (detect_syn_flood, detect_port_scan, detect_suspicious_sni,
                     detect_dns_tunnel, detect_arp_spoof):
        alerts += detector(packets)
    print(json.dumps(sorted(alerts, key=lambda a: a["start"]), indent=1))


if __name__ == "__main__":
    main()
