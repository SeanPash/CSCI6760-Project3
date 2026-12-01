#!/usr/bin/env python3
"""Project 3 detector: python3 detect.py <trace.pcap> prints a JSON array of alerts.

Fill in the five functions. Each returns a list of alerts made with alert().
Print nothing else to stdout (use stderr for debugging).
"""
import json
import sys
from collections import defaultdict

from pcaputil import ACK, RST, SYN, read_pcap


def alert(kind, src, dst, start, end, evidence, spoofed=None):
    """One alert per incident. See the handout for what src and dst mean per type."""
    record = {"type": kind, "src": src, "dst": dst, "start": start, "end": end,
              "evidence": evidence}
    if spoofed is not None:
        record["spoofed"] = spoofed
    return record


def sessions(packets, gap):
    """Separate packet runs with a long quiet period between them."""
    runs = []
    for p in packets:
        if not runs or p.time - runs[-1][-1].time > gap:
            runs.append([])
        runs[-1].append(p)
    return runs


def completed_handshakes(packets):
    """Return client flows that show SYN, SYN-ACK, then ACK in that order."""
    syns = set()
    replies = set()
    completed = set()
    for p in packets:
        if p.tcp_flags is None:
            continue
        flow = (p.ip_src, p.sport, p.ip_dst, p.dport)
        if p.has_flags(SYN) and not p.has_flags(ACK):
            syns.add(flow)
        elif p.has_flags(SYN | ACK):
            client_flow = (p.ip_dst, p.dport, p.ip_src, p.sport)
            if client_flow in syns:
                replies.add(client_flow)
        elif p.has_flags(ACK) and not p.has_flags(RST) and flow in replies:
            completed.add(flow)
    return completed


def detect_syn_flood(packets):
    groups = defaultdict(list)
    completed = completed_handshakes(packets)
    for p in packets:
        if p.has_flags(SYN) and not p.has_flags(ACK):
            groups[(p.ip_dst, p.dport)].append(p)
    found = []
    for (dst, port), syns in groups.items():
        bins = defaultdict(list)
        for p in syns:
            if (p.ip_src, p.sport, p.ip_dst, p.dport) not in completed:
                bins[int(p.time // 5)].append(p)
        busy = [p for group in bins.values() if len(group) >= 30 for p in group]
        for run in sessions(busy, 30):
            if len(run) < 100:
                continue
            sources = {p.ip_src for p in run}
            spoofed = len(sources) >= 20 and len(sources) * 2 >= len(run)
            if not spoofed:
                source_counts = defaultdict(int)
                for p in run:
                    source_counts[p.ip_src] += 1
                src = max(source_counts, key=source_counts.get)
                if source_counts[src] < 100:
                    continue
            else:
                src = "spoofed"
            found.append(alert("syn_flood", src, dst, run[0].time, run[-1].time,
                               "%d incomplete SYNs to port %s from %d sources" %
                               (len(run), port, len(sources)), spoofed))
    return found


def detect_port_scan(packets):
    probes = defaultdict(list)
    completed = completed_handshakes(packets)
    for p in packets:
        if p.has_flags(SYN) and not p.has_flags(ACK):
            probes[p.ip_src].append(p)
    found = []
    for src, syns in probes.items():
        incomplete = [p for p in syns if (p.ip_src, p.sport, p.ip_dst, p.dport)
                      not in completed]
        for run in sessions(incomplete, 120):
            targets = defaultdict(set)
            for p in run:
                targets[p.ip_dst].add(p.dport)
            dst = max(targets, key=lambda x: len(targets[x]))
            if len(targets[dst]) >= 20:
                used = [p for p in run if p.ip_dst == dst]
            elif len(targets) >= 20:
                dst, used = "*", run
            else:
                continue
            found.append(alert("port_scan", src, dst, used[0].time, used[-1].time,
                               "%d probes across %d ports; target IP count %d" %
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
    found = []
    for src, ps in groups.items():
        for run in sessions(ps, 120):
            if len({p.tls_sni for p in run}) >= 5:
                found.append(alert("suspicious_sni", src, None, run[0].time, run[-1].time,
                                   "%d TLS connections used distinct long names" % len(run)))
    return found


def detect_dns_tunnel(packets):
    suffixes = defaultdict(list)
    choices = []
    for p in packets:
        if not p.dns_qname or p.dns_is_response:
            continue
        labels = p.dns_qname.lower().split('.')
        if len(labels) < 4 or len(p.dns_qname) < 70:
            continue
        options = []
        for i in range(1, len(labels) - 1):
            if len(labels[i]) < 30 and any(len(label) >= 30 for label in labels[:i]):
                domain = '.'.join(labels[i:])
                options.append(domain)
                suffixes[(p.ip_src, domain)].append(p)
        if options:
            choices.append((p, options))
    common = {key for key, ps in suffixes.items()
              if len({p.dns_qname for p in ps}) >= 20}
    groups = defaultdict(list)
    for p, options in choices:
        for domain in options:
            if (p.ip_src, domain) in common:
                groups[(p.ip_src, domain)].append(p)
                break
    found = []
    for (src, domain), ps in groups.items():
        for run in sessions(ps, 120):
            if len({p.dns_qname for p in run}) >= 20:
                found.append(alert("dns_tunnel", src, domain, run[0].time, run[-1].time,
                                   "%d long DNS queries with encoded-looking labels" % len(run)))
    return found


def detect_arp_spoof(packets):
    claims = defaultdict(lambda: defaultdict(list))
    baseline = {}
    normal_counts = defaultdict(int)
    for p in packets:
        ip, mac = p.arp_sender_ip, p.arp_sender_mac
        if (p.arp_op in (1, 2) and ip and ip != "0.0.0.0" and mac
                and mac != "00:00:00:00:00:00"):
            if ip not in baseline and (p.arp_op == 2 or p.eth_src == mac):
                baseline[ip] = mac
            normal_counts[(ip, mac)] += 1
        if p.arp_op == 2 and ip and mac:
            claims[p.arp_sender_ip][p.arp_sender_mac].append(p)
    candidates = defaultdict(list)
    for ip, macs in claims.items():
        first_mac = baseline.get(ip)
        if first_mac is None or (len(macs) < 2 and first_mac in macs):
            continue
        for mac, ps in macs.items():
            if mac == first_mac or len(ps) < 3:
                continue
            for run in sessions(ps, 120):
                if len(run) >= 3:
                    candidates[mac].append((ip, run))
    found = []
    for mac, attacks in candidates.items():
        attacks.sort(key=lambda item: item[1][0].time)
        incidents = []
        for ip, run in attacks:
            if not incidents or run[0].time > max(ps[-1].time for _, ps in incidents[-1]) + 1:
                incidents.append([])
            incidents[-1].append((ip, run))
        for incident in incidents:
            ip, run = max(incident, key=lambda item:
                          normal_counts[(item[0], baseline[item[0]])])
            start = min(ps[0].time for _, ps in incident)
            end = max(ps[-1].time for _, ps in incident)
            found.append(alert("arp_spoof", mac, ip, start, end,
                               "%d ARP replies conflict with an earlier MAC for this IP" % len(run)))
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
