"""Read a pcap file into simple Packet objects. Standard library only.

    from pcaputil import read_pcap
    for p in read_pcap("traces/trace_A.pcap"):
        print(p.number, p.time, p.summary())

Every field is None when the packet does not have it, for example p.tcp_flags
on a UDP packet. p.number matches the frame number shown in Wireshark.

You may change this file, but your submission must still run on its own.
pcapng is not supported; in Wireshark use Save As > Wireshark/tcpdump - pcap.
"""
import socket
import struct

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV"}


class Packet:
    __slots__ = ("number", "time", "length",
                 "eth_src", "eth_dst",
                 "arp_op", "arp_sender_mac", "arp_sender_ip", "arp_target_mac", "arp_target_ip",
                 "ip_src", "ip_dst", "ip_ttl", "ip_proto",
                 "sport", "dport",
                 "tcp_flags", "tcp_seq", "tcp_ack", "tcp_win", "tcp_options_len", "payload_len",
                 "dns_id", "dns_is_response", "dns_rcode", "dns_qname", "dns_qtype", "dns_answers",
                 "tls_sni")

    def __init__(self, number, time, length):
        for name in self.__slots__:
            setattr(self, name, None)
        self.number, self.time, self.length = number, time, length

    def has_flags(self, flags):
        """True if all of these TCP flags are set, e.g. p.has_flags(SYN | ACK)."""
        return self.tcp_flags is not None and self.tcp_flags & flags == flags

    def summary(self):
        if self.arp_op is not None:
            return "ARP op=%d %s(%s) -> %s(%s)" % (self.arp_op, self.arp_sender_ip,
                                                   self.arp_sender_mac, self.arp_target_ip,
                                                   self.arp_target_mac)
        if self.ip_src is None:
            return "non-IP %s -> %s" % (self.eth_src, self.eth_dst)
        text = "%s:%s -> %s:%s proto=%s ttl=%s" % (self.ip_src, self.sport, self.ip_dst,
                                                   self.dport, self.ip_proto, self.ip_ttl)
        if self.tcp_flags is not None:
            names = zip((FIN, SYN, RST, PSH, ACK), "FSRPA")
            text += " flags=" + "".join(c for bit, c in names if self.tcp_flags & bit)
        if self.dns_qname:
            text += " dns=%s/%s" % (self.dns_qname, self.dns_qtype)
        if self.tls_sni:
            text += " sni=" + self.tls_sni
        return text


def _mac(raw):
    return ":".join("%02x" % b for b in raw)


def _dns_name(msg, pos):
    """Decode a possibly compressed name; returns (name, position after it)."""
    labels, end, jumps = [], None, 0
    while True:
        length = msg[pos]
        if length & 0xc0 == 0xc0:
            if end is None:
                end = pos + 2
            pos = ((length & 0x3f) << 8) | msg[pos + 1]
            jumps += 1
            if jumps > 20:
                raise ValueError("compression loop")
        elif length == 0:
            return ".".join(labels), (pos + 1 if end is None else end)
        else:
            labels.append(msg[pos + 1:pos + 1 + length].decode("ascii", "replace"))
            pos += 1 + length


def _parse_dns(p, msg):
    txid, flags, qd, an, _, _ = struct.unpack("!6H", msg[:12])
    p.dns_id = txid
    p.dns_is_response = bool(flags & 0x8000)
    p.dns_rcode = flags & 0xf
    p.dns_answers = an
    if qd:
        p.dns_qname, pos = _dns_name(msg, 12)
        qtype = struct.unpack("!H", msg[pos:pos + 2])[0]
        p.dns_qtype = _DNS_TYPES.get(qtype, qtype)


def _parse_sni(data):
    """Server name from a TLS ClientHello that starts this TCP payload, or None."""
    if len(data) < 44 or data[0] != 22 or data[5] != 1:
        return None
    pos = 43
    pos += 1 + data[pos]                                     # session id
    pos += 2 + struct.unpack("!H", data[pos:pos + 2])[0]     # cipher suites
    pos += 1 + data[pos]                                     # compression
    end = pos + 2 + struct.unpack("!H", data[pos:pos + 2])[0]
    pos += 2
    while pos + 4 <= end:
        ext_type, ext_len = struct.unpack("!HH", data[pos:pos + 4])
        pos += 4
        if ext_type == 0:
            name_len = struct.unpack("!H", data[pos + 3:pos + 5])[0]
            return data[pos + 5:pos + 5 + name_len].decode("ascii", "replace")
        pos += ext_len
    return None


def _parse_frame(p, frame):
    p.eth_dst, p.eth_src = _mac(frame[:6]), _mac(frame[6:12])
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype == 0x0806 and len(frame) >= 42:
        p.arp_op = struct.unpack("!H", frame[20:22])[0]
        p.arp_sender_mac = _mac(frame[22:28])
        p.arp_sender_ip = socket.inet_ntoa(frame[28:32])
        p.arp_target_mac = _mac(frame[32:38])
        p.arp_target_ip = socket.inet_ntoa(frame[38:42])
    elif ethertype == 0x0800 and len(frame) >= 34:
        ihl = (frame[14] & 0xf) * 4
        total = struct.unpack("!H", frame[16:18])[0]
        p.ip_ttl, p.ip_proto = frame[22], frame[23]
        p.ip_src, p.ip_dst = socket.inet_ntoa(frame[26:30]), socket.inet_ntoa(frame[30:34])
        l4 = frame[14 + ihl:14 + total]
        if p.ip_proto == 6 and len(l4) >= 20:
            p.sport, p.dport, p.tcp_seq, p.tcp_ack = struct.unpack("!HHII", l4[:12])
            header = (l4[12] >> 4) * 4
            p.tcp_flags = l4[13]
            p.tcp_win = struct.unpack("!H", l4[14:16])[0]
            p.tcp_options_len = header - 20
            p.payload_len = len(l4) - header
            if p.payload_len:
                p.tls_sni = _parse_sni(l4[header:])
        elif p.ip_proto == 17 and len(l4) >= 8:
            p.sport, p.dport = struct.unpack("!HH", l4[:4])
            p.payload_len = len(l4) - 8
            if 53 in (p.sport, p.dport) and p.payload_len >= 12:
                _parse_dns(p, l4[8:])


def read_pcap(path):
    """Yield a Packet per frame, in file order. Unparseable upper layers are skipped."""
    with open(path, "rb") as f:
        header = f.read(24)
        magic = header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            order = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            order = ">"
        else:
            raise ValueError("%s is not a classic pcap file" % path)
        divisor = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
        if struct.unpack(order + "I", header[20:24])[0] != 1:
            raise ValueError("%s is not an Ethernet capture" % path)
        number = 0
        record = struct.Struct(order + "IIII")
        while True:
            head = f.read(16)
            if len(head) < 16:
                return
            sec, frac, caplen, origlen = record.unpack(head)
            frame = f.read(caplen)
            number += 1
            p = Packet(number, sec + frac / divisor, origlen)
            try:
                _parse_frame(p, frame)
            except (IndexError, ValueError, struct.error):
                pass
            yield p
