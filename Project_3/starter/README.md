# Project 3 starter

See the Project 3 handout for the assignment. You need only Python 3.8 or newer and Wireshark.

| File | Purpose |
|---|---|
| `detect.py` | Your program: fill in the five functions |
| `pcaputil.py` | Reads a pcap into `Packet` objects |
| `check_alerts.py` | Checks the format of your output |
| `traces/` | Five unlabeled traces, one attack each |

```bash
python3 detect.py traces/trace_A.pcap                       # run your detector
python3 detect.py traces/trace_A.pcap | python3 check_alerts.py   # check the format
```

## Using `pcaputil`

```python
from pcaputil import read_pcap, SYN, ACK

for p in read_pcap("traces/trace_A.pcap"):
    if p.has_flags(SYN) and not p.has_flags(ACK):
        print(p.number, p.time, p.ip_src, p.ip_dst, p.dport)
```

`p.number` is the frame number in Wireshark. A field is `None` if the packet does not have it.

| Layer | Fields |
|---|---|
| Frame | `number`, `time`, `length` |
| Ethernet | `eth_src`, `eth_dst` |
| ARP | `arp_op` (1 request, 2 reply), `arp_sender_mac`, `arp_sender_ip`, `arp_target_mac`, `arp_target_ip` |
| IPv4 | `ip_src`, `ip_dst`, `ip_ttl`, `ip_proto` |
| TCP / UDP | `sport`, `dport`, `payload_len` |
| TCP | `tcp_flags`, `tcp_seq`, `tcp_ack`, `tcp_win`, `tcp_options_len` |
| DNS | `dns_id`, `dns_is_response`, `dns_rcode`, `dns_qname`, `dns_qtype`, `dns_answers` (answer count) |
| TLS | `tls_sni` (from a ClientHello) |
