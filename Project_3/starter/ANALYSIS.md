# Packet trace analysis

Times below are seconds from the first frame of each capture. Frame numbers match Wireshark. The attacker for the spoofed SYN flood cannot be identified from the forged IPv4 source field.

| Trace | Attack | Attacker | Target | Start–end | Example frames | Epoch start–end |
|---|---|---|---|---|---|---|
| A | Port scan | 57.244.103.95 | 10.95.194.80 | 67.300–74.821 | 2226, 2228, 2230 | 1794482389.035403–1794482396.557212 |
| B | Spoofed SYN flood | Unknown; forged sources | 10.88.89.80:80 | 40.505–66.829 | 1301, 1303, 1305 | 1794665992.834872–1794666019.159421 |
| C | DNS tunneling | 10.101.112.21 | edge-cpxskw.com | 58.047–116.372 | 2028, 2133, 4836 | 1794256778.813860–1794256837.138842 |
| D | ARP spoofing | a4:83:e7:ca:f7:3a | 10.226.247.1 and 10.226.247.16 | 64.385–121.711 | 2107, 2108, 2153 | 1794099913.201098–1794099970.527082 |
| E | Suspicious TLS SNI | 10.44.54.18 | TLS controllers | 41.185–116.553 | 1195, 1308, 3569 | 1794810917.871254–1794810993.238439 |

## A: port scan

Frames 2226, 2228, and 2230 use the same source IP and source port to probe destination ports 870, 754, and 173. The source sends 382 SYNs to 382 distinct ports within 7.522 seconds (about 51 probes/s). The target responds with 320 RST+ACK packets and three SYN+ACK packets; the scan does not complete ordinary connections. Normal frames 3, 4, and 5 show a complete SYN, SYN-ACK, ACK handshake from `10.95.194.32:39661` to `150.82.43.1:443`. Frame 1 is an ordinary DNS query. Screenshot filter: `ip.src == 57.244.103.95 && ip.dst == 10.95.194.80 && tcp.flags.syn == 1 && tcp.flags.ack == 0`.

## B: spoofed SYN flood

Frames 1301, 1303, and 1305 show three different apparent source IPs probing the same server port within 0.004 seconds. The intense interval contains 12,240 SYNs over 26.325 seconds (about 465/s), with 12,211 distinct sources. This is far beyond normal requests to the server. Independent spoofing evidence: nearly every SYN uses a different apparent source, and the server sends 3,017 SYN-ACK replies while only 44 matching client ACK packets appear. The forged sources also have varying TTLs and TCP option lengths, so those header properties alone should not be used as a spoofing test. Normal frames 3, 4, and 5 show a complete SYN, SYN-ACK, ACK handshake from `10.88.89.38:50973` to `208.173.156.223:443`. Frame 1 is an ordinary DNS query. Screenshot filter: `ip.dst == 10.88.89.80 && tcp.dstport == 80 && tcp.flags.syn == 1 && tcp.flags.ack == 0`.

## C: DNS tunneling

Frames 2028 and 2133 contain very long, changing, encoded-looking labels ahead of the same domain. The internal source sends 429 distinct queries for `edge-cpxskw.com` over 58.325 seconds (about 7.4/s), mostly TXT queries. All 429 meet the detector's length rule. The earlier detector reported 219 because it mistakenly treated a short final encoded label as part of the domain in the other 210 queries, splitting those into one-query groups. Grouping by the longest repeated suffix now reports all 429. Frame 7 is an ordinary short query for `files.pythonhosted.org`. Screenshot filter: `ip.src == 10.101.112.21 && dns.qry.name contains "edge-cpxskw.com"`.

## D: ARP spoofing

Frame 13 is a normal ARP reply mapping the gateway `10.226.247.1 → 00:50:56:f6:95:8b`. Frame 803 is a normal ARP request from the real victim `10.226.247.16 → b8:27:eb:bc:67:ae`. Frame 2107 falsely claims the gateway IP belongs to `a4:83:e7:ca:f7:3a`; frame 2108 uses the same MAC to claim the victim IP. The attacker repeats this paired pattern 24 times per IP, through frame 4004, roughly every 2.5 seconds. Ordinary ARP traffic does not repeatedly conflict with established mappings. Screenshot filter: `arp.src.hw_mac == a4:83:e7:ca:f7:3a || arp.src.proto_ipv4 == 10.226.247.1`.

## E: suspicious TLS SNI

Frames 1195 and 1308 show distinct long, seemingly generated names, including `ejucgdognmqciafxb.com` and `bfwkbcowppqpf.top`, from one internal host. The host uses 17 different such names between frames 1195 and 3569 over 75.367 seconds. Frame 4 is ordinary TLS traffic to `open.spotify.com`; the same host also contacts ordinary names. The suspicious traffic is a repeated pattern of new long names, not one unusual domain. Screenshot filter: `ip.src == 10.44.54.18 && tls.handshake.type == 1 && tls.handshake.extensions_server_name`.
