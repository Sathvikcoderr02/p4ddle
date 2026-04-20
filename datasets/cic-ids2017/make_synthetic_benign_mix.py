#!/usr/bin/env python3
"""Generate a minimal PCAP with fixed TCP/UDP/ICMP counts (CIC-IDS2017-style benign mix)."""
import os
import random
import socket
import struct

try:
    from scapy.all import Ether, IP, ICMP, TCP, UDP, wrpcap
except ImportError:
    raise SystemExit("pip install scapy")

OUT = os.path.join(os.path.dirname(__file__), "synthetic_benign_mix.pcap")

# CIC-IDS2017-style benign mix (TCP-dominant; small UDP; ICMP present)
N_TCP, N_UDP, N_ICMP = 7500, 2000, 500

random.seed(42)
pkts = []
base_src = "192.168.10.10"
base_dst = "192.168.10.50"

for i in range(N_TCP):
    sport = random.randint(1024, 65535)
    dport = random.choice([80, 443, 22, 21, 25])
    payload = bytes([random.randint(0, 255) for _ in range(random.randint(20, 80))])
    pkts.append(Ether() / IP(src=base_src, dst=base_dst, proto=socket.IPPROTO_TCP) /
                 TCP(sport=sport, dport=dport, flags="PA") / payload)

for i in range(N_UDP):
    sport = random.randint(1024, 65535)
    dport = random.choice([53, 123, 443])
    payload = bytes([random.randint(0, 255) for _ in range(random.randint(8, 64))])
    pkts.append(Ether() / IP(src=base_src, dst=base_dst, proto=socket.IPPROTO_UDP) /
                 UDP(sport=sport, dport=dport) / payload)

for i in range(N_ICMP):
    pkts.append(Ether() / IP(src=base_src, dst=base_dst, proto=socket.IPPROTO_ICMP) /
                 ICMP(type=8, code=0) / (b"ping" + struct.pack("!H", i)))

wrpcap(OUT, pkts)
print("Wrote", OUT, "packets:", len(pkts))
