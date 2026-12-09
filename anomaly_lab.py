#!/usr/bin/env python3
"""Create offline synthetic training traffic; never sends packets."""
from pathlib import Path
from scapy.all import Ether, IP, TCP, UDP, wrpcap

packets = []
BASE = 1700000000
DST = '192.0.2.20'

def add(src, transport, offset):
    packet = (Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')
              / IP(src=src, dst=DST) / transport)
    packet.time = BASE + offset
    packets.append(packet)

# Normal example: five packets to the same service.
for i in range(5):
    add('192.0.2.10', TCP(sport=53000, dport=443, flags='A'), i * 0.1)

# Distinct-port pattern: 12 synthetic initial SYNs.
for i in range(12):
    add('192.0.2.11', TCP(sport=53001, dport=8000+i, flags='S'), 1+i*0.1)

# Repeated SYNs to one port: 25 packets.
for i in range(25):
    add('192.0.2.12', TCP(sport=53002, dport=443, flags='S'), 3+i*0.1)

# High-volume example: 110 UDP packets.
for i in range(110):
    add('192.0.2.13', UDP(sport=53003, dport=8000), 6+i*0.01)

Path('captures').mkdir(exist_ok=True)
wrpcap('captures/anomaly_lab.pcap', packets)
print(f'Created captures/anomaly_lab.pcap: {len(packets)} synthetic packets')
