#!/usr/bin/env python3
import argparse
from collections import defaultdict, deque
from datetime import datetime
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP, DNS
from scapy.layers.http import HTTPRequest, HTTPResponse, HTTP
from scapy.packet import bind_layers
from scapy.error import Scapy_Exception

# Teach Scapy to try HTTP decoding on the local lab server port.
bind_layers(TCP, HTTP, sport=8000)
bind_layers(TCP, HTTP, dport=8000)

TCP_SERVICES = {
    20: 'FTP-data', 21: 'FTP', 22: 'SSH', 23: 'Telnet',
    25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3',
    143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 3306: 'MySQL',
    3389: 'RDP', 5432: 'PostgreSQL', 8000: 'HTTP-alt', 8080: 'HTTP-alt',
}
UDP_SERVICES = {
    53: 'DNS', 67: 'DHCP', 68: 'DHCP', 123: 'NTP',
    161: 'SNMP', 162: 'SNMP-trap', 443: 'HTTPS/QUIC', 3389: 'RDP',
}
REVIEW_PORTS = {'TCP': {21, 23, 445, 3389}, 'UDP': {161, 162, 3389}}


class Detector:
    """Rolling-window rules using packet timestamps (seconds)."""

    def __init__(self, window=10, port_limit=10, syn_limit=20,
                 packet_limit=100, cooldown=30):
        self.window = window
        self.port_limit = port_limit
        self.syn_limit = syn_limit
        self.packet_limit = packet_limit
        self.cooldown = cooldown
        self.packets = defaultdict(deque)
        self.syns = defaultdict(deque)
        self.ports = defaultdict(dict)
        self.last_alert = {}
        self.clock = None
        self.last_cleanup = None

    def trim(self, queue, now):
        while queue and queue[0] <= now - self.window:
            queue.popleft()

    def clean(self, now):
        # Periodically remove expired entries, including inactive sources.
        for table in (self.packets, self.syns):
            for key, queue in list(table.items()):
                self.trim(queue, now)
                if not queue:
                    del table[key]
        for key, ports in list(self.ports.items()):
            for port, seen in list(ports.items()):
                if seen <= now - self.window:
                    del ports[port]
            if not ports:
                del self.ports[key]
        for key, seen in list(self.last_alert.items()):
            if now - seen >= self.cooldown:
                del self.last_alert[key]

    def observe(self, timestamp, src, dst, protocol, dport=None, flags=0):
        # Clamp out-of-order timestamps to keep rolling queues ordered.
        now = float(timestamp)
        if self.clock is not None:
            now = max(now, self.clock)
        self.clock = now
        if self.last_cleanup is None or now - self.last_cleanup >= self.window:
            self.clean(now)
            self.last_cleanup = now

        alerts = []

        def alert(rule, key, message):
            identity = (rule, key)
            previous = self.last_alert.get(identity)
            if previous is None or now - previous >= self.cooldown:
                self.last_alert[identity] = now
                alerts.append((rule, message))

        queue = self.packets[src]
        self.trim(queue, now)
        queue.append(now)
        if len(queue) >= self.packet_limit:
            alert('HIGH_RATE', src, f'{src}: {len(queue)} IP packets')

        # Initial SYN: SYN set, ACK clear; excludes SYN-ACK replies.
        if protocol == 'TCP' and (flags & 0x12) == 0x02:
            syns = self.syns[src]
            self.trim(syns, now)
            syns.append(now)
            if len(syns) >= self.syn_limit:
                alert('EXCESS_SYN', src, f'{src}: {len(syns)} initial SYN packets')

            if dport is not None:
                pair = (src, dst)
                ports = self.ports[pair]
                for port, seen in list(ports.items()):
                    if seen <= now - self.window:
                        del ports[port]
                ports[dport] = now
                if len(ports) >= self.port_limit:
                    alert('PORT_SCAN', pair,
                          f'{src} -> {dst}: {len(ports)} distinct TCP ports')
        return alerts


def port_class(port):
    if port is None:
        return '-'
    if port <= 1023:
        return 'system'
    if port <= 49151:
        return 'registered'
    return 'dynamic/private'


def service_hint(protocol, sport, dport):
    services = TCP_SERVICES if protocol == 'TCP' else UDP_SERVICES
    hints = []
    for port in (dport, sport):
        if port in services:
            hint = f'{services[port]}({port})'
            if hint not in hints:
                hints.append(hint)
    return ', '.join(hints) or 'Unknown'


def endpoint(address, port):
    if port is None:
        return address
    return f'[{address}]:{port}' if ':' in address else f'{address}:{port}'


def process_packet(packet, detector):
    timestamp = datetime.fromtimestamp(float(packet.time)).strftime('%H:%M:%S')
    size = len(packet)

    if ARP in packet:
        arp = packet[ARP]
        print(f'[{timestamp}] ARP | {arp.psrc} -> {arp.pdst} | '
              f'op={arp.op} | {size} bytes')
        return

    if IP in packet:
        ip = packet[IP]
    elif IPv6 in packet:
        ip = packet[IPv6]
    else:
        return

    protocol, flags, app = 'OTHER', '-', 'Not decoded'
    sport = dport = None
    flag_bits = 0
    transport = ip.payload

    if isinstance(transport, TCP):
        protocol = 'TCP'
        sport, dport = transport.sport, transport.dport
        flag_bits = int(transport.flags)
        flags = f'{transport.flags} (0x{flag_bits:02X})'
    elif isinstance(transport, UDP):
        protocol = 'UDP'
        sport, dport = transport.sport, transport.dport
    elif isinstance(transport, ICMP):
        protocol = 'ICMP'
    elif isinstance(ip, IPv6) and ip.nh == 58:
        protocol = 'ICMPv6'

    service = '-'
    review = '-'
    if protocol in ('TCP', 'UDP'):
        service = service_hint(protocol, sport, dport)
        matched = sorted({sport, dport} & REVIEW_PORTS[protocol])
        if matched:
            review = 'REVIEW PORT ' + ','.join(map(str, matched))

        if DNS in transport:
            app = 'DNS response' if transport[DNS].qr else 'DNS query'
        elif HTTPRequest in transport:
            app = 'HTTP request'
        elif HTTPResponse in transport:
            app = 'HTTP response'

    print(f'[{timestamp}] {protocol} | '
          f'{endpoint(ip.src, sport)} -> {endpoint(ip.dst, dport)} | '
          f'{size} bytes | flags={flags}')
    print(f'  service_hint={service} | app={app} | review={review}')
    if sport is not None:
        print(f'  port_classes={port_class(sport)} -> {port_class(dport)}')

    for rule, message in detector.observe(
            packet.time, ip.src, ip.dst, protocol, dport, flag_bits):
        print(f'  [ALERT {rule}] {message} in {detector.window:g}s')


def main():
    parser = argparse.ArgumentParser(description='Network Traffic Analyzer v3.0')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--iface', default='lo', help='Authorized live interface')
    mode.add_argument('--read', help='Read a PCAP/PCAPNG file')
    parser.add_argument('--count', type=int, default=20)
    parser.add_argument('--timeout', type=int, default=30)
    parser.add_argument('--window', type=int, default=10)
    parser.add_argument('--port-limit', type=int, default=10)
    parser.add_argument('--syn-limit', type=int, default=20)
    parser.add_argument('--packet-limit', type=int, default=100)
    parser.add_argument('--cooldown', type=int, default=30)
    args = parser.parse_args()
    if min(args.count, args.timeout, args.window, args.port_limit,
           args.syn_limit, args.packet_limit, args.cooldown) <= 0:
        parser.error('All numeric options must be positive')

    detector = Detector(args.window, args.port_limit, args.syn_limit,
                        args.packet_limit, args.cooldown)

    def callback(packet):
        process_packet(packet, detector)

    print('=== NETWORK TRAFFIC ANALYZER v3.0 ===')
    try:
        if args.read:
            sniff(offline=args.read, prn=callback,
                  count=args.count, store=False)
        else:
            sniff(iface=args.iface, prn=callback,
                  count=args.count, timeout=args.timeout, store=False)
    except KeyboardInterrupt:
        print('\nCapture interrupted.')
    except (OSError, Scapy_Exception) as error:
        print(f'Capture error: {error}')
        return 1
    finally:
        print('Capture session ended.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
