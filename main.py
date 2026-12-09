#!/usr/bin/env python3
import argparse
import csv
import json
import tempfile
from pathlib import Path
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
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


PACKET_FIELDS = [
    'timestamp_utc', 'source_ip', 'destination_ip', 'protocol',
    'source_port', 'destination_port', 'captured_bytes', 'tcp_flags',
    'service_hint', 'application', 'port_review'
]
ALERT_FIELDS = ['timestamp_utc', 'rule', 'source_ip', 'destination_ip', 'message']


class SessionStats:
    """Count packet metadata without keeping the packets themselves."""

    def __init__(self):
        self.total = self.total_bytes = 0
        self.protocols = Counter()
        self.sources = Counter()
        self.destinations = Counter()
        self.alerts = Counter()
        self.review_packets = 0
        self.first = self.last = None

    def record(self, row, timestamp):
        self.total += 1
        self.total_bytes += row['captured_bytes']
        self.protocols[row['protocol']] += 1
        if row['source_ip']:
            self.sources[row['source_ip']] += 1
        if row['destination_ip']:
            self.destinations[row['destination_ip']] += 1
        if row['port_review'] != '-':
            self.review_packets += 1
        t = float(timestamp)
        self.first = t if self.first is None else min(self.first, t)
        self.last = t if self.last is None else max(self.last, t)

    def summary(self, status):
        duration = self.last - self.first if self.total else 0.0
        return {
            'status': status,
            'total_packets': self.total,
            'total_captured_bytes': self.total_bytes,
            'duration_seconds': round(duration, 6),
            'average_packet_bytes': round(self.total_bytes / self.total, 2)
                if self.total else None,
            'packets_per_second': round(self.total / duration, 2)
                if duration > 0 else None,
            'protocol_counts': dict(self.protocols.most_common()),
            'top_sources': self.sources.most_common(5),
            'top_destinations': self.destinations.most_common(5),
            'total_alerts': sum(self.alerts.values()),
            'alert_counts': dict(self.alerts.most_common()),
            'port_review_packets': self.review_packets,
        }


def packet_row(packet):
    """Extract metadata; do not persist payloads or application contents."""
    row = dict.fromkeys(PACKET_FIELDS, '')
    row.update(timestamp_utc=datetime.fromtimestamp(
        float(packet.time), timezone.utc).isoformat(timespec='microseconds'),
        captured_bytes=len(packet), protocol='OTHER', tcp_flags='-',
        service_hint='-', application='Not decoded', port_review='-')
    if ARP in packet:
        arp = packet[ARP]
        row.update(protocol='ARP', source_ip=arp.psrc, destination_ip=arp.pdst)
        return row, False, 0
    if IP in packet:
        ip = packet[IP]
    elif IPv6 in packet:
        ip = packet[IPv6]
    else:
        return row, False, 0

    row.update(source_ip=ip.src, destination_ip=ip.dst)
    transport = ip.payload
    flag_bits = 0
    if isinstance(transport, TCP):
        row['protocol'] = 'TCP'
        flag_bits = int(transport.flags)
        row['tcp_flags'] = f'{transport.flags} (0x{flag_bits:02X})'
    elif isinstance(transport, UDP):
        row['protocol'] = 'UDP'
    elif isinstance(transport, ICMP):
        row['protocol'] = 'ICMP'
    elif isinstance(ip, IPv6) and ip.nh == 58:
        row['protocol'] = 'ICMPv6'

    protocol = row['protocol']
    if protocol in ('TCP', 'UDP'):
        sport, dport = transport.sport, transport.dport
        row.update(source_port=sport, destination_port=dport)
        row['service_hint'] = service_hint(protocol, sport, dport)
        matched = sorted({sport, dport} & REVIEW_PORTS[protocol])
        if matched:
            row['port_review'] = 'REVIEW PORT ' + ','.join(map(str, matched))
        if DNS in transport:
            row['application'] = 'DNS response' if transport[DNS].qr else 'DNS query'
        elif HTTPRequest in transport:
            row['application'] = 'HTTP request'
        elif HTTPResponse in transport:
            row['application'] = 'HTTP response'
    return row, True, flag_bits


def process_packet(packet, detector, stats, packet_writer, alert_writer, quiet=False):
    row, is_ip, flag_bits = packet_row(packet)
    packet_writer.writerow(row)
    stats.record(row, packet.time)
    if not quiet:
        print(f"[{row['timestamp_utc']}] {row['protocol']} | "
              f"{endpoint(row['source_ip'] or '-', row['source_port'] if row['source_port'] != '' else None)} -> "
              f"{endpoint(row['destination_ip'] or '-', row['destination_port'] if row['destination_port'] != '' else None)} | "
              f"{row['captured_bytes']} bytes | flags={row['tcp_flags']}")
        print(f"  service_hint={row['service_hint']} | app={row['application']} | review={row['port_review']}")
        if row['source_port'] != '':
            print(f"  port_classes={port_class(row['source_port'])} -> {port_class(row['destination_port'])}")
    if is_ip:
        dport = row['destination_port'] if row['destination_port'] != '' else None
        for rule, message in detector.observe(packet.time, row['source_ip'],
                row['destination_ip'], row['protocol'], dport, flag_bits):
            message += f' in {detector.window:g}s'
            alert_writer.writerow({
                'timestamp_utc': row['timestamp_utc'], 'rule': rule,
                'source_ip': row['source_ip'], 'destination_ip': row['destination_ip'],
                'message': message,
            })
            stats.alerts[rule] += 1
            print(f'  [ALERT {rule}] {message}')


def main():
    parser = argparse.ArgumentParser(description='Network Traffic Analyzer v4.0')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--iface', default='lo', help='Authorized live interface')
    mode.add_argument('--read', help='Read PCAP/PCAPNG file')
    for name, default in [('count', 20), ('timeout', 30), ('window', 10),
                          ('port-limit', 10), ('syn-limit', 20),
                          ('packet-limit', 100), ('cooldown', 30)]:
        parser.add_argument('--' + name, type=int, default=default)
    parser.add_argument('--out', default='logs', help='Parent output directory')
    parser.add_argument('--quiet', action='store_true', help='Hide per-packet display')
    args = parser.parse_args()
    if min(args.count, args.timeout, args.window, args.port_limit,
           args.syn_limit, args.packet_limit, args.cooldown) <= 0:
        parser.error('All numeric options must be positive')

    detector = Detector(args.window, args.port_limit, args.syn_limit,
                        args.packet_limit, args.cooldown)
    stats = SessionStats()
    status = 'completed'
    callback_error = None
    try:
        parent = Path(args.out)
        parent.mkdir(parents=True, exist_ok=True)
        folder = Path(tempfile.mkdtemp(prefix='session-', dir=parent))
        print('=== NETWORK TRAFFIC ANALYZER v4.0 ===')
        print(f'Output directory: {folder}')
        with (folder / 'packets.csv').open('w', newline='', encoding='utf-8') as pf, \
             (folder / 'alerts.csv').open('w', newline='', encoding='utf-8') as af:
            pw = csv.DictWriter(pf, fieldnames=PACKET_FIELDS)
            aw = csv.DictWriter(af, fieldnames=ALERT_FIELDS)
            pw.writeheader()
            aw.writeheader()

            def callback(packet):
                nonlocal callback_error
                try:
                    process_packet(packet, detector, stats, pw, aw, args.quiet)
                except Exception as error:
                    callback_error = error

            options = dict(prn=callback, count=args.count, store=False,
                           stop_filter=lambda packet: callback_error is not None)
            try:
                if args.read:
                    sniff(offline=args.read, **options, chainCC=True)
                else:
                    sniff(iface=args.iface, timeout=args.timeout, **options, chainCC=True)
                if callback_error is not None:
                    raise callback_error
            except KeyboardInterrupt:
                status = 'interrupted'
            except Exception as error:
                status = 'error'
                print(f'Capture error: {error}')

        summary = stats.summary(status)
        with (folder / 'summary.json').open('w', encoding='utf-8') as f:
            json.dump(summary, f, indent=2)
        print(json.dumps(summary, indent=2))
        print(f'Reports saved in: {folder}')
        return 1 if status == 'error' else 130 if status == 'interrupted' else 0
    except OSError as error:
        print(f'File or capture error: {error}')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
