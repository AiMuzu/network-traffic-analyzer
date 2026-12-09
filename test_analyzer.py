#!/usr/bin/env python3
"""Step 8 tests for Network Traffic Analyzer v4.0; no live traffic sent."""
import csv
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
import unittest

import network_analyzer_v4 as analyzer

ROOT = Path(__file__).resolve().parent
SRC = '192.0.2.10'
DST = '192.0.2.20'


def rules(events):
    return [rule for rule, _ in events]


class UnitTests(unittest.TestCase):
    def test_port_boundaries(self):
        for port, expected in [(None, '-'), (0, 'system'), (1023, 'system'),
                (1024, 'registered'), (49151, 'registered'),
                (49152, 'dynamic/private'), (65535, 'dynamic/private')]:
            with self.subTest(port=port):
                self.assertEqual(analyzer.port_class(port), expected)

    def test_service_and_ipv6_format(self):
        self.assertEqual(analyzer.service_hint('TCP', 53000, 443), 'HTTPS(443)')
        self.assertEqual(analyzer.service_hint('TCP', 443, 53000), 'HTTPS(443)')
        self.assertEqual(analyzer.service_hint('UDP', 53000, 53), 'DNS(53)')
        self.assertEqual(analyzer.service_hint('UDP', 53000, 22), 'Unknown')
        self.assertEqual(analyzer.endpoint('2001:db8::1', 443), '[2001:db8::1]:443')

    def test_distinct_port_boundary(self):
        d = analyzer.Detector()
        for i in range(9):
            self.assertEqual(d.observe(i/10, SRC, DST, 'TCP', 8000+i, 2), [])
        self.assertEqual(rules(d.observe(0.9, SRC, DST, 'TCP', 8009, 2)), ['PORT_SCAN'])

    def test_repeated_port_and_syn_threshold(self):
        d = analyzer.Detector()
        for i in range(19):
            self.assertEqual(d.observe(i/10, SRC, DST, 'TCP', 443, 2), [])
        self.assertEqual(rules(d.observe(1.9, SRC, DST, 'TCP', 443, 2)), ['EXCESS_SYN'])

    def test_syn_ack_excluded(self):
        d = analyzer.Detector()
        for i in range(25):
            self.assertEqual(d.observe(i/10, SRC, DST, 'TCP', 8000+i, 0x12), [])

    def test_high_rate_boundary(self):
        d = analyzer.Detector()
        for i in range(99):
            self.assertEqual(d.observe(i/100, SRC, DST, 'UDP', 53), [])
        self.assertEqual(rules(d.observe(0.99, SRC, DST, 'UDP', 53)), ['HIGH_RATE'])

    def test_window_expiration(self):
        d = analyzer.Detector(window=10, port_limit=2)
        d.observe(0, SRC, DST, 'TCP', 80, 2)
        self.assertEqual(d.observe(10, SRC, DST, 'TCP', 81, 2), [])
        self.assertEqual(rules(d.observe(10.1, SRC, DST, 'TCP', 82, 2)), ['PORT_SCAN'])

    def test_cooldown(self):
        d = analyzer.Detector(packet_limit=2, cooldown=30)
        self.assertEqual(d.observe(0, SRC, DST, 'UDP', 53), [])
        self.assertEqual(rules(d.observe(1, SRC, DST, 'UDP', 53)), ['HIGH_RATE'])
        self.assertEqual(d.observe(2, SRC, DST, 'UDP', 53), [])
        self.assertEqual(d.observe(30, SRC, DST, 'UDP', 53), [])
        self.assertEqual(rules(d.observe(31, SRC, DST, 'UDP', 53)), ['HIGH_RATE'])

    def test_source_and_destination_isolation(self):
        d = analyzer.Detector(port_limit=2)
        self.assertEqual(d.observe(0, SRC, DST, 'TCP', 80, 2), [])
        self.assertEqual(d.observe(1, SRC, '192.0.2.21', 'TCP', 81, 2), [])
        self.assertEqual(d.observe(2, '192.0.2.11', DST, 'TCP', 81, 2), [])
        self.assertEqual(rules(d.observe(3, SRC, DST, 'TCP', 82, 2)), ['PORT_SCAN'])

    def test_empty_and_single_packet_stats(self):
        s = analyzer.SessionStats()
        self.assertEqual(s.summary('completed')['total_packets'], 0)
        self.assertIsNone(s.summary('completed')['average_packet_bytes'])
        s.record(dict(captured_bytes=54, protocol='TCP', source_ip=SRC,
                      destination_ip=DST, port_review='-'), 1)
        self.assertIsNone(s.summary('completed')['packets_per_second'])

    def test_statistics(self):
        s = analyzer.SessionStats()
        for t, protocol, size, review in [(2, 'TCP', 54, '-'), (0, 'UDP', 42, 'REVIEW PORT 161')]:
            s.record(dict(captured_bytes=size, protocol=protocol, source_ip=SRC,
                          destination_ip=DST, port_review=review), t)
        s.alerts['HIGH_RATE'] += 1
        result = s.summary('completed')
        self.assertEqual(result['total_packets'], 2)
        self.assertEqual(result['total_captured_bytes'], 96)
        self.assertEqual(result['average_packet_bytes'], 48)
        self.assertEqual(result['duration_seconds'], 2)
        self.assertEqual(result['packets_per_second'], 1)
        self.assertEqual(result['protocol_counts'], {'TCP': 1, 'UDP': 1})
        self.assertEqual(result['top_sources'], [(SRC, 2)])
        self.assertEqual(result['port_review_packets'], 1)
        self.assertEqual(result['total_alerts'], 1)


class FunctionalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.out = self.work / 'logs'

    def run_tool(self, *args):
        return subprocess.run([sys.executable, str(ROOT / 'network_analyzer_v4.py'),
                               '--out', str(self.out), *args], cwd=self.work,
                              capture_output=True, text=True, timeout=60)

    def read_reports(self):
        folders = list(self.out.glob('session-*'))
        self.assertEqual(len(folders), 1)
        folder = folders[0]
        with (folder / 'packets.csv').open(newline='', encoding='utf-8') as f:
            packets = list(csv.DictReader(f))
        with (folder / 'alerts.csv').open(newline='', encoding='utf-8') as f:
            alerts = list(csv.DictReader(f))
        summary = json.loads((folder / 'summary.json').read_text(encoding='utf-8'))
        self.assertEqual(len(packets), summary['total_packets'])
        self.assertEqual(len(alerts), summary['total_alerts'])
        self.assertEqual(sum(int(p['captured_bytes']) for p in packets),
                         summary['total_captured_bytes'])
        return packets, alerts, summary

    def make_lab(self):
        result = subprocess.run([sys.executable, str(ROOT / 'anomaly_lab.py')],
                                cwd=self.work, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return str(self.work / 'captures' / 'anomaly_lab.pcap')

    def test_full_lab(self):
        result = self.run_tool('--read', self.make_lab(), '--count', '200', '--quiet')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        packets, alerts, summary = self.read_reports()
        self.assertEqual(summary['status'], 'completed')
        self.assertEqual(len(packets), 152)
        self.assertEqual(summary['protocol_counts'], {'TCP': 42, 'UDP': 110})
        self.assertEqual(summary['total_captured_bytes'], 6888)
        self.assertAlmostEqual(summary['duration_seconds'], 7.09, places=4)
        self.assertEqual({a['rule']: a['source_ip'] for a in alerts},
                         {'PORT_SCAN': '192.0.2.11', 'EXCESS_SYN': '192.0.2.12',
                          'HIGH_RATE': '192.0.2.13'})
        self.assertEqual(len(alerts), 3)

    def test_tuned_thresholds(self):
        result = self.run_tool('--read', self.make_lab(), '--count', '200', '--quiet',
                               '--port-limit', '15', '--syn-limit', '30', '--packet-limit', '150')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        packets, alerts, _ = self.read_reports()
        self.assertEqual(len(packets), 152)
        self.assertEqual(alerts, [])

    def test_packet_metadata(self):
        from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR
        samples = [
            (Ether()/IP(src=SRC, dst=DST)/TCP(sport=53000, dport=23, flags='S'), 'TCP'),
            (Ether()/IP(src=SRC, dst=DST)/UDP(sport=53000, dport=53)/DNS(qd=DNSQR(qname='lab.test')), 'UDP'),
            (Ether()/IP(src=SRC, dst=DST)/ICMP(), 'ICMP'),
            (Ether()/ARP(psrc=SRC, pdst=DST), 'ARP'),
            (Ether()/IPv6(src='2001:db8::1', dst='2001:db8::2')/TCP(sport=53000, dport=443), 'TCP')]
        for packet, expected in samples:
            with self.subTest(protocol=expected):
                row, is_ip, flags = analyzer.packet_row(packet)
                self.assertEqual(row['protocol'], expected)
                self.assertEqual(row['captured_bytes'], len(packet))
                self.assertEqual(is_ip, expected != 'ARP')
                if expected == 'UDP':
                    self.assertEqual(row['application'], 'DNS query')
                if expected == 'TCP' and row['destination_port'] == 23:
                    self.assertEqual(flags, 2)
                    self.assertEqual(row['port_review'], 'REVIEW PORT 23')
                if expected in ('ICMP', 'ARP'):
                    self.assertEqual(row['destination_port'], '')

    def test_missing_capture(self):
        result = self.run_tool('--read', str(self.work / 'missing.pcap'), '--quiet')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        _, _, summary = self.read_reports()
        self.assertEqual(summary['status'], 'error')

    def test_invalid_count(self):
        result = self.run_tool('--count', '0')
        self.assertEqual(result.returncode, 2)
        self.assertIn('positive', result.stderr)
        self.assertFalse(self.out.exists())

    def test_count_limit(self):
        result = self.run_tool('--read', self.make_lab(), '--count', '5', '--quiet')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        packets, alerts, _ = self.read_reports()
        self.assertEqual(len(packets), 5)
        self.assertEqual(alerts, [])


def benchmark():
    """Measure detector-only throughput, not packet capture or CSV I/O."""
    n = 50_000
    samples = []
    for _ in range(3):
        d = analyzer.Detector()
        start = time.perf_counter()
        count = 0
        for i in range(n):
            count += len(d.observe(i / 1000, SRC, DST, 'UDP', 53))
        elapsed = time.perf_counter() - start
        samples.append(n / elapsed)
        print(f'{n:,} observations in {elapsed:.4f}s; {n/elapsed:,.0f}/s; {count} alerts')
    print(f'Median detector-only throughput: {statistics.median(samples):,.0f} observations/s')


if __name__ == '__main__':
    if sys.argv[1:] == ['--benchmark']:
        benchmark()
    else:
        unittest.main(verbosity=2)
