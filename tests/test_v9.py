import csv
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from nta9.core import Config, Detector, Packet, demo_packets
from nta9.storage import Session, dashboard
from nta9.__main__ import main, verify

def tcp(t, dport=1000, dst="192.0.2.2", flags=2):
    return Packet(t, "192.0.2.1", dst, "TCP", 40000, dport, 60, flags)

def rules(detector, packets):
    return [a.rule for p in packets for a in detector.observe(p)]

class DetectionTests(unittest.TestCase):
    def test_scan(self):
        self.assertIn("PORT_SCAN", rules(Detector(Config(ports=3)), [tcp(i, 1000+i) for i in range(3)]))
    def test_syn_ack_exclusion(self):
        self.assertNotIn("EXCESS_SYN", rules(Detector(Config(syns=2)), [tcp(1, flags=18), tcp(2, flags=18)]))
    def test_syn(self):
        self.assertIn("EXCESS_SYN", rules(Detector(Config(syns=2)), [tcp(1),tcp(2)]))
    def test_rate(self):
        self.assertIn("HIGH_RATE", rules(Detector(Config(packets=2)), [tcp(1),tcp(2)]))
    def test_fanout(self):
        self.assertIn("HOST_FANOUT", rules(Detector(Config(hosts=2)), [tcp(1),tcp(2,dst="192.0.2.3")]))
    def test_review(self):
        self.assertIn("REVIEW_PORT", rules(Detector(), [tcp(1,80)]))
    def test_dns(self):
        ps = [Packet(i,"192.0.2.53","192.0.2.2","UDP",53,50000,80,application="DNS response",dns_rcode=3) for i in range(2)]
        self.assertIn("DNS_NXDOMAIN_SPIKE", rules(Detector(Config(nxdomain=2)), ps))
    def test_arp(self):
        ps = [Packet(i,"192.0.2.1","192.0.2.2","ARP",size=42,arp_mac=str(i)) for i in range(2)]
        self.assertIn("ARP_MAPPING_CHANGE", rules(Detector(), ps))
    def test_window(self):
        self.assertNotIn("PORT_SCAN", rules(Detector(Config(window=1,ports=2)), [tcp(1,1000),tcp(2,1001)]))
    def test_cooldown(self):
        alerts = rules(Detector(Config(ports=2, cooldown=20)), [tcp(i,1000+i) for i in range(5)])
        self.assertEqual(alerts.count("PORT_SCAN"),1)
    def test_repeat_port_not_scan(self):
        self.assertNotIn("PORT_SCAN", rules(Detector(Config(ports=2)), [tcp(i) for i in range(5)]))
    def test_out_of_order(self):
        d = Detector(Config(ports=2))
        self.assertIn("PORT_SCAN", rules(d,[tcp(10),tcp(8,1001)]))
        self.assertEqual(d.clock,10)
    def test_bounded_state(self):
        d=Detector(Config(max_keys=2,hosts=2))
        rules(d,[tcp(i,dst=f"192.0.2.{i+2}") for i in range(10)])
        self.assertTrue(all(len(t)<=2 for t in d.tables.values()))
        self.assertGreater(d.evictions,0)
    def test_invalid_metadata(self):
        with self.assertRaises(ValueError): tcp(1,70000)
        with self.assertRaises(ValueError): Packet(float("nan"))
        with self.assertRaises(ValueError): Packet(1,src="bad")
    def test_port_hints_and_classes(self):
        row=tcp(1,443).row()
        self.assertEqual(row[-4:-1],("HTTPS(443)","registered","system"))
    def test_invalid_config(self):
        with self.assertRaises(ValueError): Config(window=0)
    def test_config_state_budget(self):
        with self.assertRaises(ValueError): Config(max_keys=100000, packets=100000)

class StorageTests(unittest.TestCase):
    def test_demo_exports_and_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=Session(tmp, Config(), "synthetic-demo")
            for p in demo_packets(): s.add(p)
            summary=s.finish()
            self.assertEqual(summary["total_packets"],25)
            self.assertIn("PORT_SCAN",summary["alert_counts"])
            self.assertIn("DNS_NXDOMAIN_SPIKE",summary["alert_counts"])
            self.assertIn("ARP_MAPPING_CHANGE",summary["alert_counts"])
            self.assertEqual(verify(s.folder),0)
            with (s.folder/"packets.csv").open() as f: self.assertEqual(len(list(csv.DictReader(f))),25)
            with sqlite3.connect(s.folder/"session.sqlite3") as db:
                self.assertEqual(db.execute("SELECT count(*) FROM packets").fetchone()[0],25)
            self.assertEqual(s.folder.stat().st_mode & 0o077,0)
            (s.folder/"summary.json").write_text("tampered")
            self.assertEqual(verify(s.folder),1)
    def test_flow_aggregation(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=Session(tmp, Config(), "test")
            s.add(tcp(1));s.add(tcp(2))
            report=s.finish()
            self.assertEqual(report["total_directional_flows"],1)
            with (s.folder/"flows.csv").open() as f:
                flow=next(csv.DictReader(f))
                self.assertEqual((flow["packets"],flow["bytes"]),("2","120"))
    def test_artifact_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=Session(tmp, Config(), "test")
            s.add(tcp(1)); s.finish()
            for artifact in s.folder.iterdir():
                self.assertEqual(artifact.stat().st_mode & 0o777, 0o600)
    def test_unsafe_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=Session(tmp, Config(), "test")
            s.finish()
            manifest=s.folder/"checksums.sha256"
            original=manifest.read_text()
            manifest.write_text("!"*64+"  summary.json\n")
            self.assertEqual(main(["verify",str(s.folder)]),1)
            manifest.write_text("x"*4097)
            self.assertEqual(main(["verify",str(s.folder)]),1)
            manifest.unlink()
            outside=Path(tmp)/"original.sha256"; outside.write_text(original)
            manifest.symlink_to(outside)
            self.assertEqual(main(["verify",str(s.folder)]),1)
    def test_empty_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=Session(tmp, Config(), "test")
            self.assertEqual(s.finish()["total_packets"],0)
    def test_cli_demo(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(main(["demo","--out",tmp]),0)
            self.assertEqual(len(list(Path(tmp).iterdir())),1)
    def test_live_permission_required(self):
        with self.assertRaises(SystemExit) as e: main(["capture","--iface","lo"])
        self.assertEqual(e.exception.code,2)
    def test_html_escaping(self):
        data=dict(mode='<script>alert(1)</script>',status='completed',first_seen=None,last_seen=None,
                  total_packets=0,total_captured_bytes=0,total_directional_flows=0,total_alerts=0,
                  protocol_counts={},alert_counts={},top_sources=[],detector_state_evictions=0)
        self.assertNotIn("<script>",dashboard(data,[],[]))
        self.assertIn("&lt;script&gt;",dashboard(data,[],[]))

try:
    from scapy.all import Ether, IP, IPv6, TCP, UDP, DNS, DNSQR, wrpcap, ICMP
    from scapy.utils import PcapNgWriter
    from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6ExtHdrHopByHop
    from nta9.capture import decode
    SCAPY=True
except (ImportError, PermissionError):
    SCAPY=False

@unittest.skipUnless(SCAPY,"Scapy unavailable or interface initialization blocked")
class CaptureTests(unittest.TestCase):
    def test_decode_tcp(self):
        p=decode(Ether(src="02:00:00:00:00:01",dst="02:00:00:00:00:02")/IP(src="192.0.2.1",dst="192.0.2.2")/TCP(sport=40000,dport=443,flags="S")/b"private")
        self.assertEqual((p.protocol,p.dport,p.flags),("TCP",443,2))
        self.assertNotIn("private",str(p.row()))
    def test_ipv6_extension(self):
        p=decode(IPv6(src="2001:db8::1",dst="2001:db8::2")/IPv6ExtHdrHopByHop()/TCP(dport=443))
        self.assertEqual((p.protocol,p.dport),("TCP",443))
    def test_icmpv6(self):
        p=decode(IPv6(src="2001:db8::1",dst="2001:db8::2")/ICMPv6EchoRequest())
        self.assertEqual(p.protocol,"ICMPv6")
    def test_dns(self):
        p=decode(IP(src="192.0.2.53",dst="192.0.2.1")/UDP(sport=53,dport=40000)/DNS(qr=1,rcode=3,qd=DNSQR(qname="private.example")))
        self.assertEqual((p.application,p.dns_rcode),("DNS response",3))
        self.assertNotIn("private",str(p.row()))
    def test_pcapng_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"sample.pcapng"
            writer=PcapNgWriter(str(path))
            writer.write(Ether(src="02:00:00:00:00:01",dst="02:00:00:00:00:02")/IP(src="192.0.2.1",dst="192.0.2.2")/TCP(dport=443))
            writer.close()
            out=Path(tmp)/"sessions"
            self.assertEqual(main(["capture","--read",str(path),"--out",str(out)]),0)
            summary=json.loads((next(out.iterdir())/"summary.json").read_text())
            self.assertEqual(summary["total_packets"],1)
    def test_malformed_pcap_fails_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"invalid.pcap"; path.write_bytes(b"not a capture")
            out=Path(tmp)/"sessions"
            self.assertEqual(main(["capture","--read",str(path),"--out",str(out)]),1)
            summary=json.loads((next(out.iterdir())/"summary.json").read_text())
            self.assertEqual(summary["status"],"error")
    def test_offline_packet_limit(self):
        from unittest.mock import patch
        seen=[]
        class Reader:
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def __iter__(self):
                for i in range(3):
                    seen.append(i)
                    yield IP(src="192.0.2.1",dst="192.0.2.2")/TCP(dport=443)
        from nta9.capture import run_capture
        packets=[]
        with patch("scapy.all.PcapReader",return_value=Reader()):
            run_capture(callback=packets.append,read=Path("dummy.pcap"),count=1)
        self.assertEqual(seen,[0])
        self.assertEqual(len(packets),1)
    def test_offline_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"test.pcap"
            wrpcap(str(path),[Ether(src="02:00:00:00:00:01",dst="02:00:00:00:00:02")/IP(src="192.0.2.1",dst="192.0.2.2")/TCP(dport=443),Ether(src="02:00:00:00:00:01",dst="02:00:00:00:00:02")/IP(src="192.0.2.1",dst="192.0.2.2")/ICMP()])
            out=Path(tmp)/"sessions"
            self.assertEqual(main(["capture","--read",str(path),"--count","2","--out",str(out)]),0)
            summary=json.loads((next(out.iterdir())/"summary.json").read_text())
            self.assertEqual(summary["total_packets"],2)
            self.assertEqual(summary["protocol_counts"],{"ICMP":1,"TCP":1})

if __name__=="__main__": unittest.main()
