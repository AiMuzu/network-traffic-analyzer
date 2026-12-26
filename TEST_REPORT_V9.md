# v9.0.0 validation report

Environment: Python 3.12.16, Scapy 2.8.0 installed. Network-interface initialization is blocked by this execution environment. Test run used Python unittest.

| Outcome | Count |
|---|---:|
| Passed | 22 |
| Skipped | 5 |
| Failed | 0 |
| Discovered | 27 |

The five skipped tests cover Scapy TCP/DNS decoding, IPv6 extension and ICMPv6 handling, and PCAP end-to-end replay. They must be run on Kali Linux. Real live capture was not attempted. The original v4 tests were not run because the existing project files are not included in this additive overlay.

The intentional tampering test prints FAILED for the changed summary file; the test itself passes because the verifier correctly rejects the changed file. The permission-gate test intentionally produces a CLI error and passes.

## Independent synthetic demo
- Status completed
- 25 synthetic packet metadata records, 1,666 bytes
- 16 directional flows
- TCP 13; UDP 9; ARP 2; ICMPv6 1
- Four alerts: PORT_SCAN, REVIEW_PORT, DNS_NXDOMAIN_SPIKE, ARP_MAPPING_CHANGE
- All six output artifacts verified against the SHA-256 manifest
- Demo is not evidence of real-world capture or production detection accuracy.

## Remaining verification
The real capture adapter, PCAPNG support, performance under load and Python 3.14 need testing on the user's own authorized machine. This is a v9 upgrade candidate, not a fully validated production release.
