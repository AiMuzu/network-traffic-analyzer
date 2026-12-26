# Network Traffic Analyzer v9.0.0 — validation report

## GitHub Actions automated verification

**Result:** PASS — 27/27 unique automated tests (zero skipped, zero failures or errors).  
**Date:** 27 December 2026 (IST).  
**Evidence:** [GitHub Actions run #1](https://github.com/AiMuzu/network-traffic-analyzer/actions/runs/52012005571) · [Workflow](.github/workflows/v9-tests.yml) · Tested commit `b8fbed484deb749fca6d28b9067ba247315e8629`.

| Job | Tests run | Passed | Skipped | Failed/errors | Test duration |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Python 3.12](https://github.com/AiMuzu/network-traffic-analyzer/actions/runs/52012005571/job/160816333955) | 27 | 27 | 0 | 0 | 0.075 s |
| [Python 3.14](https://github.com/AiMuzu/network-traffic-analyzer/actions/runs/52012005571/job/160816334185) | 27 | 27 | 0 | 0 | 0.044 s |

### Previously skipped tests — resolved

| Case | Python 3.12 | Python 3.14 |
| --- | --- | --- |
| TCP packet decoding | Pass | Pass |
| DNS response metadata | Pass | Pass |
| IPv6 extension header decoding | Pass | Pass |
| ICMPv6 packet decoding | Pass | Pass |
| Synthetic PCAP replay (end-to-end) | Pass | Pass |

The full suite also covers metadata validation, bounded detection state, cooldown, seven detection rules, SQLite/CSV exports, flow aggregation, HTML escaping, integrity verification and the live-capture authorization gate. The CI workflow fails if a test is skipped or fewer than 27 tests run.

**Notes and limits:** Both jobs logged non-fatal Scapy `getmacbyip` permission warnings while serializing synthetic Ethernet fixtures. Both nevertheless completed all tests successfully. The suite does not perform actual live capture. PCAPNG replay, local live capture permissions, load/performance validation and broader security review remain distinct practical verification tasks. The same 27 tests were repeated on two Python versions; do not count them twice in assessment scores.

## Initial validation (historical baseline)

Environment: Python 3.12.16, Scapy 2.8.0 installed. Network-interface initialization is blocked by this execution environment. Test run used Python unittest.

| Outcome | Count |
|---|---:|
| Passed | 22 |
| Skipped | 5 |
| Failed | 0 |
| Discovered | 27 |

The five skipped tests cover Scapy TCP/DNS decoding, IPv6 extension and ICMPv6 handling, and PCAP end-to-end replay. At the time they required further validation; see the successful subsequent CI run above. Real live capture was not attempted. The original v4 tests were not run because the existing project files are not included in this additive overlay.

The intentional tampering test prints FAILED for the changed summary file; the test itself passes because the verifier correctly rejects the changed file. The permission-gate test intentionally produces a CLI error and passes.

### Initial independent synthetic demo
- Status completed
- 25 synthetic packet metadata records, 1,666 bytes
- 16 directional flows
- TCP 13; UDP 9; ARP 2; ICMPv6 1
- Four alerts: PORT_SCAN, REVIEW_PORT, DNS_NXDOMAIN_SPIKE, ARP_MAPPING_CHANGE
- All six output artifacts verified against the SHA-256 manifest
- Demo is not evidence of real-world capture or production detection accuracy.

### Initial outstanding verification
At the time, the Scapy adapter and Python 3.14 had not been validated. The later CI run resolves the five skipped automated cases and verifies Python 3.14 for this suite. Authorized live capture, PCAPNG replay and performance under load remain separate practical checks.
