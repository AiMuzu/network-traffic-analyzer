# Network Traffic Analyzer v9.0.1

![Version](https://img.shields.io/badge/Source-v9.0.1-7C3AED?style=for-the-badge)
[![Release](https://img.shields.io/badge/Published-v9.0.0-475569?style=for-the-badge)](https://github.com/AiMuzu/network-traffic-analyzer/releases/tag/v9.0.0)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-2.8.0-2E8B57?style=for-the-badge)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Wireshark](https://img.shields.io/badge/Wireshark-Validation-1679A7?style=for-the-badge&logo=wireshark&logoColor=white)
![Kali Linux](https://img.shields.io/badge/Kali_Linux-Lab-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)
[![Baseline](https://img.shields.io/badge/v9.0.0_baseline-27%2F27_passed-16A34A?style=for-the-badge)](https://github.com/AiMuzu/network-traffic-analyzer/actions/runs/52012005571)
[![CI](https://github.com/AiMuzu/network-traffic-analyzer/actions/workflows/v9-tests.yml/badge.svg?branch=main)](https://github.com/AiMuzu/network-traffic-analyzer/actions/workflows/v9-tests.yml)

**Project 01 · Network Defense & Security Research**  
Developed by [AiMuzu](https://github.com/AiMuzu) — Sayyid Mohammed Muzakir.

A modular, Python-based **passive network traffic analysis and security investigation tool**. Version 9 adds directional-flow aggregation, seven configurable detection rules, SQLite session storage, a local SOC-style dashboard, and integrity-checked exports while preserving the original v4.0 laboratory workflow.

> **Source version:** v9.0.1 maintenance update. [v9.0.0](https://github.com/AiMuzu/network-traffic-analyzer/releases/tag/v9.0.0) remains the published release. v9.0.0 passed all 27 automated tests on Python 3.12 and 3.14. Check the [CI workflow](https://github.com/AiMuzu/network-traffic-analyzer/actions/workflows/v9-tests.yml) for verification of the expanded v9.0.1 suite. Live capture on a local authorized interface remains a separate practical check. This is an educational tool, not a production IDS.

[Quick start](#quick-start) · [Features](#features) · [Architecture](#architecture) · [Detection rules](#detection-rules) · [Testing](#testing) · [Metasploit lab](#metasploit-assisted-lab) · [Documentation](#documentation)

## Project objectives

- Inspect authorized network traffic and identify protocols, ports, flow patterns and service hints.
- Detect suspicious patterns using explainable, tunable rules rather than treating alerts as confirmed attacks.
- Correlate packet metadata, directional flows and alerts in a local investigation session.
- Compare observations with Wireshark and retain reproducible evidence for cybersecurity learning.
- Preserve the historical v1–v4 code and verified laboratory exercises.

## Features

| Capability | Version 9 |
| --- | --- |
| Capture and replay | Explicit authorized live interface or local PCAP/PCAPNG input |
| Protocol analysis | IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, ARP, DNS and HTTP metadata when decoded |
| Port analysis | Source/destination ports, service hints, port classes and policy review |
| Flow analysis | Directional five-tuple aggregation with packet counts, bytes and first/last timestamps |
| Detection engine | Seven configurable heuristics, severity, cooldown and bounded detector state |
| Evidence storage | Private per-session SQLite database and structured CSV/JSON output |
| Dashboard | Offline HTML summary with protocol distribution, alert counts, top sources and flows |
| Integrity | SHA-256 manifest for six session artifacts; local verification command |
| Safe demonstration | Synthetic metadata without network transmission |
| Legacy compatibility | Original v4 scripts, chart generator, test suite and lab documentation retained |

## Architecture

```mermaid
flowchart TD
    A["Authorized live interface"] --> D["Scapy capture adapter"]
    B["Authorized PCAP / PCAPNG"] --> D
    C["Synthetic demo"] --> E["Normalized metadata"]
    D --> E
    E --> F["Rolling-window detection"]
    E --> G["Directional flow aggregation"]
    F --> H["Private SQLite session"]
    G --> H
    E --> H
    H --> I["Packet, alert and flow CSV"]
    H --> J["Summary JSON"]
    H --> K["Offline HTML dashboard"]
    I --> L["SHA-256 manifest"]
    J --> L
    K --> L
    H --> L
```

The packet adapter returns metadata rather than persisting payloads. IP addresses and traffic metadata can still be sensitive; keep actual session outputs local.

## Quick start

### 1. Install on Kali Linux or a compatible Linux lab

```bash
git clone https://github.com/AiMuzu/network-traffic-analyzer.git
cd network-traffic-analyzer
python3 -m venv .venv-v9
source .venv-v9/bin/activate
python -m pip install .
nta9 --version
# The original module invocation also works:
python -m nta9 --version
```

Expected source version: `9.0.1`. Verify the latest CI result and live capture permissions on your local system.

### 2. Run a safe synthetic demonstration

```bash
python -m nta9 demo
SESSION=$(ls -td logs-v9/nta9-* | head -1)
python -m nta9 verify "$SESSION"
xdg-open "$SESSION/dashboard.html"
```

The demo sends no network traffic. It produces a deterministic synthetic session using documentation-range addresses.

### 3. Replay an authorized capture

```bash
python -m nta9 capture --read /path/to/authorized.pcap --count 10000
```

### 4. Analyze authorized live traffic

Identify interfaces with `ip -br link`. Use only a permitted interface. The example uses Linux loopback rather than a shared network:

```bash
sudo "$PWD/.venv-v9/bin/python" -m nta9 capture --iface lo \
  --confirm-authorized --count 1000 --timeout 60 --out /var/tmp/nta9-local
```

Live capture can require elevated privileges. Prefer offline replay and least privilege, and protect any root-owned session results.

See [the detailed v9 upgrade and usage guide](README_V9.md) for options and additional setup guidance.

## Detection rules

| Rule | Default trigger | Severity |
| --- | --- | --- |
| `PORT_SCAN` | 10 distinct destination TCP ports for a source/destination pair, based on initial SYN packets within 10 s | High |
| `EXCESS_SYN` | 20 initial TCP SYN packets from one source within 10 s | Medium |
| `HIGH_RATE` | 100 IP packets from one source within 10 s | Medium |
| `HOST_FANOUT` | 15 distinct TCP SYN destination hosts from one source within 10 s | Medium |
| `DNS_NXDOMAIN_SPIKE` | 8 NXDOMAIN responses to a client within 10 s | Medium |
| `ARP_MAPPING_CHANGE` | Observed change in an IP address's ARP sender MAC mapping | Medium |
| `REVIEW_PORT` | Destination port matches the configured review list | Low |

The default cooldown is 30 seconds. These rules are configurable; legitimate bursts, service discovery and address changes can produce alerts. Port hints do not prove application identity. Tune the thresholds against authorized baseline traffic.

## Maintenance and benchmark

```bash
python -m nta9.benchmark --packets 50000
```

This reports detector-only synthetic processing throughput, not live-capture or SQLite throughput. Compare results on the same machine and Python version. Configuration rejects combinations whose combined bounded-state budget exceeds 5,000,000 entries. Completed session artifacts use owner-only file permissions on Linux.

## Session outputs

| File | Purpose |
| --- | --- |
| `packets.csv` | Normalized packet metadata, ports, flags, service hints and review matches |
| `alerts.csv` | Timestamp, alert rule, severity, endpoints and explanation |
| `flows.csv` | Per-direction packet counts, byte totals and timestamps |
| `session.sqlite3` | Packet, alert and flow tables for local investigation |
| `summary.json` | Session status, time range, protocol statistics, alert counts and thresholds |
| `dashboard.html` | Offline visual summary; no server or external assets required |
| `checksums.sha256` | SHA-256 hashes of the six session artifacts |

The manifest verifies changes relative to recorded local hashes; it is **not a digital signature** and does not establish authenticity if the manifest is also modified.

## Testing

```bash
python -m unittest discover -s tests -p 'test_v9.py' -v
```

### Verified v9.0.0 baseline

| Environment | Passed | Skipped | Failed |
| --- | ---: | ---: | ---: |
| Python 3.12 (GitHub Actions) | 27/27 | 0 | 0 |
| Python 3.14 (GitHub Actions) | 27/27 | 0 | 0 |

[CI run #1 — complete successful verification](https://github.com/AiMuzu/network-traffic-analyzer/actions/runs/52012005571). The five previously skipped Scapy tests (TCP/DNS decoding, IPv6 extension headers, ICMPv6 and offline PCAP replay) all passed in both environments. The workflow checks that no tests are silently skipped. The same 27 unique tests were run in each matrix job; the assessment score is 27/27, not 54/27.

The initial environment recorded 22 passed and 5 skipped; that historical result is retained in the test report. Both CI jobs emitted non-fatal Scapy MAC-resolution permissions warnings while building synthetic Ethernet fixtures. No live capture was performed by CI. The v9.0.1 suite adds synthetic PCAPNG and reliability/security regressions; real authorized live capture, local permissions and capture/storage performance still require practical checks.

### Recorded synthetic demo

| Metric | Observed |
| --- | ---: |
| Packet records | 25 |
| Captured bytes (synthetic) | 1,666 |
| Directional flows | 16 |
| Alerts | 4 |
| Artifact checksums verified | 6/6 |

| Protocol | Records |
| --- | ---: |
| TCP | 13 |
| UDP | 9 |
| ARP | 2 |
| ICMPv6 | 1 |

The four synthetic alerts were `PORT_SCAN`, `REVIEW_PORT`, `DNS_NXDOMAIN_SPIKE` and `ARP_MAPPING_CHANGE`. These results are not measurements of a live network or production detection accuracy.

See [TEST_REPORT_V9.md](TEST_REPORT_V9.md) for the recorded evidence and outstanding validation.

## Metasploit-assisted lab

> Historical v4.0 laboratory validation (retained separately from v9 results).

**Completed on 22 December 2026 · isolated Kali Linux loopback lab**

Metasploit was used as an optional external traffic generator for HTTP service-version detection on the project's local web server. It is not a dependency of the analyzer and no exploitation or payload execution was performed.

| Evidence | Observed result |
| --- | --- |
| Metasploit module | `auxiliary/scanner/http/http_version` |
| Local endpoint | `127.0.0.1:8000` |
| Detected service | `SimpleHTTP/0.6 Python/3.14.10` |
| Analyzer status | Completed |
| Captured TCP packet records | 46 |
| Captured bytes | 4,786 |
| Observed packet time span | 90.67877 s |
| Average packet size / rate | 104.04 B / 0.51 packets/s |
| Alerts / port-review packets | 0 / 0 |

The supplied console output, sample packet CSV, header-only alert CSV and JSON summary support these reported results. A zero-alert outcome is consistent with this small, non-exploit exercise. The sample CSV contains service-port hints and TCP flags but not decoded HTTP application messages; repeated loopback observations may occur. The full capture and exact attribution of every packet to Metasploit were not independently verified.

[Read the complete lab guide and evidence verification](docs/METASPLOIT_LAB.md).

## Version evolution

| Milestone | Design focus |
| --- | --- |
| v1–v4 | Original packet analysis, protocol classification, anomaly detection, CSV/JSON reports and Matplotlib visualization |
| v5 | Modular packet normalization |
| v6 | SQLite and directional-flow aggregation |
| v7 | Expanded configurable detection rules |
| v8 | Offline dashboard and checksums |
| v9.0.0 | Integrated CLI, private session storage, reporting and validation |
| v9.0.1 | Maintainability, packaging, legacy archive and stronger report validation |

Versions 5–8 are design milestones grouped into the v9 upgrade, not separate published releases.

## Repository structure

```text
network-traffic-analyzer/
├── nta9/                 # Active v9.0.1 package, CLI and benchmark
├── tests/                # Active automated tests
├── .github/workflows/    # CI and security checks
├── legacy/
│   ├── v1/main_v1.py
│   ├── v2/main_v2.py
│   ├── v3/main_v3.py
│   └── v4/               # Original analyzer, labs, tests and requirements
├── docs/
├── assets/
├── pyproject.toml
├── requirements-v9.txt
├── README.md
├── README_V9.md
├── TEST_REPORT_V9.md
├── CHANGELOG.md
├── CONTRIBUTING.md
└── SECURITY.md
```

## Legacy v4.0 workflow

The historical versions and lab scripts remain intact under [legacy/](legacy/). Use a separate environment and run the original commands from that directory:

```bash
cd legacy/v4
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python anomaly_lab.py
python network_analyzer_v4.py --read captures/anomaly_lab.pcap --count 200 --quiet
python -m unittest -v test_analyzer
```

The original synthetic v4 fixture contains 152 packets (42 TCP and 110 UDP), 6,888 bytes and three expected rule alerts. Run `python test_analyzer.py --benchmark` for the optional detector-only benchmark, and `python visualize.py` with the generated summary path to create charts.

![Legacy v4.0 project banner](assets/banner.svg)

[Original v4 README in Git history](https://github.com/AiMuzu/network-traffic-analyzer/blob/4fa50a93ab7057b0d17f4427d260d47f31e358f5/README.md) · [Legacy technology badge](assets/tech-stack.svg)

## Technology stack

| Technology | Role |
| --- | --- |
| Python | CLI, rule engine, report generation and tests |
| Scapy | Authorized capture and packet decoding |
| SQLite | Local structured session storage |
| HTML / CSS | Offline investigation dashboard |
| Wireshark | Independent packet analysis and validation |
| Matplotlib | Original v4 chart generation |
| Metasploit Framework | Optional authorized local lab service detection |
| Kali Linux | Original development environment |
| Git, GitHub | Version control and portfolio |

## Documentation

- [v9 installation, configuration and usage](README_V9.md)
- [v9 recorded automated validation](TEST_REPORT_V9.md)
- [Changelog](CHANGELOG.md)
- [Contribution and development guide](CONTRIBUTING.md)
- [Original v4 usage and troubleshooting](docs/USAGE.md)
- [Original v4 testing and validation](docs/TESTING.md)
- [Metasploit-assisted local lab evidence](docs/METASPLOIT_LAB.md)
- [Project structure and ten-step learning path](docs/PROJECT_STRUCTURE.md)
- [Original project report (PDF)](Network_Traffic_Analyzer%2001.pdf)
- [Security and responsible-use guidelines](SECURITY.md)

## Responsible use and limitations

Use only on networks, interfaces and captures you own or have explicit authorization to analyze. This tool is passive and educational; it does not perform exploitation, automatic blocking, TLS decryption, threat-intelligence lookups or AI/ML analysis.

Keep `logs-v9/`, `.venv-v9/`, real capture files, databases, secrets and unredacted screenshots out of Git. Ensure local ignore rules cover them before staging files. The GitHub repository and published release are public.

---

**Maintainer:** [AiMuzu](https://github.com/AiMuzu) · Sayyid Mohammed Muzakir  
**Project 01 | Network Defense & Security Research**
