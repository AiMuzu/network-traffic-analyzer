# Network Traffic Analyzer v4.0

![Network Traffic Analyzer — cybersecurity, packet analysis and anomaly detection](assets/banner.svg)

![Python 3, Scapy, Wireshark, Kali Linux, Matplotlib and version 4.0](assets/tech-stack.svg)

[![Metasploit — local lab validation](assets/metasploit-badge.svg)](docs/METASPLOIT_LAB.md)

A Python-based **network security learning and traffic analysis tool** that captures packet metadata, identifies rule-based anomalies, and produces structured reports for investigation in an authorized laboratory.

**Project 01 · Network Defense & Security Research**

[Quick start](#quick-start) · [Features](#features) · [Detection rules](#detection-rules) · [Testing](#testing) · [Metasploit lab](#metasploit-assisted-lab) · [Documentation](#documentation)

## Project objectives

- Understand how Ethernet, IP, TCP, UDP, ICMP, ARP and selected application protocols appear in captured traffic.
- Recognize service-port hints, TCP flags, and patterns that warrant further investigation.
- Compare Python/Scapy analysis with Wireshark observations.
- Produce reproducible CSV and JSON reports and visualize session statistics.
- Build practical skills in testing, troubleshooting, and cybersecurity reporting.

## Features

| Capability | Description |
| --- | --- |
| Packet capture | Authorized live interface or offline PCAP/PCAPNG analysis |
| Protocol analysis | IPv4, IPv6, TCP, UDP, ICMP, ICMPv6 and ARP; DNS/HTTP metadata when decoded |
| Port analysis | Source/destination ports, TCP flags, port classes, service hints and review flags |
| Anomaly detection | Rolling-window rules for distinct destination ports, initial SYNs and high packet rates |
| Evidence logging | Per-session packet metadata, alerts and JSON summary |
| Visualization | Protocol distribution, top source addresses and alert distribution with Matplotlib |
| Reproducible testing | Synthetic offline traffic, unit/functional tests and a detector-only benchmark |
| Optional Metasploit lab | Non-exploit HTTP service detection against a local web server, with analyzer report verification |

## Quick start

Run these commands in a terminal from an authorized Linux lab (Kali Linux is the original development environment).

```bash
git clone https://github.com/AiMuzu/network-traffic-analyzer.git
cd network-traffic-analyzer
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

This is a private repository; GitHub access is required to clone it.

### 1. Generate an offline lab capture

```bash
python anomaly_lab.py
```

### 2. Analyze synthetic traffic

```bash
python network_analyzer_v4.py --read captures/anomaly_lab.pcap --count 200 --quiet
```

The lab creates 152 synthetic packets without sending network traffic. A count of 200 permits all 152 to be processed (the analyzer's default limit is 20).

### 3. View results

The analyzer prints the exact session directory, for example `logs/session-abc123`.

| Output | Contents |
| --- | --- |
| `packets.csv` | Packet metadata, ports, flags and application/service hints |
| `alerts.csv` | Rule, timestamp, endpoints and explanation |
| `summary.json` | Counts, duration, top endpoints and alert statistics |

To generate charts, replace `<session-directory>` with the actual session directory printed by the analyzer:

```bash
python visualize.py "logs/<session-directory>/summary.json"
```

For authorized live monitoring, CLI flags, additional labs and troubleshooting, see the [usage guide](docs/USAGE.md).

## How it works

```mermaid
flowchart LR
    A["PCAP or authorized interface"] --> B["Scapy packet capture"]
    B --> C["Metadata extraction"]
    C --> D["Rule-based detector"]
    C --> E["Session statistics"]
    C --> F["packets.csv"]
    D --> G["alerts.csv"]
    D --> E
    E --> H["summary.json"]
    H --> I["Matplotlib charts"]
```

Packets are processed with Scapy's capture storage disabled. The analyzer writes metadata rather than packet payloads; report metadata can still be sensitive.

## Detection rules

| Rule | Default threshold (10-second window) |
| --- | --- |
| `PORT_SCAN` | 10 distinct destination TCP ports for the same source/destination pair, from initial SYN packets |
| `EXCESS_SYN` | 20 initial TCP SYN packets from one source |
| `HIGH_RATE` | 100 IP packets from one source |

Alerts are suppressed for the same rule/key during a 30-second cooldown by default. Thresholds can be adjusted using CLI arguments. These are **heuristics**, not proof of malicious activity; compare alerts with baseline traffic and independent evidence.

## Testing

Run the included offline tests:

```bash
python -m unittest -v test_analyzer
```

Expected results from the deterministic synthetic lab and existing functional test assertions:

| Metric | Expected |
| --- | ---: |
| Total packets | 152 |
| TCP packets | 42 |
| UDP packets | 110 |
| Captured bytes | 6,888 |
| Rule alerts | 3 (one per rule) |

These values describe the synthetic test fixture, not a live network or a newly measured benchmark.

Run the optional detector-only performance measurement:

```bash
python test_analyzer.py --benchmark
```

See the [testing guide](docs/TESTING.md) for validation cases, expected outputs and interpretation.

## Metasploit-assisted lab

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

## Repository structure

| Path | Role |
| --- | --- |
| [network_analyzer_v4.py](network_analyzer_v4.py), [main.py](main.py) | Current v4.0 analyzer entry points |
| `main_v1.py` – `main_v3.py` | Earlier learning versions retained for reference |
| [anomaly_lab.py](anomaly_lab.py), [dns_lab.py](dns_lab.py), [port_lab.py](port_lab.py) | Offline synthetic training fixtures |
| [test_analyzer.py](test_analyzer.py) | Unit/functional tests and benchmark |
| [visualize.py](visualize.py) | Chart generator |
| [lab-web/](lab-web/) | Local web lab |
| [requirements.txt](requirements.txt) | Pinned Python dependencies |
| [docs/](docs/) | Usage, testing and learning-path documentation |
| [assets/](assets/) | Repository-owned visual assets |

Generated captures and logs remain local and are excluded by `.gitignore`. See [repository organization](docs/PROJECT_STRUCTURE.md) for the complete map.

## Documentation

- [Usage and troubleshooting](docs/USAGE.md)
- [Testing and validation](docs/TESTING.md)
- [Metasploit-assisted local lab and observed results](docs/METASPLOIT_LAB.md)
- [Project structure and ten-step learning path](docs/PROJECT_STRUCTURE.md)
- [Original project report (PDF)](Network_Traffic_Analyzer%2001.pdf)
- [Security and responsible-use guidelines](SECURITY.md)

## Technology stack

| Tool | Purpose |
| --- | --- |
| Python 3 + Scapy | Packet processing and rule engine |
| Wireshark | Independent traffic inspection and validation |
| Matplotlib | Traffic visualization |
| Metasploit Framework (optional) | Authorized loopback HTTP service detection for practical traffic validation; not a runtime dependency |
| Kali Linux | Original development environment |
| VS Code | Source code editing |
| Git + GitHub | Version control and private portfolio |
| VirtualBox | Optional isolated virtual laboratory |

## Responsible use

Use this project only on networks, interfaces and capture files you own or have explicit authorization to analyze. Start with the offline lab. Keep real captures, reports containing network identifiers, and secrets out of Git. This is an educational analyzer, not a production IDS or an automated blocking system.

**Maintainer:** [AiMuzu](https://github.com/AiMuzu) · Sayyid Mohammed Muzakir

