# Legacy v4.0 usage guide

For the maintained version, use the [v9 usage guide](../README_V9.md).

[Back to project overview](../README.md)

## 1. Setup

Use Python 3 and a virtual environment in an authorized Linux lab. Activate it and install the project's existing pinned dependencies from the archived v4 working directory:

```bash
cd legacy/v4
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python network_analyzer_v4.py --help
```

Pinned dependencies include Scapy for analysis and Matplotlib for charts. If a pinned package is unavailable on your platform or Python version, consult the maintainer before changing requirements. Do not silently replace the environment used for a reproducibility test.

## 2. Offline exercises (recommended)

The following generators write synthetic packets to disk rather than transmitting them. Create the output directory first for the DNS and port labs:

```bash
mkdir -p captures
python anomaly_lab.py
python dns_lab.py
python port_lab.py
```

Then analyze one of the generated captures:

```bash
python network_analyzer_v4.py --read captures/anomaly_lab.pcap --count 200 --quiet
python network_analyzer_v4.py --read captures/dns_lab.pcap --count 20
python network_analyzer_v4.py --read captures/port_lab.pcap --count 20
```

Each analysis creates a new session directory below `logs/` by default. Use the reported path to locate results. Open the same synthetic PCAP in Wireshark to compare decoded protocols, flags and ports.

## 3. Authorized live capture

The default interface is Linux loopback (`lo`). Determine the authorized interface on your system and obtain the necessary local packet-capture permissions. Use the virtual environment's Python interpreter; do not run untrusted scripts with elevated privileges.

```bash
python network_analyzer_v4.py --iface lo --count 20 --timeout 30
```

Live capture ends when the count or timeout is reached, or when interrupted. The live timeout does not apply to offline file reading. Do not capture traffic on a network without explicit authorization.

## 4. Command-line reference

Run `python network_analyzer_v4.py --help` for the implementation's current syntax.

| Option | Default | Meaning |
| --- | --- | --- |
| `--iface` | `lo` | Interface for live capture; mutually exclusive with `--read` |
| `--read` | none | Offline PCAP/PCAPNG file |
| `--count` | 20 | Maximum packets to process |
| `--timeout` | 30 | Live capture time limit (seconds) |
| `--window` | 10 | Rolling detection window (seconds) |
| `--port-limit` | 10 | Distinct initial SYN destination ports per source/destination pair |
| `--syn-limit` | 20 | Initial SYN packets per source |
| `--packet-limit` | 100 | IP packets per source |
| `--cooldown` | 30 | Suppression time per rule/key (seconds) |
| `--out` | `logs` | Parent directory for uniquely named sessions |
| `--quiet` | off | Hide per-packet display; alerts and final summary still appear |

All numeric options must be positive. Service and application labels are hints from metadata, not verified service identities.

## 5. Reports and charts

Each session contains:

- `packets.csv`: UTC timestamp, addresses, protocol, ports, captured bytes, flags, service hint, application label and port-review marker.
- `alerts.csv`: UTC timestamp, rule, source, destination and message.
- `summary.json`: status, total packets and bytes, observed duration, averages/rates when defined, top endpoints, protocol counts and alerts.

For a completed session, replace the placeholder below with the actual printed directory:

```bash
python visualize.py "logs/<session-directory>/summary.json"
```

The script creates `protocol_chart.png`, `source_ips.png`, and `alerts_chart.png` next to the summary when their corresponding data is present.

## Optional Metasploit-assisted lab

For a controlled HTTP service-version check against the existing local web server, follow the [Metasploit lab guide](METASPLOIT_LAB.md). Metasploit is a separate optional testing tool; the analyzer and its Python dependencies are unchanged.

## 6. Troubleshooting

| Symptom | Suggested check |
| --- | --- |
| Import error | Confirm the virtual environment is activated and required dependencies installed. |
| Live capture permission error | Check local capture privileges or use the offline lab instead. |
| No packets | Confirm the selected interface, timeout and traffic availability. |
| Only 20 synthetic packets processed | Set `--count 200` for the 152-packet anomaly fixture. |
| Missing capture | Confirm the file exists and the path is correct. |
| No alert chart | A session with zero alerts intentionally has no alert-distribution chart. |
| Unexpected alert | Review the corresponding packet rows and compare against a known baseline; tune thresholds cautiously. |

Do not upload real packet captures, unredacted addresses or generated reports to the repository. The [security guide](../SECURITY.md) explains data-handling recommendations.
