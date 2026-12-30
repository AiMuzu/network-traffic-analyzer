# Metasploit-assisted network traffic analysis and validation

[Back to project overview](../README.md) · [Usage guide](USAGE.md) · [Testing guide](TESTING.md)

## Objective and scope

Use a non-exploit Metasploit auxiliary HTTP version-detection module against the project's own loopback web server, capture the resulting lab traffic with Network Traffic Analyzer v4.0, and inspect its metadata and reports. This is an optional extension, not a new analyzer dependency or a demonstration of successful vulnerability exploitation.

Run the entire exercise in the same authorized Kali Linux system (or the same isolated VM). Bind the server only to `127.0.0.1`. Do not target external systems. The analyzer, test suite, earlier versions and pinned Python requirements are unchanged.

## Lab workflow

```mermaid
flowchart LR
    M["Metasploit HTTP version check"] -->|Loopback HTTP| W["Local web server 127.0.0.1:8000"]
    W -->|Response| M
    M -.-> C["Scapy capture on lo"]
    W -.-> C
    C --> P["packets.csv"]
    C --> A["alerts.csv"]
    C --> S["summary.json"]
    C -.-> V["Compare with Wireshark"]
```

## Reproduce the exercise

Use `legacy/v4/` as the working directory for these historical v4 commands (enter it from the repository root with `cd legacy/v4`). The existing dependency environment must be installed. Metasploit Framework and Wireshark are optional external tools; they are not imported by the Python analyzer.

### 1. Start the loopback server

In terminal 1:

```bash
python3 -m http.server 8000 --bind 127.0.0.1 --directory lab-web
```

Keep this terminal open. If needed, from a separate terminal verify the service before the capture:

```bash
curl --max-time 5 -I http://127.0.0.1:8000/
```

### 2. Configure the service-detection module

In terminal 2:

```bash
msfconsole -q
```

At the Metasploit prompt:

```text
use auxiliary/scanner/http/http_version
set RHOSTS 127.0.0.1
set RPORT 8000
show options
```

Confirm the endpoint is loopback, `SSL` is false and `THREADS` is 1. Do not run the module yet; first start packet capture.

### 3. Start the analyzer

In terminal 3, from the `legacy/v4/` directory:

```bash
sudo ./.venv/bin/python network_analyzer_v4.py \
  --iface lo --count 100 --timeout 120 \
  --out logs/metasploit-lab
```

If the existing virtual environment is named `venv`, replace `.venv` with `venv`. Packet capture requires appropriate local privileges; review the source before using an elevated interpreter. The count is a maximum, not a required result.

Optionally open Wireshark on the loopback interface and use the display filter:

```text
tcp.port == 8000
```

### 4. Execute the service-version check

Return to the configured Metasploit console and enter:

```text
run
```

Wait for completion and for the analyzer to finish, either at its packet limit or timeout. This auxiliary module checks HTTP service information; an exploit shell or payload execution is not expected.

### 5. Inspect generated reports

From a regular terminal at the `legacy/v4/` directory:

```bash
ls -lt logs/metasploit-lab/
SESSION=$(ls -td logs/metasploit-lab/session-* | head -n 1)
sudo ls -lh "$SESSION"
sudo head -n 10 "$SESSION/packets.csv"
sudo cat "$SESSION/alerts.csv"
sudo python3 -m json.tool "$SESSION/summary.json"
```

If multiple sessions exist, use the exact session directory printed by the analyzer rather than assuming the newest directory is the one intended. Session directories may be owned by root when the capture was run with sudo.

Optional full-file consistency check (run locally; do not commit the reports):

```bash
sudo python3 - "$SESSION" <<'PY'
import csv
import json
import sys
from collections import Counter
from pathlib import Path

session = Path(sys.argv[1])
with (session / "packets.csv").open(newline="") as f:
    packets = list(csv.DictReader(f))
with (session / "alerts.csv").open(newline="") as f:
    alerts = list(csv.DictReader(f))
summary = json.loads((session / "summary.json").read_text())

assert len(packets) == summary["total_packets"]
assert sum(int(row["captured_bytes"]) for row in packets) == summary["total_captured_bytes"]
assert dict(Counter(row["protocol"] for row in packets)) == summary["protocol_counts"]
assert len(alerts) == summary["total_alerts"]
assert dict(Counter(row["rule"] for row in alerts)) == summary["alert_counts"]
print("CSV and JSON totals agree.")
PY
```

The original exercise was assessed from supplied terminal excerpts, not from execution of this optional consistency-check script. For a future run, retain the output of this check as additional evidence.

## Observed practical results — 22 December 2026

The maintainer provided the following successful Metasploit console output from the actual exercise:

```text
[+] 127.0.0.1:8000 SimpleHTTP/0.6 Python/3.14.10
[*] Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
```

The detected Python version is part of the server header shown by Metasploit; it is not a newly verified minimum Python version for the project.

The analyzer session showed all three generated files, `packets.csv`, `alerts.csv` and `summary.json`. The supplied `summary.json` output reported:

| Measurement | Reported observation |
| --- | ---: |
| Status | completed |
| Total TCP packet records | 46 |
| Captured bytes | 4,786 |
| Observed time span | 90.67877 seconds |
| Average packet size | 104.04 bytes |
| Packet rate | 0.51 packets/second |
| Total alerts | 0 |
| Port-review packets | 0 |
| Top source | 127.0.0.1 (46) |
| Top destination | 127.0.0.1 (46) |

The displayed packet CSV excerpt records traffic to/from port 8000 on the loopback interface, with the service hint `HTTP-alt(8000)`. It includes 66-byte TCP records with FIN/ACK (`0x11`) and ACK (`0x10`) flags. The application field is `Not decoded` for the displayed rows. The supplied alert CSV contained the column header and no event rows, matching the zero-alert summary. The averages/rate are internally consistent with the reported byte, packet and time totals.

## Practical evidence assessment

| Task | Evidence and status |
| --- | --- |
| Local web server | Successful service detection supports that the local server responded |
| Metasploit configuration | Supplied module options: loopback, port 8000, SSL false, one thread |
| Metasploit execution | Supplied console result: one host scanned successfully |
| Network Traffic Analyzer | Supplied CSV excerpt and completed JSON summary |
| Wireshark packet analysis | Completed as reported by the maintainer; screenshot not supplied for independent inspection |
| CSV and JSON report verification | Three files listed; packet excerpt, alert header and summary reviewed |

The six practical tasks were completed according to the supplied evidence and maintainer's account. The CSV excerpt and JSON support metadata reporting, not exhaustive packet-by-packet validation: the full packet file and Wireshark capture were not provided for independent inspection. A few adjacent loopback records appear repeated, so 46 denotes captured records, not necessarily unique network packets. Exact attribution of every record to the Metasploit request and response has not been established. Zero alerts is consistent with the small service-detection exercise; it is not proof that all detection rules were exercised or that the traffic is universally safe.

The original project report and original regression-test results remain separate. No new performance or exploitation claims are made.

## Troubleshooting

- Quiet mode (`msfconsole -q`) suppresses the banner; wait for the console prompt before entering module commands.
- If no service version appears, confirm the local server is still running on the same machine and bound to port 8000; check with the loopback curl command above.
- If the analyzer has no captured records, start capture before running the module and verify the loopback interface and local permissions.
- If the CSV shows only metadata or no decoded HTTP, inspect packet headers in Wireshark and avoid claiming payload inspection without evidence.
- When finished, stop the local web server with Ctrl+C and exit Metasploit.

## Documentation and privacy

Preserve the original report and source code. Only document actual observed outcomes; do not upload credentials, unrelated captures, full generated logs or unredacted private network data. Keep personal captures and generated reports local under ignored directories. See [responsible use](../SECURITY.md).

Reference: [Rapid7 Metasploit HTTP Version Detection module documentation](https://github.com/rapid7/metasploit-framework/blob/master/documentation/modules/auxiliary/scanner/http/http_version.md).
