# Network Traffic Analyzer v9.0.0
**Project 01 — AiMuzu | Passive network monitoring and investigation**

This is an additive upgrade overlay for the existing v4.0.0 project. It creates a separate `nta9` package and retains the v4 scripts, original documentation, lab scripts, tests and Git history. No GitHub changes are included. The version number identifies this new implementation candidate, not a published or fully validated release.

## Planned evolution

| Version milestone | Capability included in this overlay |
|---|---|
| 5.0 | Modular packet normalization; IPv4/IPv6, TCP/UDP, ICMP, ARP, DNS/HTTP decoding and service hints |
| 6.0 | Directional-flow aggregation, SQLite and metadata-only CSV/JSON exports |
| 7.0 | Seven configurable detection heuristics; severity and suppression |
| 8.0 | Offline SOC dashboard, hashes, and diagnostic tests |
| 9.0 | Unified CLI, private sessions, demo and upgrade documentation |

These milestones are design groupings, not separately released versions.

## Safe upgrade on Kali Linux

1. Download this ZIP, move it to your project machine, and confirm the existing Git working tree is clean. Do not run the unzip with sudo.

```bash
cd ~/cybersecurity-projects/network-traffic-analyzer
git status --short
git switch -c upgrade-v9
# Replace the path with the actual location of the downloaded ZIP.
unzip -n ~/Downloads/Network_Traffic_Analyzer_v9.0.0_Upgrade.zip -d .
```

The `-n` option prevents overwriting existing files. If a conflicting file is reported, stop and inspect; do not overwrite the original. Review `git status --short`. Add `logs-v9/`, `__pycache__/`, and `.venv-v9/` to your **existing** .gitignore if absent. Never commit captured traffic, databases, logs or unredacted screenshots.

2. Set up a new venv without replacing your v4 environment.

```bash
python3 -m venv .venv-v9
source .venv-v9/bin/activate
python -m pip install -r requirements-v9.txt
python -m nta9 --version
python -m unittest discover -s tests -p 'test_v9.py' -v
```

Run the original v4 tests independently in the original environment if dependencies differ. The v9 tests use standard unittest and are separate from the v4 tests. Python 3.12 was used for the core validation; Python 3.14 compatibility and capture permissions must be checked on your Kali system.

3. Run the safe synthetic demo. It sends no traffic.

```bash
python -m nta9 demo
SESSION=$(ls -td logs-v9/nta9-* | head -1)
python -m nta9 verify "$SESSION"
xdg-open "$SESSION/dashboard.html"
```

Expected demo: 25 metadata records, 4 alerts, 16 directional flows. The fixture uses documentation-range addresses and fixed timestamps. It is not a measured network capture.

4. Replay your own authorized PCAP/PCAPNG.

```bash
python -m nta9 capture --read /path/to/authorized.pcap --count 10000
```

5. For authorized live capture only, identify the relevant interface with `ip -br link`. Use an interface you own or have explicit permission to monitor. On Linux live capture often requires elevated privileges. The following example uses the loopback interface rather than a shared network.

```bash
sudo "$PWD/.venv-v9/bin/python" -m nta9 capture --iface lo \
  --confirm-authorized --count 1000 --timeout 60 --out /var/tmp/nta9-local
```

This will create root-owned session output; inspect it locally with appropriate permissions and do not grant access to other users indiscriminately. Prefer offline replay and the least privilege available. The analyzer requests non-promiscuous capture.

6. Run the original v4 entry point when you want its legacy output:

```bash
python network_analyzer_v4.py --help
```

Version 9 uses a new CLI and different CSV columns. Existing v4 scripts and reports do not need to be migrated. No automatic conversion of previous historical sessions is provided.

## Commands

```text
python -m nta9 --version
python -m nta9 demo --help
python -m nta9 capture --help
python -m nta9 verify PATH_TO_SESSION
```

Examples of configurable thresholds: `--window 10 --ports 10 --syns 20 --packets 100 --hosts 15 --nxdomain 8 --cooldown 30 --max-keys 4096`. Tune against a legitimate local baseline; evictions can reduce detection coverage. Keep live duration and count bounded. Offline replay is packet-count limited; live capture is both count and timeout limited.

## Architecture

```text
Synthetic fixture / authorized PCAP / authorized interface
          -> Scapy adapter (for real captures)
          -> normalized metadata
          -> rolling-window detection and directional flow aggregation
          -> private SQLite session
          -> CSV + summary JSON + offline HTML dashboard
          -> SHA-256 manifest
```

## Detection rules

| Rule | Default trigger | Severity |
|---|---|---|
| PORT_SCAN | 10 distinct destination TCP ports, initial SYNs from one source to one destination within 10 s | high |
| EXCESS_SYN | 20 initial TCP SYNs from one source in 10 s | medium |
| HIGH_RATE | 100 IP packets from one source in 10 s | medium |
| HOST_FANOUT | 15 distinct TCP SYN destinations from one source in 10 s | medium |
| DNS_NXDOMAIN_SPIKE | 8 NXDOMAIN DNS replies to a client in 10 s | medium |
| ARP_MAPPING_CHANGE | Changed sender MAC mapping observed for an IP | medium |
| REVIEW_PORT | Destination port matches the review list | low |

Heuristics are alerts for investigation, not confirmed attacks. Legitimate service discovery, burst traffic, DHCP-related changes and normal queries may trigger alerts. Encrypted DNS and application payload contents are not inspected. TLS decryption, full IDS signatures, automatic blocking, threat-intelligence lookups and AI/ML are not provided. The port service is a hint, not proof of a protocol. The detector clamps out-of-order timestamps, bounds state by key and threshold, and reports state evictions.

## Session output

Each run creates a unique mode-0700 session directory. Files include:

- packets.csv: normalized packet metadata, service hints, port classes and port review matches.
- alerts.csv: severity, rule, source, destination and short explanation.
- flows.csv: directional five-tuple packet and byte aggregation; -1 means no transport port.
- session.sqlite3: packets, alerts and flows tables.
- summary.json: session statistics, thresholds, time range and alert counts.
- dashboard.html: static, offline dashboard; no web server or external assets required.
- checksums.sha256: hashes of the six artifacts; detects changes relative to this local manifest. It is not a signature, and does not prove authenticity if the manifest can also be modified.

Raw payloads, DNS names and HTTP URLs/bodies are not persisted. Source/destination IPs and metadata can still be sensitive. Store reports securely, redact before sharing, and never publish actual captures. A session is a limited snapshot (not continuous SOC-grade monitoring). There is no multi-user web server or real-time dashboard.

## Release checklist

- [ ] Confirm the original v4.0 code and its test suite are unchanged.
- [ ] Verify v9 --version, run all 27 tests with Scapy available on Kali.
- [ ] Verify the demo and six checksums.
- [ ] Replay a known authorized PCAP and PCAPNG; compare packet/protocol totals with Wireshark.
- [ ] Verify authorized loopback live capture, interruption, permissions and capture limits.
- [ ] Test normal traffic and manually validate expected alerts, tune thresholds.
- [ ] Benchmark on a known dataset and check disk use.
- [ ] Review dependency/security checks and documentation.
- [ ] Confirm repository privacy and approve GitHub publication separately.

Only after those checks should the v9 candidate be tagged as a validated release. If you are using the existing public repository, do not push session data or private content.
