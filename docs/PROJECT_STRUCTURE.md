# Project structure and learning path

[Back to project overview](../README.md)

## Repository map

```text
network-traffic-analyzer/
├── README.md
├── SECURITY.md
├── .gitignore
├── requirements.txt
├── Network_Traffic_Analyzer 01.pdf
├── network_analyzer_v4.py
├── main.py
├── main_v1.py
├── main_v2.py
├── main_v3.py
├── anomaly_lab.py
├── dns_lab.py
├── port_lab.py
├── practice.py
├── test_analyzer.py
├── visualize.py
├── lab-web/
│   └── index.html
├── assets/
│   ├── banner.svg
│   ├── tech-stack.svg
│   └── metasploit-badge.svg
└── docs/
    ├── USAGE.md
    ├── TESTING.md
    ├── PROJECT_STRUCTURE.md
    └── METASPLOIT_LAB.md
```

The current v4.0 analyzer is available through both `network_analyzer_v4.py` and `main.py`. They were identical in the reviewed source. Earlier versions preserve the project's learning progression. Tests import `network_analyzer_v4.py` and invoke root-level lab scripts, so those files retain their original paths.

`practice.py` is a live loopback ICMP exercise, not an offline fixture. The `lab-web/` directory contains the local web exercise. Use only an authorized environment.

## Original ten-step learning path

| Step | Topic |
| ---: | --- |
| 1 | Environment setup |
| 2 | Networking fundamentals |
| 3 | Packet capture using Wireshark |
| 4 | Basic Python packet analyzer |
| 5 | Protocol and port analysis |
| 6 | Basic anomaly detection |
| 7 | Traffic statistics and CSV logging |
| 8 | Testing and troubleshooting |
| 9 | Project documentation |
| 10 | Final assessment and portfolio |

The original [project report](../Network_Traffic_Analyzer%2001.pdf) remains part of the repository.

**Optional extension (22 December 2026):** [Metasploit-assisted local traffic validation](METASPLOIT_LAB.md) is documented separately from the original ten-step project and does not change the analyzer or dependencies.

## Maintenance conventions

- Prefer the v4.0 entry point for new usage examples.
- Keep earlier versions until a deliberately planned migration updates imports, paths and tests.
- Add documentation in `docs/` and repository-owned artwork in `assets/`.
- If adding screenshots for the portfolio, use sanitized synthetic-lab output in `assets/`; keep sensitive screenshots and real captures local.
- Review `git status` before committing. Never rely on ignore rules alone for sensitive data.
- Test changes in a branch before merging. Repository visibility is managed separately and should remain private unless the owner deliberately changes it.
