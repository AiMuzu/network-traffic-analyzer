# Project structure and learning path

[Back to project overview](../README.md)

## Repository map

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

The active analyzer is the `nta9` package. Historical source and test fixtures are preserved in `legacy/`. Run the v4 analyzer, tests and web lab from `legacy/v4/` with that version's own dependencies. `practice.py` there is a live loopback ICMP exercise; use only authorized environments.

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

- Prefer the active v9 entry point for new usage examples.
- Preserve the historical files and keep the original v4 tests together with their relative dependencies.
- Add documentation in `docs/` and repository-owned artwork in `assets/`.
- If adding screenshots for the portfolio, use sanitized synthetic-lab output in `assets/`; keep sensitive screenshots and real captures local.
- Review `git status` before committing. Never rely on ignore rules alone for sensitive data.
- Test changes in a branch before merging. Repository visibility is public; review every proposed addition for private data.
