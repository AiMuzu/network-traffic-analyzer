# Changelog

## 9.0.1 — Professional cleanup and reliability hardening

- Organized historical v1–v4 scripts and legacy lab dependencies under `legacy/`; original source bytes and commit history retained.
- Added Python package metadata, an installable `nta9` entry point and a synthetic detector benchmark.
- Protected v9 logs, virtual environments, generated SQLite files and build artifacts from accidental staging.
- Restricted completed session artifacts to owner-only permissions, validated checksum manifests more strictly, limited combined detector-state configuration and stopped offline readers exactly at the requested packet limit.
- Added regression coverage for PCAPNG, capture limits, malformed inputs, checksum manifests, state budget and artifact privacy.
- Updated usage, security and maintenance documentation; CI validates the package and regression suite.

This documents the maintenance version in the repository. The previously published `v9.0.0` release tag remains unchanged.

## 9.0.0 — Published 27 December 2026 (IST)

Modular capture, normalized metadata, seven detection rules, directional flow aggregation, SQLite, HTML dashboard and SHA-256 report verification. The original 27-case automated suite passed on Python 3.12 and 3.14. See [the original release](https://github.com/AiMuzu/network-traffic-analyzer/releases/tag/v9.0.0) and [test report](TEST_REPORT_V9.md).

## Prior learning versions

Original v1–v4 scripts are retained as historical learning material. Milestones v5–v8 were design stages grouped into v9, not independently published releases.
