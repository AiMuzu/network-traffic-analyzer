# Security and responsible use

This public repository contains an educational network traffic analyzer for authorized environments. Public visibility does not authorize monitoring third-party networks.

## Scope

Use the tool only with networks, interfaces and capture files that you own or are expressly authorized to analyze. Prefer the synthetic offline fixtures for development, demonstrations and regression tests.

## Data handling

The active v9 analyzer writes packet metadata rather than application payloads. Session directories and completed artifact files are intended to be owner-only on Linux. The checksum manifest detects changes relative to the recorded hashes; it is not a signed authenticity proof. Captured addresses, port numbers, timestamps, traffic patterns, generated reports and screenshots can still reveal sensitive information. Do not commit real captures, credentials, unredacted network identifiers or private evidence.

The active v9.0.1 maintenance source is on the main branch. Older learning scripts are archived and are not actively hardened. Review staged changes before committing. The repository's ignore rules reduce accidental commits of generated files, but do not remove already tracked content. If a secret is accidentally committed, rotate it promptly and coordinate cleanup with the owner.

## Reporting problems

Report suspected vulnerabilities privately to the repository owner through an agreed private channel. Include the affected version or commit, minimal reproduction steps using synthetic traffic, expected and actual behavior, and potential impact. Do not include secrets, private packet captures, or unredacted logs in reports.

## Limitations

Detection rules are heuristic and may produce false positives or miss harmful activity. This project does not replace a production IDS, access controls, monitoring or incident response procedures. It does not automatically block traffic.
