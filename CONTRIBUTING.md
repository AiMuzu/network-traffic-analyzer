# Contributing

Use a feature branch and a pull request. Work with synthetic or explicitly authorized captures only. Never publish real captures, private logs, local database files, secrets or unredacted screenshots.

## Development

```bash
python3 -m venv .venv-v9
source .venv-v9/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -p 'test_v9.py' -v
python -m nta9.benchmark --help
```

Run the benchmark as `python -m nta9.benchmark --packets 50000`; it measures synthetic detector processing, not capture or storage throughput. Validate library updates and check the CI result before merging. Historical v4 scripts and fixtures live under `legacy/v4/`; use that working directory for their original commands.

Report security concerns privately using [SECURITY.md](SECURITY.md). Do not upload sensitive evidence to a public issue.
