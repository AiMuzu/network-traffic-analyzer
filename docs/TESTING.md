# Legacy v4.0 testing and validation

For the active v9 suite, see [the v9 testing report](../TEST_REPORT_V9.md).

[Back to project overview](../README.md)

## Run the existing test suite

From the repository root, enter the archived v4 directory with its dependency environment activated:

```bash
cd legacy/v4
python -m unittest -v test_analyzer
```

The test module uses Python's standard unittest framework, temporary directories, synthetic packets and an offline capture. No live traffic needs to be sent.

## Coverage implemented in the test suite

| Category | Examples |
| --- | --- |
| Port classification and service hints | Port boundaries, transport-specific hints, IPv6 endpoint format |
| Detection | Threshold boundaries, repeated ports, SYN-ACK exclusion, high rates, window expiry, alert cooldown and source isolation |
| Session statistics | Empty/single-packet statistics, packet counts, bytes, durations and alerts |
| Functional offline capture | Full synthetic lab, tuned thresholds, packet metadata, count limit and missing capture |
| Input validation | Rejection of invalid numeric options |

## Deterministic lab expectations

```bash
python anomaly_lab.py
python network_analyzer_v4.py --read captures/anomaly_lab.pcap --count 200 --quiet
```

The existing functional test asserts these values for the generated fixture:

| Measurement | Expected value |
| --- | ---: |
| Packets | 152 |
| TCP | 42 |
| UDP | 110 |
| Captured bytes | 6,888 |
| Duration | 7.09 seconds |
| Alerts | 3 |

Expected alerts: one each of `PORT_SCAN`, `EXCESS_SYN`, and `HIGH_RATE`. Verify the alert CSV, packet CSV and summary agree. These are fixture expectations, not claims about live traffic or results from a newly executed suite.

## Optional Metasploit-assisted live lab

The maintainer's loopback exercise on 22 December 2026 produced a completed JSON summary reporting 46 TCP packet records, 4,786 captured bytes, and zero alerts. The supplied alert CSV contained only its header, consistent with the summary. These are reported live-lab observations, not new regression-test results. The small non-exploit service check is not intended to trigger anomaly rules; the full packet CSV and exact traffic attribution were not independently verified.

See [Metasploit lab guide and results](METASPLOIT_LAB.md) for the reproduction and evidence checks.

## Performance benchmark

```bash
python test_analyzer.py --benchmark
```

The benchmark performs three runs of 50,000 detector observations and prints the median throughput. Record Python version, hardware and operating system when comparing measurements. This measures the detector only, not network capture, console logging or CSV I/O.

## Suggested regression checklist

- [ ] Dependency installation succeeds in the intended environment.
- [ ] All existing unit and functional tests pass.
- [ ] Offline anomaly fixture produces the expected counts and rules.
- [ ] DNS and port training fixtures can be analyzed.
- [ ] Summary charts are generated for nonempty datasets.
- [ ] Invalid inputs produce the expected exit status.
- [ ] No generated captures, logs or sensitive metadata appear in `git status`.

For documentation-only updates, also inspect relative links and embedded assets and ensure the original analyzer, tests, fixtures, requirements and report remain unchanged.
