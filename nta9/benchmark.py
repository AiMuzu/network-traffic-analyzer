"""Reproducible detector-only synthetic benchmark; no network I/O."""
import argparse
import json
import platform
from time import perf_counter
from . import __version__
from .core import Config, Detector, demo_packets


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packets", type=int, default=50000)
    args = parser.parse_args(argv)
    if not 1 <= args.packets <= 1_000_000:
        parser.error("--packets must be between 1 and 1000000")
    detector = Detector(Config())
    fixture = tuple(demo_packets())
    from dataclasses import replace
    start = perf_counter()
    alerts = 0
    for i in range(args.packets):
        packet = replace(fixture[i % len(fixture)], ts=1700000000 + i / 100)
        alerts += len(detector.observe(packet))
    elapsed = perf_counter() - start
    print(json.dumps({
        "version": __version__, "python": platform.python_version(),
        "mode": "synthetic detector-only", "packets": args.packets,
        "seconds": round(elapsed, 6),
        "packets_per_second": round(args.packets / elapsed, 2),
        "alerts": alerts, "state_evictions": detector.evictions,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
