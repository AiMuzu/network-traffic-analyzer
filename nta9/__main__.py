"""CLI for the v9 overlay."""
import argparse
import hashlib
import re
from pathlib import Path
import sys
from . import __version__
from .core import Config, demo_packets
from .storage import Session

ARTIFACTS = {"session.sqlite3", "packets.csv", "alerts.csv", "flows.csv", "summary.json", "dashboard.html"}


def positive(value):
    number = int(value)
    if not 1 <= number <= 1000000:
        raise argparse.ArgumentTypeError("must be between 1 and 1000000")
    return number


def verify(folder):
    folder = Path(folder)
    manifest = folder / "checksums.sha256"
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 4096:
        raise ValueError("missing, unsafe, or oversized checksum manifest")
    recorded = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        if name not in ARTIFACTS or name in recorded or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid checksum manifest")
        recorded[name] = digest
    if set(recorded) != ARTIFACTS:
        raise ValueError("incomplete checksum manifest")
    for name, expected in recorded.items():
        artifact = folder / name
        if artifact.is_symlink() or not artifact.is_file():
            raise ValueError(f"missing or unsafe artifact: {name}")
        with artifact.open("rb") as source:
            actual = hashlib.file_digest(source, "sha256").hexdigest()
        if actual != expected:
            print(f"FAILED: {name}", file=sys.stderr)
            return 1
    print("Verified all six session artifacts against the local manifest.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=f"Network Traffic Analyzer v{__version__}")
    parser.add_argument("--version", action="version", version=__version__)
    subs = parser.add_subparsers(dest="command", required=True)
    for command, help_text in (("demo", "Analyze synthetic metadata, no network access"),
                               ("capture", "Analyze an authorized live interface or local PCAP/PCAPNG")):
        p = subs.add_parser(command, help=help_text)
        p.add_argument("--out", default="logs-v9", help="Private session parent directory")
        for key, val in vars(Config()).items():
            p.add_argument("--" + key.replace("_", "-"), type=positive, default=val)
        if command == "capture":
            source = p.add_mutually_exclusive_group(required=True)
            source.add_argument("--iface", help="Explicit authorized network interface")
            source.add_argument("--read", type=Path, help="Authorized local PCAP or PCAPNG")
            p.add_argument("--confirm-authorized", action="store_true",
                           help="Confirm permission for live capture")
            p.add_argument("--count", type=positive, default=10000, help="Maximum packets")
            p.add_argument("--timeout", type=positive, default=60, help="Live capture timeout in seconds")
    v = subs.add_parser("verify", help="Check session artifact hashes; not a signed proof")
    v.add_argument("folder", type=Path)
    args = parser.parse_args(argv)
    if args.command == "verify":
        try:
            return verify(args.folder)
        except (ValueError, OSError) as error:
            print(f"Verification error: {error}", file=sys.stderr)
            return 1
    if args.command == "capture":
        if args.iface and not args.confirm_authorized:
            parser.error("live capture requires --confirm-authorized and actual permission")
        if args.read and not args.read.is_file():
            parser.error("PCAP file does not exist")
        try:
            import scapy  # noqa: F401
        except ImportError:
            parser.error("Scapy missing. Install requirements-v9.txt.")
    try:
        config = Config(**{key: getattr(args, key) for key in vars(Config())})
        mode = "synthetic-demo" if args.command == "demo" else "offline-pcap" if args.read else "live"
        session = Session(args.out, config, mode)
    except (ValueError, OSError) as error:
        print(f"Setup error: {error}", file=sys.stderr)
        return 1
    status = "completed"
    try:
        if args.command == "demo":
            for packet in demo_packets():
                session.add(packet)
        else:
            from .capture import run_capture
            run_capture(callback=session.add, iface=args.iface, read=args.read, count=args.count, timeout=args.timeout)
    except KeyboardInterrupt:
        status = "interrupted"
    except Exception as error:
        status = "error"
        print(f"Capture error: {error}", file=sys.stderr)
    try:
        summary = session.finish(status)
        print(f"v{__version__}: {status} | {summary['total_packets']} packets | "
              f"{summary['total_alerts']} alerts | {summary['total_directional_flows']} flows")
        print(f"Private session: {session.folder}")
    except Exception as error:
        print(f"Report error: {error}", file=sys.stderr)
        return 1
    return {"completed": 0, "error": 1, "interrupted": 130}[status]


if __name__ == "__main__":
    raise SystemExit(main())
