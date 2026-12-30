import argparse
import json
from pathlib import Path
import matplotlib.pyplot as plt

parser = argparse.ArgumentParser(
    description="Network Traffic Visualization"
)

parser.add_argument("summary")
args = parser.parse_args()

path = Path(args.summary)

with path.open(encoding="utf-8") as file:
    data = json.load(file)

# Protocol distribution
protocols = data["protocol_counts"]

if protocols:
    plt.figure(figsize=(7, 5))

    plt.pie(
        list(protocols.values()),
        labels=list(protocols.keys()),
        autopct="%1.1f%%"
    )

    plt.title("Network Protocol Distribution")
    plt.tight_layout()
    plt.savefig(path.parent / "protocol_chart.png")
    plt.close()

# Top source IP addresses
sources = data["top_sources"]

if sources:
    plt.figure(figsize=(8, 5))

    plt.barh(
        [item[0] for item in sources],
        [item[1] for item in sources]
    )

    plt.xlabel("Packet Count")
    plt.title("Top Source IP Addresses")
    plt.gca().invert_yaxis()
    plt.tight_layout()

    plt.savefig(path.parent / "source_ips.png")
    plt.close()

# Alert distribution
alerts = data["alert_counts"]

if alerts:
    plt.figure(figsize=(8, 5))

    plt.bar(
        list(alerts.keys()),
        list(alerts.values())
    )

    plt.ylabel("Alert Count")
    plt.title("Security Alert Distribution")
    plt.tight_layout()

    plt.savefig(path.parent / "alerts_chart.png")
    plt.close()

print("Available charts saved successfully.")
