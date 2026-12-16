import re
import json
from pathlib import Path

LOG_FILE = Path("/var/log/snort/snort.alert.fast")

PATTERN = re.compile(
    r"(?P<timestamp>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)"
    r"\s+\[\*\*\]\s+"
    r"\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]"
    r"\s+(?P<message>.*?)\s+\[\*\*\]"
    r".*?\[Priority:\s*(?P<priority>\d+)\]"
    r"\s+\{(?P<protocol>\w+)\}"
    r"\s+(?P<source>[\d.]+(?::\d+)?)"
    r"\s+->\s+"
    r"(?P<destination>[\d.]+(?::\d+)?)"
)

def parse_alerts():
    alerts = []

    with LOG_FILE.open("r", encoding="utf-8", errors="replace") as file:
        for line in file:
            match = PATTERN.search(line)

            if match:
                alerts.append(match.groupdict())

    return alerts


if __name__ == "__main__":
    alerts = parse_alerts()

    print(f"Total parsed alerts: {len(alerts)}")

    print(json.dumps(alerts[-5:], indent=2))
