import time
import json
from pathlib import Path

from snort_parser import PATTERN
from database import initialize_database, save_alert
from deduplication import (
    initialize_deduplication,
    process_alert_group
)

LOG_FILE = Path("/var/log/snort/snort.alert.fast")


def process_alert(line):
    match = PATTERN.search(line)

    if not match:
        return None

    alert = match.groupdict()

    print("\n[NEW SECURITY ALERT]")
    print(json.dumps(alert, indent=2), flush=True)

    # Preserve every individual alert in SQLite.
    alert_id = save_alert(alert)

    # Group related alerts for future AI processing.
    group = process_alert_group(alert, alert_id)

    if group["is_new"]:
        print(
            f"[+] New alert group created: {group['group_id']}",
            flush=True
        )
    else:
        print(
            f"[+] Existing group updated: {group['group_id']}"
            f" | Occurrences: {group['occurrence_count']}",
            flush=True
        )

    return alert


def monitor_alerts():
    initialize_database()
    initialize_deduplication()

    print("[*] AI-SOC Alert Collector Started")
    print(f"[*] Monitoring: {LOG_FILE}", flush=True)

    with LOG_FILE.open(
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:

        # Process only newly appended alerts.
        file.seek(0, 2)

        while True:
            line = file.readline()

            if line:
                process_alert(line)
            else:
                time.sleep(0.5)


if __name__ == "__main__":
    try:
        monitor_alerts()

    except KeyboardInterrupt:
        print("\n[*] Alert Collector Stopped")
