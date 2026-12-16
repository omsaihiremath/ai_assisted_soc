import json
import os
import time
from pathlib import Path

from snort_parser import PATTERN
from database import initialize_database, save_alert
from deduplication import initialize_deduplication, process_alert_group

LOG_FILE = Path("/var/log/snort/snort.alert.fast")
LAB_HOSTS = {"192.168.50.10", "192.168.50.20", "192.168.50.30"}
POLL_INTERVAL = 0.5


def is_lab_alert(alert):
    """Accept only traffic between the two authorized lab hosts."""
    try:
        source_ip = alert["source"].rsplit(":", 1)[0]
        destination_ip = alert["destination"].rsplit(":", 1)[0]

        return (
            source_ip in LAB_HOSTS
            and destination_ip in LAB_HOSTS
            and source_ip != destination_ip
        )
    except (KeyError, AttributeError):
        return False


def process_line(line):
    match = PATTERN.search(line)

    if not match:
        return

    alert = match.groupdict()

    if not is_lab_alert(alert):
        return

    alert_id = save_alert(alert)
    group = process_alert_group(alert, alert_id)

    print(
        f"[+] LAB ALERT | SID={alert['sid']} "
        f"| {alert['source']} -> {alert['destination']} "
        f"| Group={group['group_id']}",
        flush=True
    )


def monitor():
    initialize_database()
    initialize_deduplication()

    print("[*] AI-SOC Live Snort Collector Started", flush=True)
    print(f"[*] Monitoring: {LOG_FILE}", flush=True)
    print("[*] Filtering for private laboratory hosts", flush=True)

    file = None
    inode = None
    position = 0

    try:
        while True:
            try:
                stat = LOG_FILE.stat()

                if file is None or stat.st_ino != inode:
                    if file:
                        file.close()

                    file = LOG_FILE.open(
                        "r",
                        encoding="utf-8",
                        errors="replace"
                    )

                    inode = stat.st_ino

                    # Skip historical entries when first started.
                    # Also skip existing entries after rotation.
                    file.seek(0, os.SEEK_END)
                    position = file.tell()

                    print("[*] Snort log opened", flush=True)

                elif stat.st_size < position:
                    file.seek(0)
                    position = 0
                    print("[*] Log truncation detected", flush=True)

                line = file.readline()

                if line:
                    position = file.tell()
                    process_line(line)
                else:
                    time.sleep(POLL_INTERVAL)

            except FileNotFoundError:
                time.sleep(POLL_INTERVAL)

    except KeyboardInterrupt:
        print("\n[*] Live collector stopped", flush=True)

    finally:
        if file:
            file.close()


if __name__ == "__main__":
    monitor()
