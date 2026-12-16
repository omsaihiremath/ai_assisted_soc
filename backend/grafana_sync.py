import os
import sqlite3
import tempfile
import time
from pathlib import Path

SOURCE_DB = Path(os.environ.get("AI_SOC_HOME", Path.home() / "ai-soc-project")) / "logs" / "alerts.db"

DEST_DIR = Path("/var/lib/grafana/ai-soc-live")
DEST_DB = DEST_DIR / "alerts.db"

SYNC_INTERVAL = 10


def sync_database():
    """Create a consistent SQLite snapshot for Grafana."""

    if not SOURCE_DB.is_file():
        raise FileNotFoundError(
            f"Source database missing: {SOURCE_DB}"
        )

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            prefix=".alerts-",
            suffix=".db",
            dir=DEST_DIR,
            delete=False
        ) as temp:
            temp_path = Path(temp.name)

        # Create a consistent snapshot using SQLite's backup API.
        with sqlite3.connect(
            f"file:{SOURCE_DB}?mode=ro",
            uri=True
        ) as source:

            with sqlite3.connect(temp_path) as destination:
                source.backup(destination)

        # Allow Grafana to read the snapshot.
        # The directory already inherits the grafana group.
        os.chmod(temp_path, 0o440)

        # Replace the previous snapshot atomically.
        os.replace(temp_path, DEST_DB)

        print(
            f"[+] Grafana snapshot updated: "
            f"{time.strftime('%H:%M:%S')}",
            flush=True
        )

    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()


def main():
    print("[*] AI-SOC Grafana Synchronization Started")

    while True:
        try:
            sync_database()

        except Exception as error:
            print(
                f"[!] Synchronization failed: {error}",
                flush=True
            )

        time.sleep(SYNC_INTERVAL)


if __name__ == "__main__":
    try:
        main()

    except KeyboardInterrupt:
        print("\n[*] Grafana Synchronization Stopped")
