import json
import os
import time
import urllib.request
import urllib.error
from pathlib import Path

BASE = Path(os.environ.get("EVIDENCE_BASE", r"C:\SOC-Lab\portal"))
LOG_FILE = Path(os.environ.get("EVIDENCE_LOG", r"C:\SOC-Lab\portal_evidence.jsonl"))
# 64-character shared API key; generate your own and keep it out of version control.
KEY_FILE = Path(os.environ.get("EVIDENCE_KEY_FILE", str(BASE / "evidence.key")))
CHECKPOINT_FILE = BASE / "evidence_sender_checkpoint.json"

RECEIVER = os.environ.get("EVIDENCE_RECEIVER", "http://192.168.50.10:5050/evidence")
POLL_INTERVAL = 3

ALLOWED_EVENT_TYPES = {"authorization_test"}


def load_key():
    key = KEY_FILE.read_text(encoding="utf-8").strip()

    if len(key) != 64:
        raise ValueError("Invalid evidence API key")

    return key


def load_checkpoint():
    if not CHECKPOINT_FILE.exists():
        return 0

    data = json.loads(
        CHECKPOINT_FILE.read_text(encoding="utf-8")
    )

    return max(0, int(data.get("offset", 0)))


def save_checkpoint(offset):
    temp_file = CHECKPOINT_FILE.with_suffix(".tmp")

    temp_file.write_text(
        json.dumps({"offset": offset}),
        encoding="utf-8"
    )

    os.replace(temp_file, CHECKPOINT_FILE)


def send_event(event, key):
    body = json.dumps(event).encode("utf-8")

    request = urllib.request.Request(
        RECEIVER,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Evidence-Key": key
        },
        method="POST"
    )

    with urllib.request.urlopen(
        request,
        timeout=5
    ) as response:
        result = json.loads(
            response.read().decode("utf-8")
        )

    if result.get("status") not in ("stored", "duplicate"):
        raise RuntimeError("Unexpected receiver response")

    if result.get("event_id") != event.get("event_id"):
        raise RuntimeError("Receiver event ID mismatch")

    return result


def main():
    print("[*] AI-SOC Evidence Sender Started", flush=True)

    key = load_key()
    offset = load_checkpoint()

    print("[*] Starting checkpoint:", offset, flush=True)

    while True:
        try:
            if not LOG_FILE.exists():
                time.sleep(POLL_INTERVAL)
                continue

            with LOG_FILE.open("rb") as file:

                file.seek(0, os.SEEK_END)
                file_size = file.tell()

                # Handle a truncated or replaced log.
                if offset > file_size:
                    offset = 0
                    save_checkpoint(offset)

                file.seek(offset)

                while True:
                    line_start = file.tell()
                    line = file.readline()

                    if not line:
                        break

                    # Wait for a complete JSONL record.
                    if not line.endswith(b"\n"):
                        file.seek(line_start)
                        break

                    next_offset = file.tell()

                    try:
                        event = json.loads(
                            line.decode("utf-8")
                        )
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        print(
                            "[!] Invalid JSONL record at offset",
                            line_start,
                            flush=True
                        )
                        # Do not silently discard malformed evidence.
                        break

                    if event.get("event_type") not in ALLOWED_EVENT_TYPES:
                        offset = next_offset
                        save_checkpoint(offset)
                        continue

                    try:
                        result = send_event(event, key)

                    except (
                        urllib.error.URLError,
                        TimeoutError,
                        ValueError,
                        RuntimeError
                    ) as error:
                        print(
                            "[!] Transfer failed:",
                            error,
                            flush=True
                        )
                        break

                    offset = next_offset
                    save_checkpoint(offset)

                    print(
                        "[+] Evidence:",
                        result["status"],
                        result["event_id"],
                        flush=True
                    )

        except (OSError, ValueError) as error:
            print("[!] Sender error:", error, flush=True)

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[*] Evidence Sender Stopped")
