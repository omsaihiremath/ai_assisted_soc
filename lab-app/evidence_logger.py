
import json
import threading
from datetime import datetime, timezone
import os
from pathlib import Path
from uuid import uuid4

EVIDENCE_LOG = Path(os.environ.get("EVIDENCE_LOG", r"C:\SOC-Lab\portal_evidence.jsonl"))
LOCK = threading.Lock()


def record_evidence(event):
    """Record a structured application security event."""

    entry = {
        "event_id": str(uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **event
    }

    with LOCK:
        with EVIDENCE_LOG.open("a", encoding="utf-8") as file:
            file.write(json.dumps(entry) + "\n")

    print(
        "EVIDENCE_EVENT",
        entry["event_id"],
        entry.get("observed_outcome"),
        flush=True
    )
