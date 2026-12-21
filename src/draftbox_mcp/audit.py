"""Append-only audit log of every tool call.

One JSON object per line. Message bodies and subjects are never logged, only
metadata (client, tool, mailbox, uid, recipients, outcome). The client is the
name of the token's owner, never the token itself.
"""

from __future__ import annotations

import json
import logging
import sys
import threading
from datetime import UTC, datetime
from typing import Any

from .tokens import current_client


class AuditLog:
    def __init__(self, path: str | None = None, stream: Any = None) -> None:
        self._lock = threading.Lock()
        self._stream = stream if stream is not None else sys.stderr
        self._path = path

    def record(self, tool: str, outcome: str, **fields: Any) -> None:
        entry = {
            "ts": datetime.now(UTC).isoformat(timespec="seconds"),
            "event": "tool_call",
            "client": client.name if (client := current_client.get()) else None,
            "tool": tool,
            "outcome": outcome,
            **fields,
        }
        entry = {k: v for k, v in entry.items() if v is not None}
        line = json.dumps(entry, ensure_ascii=False, default=str)
        with self._lock:
            try:
                print(line, file=self._stream, flush=True)
            except Exception:  # pragma: no cover - logging must never break a tool
                logging.getLogger(__name__).exception("audit stream write failed")
            if self._path:
                try:
                    with open(self._path, "a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
                except OSError:
                    logging.getLogger(__name__).exception("audit file write failed")
