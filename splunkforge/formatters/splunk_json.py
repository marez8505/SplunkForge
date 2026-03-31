"""
Splunk JSON Formatter
=====================
Formats security events as Splunk-ingestible JSON.
Each event is serialized as a single JSON object per line (JSONL),
with the standard Splunk HEC (HTTP Event Collector) envelope structure.
"""

import json
import os
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, TextIO

from splunkforge.generators.base_generator import SecurityEvent
from splunkforge.utils import get_logger, epoch_timestamp, now_utc

logger = get_logger("formatters.json")


class SplunkJSONFormatter:
    """
    Serializer for Splunk HTTP Event Collector (HEC) JSON format.

    Each line in the output is a self-contained JSON object with the
    HEC envelope (time, host, source, sourcetype, index, event).

    Example output line::

        {"time": 1704067200.0, "host": "WKSTN-0042", "source": "splunkforge",
         "sourcetype": "WinEventLog:Security", "index": "main",
         "event": {"EventCode": 4625, ...}}
    """

    def __init__(self, source: str = "splunkforge") -> None:
        """
        Initialize the formatter.

        Args:
            source: Splunk source field value.
        """
        self.source = source

    def format_event(self, event: SecurityEvent) -> str:
        """
        Serialize a single SecurityEvent to an HEC JSON line.

        Args:
            event: The security event to serialize.

        Returns:
            JSON string (no trailing newline).
        """
        # Build HEC envelope
        hec = {
            "time": event.data.get("_time", epoch_timestamp(event.timestamp)),
            "host": event.host,
            "source": self.source,
            "sourcetype": event.sourcetype,
            "index": event.index,
            "event": {
                k: v
                for k, v in event.data.items()
                if k not in ("_time", "host", "sourcetype", "index")
            },
        }
        return json.dumps(hec, default=str)

    def format_events(self, events: Iterable[SecurityEvent]) -> str:
        """
        Serialize multiple events to JSONL (one JSON object per line).

        Args:
            events: Iterable of SecurityEvent objects.

        Returns:
            Multi-line string with one event per line.
        """
        lines = [self.format_event(e) for e in events]
        return "\n".join(lines)

    def write_file(
        self,
        events: Iterable[SecurityEvent],
        path: str,
        append: bool = False,
    ) -> int:
        """
        Write events to a file.

        Args:
            events: Iterable of SecurityEvent objects.
            path: Output file path.
            append: If True, append to existing file.

        Returns:
            Number of events written.
        """
        mode = "a" if append else "w"
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
        count = 0
        with open(path, mode, encoding="utf-8") as fh:
            for event in events:
                fh.write(self.format_event(event) + "\n")
                count += 1
        logger.info("Wrote %d JSON events to %s", count, path)
        return count

    @staticmethod
    def generate_filename(scenario: str = "events", output_dir: str = ".") -> str:
        """
        Generate a timestamped output filename.

        Args:
            scenario: Scenario name prefix.
            output_dir: Target directory.

        Returns:
            Full file path string.
        """
        ts = now_utc().strftime("%Y%m%d_%H%M%S")
        return os.path.join(output_dir, f"{scenario}_{ts}.json")
