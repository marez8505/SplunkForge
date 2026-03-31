"""
Splunk CSV Formatter
====================
Formats security events as Splunk-ingestible CSV files.
Produces a flat CSV with headers that Splunk can auto-detect
as fields when indexed with a CSV sourcetype.
"""

import csv
import io
import os
from typing import Any, Dict, Iterable, List, Optional

from splunkforge.generators.base_generator import SecurityEvent
from splunkforge.utils import get_logger, now_utc

logger = get_logger("formatters.csv")

# Core fields guaranteed to appear in every CSV row (in order)
CORE_FIELDS = [
    "_time",
    "timestamp",
    "host",
    "sourcetype",
    "index",
    "severity",
]


def _flatten_event(event: SecurityEvent) -> Dict[str, Any]:
    """
    Produce a flat dict merging core metadata with event data fields.

    Args:
        event: SecurityEvent to flatten.

    Returns:
        Flat dictionary suitable for CSV writing.
    """
    flat: Dict[str, Any] = {
        "severity": event.severity,
        "malicious": event.malicious,
    }
    flat.update(event.data)
    return flat


class SplunkCSVFormatter:
    """
    Serializer for Splunk-ingestible CSV format.

    Generates a single CSV file per batch with auto-detected headers.
    Fields not present in a given event are left empty.
    """

    def __init__(self) -> None:
        """Initialize the CSV formatter."""
        pass

    def format_events(self, events: Iterable[SecurityEvent]) -> str:
        """
        Serialize events to a CSV string.

        The header row is generated from the union of all field names
        encountered across all events, with core fields placed first.

        Args:
            events: Iterable of SecurityEvent objects.

        Returns:
            CSV string with header row.
        """
        event_list = list(events)
        if not event_list:
            return ""

        # Collect all field names, core fields first
        all_fields: List[str] = list(CORE_FIELDS)
        seen = set(CORE_FIELDS)
        for event in event_list:
            flat = _flatten_event(event)
            for key in flat.keys():
                if key not in seen:
                    all_fields.append(key)
                    seen.add(key)

        output = io.StringIO()
        writer = csv.DictWriter(
            output,
            fieldnames=all_fields,
            extrasaction="ignore",
            lineterminator="\n",
        )
        writer.writeheader()

        for event in event_list:
            flat = _flatten_event(event)
            # Fill missing fields with empty string
            row = {field: flat.get(field, "") for field in all_fields}
            writer.writerow(row)

        return output.getvalue()

    def write_file(
        self,
        events: Iterable[SecurityEvent],
        path: str,
        append: bool = False,
    ) -> int:
        """
        Write events to a CSV file.

        Args:
            events: Iterable of SecurityEvent objects.
            path: Output file path.
            append: If True and file exists, append data rows (no duplicate header).

        Returns:
            Number of event rows written.
        """
        event_list = list(events)
        if not event_list:
            logger.warning("No events to write to %s", path)
            return 0

        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)

        # Determine fieldnames
        all_fields: List[str] = list(CORE_FIELDS)
        seen = set(CORE_FIELDS)
        for event in event_list:
            flat = _flatten_event(event)
            for key in flat.keys():
                if key not in seen:
                    all_fields.append(key)
                    seen.add(key)

        file_exists = os.path.exists(path)
        mode = "a" if append else "w"

        with open(path, mode, newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(
                fh,
                fieldnames=all_fields,
                extrasaction="ignore",
            )
            if not (append and file_exists):
                writer.writeheader()
            for event in event_list:
                flat = _flatten_event(event)
                row = {field: flat.get(field, "") for field in all_fields}
                writer.writerow(row)

        logger.info("Wrote %d CSV events to %s", len(event_list), path)
        return len(event_list)

    @staticmethod
    def generate_filename(scenario: str = "events", output_dir: str = ".") -> str:
        """
        Generate a timestamped CSV filename.

        Args:
            scenario: Scenario name prefix.
            output_dir: Target directory.

        Returns:
            Full file path string.
        """
        ts = now_utc().strftime("%Y%m%d_%H%M%S")
        return os.path.join(output_dir, f"{scenario}_{ts}.csv")
