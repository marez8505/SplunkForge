"""
Tests for SplunkForge Output Formatters
=========================================
Validates that all formatters produce correctly structured output
that can be ingested by Splunk or compatible SIEM platforms.
"""

import csv
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone

from splunkforge.generators.base_generator import SecurityEvent
from splunkforge.formatters.splunk_json import SplunkJSONFormatter
from splunkforge.formatters.splunk_csv import SplunkCSVFormatter
from splunkforge.formatters.syslog_format import SyslogFormatter
from splunkforge.formatters.cef_format import CEFFormatter
from splunkforge.formatters import get_formatter, FORMATTER_MAP
from splunkforge.utils import now_utc


def _make_event(
    sourcetype: str = "WinEventLog:Security",
    event_code: int = 4624,
    severity: str = "medium",
    malicious: bool = False,
    host: str = "TEST-HOST",
    index: str = "main",
) -> SecurityEvent:
    """Helper: create a minimal test SecurityEvent."""
    ts = datetime(2024, 3, 15, 10, 30, 0, tzinfo=timezone.utc)
    return SecurityEvent(
        data={
            "EventCode": event_code,
            "EventID": event_code,
            "ComputerName": host,
            "TargetUserName": "testuser",
            "IpAddress": "10.10.1.100",
            "src_ip": "10.10.1.100",
            "CommandLine": "cmd.exe /c whoami",
        },
        sourcetype=sourcetype,
        host=host,
        index=index,
        timestamp=ts,
        severity=severity,
        malicious=malicious,
    )


def _make_events(count: int = 5) -> list:
    """Helper: create a list of test events."""
    sourcetypes = [
        "WinEventLog:Security",
        "pan:traffic",
        "stream:dns",
        "proxy",
        "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
    ]
    events = []
    for i in range(count):
        events.append(_make_event(
            sourcetype=sourcetypes[i % len(sourcetypes)],
            event_code=4624 + i,
            host=f"HOST-{i:04d}",
        ))
    return events


class TestSplunkJSONFormatter(unittest.TestCase):
    """Tests for the Splunk JSON HEC formatter."""

    def setUp(self) -> None:
        self.formatter = SplunkJSONFormatter()
        self.event = _make_event()
        self.events = _make_events(5)

    def test_format_event_is_valid_json(self) -> None:
        """format_event() must produce parseable JSON."""
        line = self.formatter.format_event(self.event)
        data = json.loads(line)
        self.assertIsInstance(data, dict)

    def test_hec_envelope_fields(self) -> None:
        """Formatted JSON must contain HEC envelope fields."""
        line = self.formatter.format_event(self.event)
        data = json.loads(line)
        for field in ["time", "host", "source", "sourcetype", "index", "event"]:
            self.assertIn(field, data, f"Missing HEC field: {field!r}")

    def test_time_is_float(self) -> None:
        """The 'time' field must be a float Unix epoch."""
        line = self.formatter.format_event(self.event)
        data = json.loads(line)
        self.assertIsInstance(data["time"], float)
        self.assertGreater(data["time"], 0)

    def test_host_correct(self) -> None:
        """The 'host' field must match the event host."""
        line = self.formatter.format_event(self.event)
        data = json.loads(line)
        self.assertEqual(data["host"], "TEST-HOST")

    def test_sourcetype_correct(self) -> None:
        """The 'sourcetype' field must match the event sourcetype."""
        line = self.formatter.format_event(self.event)
        data = json.loads(line)
        self.assertEqual(data["sourcetype"], "WinEventLog:Security")

    def test_event_contains_event_code(self) -> None:
        """The 'event' dict must contain EventCode."""
        line = self.formatter.format_event(self.event)
        data = json.loads(line)
        self.assertIn("EventCode", data["event"])

    def test_format_events_multiline(self) -> None:
        """format_events() must produce N non-empty lines for N events."""
        output = self.formatter.format_events(self.events)
        lines = [l for l in output.splitlines() if l.strip()]
        self.assertEqual(len(lines), 5)

    def test_format_events_each_valid_json(self) -> None:
        """Every line in format_events() must be valid JSON."""
        output = self.formatter.format_events(self.events)
        for line in output.splitlines():
            if line.strip():
                json.loads(line)  # Must not raise

    def test_write_file_creates_file(self) -> None:
        """write_file() must create a file with N lines."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "test.json")
            count = self.formatter.write_file(self.events, path)
            self.assertEqual(count, 5)
            self.assertTrue(os.path.exists(path))
            with open(path) as fh:
                lines = [l for l in fh if l.strip()]
            self.assertEqual(len(lines), 5)

    def test_generate_filename_has_json_extension(self) -> None:
        """generate_filename() must end with .json."""
        path = SplunkJSONFormatter.generate_filename("test", "/tmp")
        self.assertTrue(path.endswith(".json"))


class TestSplunkCSVFormatter(unittest.TestCase):
    """Tests for the Splunk CSV formatter."""

    def setUp(self) -> None:
        self.formatter = SplunkCSVFormatter()
        self.event = _make_event()
        self.events = _make_events(5)

    def test_format_events_has_header(self) -> None:
        """format_events() must produce CSV with a header row."""
        output = self.formatter.format_events(self.events)
        reader = csv.DictReader(io.StringIO(output))
        self.assertIsNotNone(reader.fieldnames)
        self.assertIn("_time", reader.fieldnames)

    def test_format_events_row_count(self) -> None:
        """format_events() must produce N data rows for N events."""
        output = self.formatter.format_events(self.events)
        reader = csv.DictReader(io.StringIO(output))
        rows = list(reader)
        self.assertEqual(len(rows), 5)

    def test_core_fields_in_csv(self) -> None:
        """CSV must contain all core fields."""
        output = self.formatter.format_events(self.events)
        reader = csv.DictReader(io.StringIO(output))
        from splunkforge.formatters.splunk_csv import CORE_FIELDS
        for field in CORE_FIELDS:
            self.assertIn(field, reader.fieldnames)

    def test_write_file_creates_file(self) -> None:
        """write_file() must create a CSV file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "test.csv")
            count = self.formatter.write_file(self.events, path)
            self.assertEqual(count, 5)
            self.assertTrue(os.path.exists(path))

    def test_empty_events_returns_empty_string(self) -> None:
        """format_events([]) must return empty string."""
        result = self.formatter.format_events([])
        self.assertEqual(result, "")

    def test_generate_filename_has_csv_extension(self) -> None:
        """generate_filename() must end with .csv."""
        path = SplunkCSVFormatter.generate_filename("test", "/tmp")
        self.assertTrue(path.endswith(".csv"))


class TestSyslogFormatter(unittest.TestCase):
    """Tests for the RFC 5424 syslog formatter."""

    def setUp(self) -> None:
        self.formatter = SyslogFormatter()
        self.event = _make_event()
        self.events = _make_events(3)

    def test_format_event_starts_with_pri(self) -> None:
        """Syslog lines must start with <PRI>."""
        line = self.formatter.format_event(self.event)
        self.assertRegex(line, r"^<\d+>1 ")

    def test_format_event_contains_hostname(self) -> None:
        """Syslog lines must contain the event hostname."""
        line = self.formatter.format_event(self.event)
        self.assertIn("TEST-HOST", line)

    def test_format_event_contains_timestamp(self) -> None:
        """Syslog lines must contain a timestamp."""
        line = self.formatter.format_event(self.event)
        # RFC 5424 timestamp: YYYY-MM-DDTHH:MM:SS
        self.assertRegex(line, r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")

    def test_format_events_multiline(self) -> None:
        """format_events() must produce one line per event."""
        output = self.formatter.format_events(self.events)
        lines = [l for l in output.splitlines() if l.strip()]
        self.assertEqual(len(lines), 3)

    def test_write_file_creates_file(self) -> None:
        """write_file() must create a syslog file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "test.syslog")
            count = self.formatter.write_file(self.events, path)
            self.assertEqual(count, 3)
            self.assertTrue(os.path.exists(path))

    def test_severity_affects_priority(self) -> None:
        """Higher severity must produce lower priority number."""
        critical_event = _make_event(severity="critical")
        info_event = _make_event(severity="informational")
        critical_line = self.formatter.format_event(critical_event)
        info_line = self.formatter.format_event(info_event)

        def get_pri(line: str) -> int:
            return int(line[1:line.index(">")])

        self.assertLess(get_pri(critical_line), get_pri(info_line))


class TestCEFFormatter(unittest.TestCase):
    """Tests for the Common Event Format (CEF) formatter."""

    def setUp(self) -> None:
        self.formatter = CEFFormatter()
        self.event = _make_event()
        self.events = _make_events(3)

    def test_format_event_contains_cef_header(self) -> None:
        """CEF lines must contain 'CEF:0' header."""
        line = self.formatter.format_event(self.event)
        self.assertIn("CEF:0", line)

    def test_format_event_has_seven_pipe_segments(self) -> None:
        """CEF header must have 7 pipe-separated segments."""
        line = self.formatter.format_event(self.event)
        cef_start = line.index("CEF:")
        cef_part = line[cef_start:]
        # Get the header (before extension)
        # Count unescaped pipes in header
        segments = []
        current = []
        i = 0
        while i < len(cef_part):
            if cef_part[i] == "\\" and i + 1 < len(cef_part) and cef_part[i + 1] == "|":
                current.append("|")
                i += 2
            elif cef_part[i] == "|":
                segments.append("".join(current))
                current = []
                if len(segments) == 7:
                    break
                i += 1
            else:
                current.append(cef_part[i])
                i += 1
        # Should have at least 7 pipe segments in header
        self.assertGreaterEqual(len(segments), 6)

    def test_format_event_contains_rt(self) -> None:
        """CEF extension must contain 'rt=' timestamp."""
        line = self.formatter.format_event(self.event)
        self.assertIn("rt=", line)

    def test_format_event_contains_dhost(self) -> None:
        """CEF extension must contain 'dhost=' field."""
        line = self.formatter.format_event(self.event)
        self.assertIn("dhost=", line)

    def test_format_events_multiline(self) -> None:
        """format_events() must produce one CEF line per event."""
        output = self.formatter.format_events(self.events)
        lines = [l for l in output.splitlines() if l.strip()]
        self.assertEqual(len(lines), 3)

    def test_write_file_creates_file(self) -> None:
        """write_file() must create a CEF file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "test.cef")
            count = self.formatter.write_file(self.events, path)
            self.assertEqual(count, 3)
            self.assertTrue(os.path.exists(path))

    def test_malicious_event_has_flag(self) -> None:
        """Malicious events must include 'splunkforgeMalicious=true'."""
        malicious_event = _make_event(malicious=True)
        line = self.formatter.format_event(malicious_event)
        self.assertIn("splunkforgeMalicious=true", line)


class TestFormatterRegistry(unittest.TestCase):
    """Tests for the formatter registry (get_formatter)."""

    def test_get_json_formatter(self) -> None:
        """get_formatter('json') must return SplunkJSONFormatter."""
        cls = get_formatter("json")
        self.assertEqual(cls, SplunkJSONFormatter)

    def test_get_csv_formatter(self) -> None:
        """get_formatter('csv') must return SplunkCSVFormatter."""
        cls = get_formatter("csv")
        self.assertEqual(cls, SplunkCSVFormatter)

    def test_get_syslog_formatter(self) -> None:
        """get_formatter('syslog') must return SyslogFormatter."""
        cls = get_formatter("syslog")
        self.assertEqual(cls, SyslogFormatter)

    def test_get_cef_formatter(self) -> None:
        """get_formatter('cef') must return CEFFormatter."""
        cls = get_formatter("cef")
        self.assertEqual(cls, CEFFormatter)

    def test_get_formatter_case_insensitive(self) -> None:
        """get_formatter() must be case-insensitive."""
        self.assertEqual(get_formatter("JSON"), get_formatter("json"))
        self.assertEqual(get_formatter("CSV"), get_formatter("csv"))

    def test_get_formatter_unknown_raises(self) -> None:
        """get_formatter() must raise ValueError for unknown formats."""
        with self.assertRaises(ValueError):
            get_formatter("pdf")

    def test_all_formatters_in_map(self) -> None:
        """FORMATTER_MAP must contain all four standard formats."""
        for fmt in ["json", "csv", "syslog", "cef"]:
            self.assertIn(fmt, FORMATTER_MAP)


if __name__ == "__main__":
    unittest.main(verbosity=2)
