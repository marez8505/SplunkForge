"""
Syslog Formatter (RFC 5424)
===========================
Formats security events as RFC 5424 compliant syslog messages.
Compatible with any syslog consumer: rsyslog, syslog-ng, Splunk syslog input.
"""

import os
from typing import Any, Dict, Iterable, Optional

from splunkforge.generators.base_generator import SecurityEvent
from splunkforge.utils import get_logger, syslog_time, now_utc

logger = get_logger("formatters.syslog")

# RFC 5424 facility codes
FACILITY = {
    "kernel": 0,
    "user": 1,
    "mail": 2,
    "system": 3,
    "auth": 4,
    "syslog": 5,
    "lpr": 6,
    "news": 7,
    "uucp": 8,
    "cron": 9,
    "authpriv": 10,
    "ftp": 11,
    "local0": 16,
    "local1": 17,
    "local2": 18,
    "local3": 19,
    "local4": 20,
    "local5": 21,
    "local6": 22,
    "local7": 23,
}

# RFC 5424 severity codes
SEVERITY_CODE = {
    "critical": 2,
    "high": 3,
    "medium": 4,
    "low": 5,
    "informational": 6,
}

# Sourcetype-to-syslog app-name mapping
SOURCETYPE_APP = {
    "WinEventLog:Security": "WinEvtSecurity",
    "WinEventLog:System": "WinEvtSystem",
    "WinEventLog:PowerShell": "PowerShell",
    "linux:auth": "sshd",
    "pan:traffic": "pan_fw",
    "stream:dns": "named",
    "proxy": "squid",
    "netflow": "nfcapd",
    "access_combined": "httpd",
    "iis": "iis",
    "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational": "Sysmon",
}


def _priority(facility_name: str, severity_name: str) -> int:
    """
    Calculate RFC 5424 priority value.

    Args:
        facility_name: Facility name string.
        severity_name: Severity name string.

    Returns:
        Integer priority (facility * 8 + severity).
    """
    fac = FACILITY.get(facility_name, FACILITY["local0"])
    sev = SEVERITY_CODE.get(severity_name, SEVERITY_CODE["informational"])
    return (fac * 8) + sev


def _structured_data(event: SecurityEvent) -> str:
    """
    Build RFC 5424 structured data element from key event fields.

    Args:
        event: SecurityEvent to extract metadata from.

    Returns:
        Structured data string or '-' if no relevant fields.
    """
    # Pull a small set of key fields for structured data
    sd_fields = {}
    for key in ("EventCode", "EventID", "src_ip", "dst_ip", "user", "TargetUserName"):
        val = event.data.get(key)
        if val is not None:
            # Escape special chars per RFC 5424
            val_str = str(val).replace('"', '\\"').replace("\\", "\\\\").replace("]", "\\]")
            sd_fields[key] = val_str

    if not sd_fields:
        return "-"

    pairs = " ".join(f'{k}="{v}"' for k, v in sd_fields.items())
    return f"[splunkforge@57032 {pairs}]"


class SyslogFormatter:
    """
    Serializer for RFC 5424 syslog format.

    Produces lines of the form::

        <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG

    These can be shipped directly to a syslog receiver or ingested by
    Splunk via a syslog input.
    """

    def __init__(
        self,
        facility: str = "local0",
        app_name: str = "splunkforge",
    ) -> None:
        """
        Initialize the syslog formatter.

        Args:
            facility: Syslog facility name (default: local0).
            app_name: Default APP-NAME field (overridden per sourcetype).
        """
        self.facility = facility
        self.app_name = app_name

    def format_event(self, event: SecurityEvent) -> str:
        """
        Format a single event as an RFC 5424 syslog message.

        Args:
            event: SecurityEvent to format.

        Returns:
            Single-line syslog string (no trailing newline).
        """
        sev_name = event.severity if event.severity in SEVERITY_CODE else "informational"
        pri = _priority(self.facility, sev_name)
        ts = syslog_time(event.timestamp)
        host = event.host.replace(" ", "_")
        app = SOURCETYPE_APP.get(event.sourcetype, self.app_name)
        proc_id = str(event.data.get("ProcessId", event.data.get("pid", "-")))
        msg_id = event.sourcetype.replace(":", "_").replace("/", "_")
        sd = _structured_data(event)

        # Build a human-readable MSG from key fields
        eid = event.data.get("EventCode") or event.data.get("EventID") or ""
        user = event.data.get("TargetUserName") or event.data.get("user") or ""
        src = event.data.get("src_ip") or event.data.get("IpAddress") or event.data.get("clientip") or ""
        msg_parts = []
        if eid:
            msg_parts.append(f"EventID={eid}")
        if user:
            msg_parts.append(f"User={user}")
        if src:
            msg_parts.append(f"Src={src}")
        msg_parts.append(f"Severity={sev_name}")
        if event.malicious:
            msg_parts.append("Malicious=true")

        msg = " ".join(msg_parts) if msg_parts else f"sourcetype={event.sourcetype}"

        return f"<{pri}>1 {ts} {host} {app} {proc_id} {msg_id} {sd} {msg}"

    def format_events(self, events) -> str:
        """
        Format multiple events as newline-separated syslog messages.

        Args:
            events: Iterable of SecurityEvent objects.

        Returns:
            Multi-line syslog string.
        """
        return "\n".join(self.format_event(e) for e in events)

    def write_file(
        self,
        events,
        path: str,
        append: bool = False,
    ) -> int:
        """
        Write events to a syslog file.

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
        logger.info("Wrote %d syslog events to %s", count, path)
        return count

    @staticmethod
    def generate_filename(scenario: str = "events", output_dir: str = ".") -> str:
        """Generate a timestamped syslog filename."""
        ts = now_utc().strftime("%Y%m%d_%H%M%S")
        return os.path.join(output_dir, f"{scenario}_{ts}.syslog")
