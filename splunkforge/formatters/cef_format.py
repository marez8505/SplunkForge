"""
CEF Formatter (Common Event Format)
====================================
Formats security events in HP ArcSight Common Event Format (CEF).
CEF is widely used for interoperability between SIEM platforms.

Format::

    CEF:Version|Device Vendor|Device Product|Device Version|
    Signature ID|Name|Severity|Extension

Severity scale: 0 (low) – 10 (high)
"""

import os
from typing import Any, Dict, Iterable, Optional

from splunkforge.generators.base_generator import SecurityEvent
from splunkforge.utils import get_logger, epoch_timestamp, now_utc

logger = get_logger("formatters.cef")

CEF_VERSION = 0

# Map SplunkForge severity to CEF 0-10 scale
SEVERITY_TO_CEF = {
    "informational": 1,
    "low": 3,
    "medium": 5,
    "high": 7,
    "critical": 10,
}

# CEF extension key mappings for common event fields
FIELD_MAP: Dict[str, str] = {
    "src_ip": "src",
    "dst_ip": "dst",
    "IpAddress": "src",
    "src_port": "spt",
    "dst_port": "dpt",
    "TargetUserName": "duser",
    "SubjectUserName": "suser",
    "EventCode": "externalId",
    "EventID": "externalId",
    "ComputerName": "dhost",
    "Computer": "dhost",
    "CommandLine": "cs1",
    "NewProcessName": "filePath",
    "Image": "filePath",
    "url": "request",
    "http_method": "requestMethod",
    "status": "outcome",
    "bytes_out": "out",
    "bytes_received": "in",
    "user_agent": "requestClientApplication",
    "useragent": "requestClientApplication",
    "query": "destinationDnsDomain",
    "QueryName": "destinationDnsDomain",
    "protocol": "proto",
    "TargetObject": "cs2",
    "Details": "cs3",
    "message": "msg",
}

# Human-readable label for cs1, cs2, cs3 extension keys
CUSTOM_LABELS = {
    "cs1": "CommandLine",
    "cs2": "RegistryKey",
    "cs3": "RegistryValue",
}

# Sourcetype to (DeviceVendor, DeviceProduct) mapping
SOURCETYPE_DEVICE: Dict[str, tuple] = {
    "WinEventLog:Security": ("Microsoft", "Windows Security Event Log"),
    "WinEventLog:System": ("Microsoft", "Windows System Event Log"),
    "WinEventLog:PowerShell": ("Microsoft", "Windows PowerShell"),
    "linux:auth": ("Linux", "auth.log"),
    "pan:traffic": ("Palo Alto Networks", "PAN-OS"),
    "stream:dns": ("Splunk", "Stream DNS"),
    "proxy": ("Squid", "Web Proxy"),
    "netflow": ("Cisco", "NetFlow"),
    "access_combined": ("Apache", "HTTP Server"),
    "iis": ("Microsoft", "IIS"),
    "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational": ("Sysinternals", "Sysmon"),
}

# Sourcetype to event name mapping
SOURCETYPE_EVENT_NAME: Dict[str, str] = {
    "WinEventLog:Security": "Windows Security Event",
    "WinEventLog:System": "Windows System Event",
    "WinEventLog:PowerShell": "PowerShell Script Block",
    "linux:auth": "Linux Authentication",
    "pan:traffic": "Firewall Traffic",
    "stream:dns": "DNS Query",
    "proxy": "Web Proxy Access",
    "netflow": "NetFlow Record",
    "access_combined": "HTTP Access",
    "iis": "IIS Access",
    "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational": "Sysmon Event",
}


def _escape_cef(value: str) -> str:
    """
    Escape special characters in CEF header and extension fields.

    Args:
        value: Raw field value string.

    Returns:
        CEF-escaped string.
    """
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=").replace("\n", " ").replace("\r", " ")


class CEFFormatter:
    """
    Serializer for HP ArcSight Common Event Format (CEF).

    Produces syslog-prefixed CEF lines suitable for direct ingestion
    by ArcSight, Splunk, QRadar, or any CEF-compatible SIEM.
    """

    def __init__(
        self,
        device_vendor: str = "SplunkForge",
        device_product: str = "Event Simulator",
        device_version: str = "1.0",
    ) -> None:
        """
        Initialize the CEF formatter.

        Args:
            device_vendor: Override device vendor (default uses sourcetype mapping).
            device_product: Override device product.
            device_version: Device version string.
        """
        self.default_vendor = device_vendor
        self.default_product = device_product
        self.device_version = device_version

    def format_event(self, event: SecurityEvent) -> str:
        """
        Format a single SecurityEvent as a CEF line.

        Args:
            event: SecurityEvent to format.

        Returns:
            CEF-formatted string (no trailing newline).
        """
        vendor, product = SOURCETYPE_DEVICE.get(
            event.sourcetype,
            (self.default_vendor, self.default_product),
        )
        sig_id = str(event.data.get("EventCode") or event.data.get("EventID") or "0")
        event_name = SOURCETYPE_EVENT_NAME.get(event.sourcetype, "Security Event")
        sev = SEVERITY_TO_CEF.get(event.severity, 1)

        # Build CEF header
        header_parts = [
            f"CEF:{CEF_VERSION}",
            _escape_cef(vendor),
            _escape_cef(product),
            _escape_cef(self.device_version),
            _escape_cef(sig_id),
            _escape_cef(event_name),
            str(sev),
        ]
        header = "|".join(header_parts)

        # Build extension key=value pairs
        extension_pairs = []

        # Always include timestamp and host
        rt = int(epoch_timestamp(event.timestamp) * 1000)  # milliseconds
        extension_pairs.append(f"rt={rt}")
        extension_pairs.append(f"dhost={_escape_cef(event.host)}")

        # Map event fields using FIELD_MAP
        already_added: set = {"externalId", "dhost"}
        for field, cef_key in FIELD_MAP.items():
            if cef_key in already_added:
                continue
            val = event.data.get(field)
            if val is not None:
                extension_pairs.append(f"{cef_key}={_escape_cef(str(val))}")
                already_added.add(cef_key)

        # Add custom labels for cs1/cs2/cs3
        for cs_key, label in CUSTOM_LABELS.items():
            if any(p.startswith(f"{cs_key}=") for p in extension_pairs):
                extension_pairs.append(f"{cs_key}Label={label}")

        # Add severity and malicious flag
        extension_pairs.append(f"splunkforgeSeverity={event.severity}")
        if event.malicious:
            extension_pairs.append("splunkforgeMalicious=true")

        extension = " ".join(extension_pairs)

        # RFC 5424 syslog prefix
        ts_str = event.timestamp.strftime("<%d>%b %e %H:%M:%S")
        return f"{ts_str} {event.host} {header} {extension}"

    def format_events(self, events) -> str:
        """
        Format multiple events as newline-separated CEF lines.

        Args:
            events: Iterable of SecurityEvent objects.

        Returns:
            Multi-line CEF string.
        """
        return "\n".join(self.format_event(e) for e in events)

    def write_file(
        self,
        events,
        path: str,
        append: bool = False,
    ) -> int:
        """
        Write events to a CEF file.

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
        logger.info("Wrote %d CEF events to %s", count, path)
        return count

    @staticmethod
    def generate_filename(scenario: str = "events", output_dir: str = ".") -> str:
        """Generate a timestamped CEF filename."""
        ts = now_utc().strftime("%Y%m%d_%H%M%S")
        return os.path.join(output_dir, f"{scenario}_{ts}.cef")
