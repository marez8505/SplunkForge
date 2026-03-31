"""
SplunkForge Formatters
======================
Output formatters for Splunk-ingestible event formats.
"""

from splunkforge.formatters.splunk_json import SplunkJSONFormatter
from splunkforge.formatters.splunk_csv import SplunkCSVFormatter
from splunkforge.formatters.syslog_format import SyslogFormatter
from splunkforge.formatters.cef_format import CEFFormatter

__all__ = [
    "SplunkJSONFormatter",
    "SplunkCSVFormatter",
    "SyslogFormatter",
    "CEFFormatter",
]

FORMATTER_MAP = {
    "json": SplunkJSONFormatter,
    "csv": SplunkCSVFormatter,
    "syslog": SyslogFormatter,
    "cef": CEFFormatter,
}


def get_formatter(format_name: str):
    """
    Return a formatter class by name.

    Args:
        format_name: One of 'json', 'csv', 'syslog', 'cef'.

    Returns:
        Formatter class.

    Raises:
        ValueError: If format_name is unknown.
    """
    fmt = FORMATTER_MAP.get(format_name.lower())
    if fmt is None:
        raise ValueError(
            f"Unknown format {format_name!r}. "
            f"Available: {list(FORMATTER_MAP.keys())}"
        )
    return fmt
