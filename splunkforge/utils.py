"""
SplunkForge Utilities
=====================
Shared utilities including IP/hostname generation, time helpers,
logging configuration, and common constants used across the toolkit.
"""

import logging
import random
import string
import time
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def get_logger(name: str, level: int = logging.INFO) -> logging.Logger:
    """
    Return a configured logger for a SplunkForge module.

    Args:
        name: Logger name (typically __name__).
        level: Logging level (default INFO).

    Returns:
        Configured Logger instance.
    """
    logger = logging.getLogger(f"splunkforge.{name}")
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.setLevel(level)
    return logger


# ---------------------------------------------------------------------------
# RFC 5737 Documentation IP ranges (safe for use in examples/docs)
# 192.0.2.0/24   TEST-NET-1
# 198.51.100.0/24 TEST-NET-2
# 203.0.113.0/24  TEST-NET-3
# ---------------------------------------------------------------------------

_INTERNAL_PREFIXES = ["10.10", "10.20", "10.30", "172.16", "192.168.1", "192.168.10"]
_EXTERNAL_PREFIXES = ["198.51.100", "203.0.113", "192.0.2"]


def random_internal_ip() -> str:
    """
    Generate a random RFC 1918 / documentation-range internal IP address.

    Returns:
        IP address string, e.g. '10.10.4.22'.
    """
    prefix = random.choice(_INTERNAL_PREFIXES)
    parts = prefix.split(".")
    while len(parts) < 4:
        parts.append(str(random.randint(1, 254)))
    return ".".join(parts)


def random_external_ip() -> str:
    """
    Generate a random RFC 5737 documentation-range external IP address.

    Returns:
        IP address string, e.g. '198.51.100.42'.
    """
    prefix = random.choice(_EXTERNAL_PREFIXES)
    return f"{prefix}.{random.randint(1, 254)}"


def random_ip(internal: bool = True) -> str:
    """
    Return either an internal or external IP address.

    Args:
        internal: If True return internal RFC 1918; else return RFC 5737 external.

    Returns:
        IP address string.
    """
    return random_internal_ip() if internal else random_external_ip()


def random_mac() -> str:
    """
    Generate a random MAC address.

    Returns:
        MAC address string in colon-separated format, e.g. 'de:ad:be:ef:00:01'.
    """
    return ":".join(f"{random.randint(0, 255):02x}" for _ in range(6))


# ---------------------------------------------------------------------------
# Hostname / Computer Name Generators
# ---------------------------------------------------------------------------

_HOSTNAME_PREFIXES = [
    "WKSTN", "LAPTOP", "PC", "DESKTOP", "SRV", "SERVER",
    "DC", "FILE", "MAIL", "WEB", "APP", "DB", "PRINT",
]
_DOMAIN_NAMES = ["corp.local", "acme.internal", "example.corp", "contoso.local"]


def random_hostname(prefix: Optional[str] = None, domain: bool = False) -> str:
    """
    Generate a realistic Windows-style hostname.

    Args:
        prefix: Optional prefix to use instead of a random one.
        domain: If True, append a domain suffix.

    Returns:
        Hostname string, e.g. 'WKSTN-0042' or 'WKSTN-0042.corp.local'.
    """
    pfx = prefix if prefix else random.choice(_HOSTNAME_PREFIXES)
    num = random.randint(1, 9999)
    host = f"{pfx}-{num:04d}"
    if domain:
        host = f"{host}.{random.choice(_DOMAIN_NAMES)}"
    return host


def random_domain() -> str:
    """Return a random internal domain name."""
    return random.choice(_DOMAIN_NAMES)


# ---------------------------------------------------------------------------
# Username Generators
# ---------------------------------------------------------------------------

_FIRST_NAMES = [
    "james", "john", "robert", "michael", "william", "david", "richard",
    "joseph", "thomas", "charles", "mary", "patricia", "jennifer", "linda",
    "barbara", "elizabeth", "susan", "jessica", "sarah", "karen", "alice",
    "bob", "carol", "dan", "eve", "frank", "grace", "henry", "iris",
]

_LAST_NAMES = [
    "smith", "johnson", "williams", "brown", "jones", "garcia", "miller",
    "davis", "wilson", "taylor", "anderson", "thomas", "jackson", "white",
    "harris", "martin", "thompson", "young", "robinson", "clark",
]

_SERVICE_ACCOUNTS = [
    "svc_backup", "svc_monitor", "svc_deploy", "svc_scan",
    "svc_sql", "svc_iis", "svc_print", "svc_mail",
    "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE",
]


def random_username(service: bool = False) -> str:
    """
    Generate a realistic username.

    Args:
        service: If True, return a service account name.

    Returns:
        Username string, e.g. 'jsmith' or 'svc_backup'.
    """
    if service:
        return random.choice(_SERVICE_ACCOUNTS)
    first = random.choice(_FIRST_NAMES)
    last = random.choice(_LAST_NAMES)
    style = random.randint(0, 3)
    if style == 0:
        return f"{first[0]}{last}"
    elif style == 1:
        return f"{first}.{last}"
    elif style == 2:
        return f"{first}_{last}"
    else:
        return f"{first}{random.randint(10, 99)}"


def random_domain_username() -> str:
    """Return a DOMAIN\\username formatted string."""
    domain = random.choice(_DOMAIN_NAMES).split(".")[0].upper()
    return f"{domain}\\{random_username()}"


# ---------------------------------------------------------------------------
# File Path Generators
# ---------------------------------------------------------------------------

_WIN_PATHS = [
    "C:\\Windows\\System32",
    "C:\\Windows\\SysWOW64",
    "C:\\Users\\{user}\\AppData\\Local\\Temp",
    "C:\\Users\\{user}\\Desktop",
    "C:\\Users\\{user}\\Documents",
    "C:\\ProgramData",
    "C:\\Program Files",
    "C:\\Program Files (x86)",
    "C:\\Temp",
]

_LINUX_PATHS = [
    "/tmp",
    "/var/tmp",
    "/home/{user}",
    "/usr/local/bin",
    "/opt",
    "/dev/shm",
]


def random_win_path(user: Optional[str] = None) -> str:
    """
    Return a random Windows file path.

    Args:
        user: Username to substitute in user-specific paths.

    Returns:
        Windows path string.
    """
    u = user or random_username()
    return random.choice(_WIN_PATHS).format(user=u)


def random_linux_path(user: Optional[str] = None) -> str:
    """
    Return a random Linux file path.

    Args:
        user: Username to substitute in user-specific paths.

    Returns:
        Linux path string.
    """
    u = user or random_username()
    return random.choice(_LINUX_PATHS).format(user=u)


# ---------------------------------------------------------------------------
# Process / Command Generators
# ---------------------------------------------------------------------------

_LEGIT_PROCESSES = [
    "svchost.exe", "explorer.exe", "chrome.exe", "firefox.exe",
    "outlook.exe", "winword.exe", "excel.exe", "notepad.exe",
    "taskmgr.exe", "mmc.exe", "msiexec.exe", "wuauclt.exe",
    "spoolsv.exe", "lsass.exe", "csrss.exe", "smss.exe",
]

_SUSPICIOUS_PROCESSES = [
    "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe",
    "bitsadmin.exe", "wmic.exe", "psexec.exe", "net.exe",
    "netsh.exe", "sc.exe", "schtasks.exe", "reg.exe",
]


def random_process(suspicious: bool = False) -> str:
    """
    Return a process name.

    Args:
        suspicious: If True, return a LOLBin / suspicious process.

    Returns:
        Process name string.
    """
    return random.choice(_SUSPICIOUS_PROCESSES if suspicious else _LEGIT_PROCESSES)


def random_process_id() -> int:
    """Return a realistic process ID."""
    return random.randint(1000, 65535)


# ---------------------------------------------------------------------------
# Timestamp Utilities
# ---------------------------------------------------------------------------

def now_utc() -> datetime:
    """Return the current UTC datetime."""
    return datetime.now(timezone.utc)


def random_timestamp(
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
) -> datetime:
    """
    Return a random datetime between start and end.

    Args:
        start: Start of time range (default: 24 hours ago).
        end: End of time range (default: now).

    Returns:
        Random datetime within the specified range.
    """
    if end is None:
        end = now_utc()
    if start is None:
        start = end - timedelta(hours=24)
    delta = end - start
    random_seconds = random.uniform(0, delta.total_seconds())
    return start + timedelta(seconds=random_seconds)


def epoch_timestamp(dt: Optional[datetime] = None) -> float:
    """
    Return Unix epoch timestamp.

    Args:
        dt: Datetime to convert (default: now).

    Returns:
        Float Unix epoch seconds.
    """
    if dt is None:
        dt = now_utc()
    return dt.timestamp()


def splunk_time(dt: Optional[datetime] = None) -> str:
    """
    Return a Splunk-formatted timestamp string.

    Args:
        dt: Datetime to format (default: now).

    Returns:
        ISO 8601 formatted timestamp string.
    """
    if dt is None:
        dt = now_utc()
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def syslog_time(dt: Optional[datetime] = None) -> str:
    """
    Return an RFC 5424 syslog-compatible timestamp.

    Args:
        dt: Datetime to format (default: now).

    Returns:
        RFC 5424 timestamp string.
    """
    if dt is None:
        dt = now_utc()
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def windows_event_time(dt: Optional[datetime] = None) -> str:
    """
    Return a Windows Event Log formatted timestamp.

    Args:
        dt: Datetime to format (default: now).

    Returns:
        Windows event log timestamp string.
    """
    if dt is None:
        dt = now_utc()
    return dt.strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# String / ID Generators
# ---------------------------------------------------------------------------

def random_guid() -> str:
    """Return a random GUID/UUID string."""
    def seg(n: int) -> str:
        return "".join(random.choices(string.hexdigits[:16], k=n))
    return f"{{{seg(8)}-{seg(4)}-{seg(4)}-{seg(4)}-{seg(12)}}}".upper()


def random_hex(length: int = 16) -> str:
    """
    Return a random hex string.

    Args:
        length: Number of hex characters.

    Returns:
        Hex string.
    """
    return "".join(random.choices("0123456789abcdef", k=length))


def random_base64_payload(min_len: int = 20, max_len: int = 80) -> str:
    """
    Return a random base64-looking string (simulates encoded commands).

    Args:
        min_len: Minimum length.
        max_len: Maximum length.

    Returns:
        Base64-like string.
    """
    chars = string.ascii_letters + string.digits + "+/="
    length = random.randint(min_len, max_len)
    return "".join(random.choices(chars, k=length))


# ---------------------------------------------------------------------------
# Network Utilities
# ---------------------------------------------------------------------------

_COMMON_PORTS = {
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "dns": 53,
    "http": 80,
    "kerberos": 88,
    "pop3": 110,
    "ntp": 123,
    "imap": 143,
    "ldap": 389,
    "https": 443,
    "smb": 445,
    "rdp": 3389,
    "vnc": 5900,
    "winrm": 5985,
    "winrm_ssl": 5986,
    "mssql": 1433,
    "mysql": 3306,
    "psql": 5432,
    "mongodb": 27017,
}

_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
    "curl/7.81.0",
    "python-requests/2.31.0",
    "Wget/1.21.4",
]

_DOMAINS = [
    "update.microsoft.com", "ocsp.digicert.com", "clients.google.com",
    "cdn.cloudflare.com", "edge.fastly.com", "a.b.cdn.example.com",
    "pastebin.com", "raw.githubusercontent.com", "transfer.sh",
    "requestbin.net", "webhook.site",
]

_SUSPICIOUS_DOMAINS = [
    "a1b2c3.duckdns.org", "xn--fiqs8s.xyz", "evildomain.ru",
    "cdn-update.top", "windowsupdate.cc", "svchost.net",
    "microsoft-update.info", "google-analytics.ru",
]


def random_port(service: Optional[str] = None) -> int:
    """
    Return a port number.

    Args:
        service: Service name key from _COMMON_PORTS (optional).

    Returns:
        Port number integer.
    """
    if service and service in _COMMON_PORTS:
        return _COMMON_PORTS[service]
    return random.choice(list(_COMMON_PORTS.values()))


def random_user_agent(suspicious: bool = False) -> str:
    """
    Return a User-Agent string.

    Args:
        suspicious: If True, return a non-browser agent.

    Returns:
        User-Agent string.
    """
    if suspicious:
        return random.choice(_USER_AGENTS[-3:])
    return random.choice(_USER_AGENTS[:4])


def random_domain_name(suspicious: bool = False) -> str:
    """
    Return a domain name.

    Args:
        suspicious: If True, return a suspicious-looking domain.

    Returns:
        Domain name string.
    """
    return random.choice(_SUSPICIOUS_DOMAINS if suspicious else _DOMAINS)


def random_dns_query(tunneling: bool = False) -> str:
    """
    Generate a DNS query string.

    Args:
        tunneling: If True, generate a long subdomain mimicking DNS tunneling.

    Returns:
        DNS query string.
    """
    if tunneling:
        # Simulate DNS tunneling with long encoded subdomains
        encoded = random_hex(random.randint(30, 60))
        return f"{encoded}.exfil.{random_domain_name(suspicious=True)}"
    return random_domain_name()


# ---------------------------------------------------------------------------
# Event Severity / Risk Levels
# ---------------------------------------------------------------------------

SEVERITY_LEVELS = ["informational", "low", "medium", "high", "critical"]

SEVERITY_WEIGHTS = {
    "informational": 40,
    "low": 30,
    "medium": 15,
    "high": 10,
    "critical": 5,
}


def weighted_severity() -> str:
    """Return a severity level weighted toward lower severities."""
    levels = list(SEVERITY_WEIGHTS.keys())
    weights = list(SEVERITY_WEIGHTS.values())
    return random.choices(levels, weights=weights, k=1)[0]


# ---------------------------------------------------------------------------
# Windows Event ID Constants
# ---------------------------------------------------------------------------

class WindowsEventIDs:
    """Constants for common Windows Security Event IDs."""

    # Authentication
    LOGON_SUCCESS = 4624
    LOGON_FAILURE = 4625
    LOGON_EXPLICIT_CRED = 4648
    LOGOFF = 4634
    ACCOUNT_LOCKED = 4740
    PASSWORD_RESET = 4723
    ACCOUNT_CREATED = 4720
    ACCOUNT_ENABLED = 4722
    ACCOUNT_DISABLED = 4725
    GROUP_MEMBER_ADDED = 4728

    # Process
    PROCESS_CREATE = 4688
    PROCESS_EXIT = 4689

    # Service
    SERVICE_INSTALLED = 7045
    SERVICE_STATE_CHANGE = 7036

    # Scheduled Tasks
    TASK_CREATED = 4698
    TASK_MODIFIED = 4702
    TASK_DELETED = 4699
    TASK_ENABLED = 4700
    TASK_DISABLED = 4701

    # Object Access
    FILE_CREATED = 4663
    REGISTRY_MODIFIED = 4657
    SHARE_ACCESSED = 5140

    # Policy Changes
    AUDIT_POLICY_CHANGED = 4719
    FIREWALL_RULE_CHANGED = 4946

    # PowerShell
    POWERSHELL_SCRIPT_BLOCK = 4104
    POWERSHELL_EXECUTION = 4103


class SysmonEventIDs:
    """Constants for Sysmon Event IDs."""

    PROCESS_CREATE = 1
    FILE_CREATION_TIME = 2
    NETWORK_CONNECT = 3
    SYSMON_SERVICE_STATE = 4
    PROCESS_TERMINATE = 5
    DRIVER_LOADED = 6
    IMAGE_LOADED = 7
    CREATE_REMOTE_THREAD = 8
    RAW_ACCESS_READ = 9
    PROCESS_ACCESS = 10
    FILE_CREATE = 11
    REGISTRY_ADD_DELETE = 12
    REGISTRY_SET = 13
    REGISTRY_RENAME = 14
    FILE_STREAM_HASH = 15
    SYSMON_CONFIG_CHANGE = 16
    PIPE_CREATED = 17
    PIPE_CONNECTED = 18
    WMI_FILTER = 19
    WMI_CONSUMER = 20
    WMI_BINDING = 21
    DNS_QUERY = 22
    FILE_DELETE = 23
    CLIPBOARD_CAPTURE = 24
    PROCESS_TAMPER = 25


# ---------------------------------------------------------------------------
# MITRE ATT&CK Tactic Colors (for display)
# ---------------------------------------------------------------------------

MITRE_TACTIC_ORDER = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]
