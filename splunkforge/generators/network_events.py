"""
Network Event Generator
=======================
Generates firewall, DNS, proxy/web-gateway, and NetFlow events
for realistic SIEM network traffic telemetry.
"""

import random
from datetime import datetime
from typing import Any, Dict, List, Optional

from splunkforge.generators.base_generator import BaseEventGenerator, SecurityEvent
from splunkforge.utils import (
    random_internal_ip,
    random_external_ip,
    random_hostname,
    random_domain_name,
    random_dns_query,
    random_user_agent,
    random_port,
    windows_event_time,
    now_utc,
)

# Standard firewall actions
FIREWALL_ACTIONS = ["allow", "deny", "drop", "reset"]

# Common network protocols
PROTOCOLS = ["TCP", "UDP", "ICMP"]

# HTTP methods
HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"]

# Common HTTP status codes with realistic weights
HTTP_STATUSES = [200, 200, 200, 200, 200, 301, 302, 304, 400, 403, 404, 500, 503]


class NetworkEventGenerator(BaseEventGenerator):
    """
    Generator for network-layer security events.

    Supports firewall logs, DNS query logs, proxy/web-gateway access logs,
    and NetFlow-style connection records.
    """

    def generate_event(
        self,
        timestamp: Optional[datetime] = None,
        event_type: str = "firewall",
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a network event of the specified type.

        Args:
            timestamp: Event timestamp.
            event_type: One of 'firewall', 'dns', 'proxy', 'netflow'.

        Returns:
            SecurityEvent with appropriate network sourcetype.
        """
        dispatch = {
            "firewall": self.generate_firewall,
            "dns": self.generate_dns,
            "proxy": self.generate_proxy,
            "netflow": self.generate_netflow,
        }
        fn = dispatch.get(event_type, self.generate_firewall)
        return fn(timestamp=timestamp, **kwargs)

    def generate_benign(self, timestamp: Optional[datetime] = None) -> SecurityEvent:
        """Generate normal outbound web traffic."""
        return self.generate_proxy(
            timestamp=timestamp,
            url=f"https://{random_domain_name(suspicious=False)}/index.html",
            status_code=200,
            malicious=False,
        )

    def generate_firewall(
        self,
        timestamp: Optional[datetime] = None,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        dst_port: Optional[int] = None,
        action: Optional[str] = None,
        protocol: Optional[str] = None,
        malicious: bool = False,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a palo-alto / cisco-asa style firewall log entry.

        Args:
            timestamp: Event timestamp.
            src_ip: Source IP (default: internal random).
            dst_ip: Destination IP (default: external random if malicious).
            dst_port: Destination port.
            action: Firewall action.
            protocol: Network protocol.
            malicious: Flag as attack traffic.

        Returns:
            SecurityEvent with pan:traffic sourcetype.
        """
        ts = timestamp or now_utc()
        src = src_ip or random_internal_ip()
        dst = dst_ip or (random_external_ip() if malicious else random_internal_ip())
        port = dst_port or random_port()
        act = action or ("allow" if not malicious else random.choice(["allow", "deny"]))
        proto = protocol or random.choice(PROTOCOLS)
        bytes_sent = random.randint(64, 1500) if not malicious else random.randint(100000, 5000000)
        bytes_recv = random.randint(64, 65535)
        packets = random.randint(1, 50)

        data: Dict[str, Any] = {
            "src_ip": src,
            "src_port": random.randint(49152, 65535),
            "dst_ip": dst,
            "dst_port": port,
            "protocol": proto,
            "action": act,
            "bytes_sent": bytes_sent,
            "bytes_received": bytes_recv,
            "packets": packets,
            "duration": random.randint(1, 3600),
            "app": random.choice(["web-browsing", "ssl", "ssh", "dns", "smtp", "unknown"]),
            "rule": f"rule_{random.randint(1, 50):02d}",
            "interface": random.choice(["eth0", "eth1", "bond0"]),
            "session_id": random.randint(100000, 999999),
            "flags": random.choice(["SYN", "SYN-ACK", "ACK", "FIN", "RST"]),
        }

        severity = "high" if malicious and act == "allow" else "informational"
        return SecurityEvent(
            data=data,
            sourcetype="pan:traffic",
            host=self.default_host,
            index=self.default_index,
            timestamp=ts,
            severity=severity,
            malicious=malicious,
        )

    def generate_dns(
        self,
        timestamp: Optional[datetime] = None,
        src_ip: Optional[str] = None,
        query: Optional[str] = None,
        tunneling: bool = False,
        malicious: bool = False,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a DNS query log event.

        Args:
            timestamp: Event timestamp.
            src_ip: Querying host IP.
            query: DNS query name (default: random domain).
            tunneling: If True, generate DNS tunneling-style query.
            malicious: Flag as malicious.

        Returns:
            SecurityEvent with stream:dns sourcetype.
        """
        ts = timestamp or now_utc()
        src = src_ip or random_internal_ip()
        q_name = query or random_dns_query(tunneling=tunneling)
        record_type = random.choice(["A", "AAAA", "MX", "TXT", "NS", "CNAME"])
        if tunneling:
            record_type = random.choice(["TXT", "NULL", "CNAME"])

        # Resolved IP
        if tunneling or malicious:
            answer = random_external_ip()
        else:
            answer = random_internal_ip()

        data: Dict[str, Any] = {
            "src_ip": src,
            "src_port": random.randint(1024, 65535),
            "dest_ip": "8.8.8.8" if malicious else random_internal_ip(),
            "dest_port": 53,
            "query": q_name,
            "record_type": record_type,
            "answer": answer,
            "reply_code": "NOERROR" if not malicious else random.choice(["NOERROR", "NXDOMAIN"]),
            "transaction_id": random.randint(1, 65535),
            "query_length": len(q_name),
            "ttl": random.choice([60, 300, 3600, 86400]),
        }

        # DNS tunneling typically has very long query names
        severity = "critical" if tunneling else ("medium" if malicious else "informational")
        return SecurityEvent(
            data=data,
            sourcetype="stream:dns",
            host=self.default_host,
            index=self.default_index,
            timestamp=ts,
            severity=severity,
            malicious=malicious or tunneling,
        )

    def generate_proxy(
        self,
        timestamp: Optional[datetime] = None,
        src_ip: Optional[str] = None,
        url: Optional[str] = None,
        method: Optional[str] = None,
        status_code: Optional[int] = None,
        user_agent: Optional[str] = None,
        malicious: bool = False,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a web proxy / Squid / Zscaler access log event.

        Args:
            timestamp: Event timestamp.
            src_ip: Client IP.
            url: Requested URL.
            method: HTTP method.
            status_code: HTTP response status.
            user_agent: User-Agent string.
            malicious: Flag as malicious.

        Returns:
            SecurityEvent with proxy sourcetype.
        """
        ts = timestamp or now_utc()
        src = src_ip or random_internal_ip()
        meth = method or random.choice(HTTP_METHODS)
        sc = status_code or random.choice(HTTP_STATUSES)
        ua = user_agent or random_user_agent(suspicious=malicious)

        if url is None:
            domain = random_domain_name(suspicious=malicious)
            paths = ["/", "/index.html", "/api/v1/data", "/upload", "/download", "/beacon"]
            url = f"https://{domain}{random.choice(paths)}"

        content_types = [
            "text/html", "application/json", "application/octet-stream",
            "image/png", "text/javascript", "application/x-gzip",
        ]
        bytes_out = random.randint(200, 50000) if not malicious else random.randint(100000, 100000000)

        data: Dict[str, Any] = {
            "src_ip": src,
            "src_port": random.randint(49152, 65535),
            "url": url,
            "uri_path": "/" + url.split("/", 3)[-1] if "/" in url else "/",
            "http_method": meth,
            "status": sc,
            "status_code": sc,
            "bytes_out": bytes_out,
            "bytes_in": random.randint(100, 2000),
            "response_time": random.randint(10, 5000),
            "user_agent": ua,
            "content_type": random.choice(content_types),
            "username": random_hostname() + "\\" + random.choice(["", "-"]),
            "action": "allowed" if sc < 400 else "blocked",
        }

        severity = "high" if malicious and bytes_out > 10000000 else (
            "medium" if malicious else "informational"
        )
        return SecurityEvent(
            data=data,
            sourcetype="proxy",
            host=self.default_host,
            index=self.default_index,
            timestamp=ts,
            severity=severity,
            malicious=malicious,
        )

    def generate_netflow(
        self,
        timestamp: Optional[datetime] = None,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        malicious: bool = False,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a NetFlow v9 / IPFIX-style record.

        Args:
            timestamp: Event timestamp.
            src_ip: Flow source IP.
            dst_ip: Flow destination IP.
            malicious: Flag as malicious.

        Returns:
            SecurityEvent with netflow sourcetype.
        """
        ts = timestamp or now_utc()
        src = src_ip or random_internal_ip()
        dst = dst_ip or (random_external_ip() if malicious else random_internal_ip())
        proto_num = random.choice([6, 17, 1])  # TCP, UDP, ICMP
        proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto_num, "TCP")

        data: Dict[str, Any] = {
            "src_ip": src,
            "src_port": random.randint(1024, 65535),
            "dst_ip": dst,
            "dst_port": random.randint(1, 65535),
            "protocol": proto_num,
            "protocol_name": proto_name,
            "bytes": random.randint(64, 1500000),
            "packets": random.randint(1, 10000),
            "flow_duration_ms": random.randint(1, 300000),
            "tcp_flags": random.randint(0, 63),
            "tos": 0,
            "input_snmp": random.randint(1, 10),
            "output_snmp": random.randint(1, 10),
        }

        return SecurityEvent(
            data=data,
            sourcetype="netflow",
            host=self.default_host,
            index=self.default_index,
            timestamp=ts,
            severity="high" if malicious else "informational",
            malicious=malicious,
        )

    def generate_dns_tunneling_burst(
        self,
        src_ip: str,
        count: int = 50,
        start_time: Optional[datetime] = None,
    ) -> List[SecurityEvent]:
        """
        Generate a burst of DNS tunneling queries simulating data exfiltration.

        Args:
            src_ip: Source IP performing the tunneling.
            count: Number of tunneling queries to generate.
            start_time: Start time for the burst.

        Returns:
            List of SecurityEvents representing DNS tunneling activity.
        """
        if start_time is None:
            start_time = now_utc()
        events: List[SecurityEvent] = []
        for i in range(count):
            from datetime import timedelta
            ts = start_time + timedelta(seconds=i * random.uniform(0.5, 3.0))
            events.append(self.generate_dns(
                timestamp=ts,
                src_ip=src_ip,
                tunneling=True,
                malicious=True,
            ))
        return events
