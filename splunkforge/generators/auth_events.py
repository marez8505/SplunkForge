"""
Authentication Event Generator
================================
Generates Windows Security Event Log authentication events (4624, 4625, 4648)
and Linux auth.log / PAM authentication events.
"""

import random
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from splunkforge.generators.base_generator import BaseEventGenerator, SecurityEvent
from splunkforge.utils import (
    random_hostname,
    random_internal_ip,
    random_external_ip,
    random_username,
    random_domain,
    windows_event_time,
    now_utc,
    WindowsEventIDs,
)


# Logon type codes used in Windows Event 4624/4625
LOGON_TYPES = {
    2: "Interactive",
    3: "Network",
    4: "Batch",
    5: "Service",
    7: "Unlock",
    8: "NetworkCleartext",
    9: "NewCredentials",
    10: "RemoteInteractive",
    11: "CachedInteractive",
}

# Failure substatus codes for Event 4625
FAILURE_SUBSTATUS = {
    "0xC0000064": "User name does not exist",
    "0xC000006A": "Wrong password",
    "0xC0000234": "Account locked out",
    "0xC0000072": "Account disabled",
    "0xC000006F": "Outside allowed time",
    "0xC0000070": "Workstation restriction",
}


class AuthEventGenerator(BaseEventGenerator):
    """
    Generator for authentication-related security events.

    Produces Windows Event Log entries for logon success/failure and
    Linux PAM/syslog auth events. Supports configurable attack parameters
    such as brute-force login patterns and pass-the-hash indicators.
    """

    def generate_event(
        self,
        timestamp: Optional[datetime] = None,
        event_id: Optional[int] = None,
        src_ip: Optional[str] = None,
        target_user: Optional[str] = None,
        logon_type: Optional[int] = None,
        malicious: bool = False,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a Windows authentication event.

        Args:
            timestamp: Event timestamp.
            event_id: Windows Event ID (default: random 4624 or 4625).
            src_ip: Source IP address.
            target_user: Target username.
            logon_type: Logon type code (2, 3, 10, etc.).
            malicious: Flag event as part of an attack chain.

        Returns:
            SecurityEvent with WinEventLog:Security sourcetype.
        """
        ts = timestamp or now_utc()
        eid = event_id or random.choice([
            WindowsEventIDs.LOGON_SUCCESS,
            WindowsEventIDs.LOGON_SUCCESS,
            WindowsEventIDs.LOGON_SUCCESS,
            WindowsEventIDs.LOGON_FAILURE,
        ])
        src = src_ip or random_internal_ip()
        user = target_user or random_username()
        lt = logon_type or random.choice([2, 3, 10])
        host = random_hostname()
        domain = random_domain()

        data: Dict[str, Any] = {
            "EventCode": eid,
            "EventID": eid,
            "Type": "Security",
            "ComputerName": host,
            "TargetUserName": user,
            "TargetDomainName": domain.split(".")[0].upper(),
            "LogonType": lt,
            "LogonTypeName": LOGON_TYPES.get(lt, "Unknown"),
            "IpAddress": src,
            "IpPort": random.randint(49152, 65535),
            "WorkstationName": random_hostname(),
            "ProcessName": r"C:\Windows\System32\winlogon.exe",
            "ProcessId": hex(random.randint(500, 5000)),
            "AuthenticationPackageName": random.choice(["NTLM", "Kerberos", "Negotiate"]),
            "LmPackageName": "-",
            "KeyLength": random.choice([0, 128]),
            "EventTime": windows_event_time(ts),
        }

        if eid == WindowsEventIDs.LOGON_FAILURE:
            subcode = random.choice(list(FAILURE_SUBSTATUS.keys()))
            data["Status"] = "0xC000006D"
            data["SubStatus"] = subcode
            data["FailureReason"] = FAILURE_SUBSTATUS[subcode]
            severity = "medium" if malicious else "low"
        elif eid == WindowsEventIDs.LOGON_EXPLICIT_CRED:
            data["SubjectUserName"] = random_username()
            data["SubjectDomainName"] = domain.split(".")[0].upper()
            data["TargetServerName"] = random_hostname()
            severity = "high" if malicious else "low"
        else:
            data["Status"] = "0x0"
            data["SubStatus"] = "0x0"
            severity = "informational"

        return SecurityEvent(
            data=data,
            sourcetype="WinEventLog:Security",
            host=host,
            index=self.default_index,
            timestamp=ts,
            severity=severity,
            malicious=malicious,
        )

    def generate_benign(self, timestamp: Optional[datetime] = None) -> SecurityEvent:
        """Generate a normal successful workstation logon."""
        return self.generate_event(
            timestamp=timestamp,
            event_id=WindowsEventIDs.LOGON_SUCCESS,
            logon_type=2,
            malicious=False,
        )

    def generate_failed_login(
        self,
        timestamp: Optional[datetime] = None,
        src_ip: Optional[str] = None,
        target_user: Optional[str] = None,
    ) -> SecurityEvent:
        """
        Generate a failed authentication event.

        Args:
            timestamp: Event timestamp.
            src_ip: Attacker source IP.
            target_user: Target username being attacked.

        Returns:
            SecurityEvent representing Event ID 4625.
        """
        return self.generate_event(
            timestamp=timestamp,
            event_id=WindowsEventIDs.LOGON_FAILURE,
            src_ip=src_ip,
            target_user=target_user,
            logon_type=3,
            malicious=True,
        )

    def generate_brute_force_sequence(
        self,
        attacker_ip: str,
        target_user: str,
        failed_count: int = 20,
        start_time: Optional[datetime] = None,
        spread_minutes: int = 15,
    ) -> List[SecurityEvent]:
        """
        Generate a brute-force sequence: many failures followed by success.

        Args:
            attacker_ip: IP address of the brute-force source.
            target_user: Username being attacked.
            failed_count: Number of failed attempts before success.
            start_time: Start of the brute-force window.
            spread_minutes: Time window for spreading failed attempts.

        Returns:
            List of SecurityEvents (failures + final success).
        """
        if start_time is None:
            start_time = now_utc()

        events: List[SecurityEvent] = []
        interval = (spread_minutes * 60) / max(failed_count, 1)

        for i in range(failed_count):
            jitter = random.uniform(-interval * 0.1, interval * 0.1)
            ts = start_time + timedelta(seconds=i * interval + jitter)
            events.append(self.generate_failed_login(
                timestamp=ts,
                src_ip=attacker_ip,
                target_user=target_user,
            ))

        # Successful login after brute force
        success_ts = start_time + timedelta(minutes=spread_minutes + random.uniform(0.5, 2))
        success = self.generate_event(
            timestamp=success_ts,
            event_id=WindowsEventIDs.LOGON_SUCCESS,
            src_ip=attacker_ip,
            target_user=target_user,
            logon_type=10,  # RemoteInteractive / RDP
            malicious=True,
        )
        success.severity = "high"
        events.append(success)
        return events

    def generate_linux_auth(
        self,
        timestamp: Optional[datetime] = None,
        src_ip: Optional[str] = None,
        username: Optional[str] = None,
        success: bool = True,
        malicious: bool = False,
    ) -> SecurityEvent:
        """
        Generate a Linux PAM / sshd authentication event.

        Args:
            timestamp: Event timestamp.
            src_ip: Source IP.
            username: Username.
            success: Whether authentication succeeded.
            malicious: Flag as part of an attack.

        Returns:
            SecurityEvent with linux:auth sourcetype.
        """
        ts = timestamp or now_utc()
        src = src_ip or random_internal_ip()
        user = username or random_username()
        host = self.default_host

        if success:
            message = (
                f"sshd[{random.randint(1000, 9999)}]: "
                f"Accepted password for {user} from {src} port "
                f"{random.randint(49152, 65535)} ssh2"
            )
            severity = "informational"
        else:
            message = (
                f"sshd[{random.randint(1000, 9999)}]: "
                f"Failed password for {'invalid user ' if random.random() < 0.3 else ''}"
                f"{user} from {src} port {random.randint(49152, 65535)} ssh2"
            )
            severity = "medium" if malicious else "low"

        data: Dict[str, Any] = {
            "message": message,
            "process": "sshd",
            "pid": random.randint(1000, 9999),
            "user": user,
            "src_ip": src,
            "src_port": random.randint(49152, 65535),
            "action": "success" if success else "failure",
            "app": "ssh",
        }

        return SecurityEvent(
            data=data,
            sourcetype="linux:auth",
            host=host,
            index=self.default_index,
            timestamp=ts,
            severity=severity,
            malicious=malicious,
        )

    def generate_account_created(
        self,
        timestamp: Optional[datetime] = None,
        new_user: Optional[str] = None,
        created_by: Optional[str] = None,
    ) -> SecurityEvent:
        """
        Generate a Windows account creation event (4720).

        Args:
            timestamp: Event timestamp.
            new_user: Name of the newly created account.
            created_by: Username of the creator.

        Returns:
            SecurityEvent for Event ID 4720.
        """
        ts = timestamp or now_utc()
        host = random_hostname()
        data: Dict[str, Any] = {
            "EventCode": WindowsEventIDs.ACCOUNT_CREATED,
            "EventID": WindowsEventIDs.ACCOUNT_CREATED,
            "Type": "Security",
            "ComputerName": host,
            "TargetUserName": new_user or random_username(),
            "SubjectUserName": created_by or random_username(),
            "SubjectDomainName": random_domain().split(".")[0].upper(),
            "EventTime": windows_event_time(ts),
        }
        return SecurityEvent(
            data=data,
            sourcetype="WinEventLog:Security",
            host=host,
            index=self.default_index,
            timestamp=ts,
            severity="high",
            malicious=True,
        )
