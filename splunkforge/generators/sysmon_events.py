"""
Sysmon Event Generator
======================
Generates Microsoft Sysinternals Sysmon events covering process creation,
network connections, file creation, registry modifications, DNS queries,
and remote thread injection — critical for advanced threat detection.
"""

import random
from datetime import datetime
from typing import Any, Dict, List, Optional

from splunkforge.generators.base_generator import BaseEventGenerator, SecurityEvent
from splunkforge.utils import (
    random_hostname,
    random_username,
    random_internal_ip,
    random_external_ip,
    random_process,
    random_process_id,
    random_win_path,
    random_hex,
    random_base64_payload,
    random_domain_name,
    windows_event_time,
    now_utc,
    SysmonEventIDs,
)

# Common Sysmon hash values (SHA256 format for realism)
def _random_sha256() -> str:
    return random_hex(64).upper()

# Registry keys associated with persistence
_PERSISTENCE_REGISTRY_KEYS = [
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    r"HKLM\SYSTEM\CurrentControlSet\Services",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
]

_BENIGN_REGISTRY_KEYS = [
    r"HKCU\SOFTWARE\Microsoft\Office\16.0\Common",
    r"HKCU\SOFTWARE\Google\Chrome\BLBeacon",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
    r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist",
]


class SysmonEventGenerator(BaseEventGenerator):
    """
    Generator for Sysmon telemetry events.

    Supports all major Sysmon event types including process creation (EID 1),
    network connections (EID 3), file creation (EID 11), registry events
    (EID 12/13), DNS queries (EID 22), and remote thread creation (EID 8).
    """

    def generate_event(
        self,
        timestamp: Optional[datetime] = None,
        event_id: Optional[int] = None,
        malicious: bool = False,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a Sysmon event, dispatching on event_id.

        Args:
            timestamp: Event timestamp.
            event_id: Sysmon event ID (default: random selection).
            malicious: Flag as malicious.

        Returns:
            SecurityEvent with XmlWinEventLog:Microsoft-Windows-Sysmon/Operational sourcetype.
        """
        eid = event_id or random.choice([
            SysmonEventIDs.PROCESS_CREATE,
            SysmonEventIDs.NETWORK_CONNECT,
            SysmonEventIDs.FILE_CREATE,
            SysmonEventIDs.REGISTRY_SET,
            SysmonEventIDs.DNS_QUERY,
        ])
        dispatch = {
            SysmonEventIDs.PROCESS_CREATE: self.generate_process_create,
            SysmonEventIDs.NETWORK_CONNECT: self.generate_network_connect,
            SysmonEventIDs.FILE_CREATE: self.generate_file_create,
            SysmonEventIDs.REGISTRY_ADD_DELETE: self.generate_registry,
            SysmonEventIDs.REGISTRY_SET: self.generate_registry,
            SysmonEventIDs.DNS_QUERY: self.generate_dns_query,
            SysmonEventIDs.CREATE_REMOTE_THREAD: self.generate_remote_thread,
            SysmonEventIDs.PROCESS_ACCESS: self.generate_process_access,
        }
        fn = dispatch.get(eid, self.generate_process_create)
        return fn(timestamp=timestamp, malicious=malicious, **kwargs)

    def generate_benign(self, timestamp: Optional[datetime] = None) -> SecurityEvent:
        """Generate a normal process creation event."""
        return self.generate_process_create(timestamp=timestamp, malicious=False)

    def generate_process_create(
        self,
        timestamp: Optional[datetime] = None,
        image: Optional[str] = None,
        parent_image: Optional[str] = None,
        command_line: Optional[str] = None,
        user: Optional[str] = None,
        host: Optional[str] = None,
        malicious: bool = False,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a Sysmon process creation event (EID 1).

        Args:
            timestamp: Event timestamp.
            image: Full image path of process.
            parent_image: Full path of parent process.
            command_line: Command line arguments.
            user: User context.
            host: Computer name.
            malicious: Flag as malicious.

        Returns:
            SecurityEvent with Sysmon sourcetype.
        """
        ts = timestamp or now_utc()
        computer = host or random_hostname()
        usr = user or random_username()

        proc = image or random_process(suspicious=malicious)
        parent = parent_image or random_process(suspicious=False)

        if not proc.startswith("C:\\"):
            proc_path = f"C:\\Windows\\System32\\{proc}" if not malicious else f"C:\\Temp\\{proc}"
        else:
            proc_path = proc

        if not parent.startswith("C:\\"):
            parent_path = f"C:\\Windows\\System32\\{parent}"
        else:
            parent_path = parent

        if command_line is None:
            if malicious:
                cmd = f"{proc_path} -enc {random_base64_payload(30, 80)}"
            else:
                cmd = proc_path

        hashes = f"MD5={random_hex(32).upper()},SHA256={_random_sha256()}"

        data: Dict[str, Any] = {
            "EventID": SysmonEventIDs.PROCESS_CREATE,
            "EventCode": SysmonEventIDs.PROCESS_CREATE,
            "Computer": computer,
            "User": f"CORP\\{usr}",
            "UtcTime": windows_event_time(ts),
            "ProcessGuid": f"{{{random_hex(8)}-{random_hex(4)}-{random_hex(4)}-{random_hex(4)}-{random_hex(12)}}}",
            "ProcessId": random_process_id(),
            "Image": proc_path,
            "FileVersion": f"{random.randint(1, 10)}.{random.randint(0, 9)}.{random.randint(0, 9999)}.0",
            "Description": "Windows Command Processor" if "cmd" in proc.lower() else proc,
            "Product": "Microsoft Windows Operating System",
            "Company": "Microsoft Corporation",
            "OriginalFileName": proc,
            "CommandLine": command_line if command_line is not None else cmd,
            "CurrentDirectory": random_win_path(user=usr) + "\\",
            "LogonGuid": f"{{{random_hex(8)}-{random_hex(4)}-{random_hex(4)}-{random_hex(4)}-{random_hex(12)}}}",
            "LogonId": hex(random.randint(0x100000, 0xFFFFFF)),
            "TerminalSessionId": random.randint(0, 2),
            "IntegrityLevel": "High" if malicious else random.choice(["Medium", "Low", "System"]),
            "Hashes": hashes,
            "ParentProcessGuid": f"{{{random_hex(8)}-{random_hex(4)}-{random_hex(4)}-{random_hex(4)}-{random_hex(12)}}}",
            "ParentProcessId": random_process_id(),
            "ParentImage": parent_path,
            "ParentCommandLine": parent_path,
        }

        return SecurityEvent(
            data=data,
            sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
            host=computer,
            index=self.default_index,
            timestamp=ts,
            severity="high" if malicious else "informational",
            malicious=malicious,
        )

    def generate_network_connect(
        self,
        timestamp: Optional[datetime] = None,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        dst_port: Optional[int] = None,
        process: Optional[str] = None,
        malicious: bool = False,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a Sysmon network connection event (EID 3).

        Args:
            timestamp: Event timestamp.
            src_ip: Source IP.
            dst_ip: Destination IP.
            dst_port: Destination port.
            process: Process establishing the connection.
            malicious: Flag as malicious.

        Returns:
            SecurityEvent with Sysmon sourcetype.
        """
        ts = timestamp or now_utc()
        computer = random_hostname()
        src = src_ip or random_internal_ip()
        dst = dst_ip or (random_external_ip() if malicious else random_internal_ip())
        port = dst_port or (random.choice([4444, 8080, 443, 80, 1337, 6666]) if malicious else random.choice([80, 443, 53, 22]))
        proc = process or random_process(suspicious=malicious)

        data: Dict[str, Any] = {
            "EventID": SysmonEventIDs.NETWORK_CONNECT,
            "EventCode": SysmonEventIDs.NETWORK_CONNECT,
            "Computer": computer,
            "UtcTime": windows_event_time(ts),
            "ProcessGuid": f"{{{random_hex(36)}}}",
            "ProcessId": random_process_id(),
            "Image": f"C:\\Windows\\System32\\{proc}" if not "\\" in proc else proc,
            "User": f"CORP\\{random_username()}",
            "Protocol": "tcp",
            "Initiated": True,
            "SourceIsIpv6": False,
            "SourceIp": src,
            "SourceHostname": random_hostname(),
            "SourcePort": random.randint(49152, 65535),
            "SourcePortName": "-",
            "DestinationIsIpv6": False,
            "DestinationIp": dst,
            "DestinationHostname": random_domain_name(suspicious=malicious),
            "DestinationPort": port,
            "DestinationPortName": "https" if port == 443 else str(port),
        }

        severity = "high" if malicious and port in [4444, 1337, 6666] else (
            "medium" if malicious else "informational"
        )
        return SecurityEvent(
            data=data,
            sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
            host=computer,
            index=self.default_index,
            timestamp=ts,
            severity=severity,
            malicious=malicious,
        )

    def generate_file_create(
        self,
        timestamp: Optional[datetime] = None,
        target_filename: Optional[str] = None,
        process: Optional[str] = None,
        malicious: bool = False,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a Sysmon file creation event (EID 11).

        Args:
            timestamp: Event timestamp.
            target_filename: Path to the created file.
            process: Process that created the file.
            malicious: Flag as malicious.

        Returns:
            SecurityEvent with Sysmon sourcetype.
        """
        ts = timestamp or now_utc()
        computer = random_hostname()

        if malicious:
            suspicious_files = [
                r"C:\Temp\payload.exe",
                r"C:\Temp\update.ps1",
                r"C:\Windows\Temp\svchost32.exe",
                r"C:\ProgramData\Microsoft\svc.exe",
                r"C:\Users\Public\malware.bat",
                r"C:\Temp\mimikatz.exe",
            ]
            filename = target_filename or random.choice(suspicious_files)
            proc = process or random_process(suspicious=True)
        else:
            filename = target_filename or random_win_path() + "\\file_" + random_hex(4) + ".tmp"
            proc = process or random_process(suspicious=False)

        data: Dict[str, Any] = {
            "EventID": SysmonEventIDs.FILE_CREATE,
            "EventCode": SysmonEventIDs.FILE_CREATE,
            "Computer": computer,
            "UtcTime": windows_event_time(ts),
            "ProcessGuid": f"{{{random_hex(36)}}}",
            "ProcessId": random_process_id(),
            "Image": f"C:\\Windows\\System32\\{proc}",
            "TargetFilename": filename,
            "CreationUtcTime": windows_event_time(ts),
            "Hashes": f"SHA256={_random_sha256()}",
        }

        return SecurityEvent(
            data=data,
            sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
            host=computer,
            index=self.default_index,
            timestamp=ts,
            severity="high" if malicious else "informational",
            malicious=malicious,
        )

    def generate_registry(
        self,
        timestamp: Optional[datetime] = None,
        key: Optional[str] = None,
        value_name: Optional[str] = None,
        value_data: Optional[str] = None,
        malicious: bool = False,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a Sysmon registry modification event (EID 12/13).

        Args:
            timestamp: Event timestamp.
            key: Registry key path.
            value_name: Registry value name.
            value_data: Registry value data.
            malicious: Flag as malicious.

        Returns:
            SecurityEvent with Sysmon sourcetype.
        """
        ts = timestamp or now_utc()
        computer = random_hostname()

        if malicious:
            reg_key = key or random.choice(_PERSISTENCE_REGISTRY_KEYS)
            val_name = value_name or random.choice(["Update", "WindowsUpdate", "SvcMonitor"])
            val_data = value_data or f"C:\\Temp\\{random_process(suspicious=True)}"
            eid = SysmonEventIDs.REGISTRY_SET
        else:
            reg_key = key or random.choice(_BENIGN_REGISTRY_KEYS)
            val_name = value_name or "config"
            val_data = value_data or "0"
            eid = random.choice([SysmonEventIDs.REGISTRY_ADD_DELETE, SysmonEventIDs.REGISTRY_SET])

        data: Dict[str, Any] = {
            "EventID": eid,
            "EventCode": eid,
            "Computer": computer,
            "UtcTime": windows_event_time(ts),
            "EventType": "SetValue" if eid == SysmonEventIDs.REGISTRY_SET else "CreateKey",
            "ProcessGuid": f"{{{random_hex(36)}}}",
            "ProcessId": random_process_id(),
            "Image": f"C:\\Windows\\System32\\{random_process(suspicious=malicious)}",
            "TargetObject": f"{reg_key}\\{val_name}",
            "Details": val_data,
        }

        return SecurityEvent(
            data=data,
            sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
            host=computer,
            index=self.default_index,
            timestamp=ts,
            severity="critical" if malicious and "Run" in reg_key else (
                "high" if malicious else "informational"
            ),
            malicious=malicious,
        )

    def generate_dns_query(
        self,
        timestamp: Optional[datetime] = None,
        query_name: Optional[str] = None,
        process: Optional[str] = None,
        malicious: bool = False,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a Sysmon DNS query event (EID 22).

        Args:
            timestamp: Event timestamp.
            query_name: Domain name queried.
            process: Process issuing the query.
            malicious: Flag as malicious.

        Returns:
            SecurityEvent with Sysmon sourcetype.
        """
        ts = timestamp or now_utc()
        computer = random_hostname()
        q = query_name or random_domain_name(suspicious=malicious)
        proc = process or random_process(suspicious=malicious)

        data: Dict[str, Any] = {
            "EventID": SysmonEventIDs.DNS_QUERY,
            "EventCode": SysmonEventIDs.DNS_QUERY,
            "Computer": computer,
            "UtcTime": windows_event_time(ts),
            "RuleName": "-",
            "ProcessGuid": f"{{{random_hex(36)}}}",
            "ProcessId": random_process_id(),
            "QueryName": q,
            "QueryStatus": "0",
            "QueryResults": f"{random_internal_ip() if not malicious else random_external_ip()};",
            "Image": f"C:\\Windows\\System32\\{proc}",
        }

        return SecurityEvent(
            data=data,
            sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
            host=computer,
            index=self.default_index,
            timestamp=ts,
            severity="medium" if malicious else "informational",
            malicious=malicious,
        )

    def generate_remote_thread(
        self,
        timestamp: Optional[datetime] = None,
        source_process: Optional[str] = None,
        target_process: Optional[str] = None,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a Sysmon remote thread creation event (EID 8).

        This is typically indicative of process injection (e.g., DLL injection,
        shellcode injection, or process hollowing).

        Args:
            timestamp: Event timestamp.
            source_process: Injecting process image path.
            target_process: Target process being injected into.

        Returns:
            SecurityEvent with Sysmon sourcetype, always marked malicious.
        """
        ts = timestamp or now_utc()
        computer = random_hostname()

        src_proc = source_process or f"C:\\Temp\\{random_process(suspicious=True)}"
        tgt_proc = target_process or random.choice([
            "C:\\Windows\\System32\\svchost.exe",
            "C:\\Windows\\System32\\lsass.exe",
            "C:\\Windows\\explorer.exe",
            "C:\\Windows\\System32\\notepad.exe",
        ])

        data: Dict[str, Any] = {
            "EventID": SysmonEventIDs.CREATE_REMOTE_THREAD,
            "EventCode": SysmonEventIDs.CREATE_REMOTE_THREAD,
            "Computer": computer,
            "UtcTime": windows_event_time(ts),
            "SourceProcessGuid": f"{{{random_hex(36)}}}",
            "SourceProcessId": random_process_id(),
            "SourceImage": src_proc,
            "TargetProcessGuid": f"{{{random_hex(36)}}}",
            "TargetProcessId": random_process_id(),
            "TargetImage": tgt_proc,
            "NewThreadId": random.randint(1000, 9999),
            "StartAddress": f"0x{random_hex(16).upper()}",
            "StartModule": "-",
            "StartFunction": "-",
        }

        return SecurityEvent(
            data=data,
            sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
            host=computer,
            index=self.default_index,
            timestamp=ts,
            severity="critical",
            malicious=True,
        )

    def generate_process_access(
        self,
        timestamp: Optional[datetime] = None,
        target_process: Optional[str] = None,
        malicious: bool = False,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a Sysmon process access event (EID 10).

        Commonly seen during credential dumping (e.g., lsass memory access).

        Args:
            timestamp: Event timestamp.
            target_process: Target process being accessed.
            malicious: Flag as malicious.

        Returns:
            SecurityEvent with Sysmon sourcetype.
        """
        ts = timestamp or now_utc()
        computer = random_hostname()

        if malicious:
            tgt = target_process or "C:\\Windows\\System32\\lsass.exe"
            src = f"C:\\Temp\\{random_process(suspicious=True)}"
            access = "0x1010"  # PROCESS_VM_READ | PROCESS_QUERY_INFORMATION
        else:
            tgt = target_process or f"C:\\Windows\\System32\\{random_process()}"
            src = f"C:\\Windows\\System32\\{random_process()}"
            access = "0x1000"

        data: Dict[str, Any] = {
            "EventID": SysmonEventIDs.PROCESS_ACCESS,
            "EventCode": SysmonEventIDs.PROCESS_ACCESS,
            "Computer": computer,
            "UtcTime": windows_event_time(ts),
            "SourceProcessGuid": f"{{{random_hex(36)}}}",
            "SourceProcessId": random_process_id(),
            "SourceThreadId": random.randint(1000, 9999),
            "SourceImage": src,
            "TargetProcessGuid": f"{{{random_hex(36)}}}",
            "TargetProcessId": random_process_id(),
            "TargetImage": tgt,
            "GrantedAccess": access,
            "CallTrace": f"C:\\Windows\\SYSTEM32\\ntdll.dll+{random_hex(6)}|C:\\Windows\\System32\\KERNELBASE.dll+{random_hex(5)}",
        }

        lsass_access = malicious and "lsass" in tgt.lower()
        return SecurityEvent(
            data=data,
            sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
            host=computer,
            index=self.default_index,
            timestamp=ts,
            severity="critical" if lsass_access else ("high" if malicious else "informational"),
            malicious=malicious,
        )
