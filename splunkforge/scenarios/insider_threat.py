"""
Insider Threat Scenario
=======================
Simulates a malicious insider or compromised privileged account:

  Phase 1: After-hours login (unusual time-of-day patterns)
  Phase 2: Accessing sensitive file shares not normally accessed
  Phase 3: Bulk file downloads/copies to local staging
  Phase 4: USB device connection or cloud upload exfiltration

MITRE ATT&CK Techniques:
  T1078     Valid Accounts (privileged insider access)
  T1083     File and Directory Discovery
  T1005     Data from Local System
  T1039     Data from Network Shared Drive
  T1025     Data from Removable Media
  T1567.002 Exfiltration to Cloud Storage (OneDrive, Dropbox, etc.)
  T1074.001 Local Data Staging
"""

import random
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from splunkforge.generators.auth_events import AuthEventGenerator
from splunkforge.generators.endpoint_events import EndpointEventGenerator
from splunkforge.generators.network_events import NetworkEventGenerator
from splunkforge.generators.sysmon_events import SysmonEventGenerator
from splunkforge.generators.base_generator import SecurityEvent
from splunkforge.scenarios.scenario_engine import ScenarioResult
from splunkforge.utils import (
    get_logger,
    random_internal_ip,
    random_username,
    random_hostname,
    now_utc,
    WindowsEventIDs,
)

logger = get_logger("scenarios.insider_threat")

# Cloud storage domains for exfiltration detection
_CLOUD_DOMAINS = [
    "onedrive.live.com",
    "d.docs.live.net",
    "api.dropboxapi.com",
    "content.dropboxapi.com",
    "drive.google.com",
    "docs.google.com",
    "sharepoint.com",
    "box.com",
    "wetransfer.com",
]

# Sensitive file shares insiders typically target
_SENSITIVE_PATHS = [
    r"\\FILESVR-001\Finance$",
    r"\\FILESVR-001\Executive$",
    r"\\FILESVR-001\HR$",
    r"\\FILESVR-002\Legal$",
    r"\\FILESVR-002\RD$",
    r"\\DC-0001\NETLOGON",
    r"\\DBSVR-001\Backup$",
]


def _after_hours_time(base: datetime, hour: int = 22) -> datetime:
    """Return a datetime set to the given hour (simulating after-hours access)."""
    return base.replace(hour=hour, minute=random.randint(0, 59), second=random.randint(0, 59))


class InsiderThreatScenario:
    """
    Insider threat scenario simulator.

    Models a trusted employee with legitimate credentials who accesses
    data they are not normally authorized to view, stages it, and
    uploads it to personal cloud storage or copies to USB.
    """

    SCENARIO_NAME = "insider_threat"

    def run(
        self,
        start_time: Optional[datetime] = None,
        target_count: int = 1,
        exfil_method: str = "cloud",
        username: Optional[str] = None,
        src_host: Optional[str] = None,
        **kwargs: Any,
    ) -> ScenarioResult:
        """
        Execute the insider threat scenario.

        Args:
            start_time: Scenario start time (will be pushed to after-hours).
            target_count: Kept for API compatibility.
            exfil_method: Exfiltration method: 'cloud' or 'usb'.
            username: Insider username.
            src_host: Insider workstation hostname.

        Returns:
            ScenarioResult with all attack events.
        """
        if start_time is None:
            start_time = now_utc() - timedelta(hours=3)

        # Set scenario to begin at after-hours time (10 PM)
        after_hours = _after_hours_time(start_time, hour=random.choice([21, 22, 23, 0, 1]))
        if after_hours < start_time:
            after_hours += timedelta(days=1)

        user = username or random_username()
        host = src_host or random_hostname(prefix="WKSTN")

        auth_gen = AuthEventGenerator()
        ep_gen = EndpointEventGenerator(default_host=host)
        net_gen = NetworkEventGenerator()
        sysmon_gen = SysmonEventGenerator(default_host=host)

        all_events: List[SecurityEvent] = []
        current_time = after_hours

        logger.info(
            "[Insider Threat] User: %s Host: %s | Method: %s | After hours: %s",
            user, host, exfil_method, after_hours.strftime("%H:%M")
        )

        # ------------------------------------------------------------------
        # Phase 1: After-Hours Login
        # ------------------------------------------------------------------
        logger.info("[Phase 1] After-hours authentication")

        # Badge-in / workstation unlock at unusual hour
        after_hrs_logon = auth_gen.generate_event(
            timestamp=current_time,
            event_id=WindowsEventIDs.LOGON_SUCCESS,
            src_ip=random_internal_ip(),
            target_user=user,
            logon_type=2,
            malicious=True,
        )
        after_hrs_logon.data["ComputerName"] = host
        after_hrs_logon.severity = "medium"
        after_hrs_logon.data["note"] = "after_hours_access"
        all_events.append(after_hrs_logon)
        current_time += timedelta(seconds=random.uniform(5, 30))

        # VPN/remote access if outside business hours
        vpn_logon = auth_gen.generate_event(
            timestamp=current_time,
            event_id=WindowsEventIDs.LOGON_SUCCESS,
            src_ip=random_internal_ip(),
            target_user=user,
            logon_type=10,
            malicious=True,
        )
        vpn_logon.severity = "medium"
        all_events.append(vpn_logon)
        current_time += timedelta(minutes=random.uniform(1, 5))

        # ------------------------------------------------------------------
        # Phase 2: Accessing Sensitive Shares (Unusual for this User)
        # ------------------------------------------------------------------
        logger.info("[Phase 2] Accessing sensitive file shares")

        accessed_shares = random.sample(_SENSITIVE_PATHS, min(4, len(_SENSITIVE_PATHS)))

        for share in accessed_shares:
            share_event = auth_gen.generate_event(
                timestamp=current_time,
                event_id=5140,
                src_ip=random_internal_ip(),
                target_user=user,
                logon_type=3,
                malicious=True,
            )
            share_event.data["ShareName"] = share.split("$")[0].split("\\")[-1] + "$"
            share_event.data["ShareLocalPath"] = share
            share_event.data["ObjectType"] = "File"
            share_event.data["ComputerName"] = share.split("\\")[2] if len(share.split("\\")) > 2 else host
            share_event.severity = "medium"
            all_events.append(share_event)
            current_time += timedelta(seconds=random.uniform(15, 120))

        # File directory browsing
        dir_cmd = ep_gen.generate_process_create(
            timestamp=current_time,
            process_name="cmd.exe",
            command_line=f"cmd.exe /c dir /s /b {accessed_shares[0]}",
            user=user,
            host=host,
            malicious=True,
        )
        all_events.append(dir_cmd)
        current_time += timedelta(minutes=random.uniform(1, 3))

        # ------------------------------------------------------------------
        # Phase 3: Bulk File Download / Copy
        # ------------------------------------------------------------------
        logger.info("[Phase 3] Bulk file copying")

        # xcopy/robocopy to local staging
        bulk_copy = ep_gen.generate_process_create(
            timestamp=current_time,
            process_name="robocopy.exe",
            command_line=(
                f"robocopy.exe {accessed_shares[0]} "
                r"C:\Users\{u}\Desktop\backup /E /COPYALL".format(u=user)
            ),
            user=user,
            host=host,
            malicious=True,
        )
        all_events.append(bulk_copy)
        current_time += timedelta(minutes=random.uniform(5, 20))

        # Large outbound proxy activity to cloud / file hosting
        for _ in range(random.randint(3, 8)):
            big_transfer = net_gen.generate_proxy(
                timestamp=current_time,
                src_ip=random_internal_ip(),
                url=f"https://{random.choice(_CLOUD_DOMAINS)}/files/upload",
                method="POST",
                status_code=200,
                malicious=True,
            )
            big_transfer.data["bytes_out"] = random.randint(5000000, 200000000)
            big_transfer.severity = "high"
            all_events.append(big_transfer)
            current_time += timedelta(minutes=random.uniform(1, 5))

        # Large DNS query volume to cloud provider
        cloud_dns = net_gen.generate_dns(
            timestamp=current_time,
            src_ip=random_internal_ip(),
            query=random.choice(_CLOUD_DOMAINS),
            malicious=True,
        )
        all_events.append(cloud_dns)
        current_time += timedelta(seconds=random.uniform(30, 120))

        # ------------------------------------------------------------------
        # Phase 4: Exfiltration (Cloud Upload or USB)
        # ------------------------------------------------------------------
        logger.info("[Phase 4] Exfiltration via %s", exfil_method)

        if exfil_method == "usb":
            # USB device connection event
            usb_event = ep_gen.generate_process_create(
                timestamp=current_time,
                process_name="explorer.exe",
                command_line="explorer.exe E:\\",
                user=user,
                host=host,
                malicious=False,
            )
            usb_event.data["event_type"] = "usb_device_connected"
            usb_event.data["device_class"] = "DiskDrive"
            usb_event.data["device_description"] = "SanDisk Ultra 64GB"
            usb_event.data["drive_letter"] = "E:\\"
            usb_event.severity = "high"
            usb_event.malicious = True
            all_events.append(usb_event)
            current_time += timedelta(seconds=random.uniform(5, 20))

            # File copy to USB
            usb_copy = ep_gen.generate_process_create(
                timestamp=current_time,
                process_name="robocopy.exe",
                command_line=(
                    r"robocopy.exe C:\Users\{u}\Desktop\backup E:\backup /E".format(u=user)
                ),
                user=user,
                host=host,
                malicious=True,
            )
            usb_copy.severity = "critical"
            all_events.append(usb_copy)

        else:
            # Cloud upload via OneDrive/Dropbox API
            cloud_upload = net_gen.generate_proxy(
                timestamp=current_time,
                src_ip=random_internal_ip(),
                url=f"https://{random.choice(_CLOUD_DOMAINS)}/upload/put",
                method="PUT",
                status_code=200,
                malicious=True,
            )
            cloud_upload.data["bytes_out"] = random.randint(100000000, 2000000000)  # Up to 2GB
            cloud_upload.severity = "critical"
            all_events.append(cloud_upload)
            current_time += timedelta(minutes=random.uniform(2, 10))

            # OneDrive sync process activity
            od_sync = sysmon_gen.generate_network_connect(
                timestamp=current_time,
                dst_ip=None,  # Will be randomized
                dst_port=443,
                process="C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe",
                malicious=True,
            )
            od_sync.data["DestinationHostname"] = random.choice(_CLOUD_DOMAINS)
            od_sync.data["bytes_transferred"] = random.randint(100000000, 500000000)
            od_sync.severity = "high"
            all_events.append(od_sync)

        current_time += timedelta(minutes=random.uniform(1, 5))

        # Logoff after activity
        logoff = auth_gen.generate_event(
            timestamp=current_time,
            event_id=WindowsEventIDs.LOGOFF,
            src_ip=random_internal_ip(),
            target_user=user,
            malicious=False,
        )
        logoff.data["ComputerName"] = host
        all_events.append(logoff)

        all_events.sort(key=lambda e: e.timestamp)

        metadata = {
            "insider_user": user,
            "src_host": host,
            "exfil_method": exfil_method,
            "accessed_shares": accessed_shares,
            "access_time": after_hours.strftime("%H:%M"),
            "phases": [
                "after_hours_access", "sensitive_share_access",
                "bulk_copy", "exfiltration"
            ],
            "mitre_techniques": [
                "T1078", "T1083", "T1005", "T1039",
                "T1025", "T1567.002", "T1074.001",
            ],
        }

        return ScenarioResult(
            scenario_name=self.SCENARIO_NAME,
            attack_events=all_events,
            benign_events=[],
            metadata=metadata,
            start_time=start_time,
            end_time=all_events[-1].timestamp,
        )
