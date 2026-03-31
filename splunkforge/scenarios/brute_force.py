"""
Brute Force Attack Scenario
============================
Simulates a complete SSH/RDP brute force attack chain:

  Phase 1: Multiple failed authentication attempts (spread over 5-30 min)
  Phase 2: Successful login from attacker IP
  Phase 3: Post-exploitation discovery (whoami, net user, systeminfo, etc.)
  Phase 4: Persistence installation (scheduled task or registry run key)

MITRE ATT&CK Techniques:
  T1110.001  Brute Force: Password Guessing
  T1110.003  Brute Force: Password Spraying
  T1078      Valid Accounts
  T1059.001  Command and Scripting Interpreter: PowerShell
  T1053.005  Scheduled Task/Job: Scheduled Task
  T1547.001  Boot/Logon Autostart: Registry Run Keys
"""

import random
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from splunkforge.generators.auth_events import AuthEventGenerator
from splunkforge.generators.endpoint_events import EndpointEventGenerator
from splunkforge.generators.sysmon_events import SysmonEventGenerator
from splunkforge.generators.base_generator import SecurityEvent
from splunkforge.scenarios.scenario_engine import ScenarioResult
from splunkforge.utils import (
    get_logger,
    random_external_ip,
    random_internal_ip,
    random_username,
    random_hostname,
    now_utc,
    WindowsEventIDs,
)

logger = get_logger("scenarios.brute_force")


class BruteForceScenario:
    """
    Brute force attack scenario simulator.

    Generates a realistic time-ordered sequence of events representing
    a brute force attack against an RDP or SSH service, culminating in
    a successful login followed by post-exploitation activity.
    """

    SCENARIO_NAME = "brute_force"

    def run(
        self,
        start_time: Optional[datetime] = None,
        failed_count: int = 25,
        spread_minutes: int = 20,
        target_count: int = 1,
        attacker_ip: Optional[str] = None,
        target_user: Optional[str] = None,
        target_host: Optional[str] = None,
        service: str = "rdp",
        **kwargs: Any,
    ) -> ScenarioResult:
        """
        Execute the brute force scenario.

        Args:
            start_time: Scenario start time.
            failed_count: Number of failed login attempts before success.
            spread_minutes: Time window for spreading failed attempts.
            target_count: Number of target hosts/users to attack.
            attacker_ip: Attacker source IP (default: random external).
            target_user: Target username (default: random).
            target_host: Target host (default: random).
            service: Attack service type ('rdp' or 'ssh').

        Returns:
            ScenarioResult with all attack events.
        """
        if start_time is None:
            start_time = now_utc() - timedelta(hours=1)

        atk_ip = attacker_ip or random_external_ip()
        t_user = target_user or random.choice(["administrator", "admin", "sysadmin", random_username()])
        t_host = target_host or random_hostname()

        auth_gen = AuthEventGenerator(default_host=t_host)
        ep_gen = EndpointEventGenerator(default_host=t_host)
        sysmon_gen = SysmonEventGenerator(default_host=t_host)

        all_events: List[SecurityEvent] = []
        current_time = start_time

        logger.info(
            "[Brute Force] Attacker: %s → Target: %s@%s via %s",
            atk_ip, t_user, t_host, service.upper()
        )

        # ------------------------------------------------------------------
        # Phase 1: Brute Force Attempts
        # ------------------------------------------------------------------
        logger.info("[Phase 1] Generating %d failed %s login attempts", failed_count, service.upper())

        if service == "ssh":
            # Linux SSH brute force
            interval = (spread_minutes * 60) / max(failed_count, 1)
            for i in range(failed_count):
                jitter = random.uniform(-interval * 0.15, interval * 0.15)
                ts = current_time + timedelta(seconds=i * interval + jitter)
                event = auth_gen.generate_linux_auth(
                    timestamp=ts,
                    src_ip=atk_ip,
                    username=t_user,
                    success=False,
                    malicious=True,
                )
                all_events.append(event)
        else:
            # Windows RDP / SMB brute force
            for event in auth_gen.generate_brute_force_sequence(
                attacker_ip=atk_ip,
                target_user=t_user,
                failed_count=failed_count,
                start_time=current_time,
                spread_minutes=spread_minutes,
            ):
                all_events.append(event)

        # Advance time past the brute force window
        current_time = start_time + timedelta(minutes=spread_minutes + 2)

        # ------------------------------------------------------------------
        # Phase 2: Successful Login
        # ------------------------------------------------------------------
        logger.info("[Phase 2] Generating successful login event")
        current_time += timedelta(seconds=random.uniform(30, 120))

        if service == "ssh":
            success = auth_gen.generate_linux_auth(
                timestamp=current_time,
                src_ip=atk_ip,
                username=t_user,
                success=True,
                malicious=True,
            )
        else:
            success = auth_gen.generate_event(
                timestamp=current_time,
                event_id=WindowsEventIDs.LOGON_SUCCESS,
                src_ip=atk_ip,
                target_user=t_user,
                logon_type=10,  # RemoteInteractive
                malicious=True,
            )
            success.severity = "high"
        all_events.append(success)

        # ------------------------------------------------------------------
        # Phase 3: Post-Exploitation Discovery
        # ------------------------------------------------------------------
        logger.info("[Phase 3] Generating post-exploitation discovery commands")
        current_time += timedelta(seconds=random.uniform(15, 60))

        discovery_events = ep_gen.generate_post_exploitation_sequence(
            host=t_host,
            user=t_user,
            start_time=current_time,
        )
        all_events.extend(discovery_events)

        # Advance time past discovery phase
        current_time += timedelta(minutes=random.uniform(2, 8))

        # ------------------------------------------------------------------
        # Phase 4: Persistence Installation
        # ------------------------------------------------------------------
        logger.info("[Phase 4] Generating persistence mechanism")
        current_time += timedelta(seconds=random.uniform(30, 90))

        persistence_type = random.choice(["scheduled_task", "registry"])

        if persistence_type == "scheduled_task":
            persistence_event = ep_gen.generate_scheduled_task(
                timestamp=current_time,
                task_name=r"\Microsoft\Windows\WindowsUpdate\ScheduledStart",
                task_action=r"C:\Temp\svchost32.exe",
                malicious=True,
            )
        else:
            persistence_event = sysmon_gen.generate_registry(
                timestamp=current_time,
                key=r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                value_name="WindowsUpdate",
                value_data=r"C:\Temp\update.exe",
                malicious=True,
            )
        persistence_event.severity = "critical"
        all_events.append(persistence_event)

        # Optional: PowerShell download cradle for additional tooling
        current_time += timedelta(seconds=random.uniform(60, 180))
        ps_event = ep_gen.generate_powershell(
            timestamp=current_time,
            malicious=True,
            encoded=True,
        )
        ps_event.severity = "critical"
        all_events.append(ps_event)

        # Sort by timestamp
        all_events.sort(key=lambda e: e.timestamp)

        end_time = all_events[-1].timestamp

        metadata = {
            "attacker_ip": atk_ip,
            "target_user": t_user,
            "target_host": t_host,
            "service": service,
            "failed_attempts": failed_count,
            "spread_minutes": spread_minutes,
            "persistence_type": persistence_type,
            "phases": ["brute_force", "successful_login", "discovery", "persistence"],
            "mitre_techniques": [
                "T1110.001", "T1110.003", "T1078",
                "T1059.001", "T1053.005", "T1547.001",
            ],
        }

        return ScenarioResult(
            scenario_name=self.SCENARIO_NAME,
            attack_events=all_events,
            benign_events=[],
            metadata=metadata,
            start_time=start_time,
            end_time=end_time,
        )
