"""
Tests for SplunkForge Attack Scenarios
=======================================
Validates that each attack scenario produces a correct ScenarioResult
with expected event counts, proper metadata, and chronological ordering.
"""

import unittest
from datetime import datetime, timezone, timedelta

from splunkforge.scenarios.brute_force import BruteForceScenario
from splunkforge.scenarios.lateral_movement import LateralMovementScenario
from splunkforge.scenarios.data_exfiltration import DataExfiltrationScenario
from splunkforge.scenarios.ransomware import RansomwareScenario
from splunkforge.scenarios.insider_threat import InsiderThreatScenario
from splunkforge.scenarios.scenario_engine import ScenarioEngine, ScenarioResult
from splunkforge.utils import now_utc


def _fixed_start() -> datetime:
    """Return a fixed start time for deterministic testing."""
    return datetime(2024, 6, 15, 8, 0, 0, tzinfo=timezone.utc)


class TestBruteForceScenario(unittest.TestCase):
    """Tests for BruteForceScenario."""

    def setUp(self) -> None:
        self.scenario = BruteForceScenario()
        self.result = self.scenario.run(start_time=_fixed_start(), failed_count=10)

    def test_result_is_scenario_result(self) -> None:
        """run() must return a ScenarioResult."""
        self.assertIsInstance(self.result, ScenarioResult)

    def test_attack_events_not_empty(self) -> None:
        """Brute force must produce attack events."""
        self.assertGreater(len(self.result.attack_events), 0)

    def test_events_count_at_least_failed_plus_one(self) -> None:
        """Must have at least failed_count + 1 events (failures + success)."""
        self.assertGreaterEqual(len(self.result.attack_events), 11)

    def test_events_chronological(self) -> None:
        """Attack events must be in chronological order."""
        timestamps = [e.timestamp for e in self.result.attack_events]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_all_attack_events_malicious(self) -> None:
        """All attack events must be marked malicious."""
        for event in self.result.attack_events:
            self.assertTrue(event.malicious, f"Event not malicious: {event}")

    def test_metadata_has_attacker_ip(self) -> None:
        """Metadata must include attacker_ip."""
        self.assertIn("attacker_ip", self.result.metadata)

    def test_metadata_has_mitre_techniques(self) -> None:
        """Metadata must include MITRE technique list."""
        self.assertIn("mitre_techniques", self.result.metadata)
        self.assertGreater(len(self.result.metadata["mitre_techniques"]), 0)

    def test_scenario_name(self) -> None:
        """Scenario name must be 'brute_force'."""
        self.assertEqual(self.result.scenario_name, "brute_force")

    def test_summary_dict(self) -> None:
        """summary() must return a dictionary with required keys."""
        s = self.result.summary()
        for key in ["scenario", "total_events", "attack_events", "benign_events",
                    "attack_ratio", "start_time", "end_time", "duration_minutes"]:
            self.assertIn(key, s)

    def test_ssh_service(self) -> None:
        """SSH service brute force must produce Linux auth events."""
        result = self.scenario.run(
            start_time=_fixed_start(),
            failed_count=5,
            service="ssh",
        )
        ssh_events = [e for e in result.attack_events if e.sourcetype == "linux:auth"]
        self.assertGreater(len(ssh_events), 0)


class TestLateralMovementScenario(unittest.TestCase):
    """Tests for LateralMovementScenario."""

    def setUp(self) -> None:
        self.scenario = LateralMovementScenario()
        self.result = self.scenario.run(
            start_time=_fixed_start(),
            target_count=1,
        )

    def test_attack_events_not_empty(self) -> None:
        """Lateral movement must produce attack events."""
        self.assertGreater(len(self.result.attack_events), 10)

    def test_events_chronological(self) -> None:
        """Events must be in chronological order."""
        timestamps = [e.timestamp for e in self.result.attack_events]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_metadata_phases(self) -> None:
        """Metadata must include phase list."""
        self.assertIn("phases", self.result.metadata)
        phases = self.result.metadata["phases"]
        self.assertIn("initial_access", phases)
        self.assertIn("credential_dumping", phases)
        self.assertIn("lateral_movement", phases)

    def test_mitre_techniques_coverage(self) -> None:
        """Lateral movement must cover credential dumping technique."""
        techniques = self.result.metadata.get("mitre_techniques", [])
        self.assertIn("T1003.001", techniques)

    def test_pivot_hosts_in_metadata(self) -> None:
        """Metadata must list pivot hosts."""
        self.assertIn("pivot_hosts", self.result.metadata)


class TestDataExfiltrationScenario(unittest.TestCase):
    """Tests for DataExfiltrationScenario."""

    def setUp(self) -> None:
        self.scenario = DataExfiltrationScenario()
        self.result_dns = self.scenario.run(
            start_time=_fixed_start(),
            exfil_method="dns",
        )
        self.result_http = self.scenario.run(
            start_time=_fixed_start(),
            exfil_method="http",
        )

    def test_dns_exfil_produces_dns_events(self) -> None:
        """DNS exfil must produce stream:dns events."""
        dns_events = [e for e in self.result_dns.attack_events
                      if e.sourcetype == "stream:dns"]
        self.assertGreater(len(dns_events), 10)

    def test_http_exfil_produces_proxy_events(self) -> None:
        """HTTP exfil must produce proxy events."""
        proxy_events = [e for e in self.result_http.attack_events
                        if e.sourcetype == "proxy"]
        self.assertGreater(len(proxy_events), 0)

    def test_exfil_metadata_has_method(self) -> None:
        """Metadata must include exfil_method."""
        self.assertEqual(self.result_dns.metadata["exfil_method"], "dns")
        self.assertEqual(self.result_http.metadata["exfil_method"], "http")

    def test_log_cleanup_phase(self) -> None:
        """Data exfil scenario must include log cleanup events."""
        phases = self.result_dns.metadata.get("phases", [])
        self.assertIn("log_cleanup", phases)


class TestRansomwareScenario(unittest.TestCase):
    """Tests for RansomwareScenario."""

    def setUp(self) -> None:
        self.scenario = RansomwareScenario()
        self.result = self.scenario.run(
            start_time=_fixed_start(),
            target_count=20,
        )

    def test_ransomware_produces_many_file_events(self) -> None:
        """Ransomware must produce file creation events for encryption."""
        sysmon_events = [
            e for e in self.result.attack_events
            if "Sysmon" in e.sourcetype and e.data.get("EventCode") == 11
        ]
        self.assertGreaterEqual(len(sysmon_events), 20)

    def test_ransomware_has_defense_evasion_phase(self) -> None:
        """Metadata must include defense evasion phase."""
        phases = self.result.metadata.get("phases", [])
        self.assertIn("defense_evasion", phases)

    def test_ransomware_mitre_includes_t1486(self) -> None:
        """Ransomware must cover T1486 (Data Encrypted for Impact)."""
        techniques = self.result.metadata.get("mitre_techniques", [])
        self.assertIn("T1486", techniques)

    def test_ransomware_includes_powershell_events(self) -> None:
        """Ransomware must include PowerShell events."""
        ps_events = [
            e for e in self.result.attack_events
            if e.sourcetype == "WinEventLog:PowerShell"
        ]
        self.assertGreater(len(ps_events), 0)

    def test_victim_host_in_metadata(self) -> None:
        """Metadata must include victim_host."""
        self.assertIn("victim_host", self.result.metadata)


class TestInsiderThreatScenario(unittest.TestCase):
    """Tests for InsiderThreatScenario."""

    def setUp(self) -> None:
        self.scenario = InsiderThreatScenario()
        self.result_cloud = self.scenario.run(
            start_time=_fixed_start(),
            exfil_method="cloud",
        )
        self.result_usb = self.scenario.run(
            start_time=_fixed_start(),
            exfil_method="usb",
        )

    def test_insider_produces_auth_events(self) -> None:
        """Insider threat must produce authentication events."""
        auth_events = [
            e for e in self.result_cloud.attack_events
            if e.sourcetype == "WinEventLog:Security"
        ]
        self.assertGreater(len(auth_events), 0)

    def test_cloud_exfil_produces_proxy_events(self) -> None:
        """Cloud exfil must produce proxy events with large bytes_out."""
        proxy_events = [
            e for e in self.result_cloud.attack_events
            if e.sourcetype == "proxy"
        ]
        self.assertGreater(len(proxy_events), 0)

    def test_phases_in_metadata(self) -> None:
        """Metadata must include insider threat phases."""
        phases = self.result_cloud.metadata.get("phases", [])
        self.assertIn("after_hours_access", phases)
        self.assertIn("sensitive_share_access", phases)

    def test_mitre_t1078_included(self) -> None:
        """Insider threat must cover T1078 (Valid Accounts)."""
        techniques = self.result_cloud.metadata.get("mitre_techniques", [])
        self.assertIn("T1078", techniques)


class TestScenarioEngine(unittest.TestCase):
    """Tests for ScenarioEngine."""

    def test_engine_adds_noise(self) -> None:
        """ScenarioEngine with add_noise=True must produce benign events."""
        engine = ScenarioEngine(noise_ratio=2, seed=42)
        result = engine.run(BruteForceScenario, add_noise=True)
        self.assertGreater(result.benign_count, 0)

    def test_engine_without_noise(self) -> None:
        """ScenarioEngine with add_noise=False must have zero benign events."""
        engine = ScenarioEngine()
        result = engine.run(BruteForceScenario, add_noise=False)
        self.assertEqual(result.benign_count, 0)

    def test_engine_events_sorted(self) -> None:
        """ScenarioEngine result events must be time-sorted."""
        engine = ScenarioEngine(noise_ratio=3, seed=99)
        result = engine.run(BruteForceScenario, add_noise=True)
        timestamps = [e.timestamp for e in result.events]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_scenario_result_counts_consistent(self) -> None:
        """total_count must equal attack_count + benign_count."""
        engine = ScenarioEngine(noise_ratio=5, seed=7)
        result = engine.run(BruteForceScenario, add_noise=True)
        self.assertEqual(result.total_count, result.attack_count + result.benign_count)


if __name__ == "__main__":
    unittest.main(verbosity=2)
