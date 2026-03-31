"""
Tests for SplunkForge Event Generators
=======================================
Verifies that all event generators produce correctly structured SecurityEvent
objects with required fields, valid timestamps, and proper sourcetypes.
"""

import unittest
from datetime import datetime, timezone

from splunkforge.generators.base_generator import SecurityEvent, BaseEventGenerator
from splunkforge.generators.auth_events import AuthEventGenerator
from splunkforge.generators.network_events import NetworkEventGenerator
from splunkforge.generators.endpoint_events import EndpointEventGenerator
from splunkforge.generators.web_events import WebEventGenerator
from splunkforge.generators.sysmon_events import SysmonEventGenerator
from splunkforge.utils import WindowsEventIDs, SysmonEventIDs, now_utc


class TestSecurityEvent(unittest.TestCase):
    """Tests for the SecurityEvent container class."""

    def test_security_event_has_required_fields(self) -> None:
        """SecurityEvent must have _time, timestamp, host, sourcetype, index."""
        ts = now_utc()
        event = SecurityEvent(
            data={"EventCode": 4625},
            sourcetype="WinEventLog:Security",
            host="WKSTN-0001",
            index="main",
            timestamp=ts,
        )
        self.assertIn("_time", event.data)
        self.assertIn("timestamp", event.data)
        self.assertIn("host", event.data)
        self.assertIn("sourcetype", event.data)
        self.assertIn("index", event.data)

    def test_security_event_epoch_time(self) -> None:
        """_time field must be a float Unix epoch timestamp."""
        ts = datetime(2024, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        event = SecurityEvent(
            data={},
            sourcetype="test",
            host="h",
            timestamp=ts,
        )
        self.assertIsInstance(event.data["_time"], float)
        self.assertGreater(event.data["_time"], 0)

    def test_security_event_to_dict(self) -> None:
        """to_dict() must return a dictionary."""
        event = SecurityEvent(
            data={"key": "value"},
            sourcetype="test",
            host="h",
        )
        d = event.to_dict()
        self.assertIsInstance(d, dict)
        self.assertEqual(d["key"], "value")

    def test_security_event_repr(self) -> None:
        """repr must contain sourcetype and host."""
        event = SecurityEvent(
            data={},
            sourcetype="WinEventLog:Security",
            host="MYHOST",
        )
        r = repr(event)
        self.assertIn("WinEventLog:Security", r)
        self.assertIn("MYHOST", r)


class TestAuthEventGenerator(unittest.TestCase):
    """Tests for the AuthEventGenerator."""

    def setUp(self) -> None:
        self.gen = AuthEventGenerator(seed=42)

    def test_generate_event_returns_security_event(self) -> None:
        """generate_event() must return a SecurityEvent."""
        event = self.gen.generate_event()
        self.assertIsInstance(event, SecurityEvent)

    def test_logon_failure_event_code(self) -> None:
        """Failed login must have EventCode 4625."""
        event = self.gen.generate_event(
            event_id=WindowsEventIDs.LOGON_FAILURE,
            malicious=True,
        )
        self.assertEqual(event.data["EventCode"], 4625)

    def test_logon_success_event_code(self) -> None:
        """Successful login must have EventCode 4624."""
        event = self.gen.generate_event(event_id=WindowsEventIDs.LOGON_SUCCESS)
        self.assertEqual(event.data["EventCode"], 4624)

    def test_failed_login_sourcetype(self) -> None:
        """Auth events must use WinEventLog:Security sourcetype."""
        event = self.gen.generate_failed_login()
        self.assertEqual(event.sourcetype, "WinEventLog:Security")

    def test_failed_login_is_malicious(self) -> None:
        """generate_failed_login() must mark event as malicious."""
        event = self.gen.generate_failed_login(src_ip="198.51.100.1")
        self.assertTrue(event.malicious)

    def test_brute_force_sequence_count(self) -> None:
        """Brute force sequence must include failures + 1 success."""
        events = self.gen.generate_brute_force_sequence(
            attacker_ip="198.51.100.5",
            target_user="testuser",
            failed_count=15,
        )
        self.assertEqual(len(events), 16)  # 15 failures + 1 success

    def test_brute_force_sequence_ordered(self) -> None:
        """Brute force sequence must be in chronological order."""
        events = self.gen.generate_brute_force_sequence(
            attacker_ip="198.51.100.5",
            target_user="testuser",
            failed_count=10,
        )
        timestamps = [e.timestamp for e in events]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_linux_auth_event_sourcetype(self) -> None:
        """Linux auth events must use linux:auth sourcetype."""
        event = self.gen.generate_linux_auth(success=True)
        self.assertEqual(event.sourcetype, "linux:auth")

    def test_linux_auth_failure_message(self) -> None:
        """Failed Linux auth must contain 'Failed password' in message."""
        event = self.gen.generate_linux_auth(success=False)
        self.assertIn("Failed password", event.data["message"])

    def test_account_created_event_code(self) -> None:
        """Account creation event must have EventCode 4720."""
        event = self.gen.generate_account_created()
        self.assertEqual(event.data["EventCode"], WindowsEventIDs.ACCOUNT_CREATED)

    def test_generate_benign_not_malicious(self) -> None:
        """Benign events must not be marked malicious."""
        event = self.gen.generate_benign()
        self.assertFalse(event.malicious)


class TestNetworkEventGenerator(unittest.TestCase):
    """Tests for the NetworkEventGenerator."""

    def setUp(self) -> None:
        self.gen = NetworkEventGenerator(seed=42)

    def test_firewall_event_has_src_dst(self) -> None:
        """Firewall events must have src_ip and dst_ip fields."""
        event = self.gen.generate_firewall()
        self.assertIn("src_ip", event.data)
        self.assertIn("dst_ip", event.data)
        self.assertIn("dst_port", event.data)

    def test_firewall_sourcetype(self) -> None:
        """Firewall events must use pan:traffic sourcetype."""
        event = self.gen.generate_firewall()
        self.assertEqual(event.sourcetype, "pan:traffic")

    def test_dns_event_has_query(self) -> None:
        """DNS events must have a query field."""
        event = self.gen.generate_dns()
        self.assertIn("query", event.data)
        self.assertIsInstance(event.data["query"], str)

    def test_dns_tunneling_long_query(self) -> None:
        """DNS tunneling events must have long query names (>50 chars)."""
        event = self.gen.generate_dns(tunneling=True, malicious=True)
        self.assertGreater(len(event.data["query"]), 50)

    def test_dns_tunneling_is_malicious(self) -> None:
        """DNS tunneling events must be marked malicious."""
        event = self.gen.generate_dns(tunneling=True)
        self.assertTrue(event.malicious)

    def test_proxy_event_has_url(self) -> None:
        """Proxy events must have a url field."""
        event = self.gen.generate_proxy()
        self.assertIn("url", event.data)

    def test_proxy_sourcetype(self) -> None:
        """Proxy events must use proxy sourcetype."""
        event = self.gen.generate_proxy()
        self.assertEqual(event.sourcetype, "proxy")

    def test_dns_tunneling_burst_count(self) -> None:
        """DNS tunneling burst must produce the requested event count."""
        events = self.gen.generate_dns_tunneling_burst(
            src_ip="10.10.1.5",
            count=25,
        )
        self.assertEqual(len(events), 25)


class TestEndpointEventGenerator(unittest.TestCase):
    """Tests for the EndpointEventGenerator."""

    def setUp(self) -> None:
        self.gen = EndpointEventGenerator(seed=42)

    def test_process_create_event_code(self) -> None:
        """Process creation must use EventCode 4688."""
        event = self.gen.generate_process_create()
        self.assertEqual(event.data["EventCode"], WindowsEventIDs.PROCESS_CREATE)

    def test_malicious_process_has_cmdline(self) -> None:
        """Malicious process events must have a CommandLine field."""
        event = self.gen.generate_process_create(malicious=True)
        self.assertIn("CommandLine", event.data)

    def test_service_install_event_code(self) -> None:
        """Service install events must use EventCode 7045."""
        event = self.gen.generate_service_install()
        self.assertEqual(event.data["EventCode"], WindowsEventIDs.SERVICE_INSTALLED)

    def test_malicious_service_has_high_severity(self) -> None:
        """Malicious service installs must have high or critical severity."""
        event = self.gen.generate_service_install(malicious=True)
        self.assertIn(event.severity, ["high", "critical"])

    def test_powershell_event_code(self) -> None:
        """PowerShell events must use EventCode 4104."""
        event = self.gen.generate_powershell()
        self.assertEqual(event.data["EventCode"], WindowsEventIDs.POWERSHELL_SCRIPT_BLOCK)

    def test_malicious_powershell_severity(self) -> None:
        """Malicious PowerShell events must be critical severity."""
        event = self.gen.generate_powershell(malicious=True)
        self.assertEqual(event.severity, "critical")

    def test_scheduled_task_event_code(self) -> None:
        """Scheduled task events must use EventCode 4698."""
        event = self.gen.generate_scheduled_task()
        self.assertEqual(event.data["EventCode"], WindowsEventIDs.TASK_CREATED)

    def test_post_exploitation_sequence_count(self) -> None:
        """Post-exploitation sequence must produce at least 5 events."""
        events = self.gen.generate_post_exploitation_sequence(
            host="TEST-HOST",
            user="testuser",
        )
        self.assertGreaterEqual(len(events), 5)

    def test_post_exploitation_sequence_malicious(self) -> None:
        """All post-exploitation events must be marked malicious."""
        events = self.gen.generate_post_exploitation_sequence(
            host="TEST-HOST",
            user="testuser",
        )
        for event in events:
            self.assertTrue(event.malicious)


class TestSysmonEventGenerator(unittest.TestCase):
    """Tests for the SysmonEventGenerator."""

    def setUp(self) -> None:
        self.gen = SysmonEventGenerator(seed=42)

    def test_sysmon_sourcetype(self) -> None:
        """All Sysmon events must use the Sysmon operational sourcetype."""
        event = self.gen.generate_process_create()
        self.assertIn("Sysmon", event.sourcetype)

    def test_network_connect_has_ips(self) -> None:
        """Network connect events must have SourceIp and DestinationIp."""
        event = self.gen.generate_network_connect()
        self.assertIn("SourceIp", event.data)
        self.assertIn("DestinationIp", event.data)

    def test_file_create_has_filename(self) -> None:
        """File create events must have TargetFilename field."""
        event = self.gen.generate_file_create()
        self.assertIn("TargetFilename", event.data)

    def test_registry_has_target_object(self) -> None:
        """Registry events must have TargetObject field."""
        event = self.gen.generate_registry()
        self.assertIn("TargetObject", event.data)

    def test_malicious_registry_has_persistence_key(self) -> None:
        """Malicious registry events must target known persistence keys."""
        event = self.gen.generate_registry(malicious=True)
        persistence_keys = ["Run", "Winlogon", "Services"]
        target = event.data.get("TargetObject", "")
        self.assertTrue(any(k in target for k in persistence_keys))

    def test_remote_thread_always_malicious(self) -> None:
        """Remote thread events must always be marked malicious."""
        event = self.gen.generate_remote_thread()
        self.assertTrue(event.malicious)
        self.assertEqual(event.severity, "critical")

    def test_lsass_access_is_critical(self) -> None:
        """LSASS process access must be critical severity."""
        event = self.gen.generate_process_access(
            target_process="C:\\Windows\\System32\\lsass.exe",
            malicious=True,
        )
        self.assertEqual(event.severity, "critical")

    def test_generate_sequence_ordered(self) -> None:
        """Generated sequence must be time-ordered."""
        events = self.gen.generate_sequence(count=20)
        timestamps = [e.timestamp for e in events]
        self.assertEqual(timestamps, sorted(timestamps))


class TestWebEventGenerator(unittest.TestCase):
    """Tests for the WebEventGenerator."""

    def setUp(self) -> None:
        self.gen = WebEventGenerator(seed=42)

    def test_apache_log_sourcetype(self) -> None:
        """Apache log events must use access_combined sourcetype."""
        event = self.gen.generate_apache_log()
        self.assertEqual(event.sourcetype, "access_combined")

    def test_apache_log_has_raw_log(self) -> None:
        """Apache log events must contain raw_log field."""
        event = self.gen.generate_apache_log()
        self.assertIn("raw_log", event.data)

    def test_sqli_event_has_signature(self) -> None:
        """SQLi events must have attack_signature field set."""
        event = self.gen.generate_apache_log(attack_type="sqli", malicious=True)
        self.assertEqual(event.data.get("attack_signature"), "SQL Injection")

    def test_xss_event_has_signature(self) -> None:
        """XSS events must have attack_signature field set."""
        event = self.gen.generate_apache_log(attack_type="xss", malicious=True)
        self.assertEqual(event.data.get("attack_signature"), "XSS")

    def test_scanner_burst_produces_events(self) -> None:
        """Scanner burst must produce the requested number of events."""
        events = self.gen.generate_scanner_burst(
            src_ip="198.51.100.42",
            count=20,
        )
        self.assertEqual(len(events), 20)
        for event in events:
            self.assertTrue(event.malicious)


if __name__ == "__main__":
    unittest.main(verbosity=2)
