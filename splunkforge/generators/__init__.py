"""
SplunkForge Generators
======================
Event generator modules for producing realistic SIEM security events.
"""

from splunkforge.generators.auth_events import AuthEventGenerator
from splunkforge.generators.network_events import NetworkEventGenerator
from splunkforge.generators.endpoint_events import EndpointEventGenerator
from splunkforge.generators.web_events import WebEventGenerator
from splunkforge.generators.sysmon_events import SysmonEventGenerator

__all__ = [
    "AuthEventGenerator",
    "NetworkEventGenerator",
    "EndpointEventGenerator",
    "WebEventGenerator",
    "SysmonEventGenerator",
]
