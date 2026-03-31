"""
SplunkForge Scenarios
=====================
Multi-stage attack scenario simulators for comprehensive SIEM testing.
"""

from splunkforge.scenarios.brute_force import BruteForceScenario
from splunkforge.scenarios.lateral_movement import LateralMovementScenario
from splunkforge.scenarios.data_exfiltration import DataExfiltrationScenario
from splunkforge.scenarios.ransomware import RansomwareScenario
from splunkforge.scenarios.insider_threat import InsiderThreatScenario
from splunkforge.scenarios.scenario_engine import ScenarioEngine

__all__ = [
    "BruteForceScenario",
    "LateralMovementScenario",
    "DataExfiltrationScenario",
    "RansomwareScenario",
    "InsiderThreatScenario",
    "ScenarioEngine",
]

SCENARIO_MAP = {
    "brute_force": BruteForceScenario,
    "lateral_movement": LateralMovementScenario,
    "data_exfiltration": DataExfiltrationScenario,
    "ransomware": RansomwareScenario,
    "insider_threat": InsiderThreatScenario,
}
