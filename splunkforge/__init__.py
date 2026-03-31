"""
SplunkForge
===========
A Splunk-focused SIEM security event simulator and SPL detection rule library.

Generate realistic security events, simulate complete attack scenarios,
and validate detection coverage against the MITRE ATT&CK framework.

Homepage: https://github.com/marez8505/SplunkForge
"""

__version__ = "1.0.0"
__author__ = "marez8505"
__license__ = "MIT"

from splunkforge.detection.spl_library import SPLLibrary
from splunkforge.detection.mitre_mapper import MITREMapper
from splunkforge.scenarios import ScenarioEngine

__all__ = ["SPLLibrary", "MITREMapper", "ScenarioEngine", "__version__"]
