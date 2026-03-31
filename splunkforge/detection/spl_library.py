"""
SPL Detection Rule Library
===========================
Loads, indexes, and queries the YAML-based SPL detection rule library.
Provides convenient access to rules by ID, tactic, technique, and severity.
"""

import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import yaml

from splunkforge.utils import get_logger

logger = get_logger("detection.spl_library")

# Directory containing YAML rule files
_RULES_DIR = os.path.join(os.path.dirname(__file__), "rules")


@dataclass
class MITREInfo:
    """MITRE ATT&CK metadata for a detection rule."""
    tactic: str
    technique: str
    technique_name: str


@dataclass
class SPLRule:
    """
    A single SPL detection rule with full metadata.

    Attributes:
        rule_id: Unique rule identifier (e.g., AUTH-001).
        name: Human-readable rule name.
        description: Detailed description of what the rule detects.
        mitre: MITRE ATT&CK mapping.
        severity: Rule severity level.
        spl: The SPL query string.
        data_sources: List of required data sources.
        false_positive_notes: Known false positive scenarios.
        references: List of reference URLs.
        rule_file: Source YAML file.
    """

    rule_id: str
    name: str
    description: str
    mitre: MITREInfo
    severity: str
    spl: str
    data_sources: List[str] = field(default_factory=list)
    false_positive_notes: str = ""
    references: List[str] = field(default_factory=list)
    rule_file: str = ""

    def __str__(self) -> str:
        return (
            f"[{self.rule_id}] {self.name}\n"
            f"  Tactic    : {self.mitre.tactic}\n"
            f"  Technique : {self.mitre.technique} - {self.mitre.technique_name}\n"
            f"  Severity  : {self.severity.upper()}\n"
        )

    def to_dict(self) -> Dict:
        """Return rule as a serializable dictionary."""
        return {
            "id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "mitre_attack": {
                "tactic": self.mitre.tactic,
                "technique": self.mitre.technique,
                "technique_name": self.mitre.technique_name,
            },
            "severity": self.severity,
            "spl": self.spl,
            "data_sources": self.data_sources,
            "false_positive_notes": self.false_positive_notes,
            "references": self.references,
        }

    def format_spl_export(self) -> str:
        """
        Format rule as a Splunk-importable savedsearches.conf stanza.

        Returns:
            String formatted as a Splunk savedsearches.conf entry.
        """
        # Sanitize name for Splunk search name
        search_name = re.sub(r"[^a-zA-Z0-9 _-]", "", self.name)
        spl_oneline = " ".join(self.spl.strip().splitlines())

        lines = [
            f"[SplunkForge - {search_name}]",
            f"search = {spl_oneline}",
            f"description = {self.description[:200]}",
            f"alert.severity = {self._splunk_severity()}",
            "enableSched = 1",
            "cron_schedule = */15 * * * *",
            "dispatch.earliest_time = -15m",
            "dispatch.latest_time = now",
            f"# MITRE ATT&CK: {self.mitre.tactic} / {self.mitre.technique}",
        ]
        return "\n".join(lines)

    def _splunk_severity(self) -> str:
        """Map internal severity to Splunk alert severity integer."""
        mapping = {
            "critical": "1",
            "high": "2",
            "medium": "3",
            "low": "4",
            "informational": "5",
        }
        return mapping.get(self.severity.lower(), "3")


class SPLLibrary:
    """
    Repository of all SplunkForge SPL detection rules.

    Loads rules from YAML files in the rules/ directory and provides
    query methods for filtering by tactic, technique, severity, or ID.
    """

    def __init__(self, rules_dir: Optional[str] = None) -> None:
        """
        Initialize the library and load all rules.

        Args:
            rules_dir: Path to directory containing YAML rule files.
                       Defaults to the built-in rules directory.
        """
        self._rules_dir = rules_dir or _RULES_DIR
        self._rules: Dict[str, SPLRule] = {}
        self._load_all()

    def _load_all(self) -> None:
        """Load all YAML rule files from the rules directory."""
        if not os.path.isdir(self._rules_dir):
            logger.warning("Rules directory not found: %s", self._rules_dir)
            return

        for filename in sorted(os.listdir(self._rules_dir)):
            if filename.endswith(".yml") or filename.endswith(".yaml"):
                filepath = os.path.join(self._rules_dir, filename)
                self._load_file(filepath)

        logger.info("Loaded %d rules from %s", len(self._rules), self._rules_dir)

    def _load_file(self, filepath: str) -> None:
        """
        Load rules from a single YAML file.

        Args:
            filepath: Path to YAML rule file.
        """
        try:
            with open(filepath, "r", encoding="utf-8") as fh:
                raw = yaml.safe_load(fh)
        except Exception as exc:
            logger.error("Failed to parse %s: %s", filepath, exc)
            return

        if not isinstance(raw, list):
            logger.warning("Expected list in %s, got %s", filepath, type(raw))
            return

        loaded = 0
        for item in raw:
            try:
                rule = self._parse_rule(item, os.path.basename(filepath))
                self._rules[rule.rule_id] = rule
                loaded += 1
            except (KeyError, TypeError, ValueError) as exc:
                logger.error("Error parsing rule in %s: %s", filepath, exc)

        logger.debug("Loaded %d rules from %s", loaded, filepath)

    @staticmethod
    def _parse_rule(data: Dict, source_file: str) -> SPLRule:
        """
        Parse a raw YAML dict into a SPLRule dataclass.

        Args:
            data: Raw rule dictionary from YAML.
            source_file: Source filename for attribution.

        Returns:
            Parsed SPLRule instance.

        Raises:
            KeyError: If required fields are missing.
        """
        mitre_data = data["mitre_attack"]
        mitre = MITREInfo(
            tactic=mitre_data["tactic"],
            technique=mitre_data["technique"],
            technique_name=mitre_data["technique_name"],
        )
        return SPLRule(
            rule_id=data["id"],
            name=data["name"],
            description=str(data.get("description", "")),
            mitre=mitre,
            severity=data.get("severity", "medium"),
            spl=str(data["spl"]).strip(),
            data_sources=data.get("data_sources", []),
            false_positive_notes=str(data.get("false_positive_notes", "")),
            references=data.get("references", []),
            rule_file=source_file,
        )

    # ------------------------------------------------------------------
    # Query Methods
    # ------------------------------------------------------------------

    @property
    def all_rules(self) -> List[SPLRule]:
        """Return all loaded rules sorted by ID."""
        return sorted(self._rules.values(), key=lambda r: r.rule_id)

    def get(self, rule_id: str) -> Optional[SPLRule]:
        """
        Retrieve a rule by its ID.

        Args:
            rule_id: Rule identifier string (e.g., 'AUTH-001').

        Returns:
            SPLRule if found, else None.
        """
        return self._rules.get(rule_id.upper())

    def by_tactic(self, tactic: str) -> List[SPLRule]:
        """
        Return all rules for a given MITRE ATT&CK tactic.

        Args:
            tactic: Tactic name (case-insensitive partial match).

        Returns:
            List of matching SPLRule objects.
        """
        tactic_lower = tactic.lower()
        return [r for r in self.all_rules if tactic_lower in r.mitre.tactic.lower()]

    def by_technique(self, technique: str) -> List[SPLRule]:
        """
        Return all rules covering a given MITRE technique ID.

        Args:
            technique: Technique ID string (e.g., 'T1110', 'T1110.001').

        Returns:
            List of matching SPLRule objects.
        """
        tech = technique.upper()
        return [r for r in self.all_rules if r.mitre.technique.upper().startswith(tech)]

    def by_severity(self, severity: str) -> List[SPLRule]:
        """
        Return all rules at or above the given severity.

        Args:
            severity: Minimum severity ('informational', 'low', 'medium', 'high', 'critical').

        Returns:
            List of matching SPLRule objects.
        """
        severity_order = ["informational", "low", "medium", "high", "critical"]
        min_idx = severity_order.index(severity.lower()) if severity.lower() in severity_order else 0
        return [
            r for r in self.all_rules
            if severity_order.index(r.severity.lower() if r.severity.lower() in severity_order else "low") >= min_idx
        ]

    def search(self, query: str) -> List[SPLRule]:
        """
        Full-text search across rule names, descriptions, and SPL.

        Args:
            query: Search string.

        Returns:
            List of matching SPLRule objects.
        """
        q = query.lower()
        return [
            r for r in self.all_rules
            if q in r.name.lower()
            or q in r.description.lower()
            or q in r.spl.lower()
            or q in r.mitre.technique.lower()
            or q in r.mitre.technique_name.lower()
        ]

    def count_by_tactic(self) -> Dict[str, int]:
        """
        Count rules grouped by MITRE ATT&CK tactic.

        Returns:
            Dictionary of tactic name → rule count.
        """
        counts: Dict[str, int] = {}
        for rule in self.all_rules:
            counts[rule.mitre.tactic] = counts.get(rule.mitre.tactic, 0) + 1
        return counts

    def export_spl(self) -> str:
        """
        Export all rules as Splunk savedsearches.conf entries.

        Returns:
            String formatted as a complete savedsearches.conf file.
        """
        lines = ["# SplunkForge Auto-Generated Saved Searches", "# savedsearches.conf", ""]
        for rule in self.all_rules:
            lines.append(rule.format_spl_export())
            lines.append("")
        return "\n".join(lines)

    def print_summary(self) -> None:
        """Print a formatted summary table of all loaded rules to stdout."""
        print(f"\n{'─'*80}")
        print(f"{'ID':<12} {'Severity':<12} {'Tactic':<25} {'Name':<35}")
        print(f"{'─'*80}")
        for rule in self.all_rules:
            print(
                f"{rule.rule_id:<12} "
                f"{rule.severity.upper():<12} "
                f"{rule.mitre.tactic:<25} "
                f"{rule.name[:35]:<35}"
            )
        print(f"{'─'*80}")
        print(f"Total: {len(self._rules)} rules\n")
