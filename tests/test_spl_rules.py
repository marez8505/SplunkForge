"""
Tests for SplunkForge SPL Detection Rules
==========================================
Validates that all YAML detection rules are correctly structured,
have required fields, valid MITRE ATT&CK references, and properly
formatted SPL queries.
"""

import os
import re
import unittest
from typing import List

import yaml

from splunkforge.detection.spl_library import SPLLibrary, SPLRule
from splunkforge.detection.mitre_mapper import MITREMapper, ATTACK_TECHNIQUES


RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                         "splunkforge", "detection", "rules")

REQUIRED_RULE_FIELDS = ["id", "name", "description", "mitre_attack", "severity", "spl"]
REQUIRED_MITRE_FIELDS = ["tactic", "technique", "technique_name"]
VALID_SEVERITIES = ["informational", "low", "medium", "high", "critical"]

# Basic SPL structure keywords — valid rules must contain at least one
SPL_KEYWORDS = ["index=", "sourcetype=", "EventCode", "stats", "eval", "where", "search", "lookup"]

MITRE_TECHNIQUE_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")


def load_all_yaml_rules() -> List[dict]:
    """Load all raw rule dicts from YAML files."""
    rules = []
    for fname in os.listdir(RULES_DIR):
        if fname.endswith(".yml") or fname.endswith(".yaml"):
            fpath = os.path.join(RULES_DIR, fname)
            with open(fpath, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            if isinstance(data, list):
                rules.extend(data)
    return rules


class TestYAMLRuleStructure(unittest.TestCase):
    """Tests that YAML rule files have correct structure."""

    def setUp(self) -> None:
        self.raw_rules = load_all_yaml_rules()

    def test_rules_loaded(self) -> None:
        """Must load at least 20 raw rules from YAML files."""
        self.assertGreaterEqual(len(self.raw_rules), 20)

    def test_each_rule_has_required_fields(self) -> None:
        """Every rule must have all required top-level fields."""
        for rule in self.raw_rules:
            rule_id = rule.get("id", "UNKNOWN")
            for field in REQUIRED_RULE_FIELDS:
                self.assertIn(field, rule, f"Rule {rule_id!r} missing field: {field!r}")

    def test_each_rule_has_required_mitre_fields(self) -> None:
        """Every rule's mitre_attack block must have required fields."""
        for rule in self.raw_rules:
            rule_id = rule.get("id", "UNKNOWN")
            mitre = rule.get("mitre_attack", {})
            for field in REQUIRED_MITRE_FIELDS:
                self.assertIn(field, mitre,
                               f"Rule {rule_id!r} missing mitre_attack.{field!r}")

    def test_rule_ids_are_unique(self) -> None:
        """All rule IDs must be unique."""
        ids = [r.get("id", "") for r in self.raw_rules]
        self.assertEqual(len(ids), len(set(ids)), "Duplicate rule IDs detected!")

    def test_severities_are_valid(self) -> None:
        """Every rule must have a valid severity value."""
        for rule in self.raw_rules:
            rule_id = rule.get("id", "UNKNOWN")
            sev = rule.get("severity", "").lower()
            self.assertIn(sev, VALID_SEVERITIES,
                          f"Rule {rule_id!r} has invalid severity: {sev!r}")

    def test_mitre_technique_ids_format(self) -> None:
        """MITRE technique IDs must match T[0-9]{4}(.nnn)? format."""
        for rule in self.raw_rules:
            rule_id = rule.get("id", "UNKNOWN")
            technique = rule.get("mitre_attack", {}).get("technique", "")
            self.assertTrue(
                MITRE_TECHNIQUE_PATTERN.match(technique),
                f"Rule {rule_id!r} has malformed technique ID: {technique!r}"
            )

    def test_spl_queries_not_empty(self) -> None:
        """Every rule's SPL query must be non-empty."""
        for rule in self.raw_rules:
            rule_id = rule.get("id", "UNKNOWN")
            spl = str(rule.get("spl", "")).strip()
            self.assertGreater(len(spl), 10,
                               f"Rule {rule_id!r} has empty or trivial SPL")

    def test_spl_queries_reference_index_or_sourcetype(self) -> None:
        """SPL queries should contain at least one structural keyword."""
        for rule in self.raw_rules:
            rule_id = rule.get("id", "UNKNOWN")
            spl = str(rule.get("spl", ""))
            has_keyword = any(kw in spl for kw in SPL_KEYWORDS)
            self.assertTrue(has_keyword,
                            f"Rule {rule_id!r} SPL lacks any structural keywords")

    def test_rule_names_not_empty(self) -> None:
        """Every rule must have a non-empty name."""
        for rule in self.raw_rules:
            rule_id = rule.get("id", "UNKNOWN")
            name = rule.get("name", "").strip()
            self.assertGreater(len(name), 5,
                               f"Rule {rule_id!r} has empty or trivial name")

    def test_description_not_empty(self) -> None:
        """Every rule must have a non-empty description."""
        for rule in self.raw_rules:
            rule_id = rule.get("id", "UNKNOWN")
            desc = str(rule.get("description", "")).strip()
            self.assertGreater(len(desc), 10,
                               f"Rule {rule_id!r} has missing or trivial description")


class TestSPLLibrary(unittest.TestCase):
    """Tests for the SPLLibrary class."""

    def setUp(self) -> None:
        self.lib = SPLLibrary()

    def test_library_loads_rules(self) -> None:
        """SPLLibrary must load at least 20 rules."""
        self.assertGreaterEqual(len(self.lib.all_rules), 20)

    def test_get_by_id_returns_rule(self) -> None:
        """get() must return a rule when given a valid ID."""
        # AUTH-001 is always present
        rule = self.lib.get("AUTH-001")
        self.assertIsNotNone(rule)
        self.assertIsInstance(rule, SPLRule)

    def test_get_by_id_case_insensitive(self) -> None:
        """get() must work case-insensitively."""
        rule1 = self.lib.get("AUTH-001")
        rule2 = self.lib.get("auth-001")
        self.assertEqual(rule1, rule2)

    def test_get_nonexistent_returns_none(self) -> None:
        """get() must return None for unknown rule IDs."""
        self.assertIsNone(self.lib.get("DOESNOTEXIST-999"))

    def test_by_tactic_returns_rules(self) -> None:
        """by_tactic() must return rules for 'Credential Access'."""
        rules = self.lib.by_tactic("Credential Access")
        self.assertGreater(len(rules), 0)

    def test_by_tactic_partial_match(self) -> None:
        """by_tactic() must do partial (case-insensitive) matching."""
        rules = self.lib.by_tactic("credential")
        self.assertGreater(len(rules), 0)

    def test_by_technique_t1110(self) -> None:
        """by_technique('T1110') must return brute force rules."""
        rules = self.lib.by_technique("T1110")
        self.assertGreater(len(rules), 0)

    def test_by_technique_subtechnique(self) -> None:
        """by_technique() must match parent when given sub-technique."""
        rules = self.lib.by_technique("T1110.001")
        self.assertGreater(len(rules), 0)

    def test_by_severity_high(self) -> None:
        """by_severity('high') must return high and critical rules."""
        rules = self.lib.by_severity("high")
        for rule in rules:
            self.assertIn(rule.severity, ["high", "critical"])

    def test_search_returns_results(self) -> None:
        """search() must find rules containing 'brute force'."""
        results = self.lib.search("brute force")
        self.assertGreater(len(results), 0)

    def test_count_by_tactic_covers_main_tactics(self) -> None:
        """count_by_tactic() must include Credential Access and Lateral Movement."""
        counts = self.lib.count_by_tactic()
        self.assertIn("Credential Access", counts)
        self.assertIn("Lateral Movement", counts)

    def test_export_spl_is_string(self) -> None:
        """export_spl() must return a non-empty string."""
        exported = self.lib.export_spl()
        self.assertIsInstance(exported, str)
        self.assertGreater(len(exported), 100)

    def test_export_spl_contains_search_stanzas(self) -> None:
        """Exported SPL must contain [SplunkForge - ...] stanzas."""
        exported = self.lib.export_spl()
        self.assertIn("[SplunkForge -", exported)
        self.assertIn("search =", exported)

    def test_all_rules_sorted_by_id(self) -> None:
        """all_rules property must return rules sorted by ID."""
        rules = self.lib.all_rules
        ids = [r.rule_id for r in rules]
        self.assertEqual(ids, sorted(ids))


class TestMITREMapper(unittest.TestCase):
    """Tests for the MITREMapper class."""

    def setUp(self) -> None:
        self.mapper = MITREMapper()

    def test_is_covered_t1110(self) -> None:
        """T1110 (Brute Force) must be covered by detection rules."""
        self.assertTrue(self.mapper.is_covered("T1110.001"))

    def test_get_coverage_returns_rules(self) -> None:
        """get_coverage() must return a list for covered techniques."""
        rules = self.mapper.get_coverage("T1110.001")
        self.assertIsInstance(rules, list)
        self.assertGreater(len(rules), 0)

    def test_coverage_stats_returns_all_tactics(self) -> None:
        """coverage_stats() must return entries for all major tactics."""
        stats = self.mapper.coverage_stats()
        expected_tactics = [
            "Initial Access", "Execution", "Persistence",
            "Credential Access", "Lateral Movement", "Exfiltration",
        ]
        for tactic in expected_tactics:
            self.assertIn(tactic, stats, f"Tactic {tactic!r} missing from coverage stats")

    def test_generate_matrix_contains_coverage(self) -> None:
        """generate_matrix() must contain coverage markers."""
        matrix = self.mapper.generate_matrix()
        self.assertIn("✓", matrix)
        self.assertIn("MITRE ATT&CK", matrix)

    def test_generate_matrix_includes_gaps(self) -> None:
        """With include_gaps=True, matrix must show uncovered techniques."""
        matrix = self.mapper.generate_matrix(include_gaps=True)
        self.assertIn("GAP", matrix)

    def test_generate_matrix_without_gaps(self) -> None:
        """With include_gaps=False, matrix must not show gap lines."""
        matrix = self.mapper.generate_matrix(include_gaps=False)
        self.assertNotIn("NO COVERAGE - GAP", matrix)

    def test_overall_coverage_positive(self) -> None:
        """Overall coverage must be greater than 0%."""
        stats = self.mapper.coverage_stats()
        total_covered = sum(s["covered"] for s in stats.values())
        self.assertGreater(total_covered, 0)

    def test_technique_to_rules_table_is_markdown(self) -> None:
        """technique_to_rules_table() must return markdown with table headers."""
        table = self.mapper.technique_to_rules_table()
        self.assertIn("| Technique ID |", table)
        self.assertIn("|---|", table)


if __name__ == "__main__":
    unittest.main(verbosity=2)
