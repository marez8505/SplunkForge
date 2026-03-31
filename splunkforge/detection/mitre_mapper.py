"""
MITRE ATT&CK Coverage Mapper
==============================
Maps SPL detection rules against the MITRE ATT&CK framework and generates
text-based coverage matrices showing which techniques have detection coverage
and which represent gaps.
"""

from typing import Dict, List, Optional, Set, Tuple

from splunkforge.detection.spl_library import SPLLibrary, SPLRule
from splunkforge.utils import get_logger, MITRE_TACTIC_ORDER

logger = get_logger("detection.mitre_mapper")

# ATT&CK Enterprise technique catalogue (key techniques for enterprise detection)
# Format: {tactic: [(technique_id, technique_name), ...]}
ATTACK_TECHNIQUES: Dict[str, List[Tuple[str, str]]] = {
    "Initial Access": [
        ("T1566.001", "Phishing: Spearphishing Attachment"),
        ("T1566.002", "Phishing: Spearphishing Link"),
        ("T1078", "Valid Accounts"),
        ("T1190", "Exploit Public-Facing Application"),
        ("T1133", "External Remote Services"),
        ("T1200", "Hardware Additions"),
    ],
    "Execution": [
        ("T1059.001", "PowerShell"),
        ("T1059.003", "Windows Command Shell"),
        ("T1059.005", "Visual Basic"),
        ("T1047", "Windows Management Instrumentation"),
        ("T1204.002", "User Execution: Malicious File"),
        ("T1053.005", "Scheduled Task"),
        ("T1106", "Native API"),
    ],
    "Persistence": [
        ("T1547.001", "Registry Run Keys / Startup Folder"),
        ("T1543.003", "Windows Service"),
        ("T1053.005", "Scheduled Task"),
        ("T1546.003", "WMI Event Subscription"),
        ("T1136.001", "Create Account: Local Account"),
        ("T1136.002", "Create Account: Domain Account"),
        ("T1078", "Valid Accounts"),
    ],
    "Privilege Escalation": [
        ("T1068", "Exploitation for Privilege Escalation"),
        ("T1548.002", "Bypass User Account Control"),
        ("T1055", "Process Injection"),
        ("T1134", "Access Token Manipulation"),
        ("T1078", "Valid Accounts"),
    ],
    "Defense Evasion": [
        ("T1070.001", "Indicator Removal: Clear Windows Event Logs"),
        ("T1562.001", "Impair Defenses: Disable or Modify Tools"),
        ("T1218", "System Binary Proxy Execution"),
        ("T1055", "Process Injection"),
        ("T1027", "Obfuscated Files or Information"),
        ("T1036", "Masquerading"),
        ("T1497", "Virtualization/Sandbox Evasion"),
    ],
    "Credential Access": [
        ("T1110.001", "Brute Force: Password Guessing"),
        ("T1110.003", "Brute Force: Password Spraying"),
        ("T1003.001", "OS Credential Dumping: LSASS Memory"),
        ("T1550.002", "Use Alternate Authentication Material: Pass the Hash"),
        ("T1558", "Steal or Forge Kerberos Tickets"),
        ("T1040", "Network Sniffing"),
    ],
    "Discovery": [
        ("T1087.002", "Account Discovery: Domain Account"),
        ("T1083", "File and Directory Discovery"),
        ("T1135", "Network Share Discovery"),
        ("T1016", "System Network Configuration Discovery"),
        ("T1018", "Remote System Discovery"),
        ("T1049", "System Network Connections Discovery"),
        ("T1082", "System Information Discovery"),
    ],
    "Lateral Movement": [
        ("T1021.002", "Remote Services: SMB/Windows Admin Shares"),
        ("T1021.006", "Remote Services: Windows Remote Management"),
        ("T1021.001", "Remote Services: Remote Desktop Protocol"),
        ("T1550.002", "Use Alternate Authentication Material: Pass the Hash"),
        ("T1570", "Lateral Tool Transfer"),
        ("T1047", "WMI"),
    ],
    "Collection": [
        ("T1005", "Data from Local System"),
        ("T1039", "Data from Network Shared Drive"),
        ("T1074.001", "Data Staged: Local Data Staging"),
        ("T1025", "Data from Removable Media"),
        ("T1113", "Screen Capture"),
        ("T1056", "Input Capture"),
    ],
    "Command and Control": [
        ("T1071.001", "Application Layer Protocol: Web Protocols"),
        ("T1071.004", "Application Layer Protocol: DNS"),
        ("T1572", "Protocol Tunneling"),
        ("T1571", "Non-Standard Port"),
        ("T1573", "Encrypted Channel"),
        ("T1090", "Proxy"),
        ("T1219", "Remote Access Software"),
    ],
    "Exfiltration": [
        ("T1048.003", "Exfiltration Over Alternative Protocol: DNS"),
        ("T1048.002", "Exfiltration Over C2 Channel"),
        ("T1567.002", "Exfiltration to Cloud Storage"),
        ("T1052.001", "Exfiltration over USB"),
        ("T1029", "Scheduled Transfer"),
        ("T1030", "Data Transfer Size Limits"),
    ],
    "Impact": [
        ("T1486", "Data Encrypted for Impact"),
        ("T1490", "Inhibit System Recovery"),
        ("T1070.004", "Indicator Removal: File Deletion"),
        ("T1499", "Endpoint Denial of Service"),
        ("T1529", "System Shutdown/Reboot"),
    ],
}


class MITREMapper:
    """
    Maps SPL detection rules to the MITRE ATT&CK Enterprise framework.

    Generates coverage matrices showing covered and uncovered techniques,
    and produces analysis of detection gaps by tactic.
    """

    def __init__(self, library: Optional[SPLLibrary] = None) -> None:
        """
        Initialize the mapper with a rule library.

        Args:
            library: SPLLibrary instance (default: loads from built-in rules).
        """
        self.library = library or SPLLibrary()
        self._covered: Dict[str, List[SPLRule]] = self._build_coverage_index()

    def _build_coverage_index(self) -> Dict[str, List[SPLRule]]:
        """
        Build an index of technique_id → list of covering rules.

        Returns:
            Dictionary mapping technique IDs to SPLRule lists.
        """
        index: Dict[str, List[SPLRule]] = {}
        for rule in self.library.all_rules:
            tech = rule.mitre.technique.upper()
            # Match both exact technique and parent technique
            # e.g., T1110.001 matches T1110 queries
            index.setdefault(tech, []).append(rule)
            # Also index parent technique (T1110.001 → T1110)
            parent = tech.split(".")[0]
            if parent != tech:
                index.setdefault(parent, []).append(rule)
        return index

    def get_coverage(self, technique_id: str) -> List[SPLRule]:
        """
        Get all rules covering a given technique.

        Args:
            technique_id: MITRE technique ID.

        Returns:
            List of covering SPLRule objects.
        """
        tid = technique_id.upper()
        return self._covered.get(tid, [])

    def is_covered(self, technique_id: str) -> bool:
        """
        Check whether a technique has at least one detection rule.

        Args:
            technique_id: MITRE technique ID.

        Returns:
            True if covered, False if a detection gap.
        """
        return len(self.get_coverage(technique_id)) > 0

    def coverage_stats(self) -> Dict[str, Dict]:
        """
        Compute coverage statistics per tactic.

        Returns:
            Dictionary mapping tactic name to stats dict with keys:
            total, covered, gap_count, coverage_pct, techniques.
        """
        stats: Dict[str, Dict] = {}
        for tactic, techniques in ATTACK_TECHNIQUES.items():
            covered = 0
            gap = 0
            for tid, _ in techniques:
                if self.is_covered(tid):
                    covered += 1
                else:
                    gap += 1
            total = len(techniques)
            stats[tactic] = {
                "total": total,
                "covered": covered,
                "gap_count": gap,
                "coverage_pct": round(covered / total * 100, 1) if total else 0.0,
                "techniques": techniques,
            }
        return stats

    def generate_matrix(self, include_gaps: bool = True) -> str:
        """
        Generate a text-based MITRE ATT&CK coverage matrix.

        The matrix shows each tactic column with techniques listed below.
        Covered techniques are marked ✓ and gaps are marked ✗.

        Args:
            include_gaps: If True, include uncovered techniques in output.

        Returns:
            Formatted string representing the coverage matrix.
        """
        stats = self.coverage_stats()
        lines = [
            "╔══════════════════════════════════════════════════════════════════════╗",
            "║         SplunkForge — MITRE ATT&CK Enterprise Coverage Matrix        ║",
            "╚══════════════════════════════════════════════════════════════════════╝",
            "",
        ]

        total_covered = 0
        total_techniques = 0

        for tactic in MITRE_TACTIC_ORDER:
            if tactic not in ATTACK_TECHNIQUES:
                continue
            s = stats.get(tactic, {"total": 0, "covered": 0, "gap_count": 0, "coverage_pct": 0, "techniques": []})
            bar = self._coverage_bar(s["coverage_pct"])
            lines.append(f"┌─ {tactic.upper()}")
            lines.append(f"│  Coverage: {bar} {s['covered']}/{s['total']} ({s['coverage_pct']:.0f}%)")
            lines.append("│")

            for tid, tname in s["techniques"]:
                covering_rules = self.get_coverage(tid)
                if covering_rules:
                    rule_ids = ", ".join(r.rule_id for r in covering_rules[:3])
                    if len(covering_rules) > 3:
                        rule_ids += f", +{len(covering_rules)-3} more"
                    lines.append(f"│  ✓  {tid:<14} {tname[:40]:<40} [{rule_ids}]")
                elif include_gaps:
                    lines.append(f"│  ✗  {tid:<14} {tname[:40]:<40} [NO COVERAGE - GAP]")

            lines.append("│")
            total_covered += s["covered"]
            total_techniques += s["total"]

        overall_pct = round(total_covered / total_techniques * 100, 1) if total_techniques else 0
        overall_bar = self._coverage_bar(overall_pct)
        lines.extend([
            "╔══════════════════════════════════════════════════════════════════════╗",
            f"║  OVERALL COVERAGE: {overall_bar} {total_covered}/{total_techniques} ({overall_pct:.0f}%)".ljust(71) + "║",
            f"║  Rules loaded: {len(self.library.all_rules):<10} Detection gaps: {total_techniques - total_covered}".ljust(71) + "║",
            "╚══════════════════════════════════════════════════════════════════════╝",
        ])

        return "\n".join(lines)

    @staticmethod
    def _coverage_bar(pct: float, width: int = 20) -> str:
        """
        Render a text progress bar for coverage percentage.

        Args:
            pct: Percentage (0-100).
            width: Bar width in characters.

        Returns:
            Text progress bar string.
        """
        filled = int(width * pct / 100)
        empty = width - filled
        bar = "█" * filled + "░" * empty
        return f"[{bar}]"

    def print_gaps(self) -> None:
        """Print all detection gaps (uncovered techniques) to stdout."""
        print("\n=== DETECTION GAPS (Uncovered MITRE ATT&CK Techniques) ===\n")
        has_gaps = False
        for tactic, techniques in ATTACK_TECHNIQUES.items():
            tactic_gaps = [(tid, tname) for tid, tname in techniques if not self.is_covered(tid)]
            if tactic_gaps:
                has_gaps = True
                print(f"  [{tactic}]")
                for tid, tname in tactic_gaps:
                    print(f"    ✗ {tid:<14} {tname}")
                print()

        if not has_gaps:
            print("  No gaps detected! All tracked techniques have at least one rule.\n")

    def technique_to_rules_table(self) -> str:
        """
        Generate a markdown table mapping all covered techniques to rules.

        Returns:
            Markdown-formatted table string.
        """
        lines = [
            "| Technique ID | Technique Name | Tactic | Covering Rules |",
            "|---|---|---|---|",
        ]
        seen: Set[str] = set()
        for tactic, techniques in ATTACK_TECHNIQUES.items():
            for tid, tname in techniques:
                if tid in seen:
                    continue
                seen.add(tid)
                rules = self.get_coverage(tid)
                if rules:
                    rule_ids = ", ".join(f"`{r.rule_id}`" for r in rules[:4])
                    lines.append(f"| `{tid}` | {tname} | {tactic} | {rule_ids} |")
        return "\n".join(lines)
