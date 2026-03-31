"""
SplunkForge CLI Entry Point
============================
Command-line interface for generating security events, running attack scenarios,
querying SPL detection rules, and producing MITRE ATT&CK coverage reports.

Usage examples:
    python -m splunkforge scenario --type brute_force --output ./events/ --format json
    python -m splunkforge generate --duration 60 --epm 100 --attack-ratio 0.05
    python -m splunkforge rules --list
    python -m splunkforge rules --technique T1110
    python -m splunkforge coverage --output ./coverage_matrix.txt
    python -m splunkforge rules --export ./spl_rules.txt
    python -m splunkforge demo
"""

import argparse
import os
import sys
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from splunkforge.utils import get_logger, now_utc

logger = get_logger("main")


# ---------------------------------------------------------------------------
# Sub-command: scenario
# ---------------------------------------------------------------------------

def cmd_scenario(args: argparse.Namespace) -> int:
    """
    Run a named attack scenario and write events to output directory.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Exit code (0 = success).
    """
    from splunkforge.scenarios import SCENARIO_MAP, ScenarioEngine
    from splunkforge.formatters import get_formatter

    scenario_name = args.type.lower()
    if scenario_name not in SCENARIO_MAP:
        print(f"[ERROR] Unknown scenario type: {args.type!r}")
        print(f"        Available: {', '.join(SCENARIO_MAP.keys())}")
        return 1

    print(f"\n[SplunkForge] Running scenario: {scenario_name.upper().replace('_', ' ')}")

    engine = ScenarioEngine(noise_ratio=args.noise_ratio)
    scenario_class = SCENARIO_MAP[scenario_name]

    # Build scenario kwargs from CLI args
    scenario_kwargs = {}
    if hasattr(args, "target_count") and args.target_count:
        scenario_kwargs["target_count"] = args.target_count
    if hasattr(args, "duration") and args.duration:
        scenario_kwargs["duration"] = args.duration

    result = engine.run(scenario_class, add_noise=not args.no_noise, **scenario_kwargs)
    result.print_summary()

    # Format and write output
    FormatterClass = get_formatter(args.format)
    formatter = FormatterClass()

    os.makedirs(args.output, exist_ok=True)
    ts = now_utc().strftime("%Y%m%d_%H%M%S")
    filename = os.path.join(args.output, f"{scenario_name}_{ts}.{args.format}")

    if args.format == "json":
        formatter.write_file(result.events, filename)
    elif args.format == "csv":
        formatter.write_file(result.events, filename)
    elif args.format == "syslog":
        formatter.write_file(result.events, filename)
    elif args.format == "cef":
        formatter.write_file(result.events, filename)

    print(f"[+] Output written to: {filename}")
    print(f"[+] Total events: {result.total_count} ({result.attack_count} attack, {result.benign_count} benign)")
    return 0


# ---------------------------------------------------------------------------
# Sub-command: generate
# ---------------------------------------------------------------------------

def cmd_generate(args: argparse.Namespace) -> int:
    """
    Generate a stream of mixed (normal + attack) security events.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Exit code (0 = success).
    """
    from splunkforge.generators import (
        AuthEventGenerator, NetworkEventGenerator,
        EndpointEventGenerator, WebEventGenerator, SysmonEventGenerator,
    )
    from splunkforge.formatters import get_formatter

    print(f"\n[SplunkForge] Generating {args.duration}min of events @ {args.epm} EPM")
    print(f"             Attack ratio: {args.attack_ratio*100:.1f}%")

    # Instantiate all generators
    generators = [
        AuthEventGenerator(),
        NetworkEventGenerator(),
        EndpointEventGenerator(),
        WebEventGenerator(),
        SysmonEventGenerator(),
    ]

    import random
    start_time = now_utc() - timedelta(minutes=args.duration)
    end_time = now_utc()
    total_events = args.duration * args.epm

    print(f"             Generating {total_events} events...")

    events = []
    for _ in range(total_events):
        gen = random.choice(generators)
        is_attack = random.random() < args.attack_ratio
        import random as rnd
        from datetime import timedelta as td
        offset = rnd.uniform(0, args.duration * 60)
        ts = start_time + td(seconds=offset)
        if is_attack:
            events.append(gen.generate_event(timestamp=ts))
        else:
            events.append(gen.generate_benign(timestamp=ts))

    events.sort(key=lambda e: e.timestamp)

    FormatterClass = get_formatter(args.format)
    formatter = FormatterClass()
    os.makedirs(args.output, exist_ok=True)
    ts_str = now_utc().strftime("%Y%m%d_%H%M%S")
    filename = os.path.join(args.output, f"mixed_events_{ts_str}.{args.format}")
    formatter.write_file(events, filename)

    print(f"[+] Output written to: {filename}")
    print(f"[+] Total events generated: {len(events)}")
    return 0


# ---------------------------------------------------------------------------
# Sub-command: rules
# ---------------------------------------------------------------------------

def cmd_rules(args: argparse.Namespace) -> int:
    """
    Query and display SPL detection rules.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Exit code (0 = success).
    """
    from splunkforge.detection.spl_library import SPLLibrary

    lib = SPLLibrary()

    if args.list:
        lib.print_summary()
        return 0

    if args.technique:
        rules = lib.by_technique(args.technique)
        if not rules:
            print(f"[!] No rules found for technique: {args.technique}")
            return 0
        print(f"\nRules for technique {args.technique}:\n")
        for rule in rules:
            print(str(rule))
            print(f"  SPL Query:\n")
            for line in rule.spl.strip().splitlines():
                print(f"    {line}")
            print()
        return 0

    if args.tactic:
        rules = lib.by_tactic(args.tactic)
        if not rules:
            print(f"[!] No rules found for tactic: {args.tactic}")
            return 0
        print(f"\nRules for tactic '{args.tactic}':\n")
        for rule in rules:
            print(str(rule))
        return 0

    if args.id:
        rule = lib.get(args.id)
        if not rule:
            print(f"[!] Rule not found: {args.id}")
            return 1
        print(str(rule))
        print(f"  Description:\n    {rule.description}\n")
        print(f"  SPL Query:")
        for line in rule.spl.strip().splitlines():
            print(f"    {line}")
        print(f"\n  Data Sources:")
        for ds in rule.data_sources:
            print(f"    - {ds}")
        print(f"\n  False Positive Notes:\n    {rule.false_positive_notes}")
        print(f"\n  References:")
        for ref in rule.references:
            print(f"    - {ref}")
        return 0

    if args.export:
        content = lib.export_spl()
        with open(args.export, "w", encoding="utf-8") as fh:
            fh.write(content)
        print(f"[+] Exported {len(lib.all_rules)} rules to: {args.export}")
        return 0

    if args.severity:
        rules = lib.by_severity(args.severity)
        print(f"\nRules with severity >= {args.severity}:\n")
        for rule in rules:
            print(f"  [{rule.rule_id}] {rule.severity.upper():<10} {rule.name}")
        print(f"\nTotal: {len(rules)} rules")
        return 0

    # Default: show all rules summary
    lib.print_summary()
    return 0


# ---------------------------------------------------------------------------
# Sub-command: coverage
# ---------------------------------------------------------------------------

def cmd_coverage(args: argparse.Namespace) -> int:
    """
    Generate MITRE ATT&CK coverage matrix.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Exit code (0 = success).
    """
    from splunkforge.detection.mitre_mapper import MITREMapper

    mapper = MITREMapper()
    matrix = mapper.generate_matrix(include_gaps=not args.no_gaps)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(matrix)
        print(f"[+] Coverage matrix written to: {args.output}")
    else:
        print(matrix)

    if args.gaps:
        mapper.print_gaps()

    return 0


# ---------------------------------------------------------------------------
# Sub-command: demo
# ---------------------------------------------------------------------------

def cmd_demo(args: argparse.Namespace) -> int:
    """
    Run all scenarios and show detection coverage — a full demonstration.

    Args:
        args: Parsed CLI arguments.

    Returns:
        Exit code (0 = success).
    """
    from splunkforge.scenarios import SCENARIO_MAP, ScenarioEngine
    from splunkforge.detection.mitre_mapper import MITREMapper
    from splunkforge.detection.spl_library import SPLLibrary
    from splunkforge.formatters import SplunkJSONFormatter
    import tempfile

    print("\n" + "="*70)
    print("  SplunkForge Demo — Complete SIEM Testing Suite")
    print("="*70)

    engine = ScenarioEngine(noise_ratio=5)
    output_dir = args.output or tempfile.mkdtemp(prefix="splunkforge_demo_")
    formatter = SplunkJSONFormatter()

    print(f"\n[*] Output directory: {output_dir}\n")

    # Run all scenarios
    for name, cls in SCENARIO_MAP.items():
        print(f"[*] Running scenario: {name.upper().replace('_', ' ')}...")
        result = engine.run(cls, add_noise=True)
        result.print_summary()
        filename = os.path.join(output_dir, f"{name}_demo.json")
        formatter.write_file(result.events, filename)
        print(f"    → {filename}\n")

    # Show SPL library summary
    print("\n" + "="*70)
    print("  SPL Detection Rule Library")
    print("="*70)
    lib = SPLLibrary()
    lib.print_summary()

    # Show coverage matrix
    print("\n" + "="*70)
    print("  MITRE ATT&CK Coverage Analysis")
    print("="*70)
    mapper = MITREMapper(lib)
    print(mapper.generate_matrix(include_gaps=True))

    print(f"\n[+] Demo complete! All event files saved to: {output_dir}")
    return 0


# ---------------------------------------------------------------------------
# Argument Parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    """
    Build the SplunkForge argument parser.

    Returns:
        Configured ArgumentParser instance.
    """
    parser = argparse.ArgumentParser(
        prog="splunkforge",
        description=(
            "SplunkForge — Splunk SIEM Security Event Simulator & SPL Detection Library\n"
            "  GitHub: https://github.com/marez8505/SplunkForge"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version="SplunkForge 1.0.0")

    subparsers = parser.add_subparsers(dest="command", help="Sub-command")

    # ------------------------------------------------------------------
    # scenario
    # ------------------------------------------------------------------
    p_scenario = subparsers.add_parser(
        "scenario",
        help="Simulate a complete multi-stage attack scenario",
    )
    p_scenario.add_argument(
        "--type", "-t",
        required=True,
        choices=["brute_force", "lateral_movement", "data_exfiltration", "ransomware", "insider_threat"],
        help="Attack scenario type",
    )
    p_scenario.add_argument(
        "--output", "-o",
        default="./events",
        help="Output directory (default: ./events)",
    )
    p_scenario.add_argument(
        "--format", "-f",
        default="json",
        choices=["json", "csv", "syslog", "cef"],
        help="Output format (default: json)",
    )
    p_scenario.add_argument(
        "--target-count",
        type=int,
        default=None,
        dest="target_count",
        help="Number of targets/hosts/files in scenario",
    )
    p_scenario.add_argument(
        "--duration",
        type=int,
        default=None,
        help="Scenario duration hint in minutes",
    )
    p_scenario.add_argument(
        "--no-noise",
        action="store_true",
        dest="no_noise",
        help="Suppress background noise events",
    )
    p_scenario.add_argument(
        "--noise-ratio",
        type=float,
        default=20.0,
        dest="noise_ratio",
        help="Benign events per attack event (default: 20)",
    )
    p_scenario.set_defaults(func=cmd_scenario)

    # ------------------------------------------------------------------
    # generate
    # ------------------------------------------------------------------
    p_generate = subparsers.add_parser(
        "generate",
        help="Generate a stream of mixed normal and attack events",
    )
    p_generate.add_argument(
        "--duration", "-d",
        type=int,
        default=60,
        help="Simulation duration in minutes (default: 60)",
    )
    p_generate.add_argument(
        "--epm",
        type=int,
        default=100,
        help="Events per minute (default: 100)",
    )
    p_generate.add_argument(
        "--attack-ratio",
        type=float,
        default=0.05,
        dest="attack_ratio",
        help="Fraction of attack events (default: 0.05 = 5%%)",
    )
    p_generate.add_argument(
        "--output", "-o",
        default="./events",
        help="Output directory (default: ./events)",
    )
    p_generate.add_argument(
        "--format", "-f",
        default="json",
        choices=["json", "csv", "syslog", "cef"],
        help="Output format (default: json)",
    )
    p_generate.set_defaults(func=cmd_generate)

    # ------------------------------------------------------------------
    # rules
    # ------------------------------------------------------------------
    p_rules = subparsers.add_parser(
        "rules",
        help="Query and manage the SPL detection rule library",
    )
    rules_group = p_rules.add_mutually_exclusive_group()
    rules_group.add_argument(
        "--list", "-l",
        action="store_true",
        help="List all detection rules",
    )
    rules_group.add_argument(
        "--technique",
        metavar="TECHNIQUE_ID",
        help="Show rules for a MITRE ATT&CK technique (e.g., T1110)",
    )
    rules_group.add_argument(
        "--tactic",
        metavar="TACTIC",
        help="Show rules for a MITRE ATT&CK tactic (e.g., 'Credential Access')",
    )
    rules_group.add_argument(
        "--id",
        metavar="RULE_ID",
        help="Show a specific rule by ID (e.g., AUTH-001)",
    )
    rules_group.add_argument(
        "--export",
        metavar="FILE",
        help="Export all rules as Splunk savedsearches.conf",
    )
    rules_group.add_argument(
        "--severity",
        choices=["informational", "low", "medium", "high", "critical"],
        help="Filter rules by minimum severity",
    )
    p_rules.set_defaults(func=cmd_rules)

    # ------------------------------------------------------------------
    # coverage
    # ------------------------------------------------------------------
    p_coverage = subparsers.add_parser(
        "coverage",
        help="Generate MITRE ATT&CK detection coverage matrix",
    )
    p_coverage.add_argument(
        "--output", "-o",
        metavar="FILE",
        default=None,
        help="Write matrix to file (default: print to stdout)",
    )
    p_coverage.add_argument(
        "--gaps",
        action="store_true",
        help="Also print list of detection gaps",
    )
    p_coverage.add_argument(
        "--no-gaps",
        action="store_true",
        dest="no_gaps",
        help="Omit gap indicators from the matrix",
    )
    p_coverage.set_defaults(func=cmd_coverage)

    # ------------------------------------------------------------------
    # demo
    # ------------------------------------------------------------------
    p_demo = subparsers.add_parser(
        "demo",
        help="Run all scenarios and display full detection coverage (showcase mode)",
    )
    p_demo.add_argument(
        "--output", "-o",
        default=None,
        help="Output directory for generated event files",
    )
    p_demo.set_defaults(func=cmd_demo)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """
    Main CLI entry point.

    Args:
        argv: Command-line arguments (default: sys.argv[1:]).

    Returns:
        Exit code.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    if not hasattr(args, "func"):
        parser.print_help()
        return 1

    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
        return 130
    except Exception as exc:
        logger.error("Unhandled error: %s", exc, exc_info=True)
        print(f"\n[ERROR] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
