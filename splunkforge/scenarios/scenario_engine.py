"""
Scenario Engine
===============
Orchestrates multi-stage attack scenarios, mixing attack events with
realistic benign background traffic for authentic SIEM testing datasets.
"""

import random
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Type

from splunkforge.generators.base_generator import SecurityEvent
from splunkforge.generators.auth_events import AuthEventGenerator
from splunkforge.generators.network_events import NetworkEventGenerator
from splunkforge.generators.endpoint_events import EndpointEventGenerator
from splunkforge.generators.web_events import WebEventGenerator
from splunkforge.generators.sysmon_events import SysmonEventGenerator
from splunkforge.utils import get_logger, now_utc

logger = get_logger("scenario_engine")


class ScenarioResult:
    """
    Container for the output of a simulated attack scenario.

    Attributes:
        scenario_name: Name of the executed scenario.
        events: All generated SecurityEvent objects (attack + background).
        attack_events: Only the attack-chain events.
        benign_events: Only the background traffic events.
        metadata: Scenario-specific metadata dict.
        start_time: Scenario start time.
        end_time: Scenario end time.
    """

    def __init__(
        self,
        scenario_name: str,
        attack_events: List[SecurityEvent],
        benign_events: List[SecurityEvent],
        metadata: Optional[Dict[str, Any]] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
    ) -> None:
        self.scenario_name = scenario_name
        self.attack_events = attack_events
        self.benign_events = benign_events
        self.events: List[SecurityEvent] = sorted(
            attack_events + benign_events,
            key=lambda e: e.timestamp,
        )
        self.metadata = metadata or {}
        self.start_time = start_time or (self.events[0].timestamp if self.events else now_utc())
        self.end_time = end_time or (self.events[-1].timestamp if self.events else now_utc())

    @property
    def total_count(self) -> int:
        """Total event count."""
        return len(self.events)

    @property
    def attack_count(self) -> int:
        """Attack event count."""
        return len(self.attack_events)

    @property
    def benign_count(self) -> int:
        """Benign event count."""
        return len(self.benign_events)

    def summary(self) -> Dict[str, Any]:
        """
        Return a summary dictionary of scenario results.

        Returns:
            Dict with counts, timing, and metadata.
        """
        return {
            "scenario": self.scenario_name,
            "total_events": self.total_count,
            "attack_events": self.attack_count,
            "benign_events": self.benign_count,
            "attack_ratio": round(self.attack_count / max(self.total_count, 1), 4),
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "duration_minutes": round(
                (self.end_time - self.start_time).total_seconds() / 60, 1
            ),
            "metadata": self.metadata,
        }

    def print_summary(self) -> None:
        """Print a formatted scenario summary to stdout."""
        s = self.summary()
        print(f"\n{'='*60}")
        print(f"  Scenario: {s['scenario'].upper().replace('_', ' ')}")
        print(f"{'='*60}")
        print(f"  Total Events  : {s['total_events']}")
        print(f"  Attack Events : {s['attack_events']}")
        print(f"  Benign Events : {s['benign_events']}")
        print(f"  Attack Ratio  : {s['attack_ratio']:.1%}")
        print(f"  Duration      : {s['duration_minutes']} minutes")
        print(f"  Time Range    : {s['start_time'][:19]} → {s['end_time'][:19]}")
        if s["metadata"]:
            print(f"\n  Metadata:")
            for k, v in s["metadata"].items():
                print(f"    {k}: {v}")
        print()


class ScenarioEngine:
    """
    Orchestrates attack scenario simulation with configurable background noise.

    The engine wraps individual scenario classes, adds realistic benign traffic,
    and returns a unified :class:`ScenarioResult` for downstream formatting.
    """

    def __init__(
        self,
        noise_ratio: float = 20.0,
        seed: Optional[int] = None,
    ) -> None:
        """
        Initialize the scenario engine.

        Args:
            noise_ratio: Ratio of benign events per attack event (default 20x).
            seed: Optional random seed for reproducible output.
        """
        self.noise_ratio = noise_ratio
        if seed is not None:
            random.seed(seed)
        self.logger = get_logger("ScenarioEngine")

        # Initialize all generators for background traffic
        self._auth_gen = AuthEventGenerator()
        self._net_gen = NetworkEventGenerator()
        self._ep_gen = EndpointEventGenerator()
        self._web_gen = WebEventGenerator()
        self._sysmon_gen = SysmonEventGenerator()

    def _generate_background_noise(
        self,
        count: int,
        start_time: datetime,
        end_time: datetime,
    ) -> List[SecurityEvent]:
        """
        Generate realistic background traffic events.

        Args:
            count: Number of benign events to generate.
            start_time: Window start.
            end_time: Window end.

        Returns:
            List of benign SecurityEvent objects.
        """
        events: List[SecurityEvent] = []
        total_seconds = (end_time - start_time).total_seconds()

        generators = [
            (self._auth_gen, 0.25),
            (self._net_gen, 0.30),
            (self._ep_gen, 0.20),
            (self._web_gen, 0.15),
            (self._sysmon_gen, 0.10),
        ]

        for gen, weight in generators:
            gen_count = int(count * weight)
            for _ in range(gen_count):
                offset = random.uniform(0, total_seconds)
                ts = start_time + timedelta(seconds=offset)
                events.append(gen.generate_benign(timestamp=ts))

        # Pad to exact count
        while len(events) < count:
            offset = random.uniform(0, total_seconds)
            ts = start_time + timedelta(seconds=offset)
            gen = random.choice([g for g, _ in generators])
            events.append(gen.generate_benign(timestamp=ts))

        return events

    def run(
        self,
        scenario_class,
        start_time: Optional[datetime] = None,
        add_noise: bool = True,
        **scenario_kwargs: Any,
    ) -> ScenarioResult:
        """
        Execute a scenario class and optionally add background noise.

        Args:
            scenario_class: Scenario class to instantiate and run.
            start_time: Scenario start time (default: now).
            add_noise: If True, add background benign events.
            **scenario_kwargs: Passed to scenario's run() method.

        Returns:
            ScenarioResult containing all events and metadata.
        """
        if start_time is None:
            start_time = now_utc() - timedelta(hours=2)

        scenario = scenario_class()
        self.logger.info("Running scenario: %s", scenario_class.__name__)

        result = scenario.run(start_time=start_time, **scenario_kwargs)

        if add_noise and result.attack_events:
            noise_count = int(len(result.attack_events) * self.noise_ratio)
            self.logger.info("Generating %d background noise events", noise_count)
            benign = self._generate_background_noise(
                noise_count,
                result.start_time,
                result.end_time,
            )
            result.benign_events = benign
            result.events = sorted(
                result.attack_events + benign,
                key=lambda e: e.timestamp,
            )

        self.logger.info(
            "Scenario complete: %d total events (%d attack, %d benign)",
            result.total_count,
            result.attack_count,
            result.benign_count,
        )
        return result
