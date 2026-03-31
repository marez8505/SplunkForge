"""
Base Generator
==============
Abstract base class that all event generators inherit from.
Provides common interface, shared fields, and volume/timing controls.
"""

import random
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Generator, List, Optional

from splunkforge.utils import (
    get_logger,
    random_hostname,
    random_internal_ip,
    random_username,
    splunk_time,
    epoch_timestamp,
    now_utc,
)


class SecurityEvent:
    """
    Container for a single security event.

    Attributes:
        data: Dictionary of raw event fields.
        sourcetype: Splunk sourcetype string.
        host: Source host.
        index: Splunk index name.
        timestamp: Event datetime.
        severity: Event severity level.
        malicious: Whether this event is part of a simulated attack.
    """

    def __init__(
        self,
        data: Dict[str, Any],
        sourcetype: str,
        host: str,
        index: str = "main",
        timestamp: Optional[datetime] = None,
        severity: str = "informational",
        malicious: bool = False,
    ) -> None:
        self.data = data
        self.sourcetype = sourcetype
        self.host = host
        self.index = index
        self.timestamp = timestamp or now_utc()
        self.severity = severity
        self.malicious = malicious
        # Ensure _time is always present in data
        self.data["_time"] = epoch_timestamp(self.timestamp)
        self.data["timestamp"] = splunk_time(self.timestamp)
        self.data["host"] = host
        self.data["sourcetype"] = sourcetype
        self.data["index"] = index

    def to_dict(self) -> Dict[str, Any]:
        """Return the event as a flat dictionary."""
        return dict(self.data)

    def __repr__(self) -> str:
        return (
            f"<SecurityEvent sourcetype={self.sourcetype!r} "
            f"host={self.host!r} ts={splunk_time(self.timestamp)!r}>"
        )


class BaseEventGenerator(ABC):
    """
    Abstract base class for all SplunkForge event generators.

    Subclasses must implement :meth:`generate_event` to produce a single
    :class:`SecurityEvent` and may optionally override :meth:`generate_benign`
    for normal-traffic baselines.

    Args:
        seed: Optional random seed for reproducible output.
        default_host: Default hostname assigned to events.
        default_index: Default Splunk index name.
    """

    def __init__(
        self,
        seed: Optional[int] = None,
        default_host: Optional[str] = None,
        default_index: str = "main",
    ) -> None:
        if seed is not None:
            random.seed(seed)
        self.default_host = default_host or random_hostname()
        self.default_index = default_index
        self.logger = get_logger(self.__class__.__name__)

    @abstractmethod
    def generate_event(
        self,
        timestamp: Optional[datetime] = None,
        **kwargs: Any,
    ) -> SecurityEvent:
        """
        Generate a single security event.

        Args:
            timestamp: Event timestamp (default: now).
            **kwargs: Generator-specific parameters.

        Returns:
            A :class:`SecurityEvent` instance.
        """

    def generate_benign(
        self,
        timestamp: Optional[datetime] = None,
    ) -> SecurityEvent:
        """
        Generate a benign/normal event for realistic background noise.

        Default implementation delegates to :meth:`generate_event` with
        ``malicious=False``.  Override in subclasses for richer baselines.

        Args:
            timestamp: Event timestamp (default: now).

        Returns:
            A :class:`SecurityEvent` instance with ``malicious=False``.
        """
        return self.generate_event(timestamp=timestamp)

    def generate_sequence(
        self,
        count: int,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        **kwargs: Any,
    ) -> List[SecurityEvent]:
        """
        Generate a time-ordered sequence of events.

        Args:
            count: Number of events to generate.
            start_time: Sequence start time (default: 1 hour ago).
            end_time: Sequence end time (default: now).
            **kwargs: Passed through to :meth:`generate_event`.

        Returns:
            List of :class:`SecurityEvent` sorted by timestamp ascending.
        """
        if end_time is None:
            end_time = now_utc()
        if start_time is None:
            start_time = end_time - timedelta(hours=1)

        total_seconds = (end_time - start_time).total_seconds()
        events: List[SecurityEvent] = []

        for _ in range(count):
            offset = random.uniform(0, total_seconds)
            ts = start_time + timedelta(seconds=offset)
            events.append(self.generate_event(timestamp=ts, **kwargs))

        events.sort(key=lambda e: e.timestamp)
        return events

    def generate_stream(
        self,
        duration_minutes: int = 60,
        events_per_minute: int = 10,
        attack_ratio: float = 0.05,
        start_time: Optional[datetime] = None,
    ) -> Generator[SecurityEvent, None, None]:
        """
        Yield events over a simulated time window mixing normal and attack events.

        Args:
            duration_minutes: Simulated window length in minutes.
            events_per_minute: Average event rate.
            attack_ratio: Fraction of events that are malicious (0.0–1.0).
            start_time: Window start time (default: now).

        Yields:
            :class:`SecurityEvent` instances in chronological order.
        """
        if start_time is None:
            start_time = now_utc()

        total_events = duration_minutes * events_per_minute
        end_time = start_time + timedelta(minutes=duration_minutes)
        total_seconds = (end_time - start_time).total_seconds()

        offsets = sorted(random.uniform(0, total_seconds) for _ in range(total_events))

        for offset in offsets:
            ts = start_time + timedelta(seconds=offset)
            is_attack = random.random() < attack_ratio
            if is_attack:
                event = self.generate_event(timestamp=ts)
            else:
                event = self.generate_benign(timestamp=ts)
            yield event

    @staticmethod
    def jitter(base_seconds: float, pct: float = 0.2) -> float:
        """
        Add realistic timing jitter to a base interval.

        Args:
            base_seconds: Base interval in seconds.
            pct: Jitter percentage (default ±20%).

        Returns:
            Jittered interval in seconds.
        """
        delta = base_seconds * pct
        return base_seconds + random.uniform(-delta, delta)
