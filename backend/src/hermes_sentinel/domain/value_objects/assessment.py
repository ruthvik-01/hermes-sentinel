"""
Value Objects - Immutable objects defined by their attributes.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Optional
from urllib.parse import urlparse


@dataclass(frozen=True)
class URL:
    """Value object representing a validated URL."""

    raw: str

    def __post_init__(self) -> None:
        parsed = urlparse(self.raw)
        if not parsed.scheme or not parsed.netloc:
            raise ValueError(f"Invalid URL: {self.raw}")

    @property
    def scheme(self) -> str:
        return urlparse(self.raw).scheme

    @property
    def host(self) -> str:
        return urlparse(self.raw).netloc

    @property
    def path(self) -> str:
        return urlparse(self.raw).path

    def __str__(self) -> str:
        return self.raw


@dataclass(frozen=True)
class RiskScore:
    """Value object representing a calculated risk score."""

    value: int
    factors: list[str]

    def __post_init__(self) -> None:
        if not 0 <= self.value <= 100:
            raise ValueError("Risk score must be between 0 and 100")

    def is_critical(self) -> bool:
        return self.value >= 80

    def is_high(self) -> bool:
        return 60 <= self.value < 80

    def __int__(self) -> int:
        return self.value


@dataclass(frozen=True)
class Confidence:
    """Value object representing confidence level."""

    value: float
    reasoning: str

    def __post_init__(self) -> None:
        if not 0.0 <= self.value <= 1.0:
            raise ValueError("Confidence must be between 0.0 and 1.0")

    def __float__(self) -> float:
        return self.value


@dataclass(frozen=True)
class Severity:
    """Value object representing severity with reasoning."""

    level: str
    cvss_score: Optional[Decimal] = None
    reasoning: str = ""

    LEVELS = ["info", "low", "medium", "high", "critical"]

    def __post_init__(self) -> None:
        if self.level not in self.LEVELS:
            raise ValueError(f"Invalid severity level: {self.level}")

    def __str__(self) -> str:
        return self.level


@dataclass(frozen=True)
class Port:
    """Value object representing a network port."""

    number: int
    protocol: str = "tcp"

    def __post_init__(self) -> None:
        if not 1 <= self.number <= 65535:
            raise ValueError(f"Port number must be 1-65535, got {self.number}")

    def __int__(self) -> int:
        return self.number


@dataclass(frozen=True)
class CloudResource:
    """Value object representing a cloud resource."""

    resource_type: str
    identifier: str
    region: str
    public: bool
    encrypted: Optional[bool] = None

    def __str__(self) -> str:
        return f"{self.resource_type}:{self.identifier}"
