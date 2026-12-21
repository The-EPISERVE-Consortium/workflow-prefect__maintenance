"""What a check can yield."""
from dataclasses import asdict, dataclass

SEVERITIES = ("critical", "warning", "info")


@dataclass(frozen=True)
class Finding:
    category: str
    check: str
    severity: str
    subject: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        return cls(**data)


@dataclass(frozen=True)
class Cursor:
    """New cursor values of a check, saved once the run is reported."""
    data: dict


@dataclass(frozen=True)
class Incomplete:
    """The check could not look at everything; its cursor must not move."""
    reason: str


@dataclass(frozen=True)
class Examined:
    """How much a check looked at: counts only, for the report's summary."""
    what: str


@dataclass(frozen=True)
class Tested:
    """One item a check looked at; result is ok, skipped or the severity of what was found."""
    __test__ = False  # not a test class, despite the name
    subject: str
    result: str = "ok"
    detail: str = ""
