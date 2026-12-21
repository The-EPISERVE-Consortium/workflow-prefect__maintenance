"""What a check can yield."""
from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "warning", "info")


@dataclass(frozen=True)
class Finding:
    category: str
    check: str
    severity: str
    subject: str
    message: str
    details: list = field(default_factory=list, compare=False)  # for findings.json only, not for the mail

    def to_dict(self) -> dict:
        data = asdict(self)
        if not data["details"]:
            del data["details"]
        return data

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


# Checks that work through items (repositories, images) also yield these.

@dataclass(frozen=True)
class Items:
    """Every item the check works on tonight."""
    names: tuple


@dataclass(frozen=True)
class ItemStart:
    item: str


@dataclass(frozen=True)
class ItemDone:
    item: str
    ok: bool
    reason: str = ""


@dataclass(frozen=True)
class UnitStart:
    """`unit` is the whole identity: checkpoint, step, upstream, fingerprint, position."""
    item: str
    unit: dict


@dataclass(frozen=True)
class UnitFailed:
    item: str
    unit: dict
    reason: str


@dataclass(frozen=True)
class Progress:
    """One unit finished; `state` is the item's complete new saved state."""
    item: str
    state: dict
