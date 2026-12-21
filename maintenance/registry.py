"""Checks register here: check(ctx, settings, cursor) yields findings, Cursor or Incomplete."""
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class CheckSpec:
    category: str
    name: str
    func: Callable
    needs: tuple = ()


REGISTRY: dict[str, CheckSpec] = {}


def check(category: str, name: str, needs: tuple = ()):
    def register(func):
        REGISTRY[f"{category}.{name}"] = CheckSpec(category, name, func, needs)
        return func
    return register
