"""Settings of the checks: config.yaml is {category: {name: {...}}}."""
from pathlib import Path

import yaml

import checks  # noqa: F401  registers the checks
from maintenance.findings import Finding
from maintenance.registry import REGISTRY

TIMEOUT, ITEM_TIMEOUT = 120, 30
# checks that work through repositories or images: (whole check, one item or model call)
LIMITS = {"code.secrets": (1800, 300), "code.dependencies": (1800, 300), "code.llm_review": (3600, 300)}


class Config:
    def __init__(self, data: dict):
        self._settings = {f"{category}.{name}": dict(value or {})
                          for category, names in data.items() for name, value in (names or {}).items()}
        self.problems = []
        for key, settings in self._settings.items():
            if key not in REGISTRY:
                self._problem(key, "unknown check in config")
            elif self.item_timeout(key) >= self.timeout(key):
                self._problem(key, "item time limit is not smaller than the check's limit; defaults used")
                settings.pop("timeout_seconds", None)
                settings.pop("item_timeout_seconds", None)

    def _problem(self, key, message):
        self.problems.append(Finding("config", "config", "warning", key, message))

    def settings(self, key: str) -> dict:
        return self._settings.get(key, {})

    def enabled(self, key: str) -> bool:
        return self.settings(key).get("enabled", True)

    def timeout(self, key: str) -> int:
        return self.settings(key).get("timeout_seconds", LIMITS.get(key, (TIMEOUT, ITEM_TIMEOUT))[0])

    def item_timeout(self, key: str) -> int:
        return self.settings(key).get("item_timeout_seconds", LIMITS.get(key, (TIMEOUT, ITEM_TIMEOUT))[1])


def load_config(path) -> Config:
    return Config(yaml.safe_load(Path(path).read_text()) or {})
