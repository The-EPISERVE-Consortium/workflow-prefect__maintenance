"""One module per category. Each is imported here; there is no plugin scanning."""
import os

from checks import code, datasets, downloads, flows, health, schema  # noqa: F401

if os.environ.get("MAINTENANCE_TEST_CHECKS") == "1":
    import tests.demo_checks  # noqa: F401
