"""One module per category. Each is imported here; there is no plugin scanning."""
import os

if os.environ.get("MAINTENANCE_TEST_CHECKS") == "1":
    import tests.demo_checks  # noqa: F401
