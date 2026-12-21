"""The interval of the simple crons the platform uses."""
from datetime import timedelta


def cron_interval(cron: str) -> timedelta:
    minute, hour, day, month, weekday = cron.split()
    if weekday != "*":
        return timedelta(weeks=1)
    if day != "*":
        return timedelta(days=31)
    if hour != "*":
        return timedelta(days=1)
    return timedelta(hours=1)
