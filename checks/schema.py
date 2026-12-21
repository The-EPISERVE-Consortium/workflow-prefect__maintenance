"""Data files whose columns are not described."""
import json

from maintenance.findings import Examined, Finding
from maintenance.registry import check


@check("schema", "missing_descriptions")
def missing_descriptions(ctx, settings, cursor):
    ignore = set(settings.get("ignore", []))

    def warn(subject, message):
        return Finding("schema", "missing_descriptions", "warning", subject, message)

    datasets, files = ctx.catalog.datasets(), 0
    for dataset in datasets:
        for resource in dataset.get("resources", []):
            name = resource.get("name")
            if resource.get("description") != "Data file" or name in ignore:
                continue
            files += 1
            subject = f"{dataset['name']}/{name}"
            if not resource.get("table_schema"):
                yield warn(subject, "no column descriptions")
                continue
            try:
                fields = json.loads(resource["table_schema"])["fields"]
                undescribed = [f["name"] for f in fields if not str(f.get("description") or "").strip()]
            except (ValueError, KeyError, TypeError, AttributeError):
                yield warn(subject, "table_schema is unreadable")
                continue
            for column in undescribed:
                if f"{name}:{column}" not in ignore:
                    yield warn(f"{subject}:{column}", "column has no description")
    yield Examined(f"{files} data files of {len(datasets)} datasets")
