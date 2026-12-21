"""Data files whose columns are not described."""
import json

from maintenance.findings import Examined, Finding, Tested
from maintenance.registry import check


@check("schema", "missing_descriptions")
def missing_descriptions(ctx, settings, cursor):
    ignore = set(settings.get("ignore", []))

    def warn(subject, message):
        return Finding("schema", "missing_descriptions", "warning", subject, message)

    datasets, files = ctx.catalog.datasets(), 0
    for dataset in datasets:
        for resource in dataset.get("resources", []):
            if resource.get("description") != "Data file":
                continue
            name = resource.get("name")
            subject = f"{dataset['name']}/{name}"
            if name in ignore:
                yield Tested(subject, "skipped", "ignored in config.yaml")
                continue
            files += 1
            if not resource.get("table_schema"):
                yield warn(subject, "no column descriptions")
                yield Tested(subject, "warning", "no column descriptions")
                continue
            try:
                fields = json.loads(resource["table_schema"])["fields"]
                undescribed = [f["name"] for f in fields if not str(f.get("description") or "").strip()]
            except (ValueError, KeyError, TypeError, AttributeError):
                yield warn(subject, "table_schema is unreadable")
                yield Tested(subject, "warning", "table_schema is unreadable")
                continue
            missing = [column for column in undescribed if f"{name}:{column}" not in ignore]
            for column in missing:
                yield warn(f"{subject}:{column}", "column has no description")
            detail = f"{len(fields)} columns"
            if missing:
                detail += f", without description: {', '.join(missing)}"
            yield Tested(subject, "warning" if missing else "ok", detail)
    yield Examined(f"{files} data files of {len(datasets)} datasets")
