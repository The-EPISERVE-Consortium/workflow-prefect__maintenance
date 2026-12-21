import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import requests

from checks.datasets import stale
from checks.schema import missing_descriptions
from maintenance.context import Unreachable
from maintenance.findings import Examined, Finding, Incomplete


def package(qid="q1", **files):
    resources = [{"name": "fdo.json", "description": "Metadata"}]
    for name, schema in files.items():
        r = {"name": f"{name}.parquet", "description": "Data file"}
        if schema is not None:
            r["table_schema"] = schema if isinstance(schema, str) else json.dumps({"fields": schema})
        resources.append(r)
    return {"name": qid, "extras": [{"key": "qid", "value": qid.upper()}], "resources": resources}


def ctx(packages, records=None):
    def record(qid):
        value = records[qid.lower()]
        if isinstance(value, Exception):
            raise value
        return value
    return SimpleNamespace(catalog=SimpleNamespace(datasets=lambda: packages),
                           doip=SimpleNamespace(record=record, dead=False))


def subjects(items):
    return [i.subject for i in items if isinstance(i, Finding)]


def test_file_without_schema_and_column_without_description():
    packages = [package(a=None, b=[{"name": "x", "description": " "}, {"name": "y", "description": "ok"}],
                        c="{broken")]
    found = list(missing_descriptions(ctx(packages), {}, None))
    assert subjects(found) == ["q1/a.parquet", "q1/b.parquet:x", "q1/c.parquet"]
    assert all(f.severity == "warning" for f in found if isinstance(f, Finding))


def test_ignored_files_and_columns():
    packages = [package(a=None, b=[{"name": "x"}])]
    settings = {"ignore": ["a.parquet", "b.parquet:x"]}
    assert subjects(missing_descriptions(ctx(packages), settings, None)) == []


def record(days):
    at = datetime.now(timezone.utc) - timedelta(days=days)
    return {"kernel": {"modified": at.strftime("%Y-%m-%dT%H:%M:%SZ")}}


SETTINGS = {"max_age_days": 2, "weekly": ["w1", "w2"], "static": ["s1"]}


def test_stale_datasets():
    packages = [package(q) for q in ("old", "new", "w1", "w2", "s1", "bare")]
    records = {"old": record(3), "new": record(1), "w1": record(3), "w2": record(9), "bare": {"kernel": {}}}
    found = list(stale(ctx(packages, records), SETTINGS, None))
    assert subjects(found) == ["old", "w2", "bare"]


def test_failing_record_is_reported_and_the_rest_is_checked():
    packages = [package("a"), package("b")]
    records = {"a": requests.HTTPError("500"), "b": record(5)}
    found = list(stale(ctx(packages, records), SETTINGS, None))
    assert subjects(found) == ["a", "b"] and any(isinstance(i, Incomplete) for i in found)


def test_local_runs_a_check_without_store_or_mail(monkeypatch, capsys):
    from maintenance import local
    monkeypatch.setenv("MAINTENANCE_TEST_CHECKS", "1")
    local.main(["demo.one"])
    out = capsys.readouterr().out
    assert "complete: True" in out and "window" in out


def test_a_dataset_can_have_its_own_day_limit():
    packages = [package(q) for q in ("monthly", "late", "w1")]
    records = {"monthly": record(20), "late": record(40), "w1": record(20)}
    settings = SETTINGS | {"limits": {"monthly": 35, "late": 35, "w1": 30}}
    assert subjects(stale(ctx(packages, records), settings, None)) == ["late"]


def test_a_failed_connection_for_one_record_does_not_stop_the_others():
    packages = [package("a"), package("b")]
    records = {"a": Unreachable("DOIP server"), "b": record(5)}
    found = list(stale(ctx(packages, records), SETTINGS, None))
    assert subjects(found) == ["a", "b"] and any(isinstance(i, Incomplete) for i in found)


def test_a_dead_source_ends_the_check():
    c = ctx([package("a")], {"a": Unreachable("DOIP server")})
    c.doip.dead = True
    with pytest.raises(Unreachable):
        list(stale(c, SETTINGS, None))


def test_checks_say_what_they_examined():
    packages = [package(a=None, b=None), package("s1")]
    found = list(missing_descriptions(ctx(packages), {}, None))
    assert found[-1] == Examined("2 data files of 2 datasets")
    found = list(stale(ctx(packages, {"q1": record(0)}), SETTINGS, None))
    assert found[-1] == Examined("1 records, 1 static skipped")
