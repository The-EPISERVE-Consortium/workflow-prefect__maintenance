from datetime import datetime, timedelta, timezone

import pytest
import requests

from maintenance.cursors import CursorStore, StoreError, item_mark, rest_store, window

NOW = datetime(2026, 12, 22, 7, 0, tzinfo=timezone.utc)


def test_first_run_window_is_24_hours():
    w = window(None, NOW)
    assert (w.start, w.end, w.note) == (NOW - timedelta(hours=24), NOW, None)


def test_old_watermark_is_cut_to_7_days_with_note():
    w = window(NOW - timedelta(days=10), NOW)
    assert w.start == NOW - timedelta(days=7) and "cut to 7 days" in w.note


def test_recent_watermark_is_used_as_is():
    assert window(NOW - timedelta(hours=30), NOW).start == NOW - timedelta(hours=30)


def test_window_bounds():
    w = window(NOW - timedelta(hours=1), NOW)
    assert w.contains(NOW) and not w.contains(w.start)


def test_store_round_trip():
    data = {}
    store = CursorStore(data.get, data.__setitem__)
    assert store.watermark("flows.failed_runs") is None
    assert store.withheld_nights("flows.failed_runs") == 0
    store.set_watermark("flows.failed_runs", NOW)
    store.set_withheld_nights("flows.failed_runs", 2)
    assert store.watermark("flows.failed_runs") == NOW
    assert store.withheld_nights("flows.failed_runs") == 2
    assert set(data) == {"maintenance__watermark__flows__failed_runs",
                         "maintenance__withheld__flows__failed_runs"}


class Reply:
    def __init__(self, status, body=None):
        self.status_code, self._body = status, body

    def json(self):
        return self._body


def test_missing_variable_is_none(monkeypatch):
    monkeypatch.setattr(requests, "request", lambda *a, **k: Reply(404))
    assert rest_store("http://x/api").watermark("a.b") is None


def test_set_creates_a_missing_variable(monkeypatch):
    calls = []

    def request(method, url, **kwargs):
        calls.append((method, url))
        return Reply(404 if method == "PATCH" else 201)

    monkeypatch.setattr(requests, "request", request)
    rest_store("http://x/api").set_withheld_nights("a.b", 1)
    assert [c[0] for c in calls] == ["PATCH", "POST"]


@pytest.mark.parametrize("failure", [requests.ConnectionError(), requests.Timeout(), Reply(500)])
def test_rest_store_errors_raise_store_error(monkeypatch, failure):
    def request(*args, **kwargs):
        if isinstance(failure, Exception):
            raise failure
        return failure

    monkeypatch.setattr(requests, "request", request)
    with pytest.raises(StoreError):
        rest_store("http://x/api").watermark("a.b")
    with pytest.raises(StoreError):
        rest_store("http://x/api").set_watermark("a.b", NOW)


def test_seen_round_trip():
    data = {}
    store = CursorStore(data.get, data.__setitem__)
    assert store.seen("health.backups") is None
    store.set_seen("health.backups", ["a"])
    assert store.seen("health.backups") == ["a"]
    assert list(data) == ["maintenance__seen__health__backups"]


RECORD = {"item": "repo", "first": 1, "last": 2, "success": None, "absent_since": None, "absent_reported": False,
          "state": {"checkpoint": "c"}, "failed_at": None, "failures": 0}


def test_item_records_round_trip():
    data = {}
    store = CursorStore(data.get, data.__setitem__,
                        lambda prefix: {k: v for k, v in data.items() if k.startswith(prefix)})
    store.set_item("code.secrets", "repo", RECORD)
    store.set_item("code.llm_review", "other", RECORD)
    mark = item_mark("repo")
    assert list(data)[0] == f"maintenance__item__code__secrets__{mark}"
    assert store.items("code.secrets") == {mark: RECORD}


def paged(total, extra=()):
    names = [{"name": f"maintenance__item__code__secrets__{n:010d}", "value": "{}"} for n in range(total)]
    names += [{"name": name, "value": "{}"} for name in extra]

    def request(method, url, **kwargs):
        assert (method, url) == ("POST", "http://x/api/variables/filter")
        body = kwargs["json"]
        return Reply(200, names[body["offset"]:body["offset"] + body["limit"]])

    return request


def test_item_records_are_read_over_all_pages(monkeypatch):
    other = ["x_maintenance__item__code__secrets__abc"]  # the prefix in the middle does not count
    monkeypatch.setattr(requests, "request", paged(403, other))
    assert len(rest_store("http://x/api").items("code.secrets")) == 403


def test_a_failing_page_is_a_store_error(monkeypatch):
    replies = iter([Reply(200, [{"name": "maintenance__item__code__secrets__1", "value": "{}"}] * 200), Reply(500)])
    monkeypatch.setattr(requests, "request", lambda *a, **k: next(replies))
    with pytest.raises(StoreError):
        rest_store("http://x/api").items("code.secrets")
