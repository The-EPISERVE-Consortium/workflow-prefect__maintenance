import pytest
import requests

from maintenance.context import Context, Unreachable, context_spec

SPEC = context_spec({"PREFECT_API_URL": "http://p/api"})


class Reply:
    def __init__(self, body, status=200):
        self.body, self.status_code = body, status

    def json(self):
        return self.body

    def raise_for_status(self):
        if self.status_code >= 300:
            raise requests.HTTPError(str(self.status_code))


def test_connection_error_marks_the_source_dead(monkeypatch):
    calls = []

    def request(*args, **kwargs):
        calls.append(1)
        raise requests.ConnectionError()

    monkeypatch.setattr(requests, "request", request)
    ctx = Context(SPEC)
    for _ in range(2):
        with pytest.raises(Unreachable, match="Prefect"):
            ctx.prefect.post("/x", {})
    assert len(calls) == 1


def test_k8s_list_follows_continue(monkeypatch):
    pages = [{"items": [1], "metadata": {"continue": "c"}}, {"items": [2], "metadata": {}}]
    monkeypatch.setattr(requests, "request", lambda *a, **k: Reply(pages.pop(0)))
    assert Context(SPEC).k8s.list("/apis/x") == [1, 2]


def test_catalog_pages_until_the_count(monkeypatch):
    pages = [[{"n": i} for i in range(100)], [{"n": 100}]]
    monkeypatch.setattr(requests, "request",
                        lambda *a, **k: Reply({"result": {"count": 101, "results": pages.pop(0)}}))
    assert len(Context(SPEC).catalog.datasets()) == 101


def test_http_error_is_not_unreachable(monkeypatch):
    monkeypatch.setattr(requests, "request", lambda *a, **k: Reply({}, 500))
    with pytest.raises(requests.HTTPError):
        Context(SPEC).doip.record("q1")
