"""What a check can reach. After GIVE_UP failed connections in a row a source stays dead for the check."""
import os
from pathlib import Path

import requests

ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")
TIMEOUT = 30
GIVE_UP = 3


class Unreachable(Exception):
    def __init__(self, source: str):
        super().__init__(source)
        self.source = source


def context_spec(env) -> dict:
    return {"catalog": "https://data.episerve.zib.de", "doip": "https://doip.episerve.zib.de",
            "github": "https://api.github.com",
            "prefect": env.get("PREFECT_API_URL", "http://prefect-server.default.svc:4200/api"),
            "k8s": env.get("K8S_API_URL", "https://kubernetes.default.svc")}


class Client:
    def __init__(self, source: str, base: str, timeout: int = TIMEOUT):
        self.source, self.base, self.timeout = source, base.rstrip("/"), timeout
        self.failures = 0

    @property
    def dead(self) -> bool:
        return self.failures >= GIVE_UP

    def _options(self) -> dict:
        return {}

    def request(self, method: str, path: str, **kwargs):
        if self.dead:
            raise Unreachable(self.source)
        try:
            reply = requests.request(method, self.base + path, timeout=self.timeout, **self._options(), **kwargs)
        except requests.ConnectionError:
            self.failures += 1
            raise Unreachable(self.source) from None
        self.failures = 0
        reply.raise_for_status()
        return reply.json()

    def get(self, path: str, **params):
        return self.request("GET", path, params=params or None)

    def post(self, path: str, body: dict):
        return self.request("POST", path, json=body)


class Catalog(Client):
    def datasets(self) -> list:
        found = []
        while True:
            page = self.get("/api/3/action/package_search", fq="groups:type-raw-data",
                            rows=100, start=len(found))["result"]
            found += page["results"]
            if not page["results"] or len(found) >= page["count"]:
                return found


class Doip(Client):
    def record(self, qid: str) -> dict:
        return self.get(f"/doip/retrieve/{qid.upper()}")


class Kubernetes(Client):
    def _options(self) -> dict:
        token = ACCOUNT / "token"
        if not token.exists():  # local runs go through `kubectl proxy`
            return {}
        return {"headers": {"Authorization": f"Bearer {token.read_text().strip()}"},
                "verify": str(ACCOUNT / "ca.crt")}

    def list(self, path: str) -> list:
        items, more = [], None
        while True:
            page = self.get(path, limit=500, **({"continue": more} if more else {}))
            items += page["items"]
            more = page.get("metadata", {}).get("continue")
            if not more:
                return items


class GitHub(Client):
    def _options(self) -> dict:
        token = os.environ.get("GITHUB_TOKEN")
        return {"headers": {"Authorization": f"Bearer {token}"}} if token else {}


class Context:
    def __init__(self, spec: dict, timeout: int = TIMEOUT):
        self._spec, self._timeout, self._clients = spec, timeout, {}
        self.deadline = None  # time.monotonic() after which a check stops starting work

    def _client(self, key, cls, source):
        if key not in self._clients:
            self._clients[key] = cls(source, self._spec[key], self._timeout)
        return self._clients[key]

    catalog = property(lambda self: self._client("catalog", Catalog, "Catalog"))
    doip = property(lambda self: self._client("doip", Doip, "DOIP server"))
    prefect = property(lambda self: self._client("prefect", Client, "Prefect"))
    github = property(lambda self: self._client("github", GitHub, "GitHub"))
    k8s = property(lambda self: self._client("k8s", Kubernetes, "Kubernetes API"))
