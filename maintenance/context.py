"""What a check can reach. A source that cannot be connected to stays dead for the check."""
from pathlib import Path

import requests

ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")
TIMEOUT = 30


class Unreachable(Exception):
    def __init__(self, source: str):
        super().__init__(source)
        self.source = source


def context_spec(env) -> dict:
    return {"catalog": "https://data.episerve.zib.de", "doip": "https://doip.episerve.zib.de",
            "prefect": env.get("PREFECT_API_URL", "http://prefect-server.default.svc:4200/api"),
            "k8s": env.get("K8S_API_URL", "https://kubernetes.default.svc")}


class Client:
    def __init__(self, source: str, base: str):
        self.source, self.base, self.dead = source, base.rstrip("/"), False

    def _options(self) -> dict:
        return {}

    def request(self, method: str, path: str, **kwargs):
        if self.dead:
            raise Unreachable(self.source)
        try:
            reply = requests.request(method, self.base + path, timeout=TIMEOUT, **self._options(), **kwargs)
        except requests.ConnectionError:
            self.dead = True
            raise Unreachable(self.source) from None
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


class Context:
    def __init__(self, spec: dict):
        self._spec, self._clients = spec, {}

    def _client(self, key, cls, source):
        if key not in self._clients:
            self._clients[key] = cls(source, self._spec[key])
        return self._clients[key]

    catalog = property(lambda self: self._client("catalog", Catalog, "Catalog"))
    doip = property(lambda self: self._client("doip", Doip, "DOIP server"))
    prefect = property(lambda self: self._client("prefect", Client, "Prefect"))
    k8s = property(lambda self: self._client("k8s", Kubernetes, "Kubernetes API"))
