"""Which repositories the code checks look at."""
from dataclasses import dataclass

ORGANISATION = "The-EPISERVE-Consortium"


@dataclass(frozen=True)
class Repository:
    name: str
    url: str
    upstream_url: str | None = None  # set for forks: upstream code is not ours to review
    upstream_branch: str | None = None


def _ours(name: str, fork: dict | None = None) -> Repository:
    url = f"https://github.com/{ORGANISATION}/{name}.git"
    if fork:
        return Repository(name, url, fork["upstream"], fork["branch"])
    return Repository(name, url)


def repositories(github, settings: dict) -> list:
    """The organisation's public repositories that are not forks or archived, plus the named ones."""
    names, page = set(), 1
    while True:
        found = github.get(f"/orgs/{ORGANISATION}/repos", type="public", per_page=100, page=page)
        names |= {r["name"] for r in found if not r["fork"] and not r["archived"]}
        if len(found) < 100:
            break
        page += 1
    forks = settings.get("forks", {})
    names |= set(settings.get("extra", [])) | set(forks)
    return [_ours(name, forks.get(name)) for name in sorted(names)]
