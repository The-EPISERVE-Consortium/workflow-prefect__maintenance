"""Git on partial clones (full history, file contents on demand).

The token reaches git through GIT_CONFIG_* variables only, and errors carry the subcommand and
exit code, never git's own text, which can hold URLs.
"""
import base64
import os
import subprocess
import time

EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
GONE = b"upload-pack: not our ref"  # the server's answer for a commit it does not have
FILTER = "--filter=blob:none"


class GitError(Exception):
    pass


def token_env(token: str) -> dict:
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
            "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}", "GIT_TERMINAL_PROMPT": "0"}


class Git:
    def __init__(self, path, env: dict, timeout: float):
        self.path = path
        # no user or system config: the output must look the same everywhere
        self.env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_TERMINAL_PROMPT": "0", **env}
        self.deadline = time.monotonic() + timeout

    @classmethod
    def clone(cls, url: str, dest, env: dict, timeout: float) -> "Git":
        """The default branch with its full history."""
        dest.mkdir(parents=True)
        git = cls(dest, env, timeout)
        git._run("clone", FILTER, "--no-checkout", "--single-branch", "--quiet", url, ".")
        return git

    def _done(self, *args, env=None) -> subprocess.CompletedProcess:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise GitError(f"git {args[0]}: timeout")
        try:
            return subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=self.path,
                                  env={**self.env, **(env or {})}, capture_output=True, timeout=left)
        except (subprocess.TimeoutExpired, OSError) as exc:
            kind = "timeout" if isinstance(exc, subprocess.TimeoutExpired) else "not run"
            raise GitError(f"git {args[0]}: {kind}") from None

    def _run(self, *args) -> str:
        done = self._done(*args)
        if done.returncode:
            raise GitError(f"git {args[0]} failed ({done.returncode})")
        return done.stdout.decode(errors="replace")

    def _ok(self, *args) -> bool:
        done = self._done(*args)
        if done.returncode > 1:
            raise GitError(f"git {args[0]} failed ({done.returncode})")
        return done.returncode == 0

    def fetch_upstream(self, url: str, branch: str) -> str:
        self._run("remote", "add", "upstream", url)
        self._run("fetch", FILTER, "--quiet", "upstream", branch)
        return self._run("rev-parse", "FETCH_HEAD").strip()

    def head(self) -> str | None:
        done = self._done("rev-parse", "--verify", "--quiet", "HEAD")
        return done.stdout.decode().strip() or None

    def exists(self, sha: str) -> bool:
        """Also true for a commit that left the branch, as long as the server still has it.
        False only when the server says it does not have it; any other failure raises."""
        have = ("cat-file", "-e", f"{sha}^{{commit}}")
        if self._done(*have, env={"GIT_NO_LAZY_FETCH": "1"}).returncode == 0:
            return True
        done = self._done("fetch", FILTER, "--quiet", "origin", sha, env={"LC_ALL": "C"})
        if done.returncode and GONE not in done.stderr:  # no answer: nothing is known
            raise GitError(f"git fetch failed ({done.returncode})")
        return done.returncode == 0

    def is_ancestor(self, older: str, newer: str) -> bool:
        return self._ok("merge-base", "--is-ancestor", older, newer)

    def merge_base(self, a: str, b: str) -> str | None:
        done = self._done("merge-base", a, b)
        if done.returncode > 1:
            raise GitError(f"git merge-base failed ({done.returncode})")
        return done.stdout.decode().strip() or None

    def on_first_parent(self, sha: str, head: str) -> bool:
        return sha in self._run("rev-list", "--first-parent", head).split()

    def steps(self, checkpoint: str, head: str, limit: int) -> list:
        return self._run("rev-list", "--first-parent", "--reverse", f"{checkpoint}..{head}").split()[:limit]

    def first_parents(self, head: str, limit: int) -> list:
        """The head and its first parents, newest first."""
        return self._run("rev-list", "--first-parent", "-n", str(limit), head).split()

    def patch(self, sha: str) -> str:
        """What gitleaks will read; also fetches the file contents it needs."""
        extra = ["--remerge-diff"] if self.is_merge(sha) else []
        return self._run("log", "-p", "-U0", "--no-ext-diff", "--no-textconv", "-1", *extra, sha)

    def commits(self, since: str, step: str, exclude: str | None = None) -> list:
        without = [f"^{exclude}"] if exclude else []
        return self._run("rev-list", "--reverse", "--topo-order", f"{since}..{step}", *without).split()

    def count(self, since: str, step: str) -> int:
        return int(self._run("rev-list", "--count", f"{since}..{step}"))

    def _parents(self, sha: str) -> list:
        return self._run("rev-list", "--parents", "-n", "1", sha).split()[1:]

    def is_merge(self, sha: str) -> bool:
        return len(self._parents(sha)) > 1

    def parent(self, sha: str) -> str:
        parents = self._parents(sha)
        return parents[0] if parents else EMPTY_TREE

    def diff(self, old: str, new: str) -> str:
        return self._run("diff", "--no-color", "--no-renames", "--no-ext-diff", "--no-textconv", "-U3", old, new)

    def combined(self, sha: str) -> str:
        """Of a merge: only the lines that differ from every parent."""
        return self._run("show", "--cc", "--format=", "--no-color", "--no-ext-diff", "--no-textconv", sha)

    def _blob(self, sha: str, path: str) -> bool:
        return " blob " in self._run("ls-tree", sha, "--", path)

    def show(self, sha: str, path: str) -> str | None:
        return self._run("show", "--no-textconv", f"{sha}:{path}") if self._blob(sha, path) else None

    def size(self, sha: str, path: str) -> int | None:
        return int(self._run("cat-file", "-s", f"{sha}:{path}")) if self._blob(sha, path) else None
