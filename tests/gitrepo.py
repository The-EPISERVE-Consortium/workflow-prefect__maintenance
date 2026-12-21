"""A source repository for the git tests, served as file:// so that --filter=blob:none is real."""
import os
import subprocess

ENV = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.org"}


class Repo:
    def __init__(self, path, empty=False):
        self.path = path
        path.mkdir(parents=True)
        self.git("init", "-q", "-b", "main")
        self.git("config", "uploadpack.allowFilter", "true")
        self.git("config", "uploadpack.allowAnySHA1InWant", "true")
        if not empty:
            self.commit({"README.md": "start\n"}, "start")

    @property
    def url(self) -> str:
        return f"file://{self.path}"

    def git(self, *args, check=True) -> str:
        done = subprocess.run(["git", *args], cwd=self.path, env=ENV, capture_output=True, text=True)
        if check and done.returncode:
            raise AssertionError(done.stderr)
        return done.stdout.strip()

    def write(self, files: dict):
        for name, text in files.items():
            target = self.path / name
            if text is None:
                self.git("rm", "-q", name)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text if isinstance(text, bytes) else text.encode())
            self.git("add", name)

    def commit(self, files: dict, message: str = "change") -> str:
        self.write(files)
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.head()

    def merge(self, branch: str, resolution: dict | None = None) -> str:
        self.git("merge", "-q", "--no-ff", "--no-commit", branch, check=False)
        self.write(resolution or {})
        self.git("commit", "-q", "-m", f"merge {branch}")
        return self.head()

    def checkout(self, branch: str, new: bool = False):
        self.git("checkout", "-q", *(["-b"] if new else []), branch)

    def head(self) -> str:
        return self.git("rev-parse", "HEAD")
