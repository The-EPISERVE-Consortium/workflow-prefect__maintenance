import base64

import pytest

from maintenance.git import EMPTY_TREE, Git, GitError, token_env
from tests.gitrepo import Repo


def clone(repo, tmp_path, name="clone"):
    return Git.clone(repo.url, tmp_path / name, {}, 60)


def feature(repo, files, branch="feature"):
    """A branch with one commit per entry, merged back into main."""
    repo.checkout(branch, new=True)
    shas = [repo.commit({name: text}, name) for name, text in files.items()]
    repo.checkout("main")
    return shas, repo.merge(branch)


def test_clone_is_partial_and_file_contents_come_on_demand(tmp_path):
    repo = Repo(tmp_path / "src")
    sha = repo.commit({"a.txt": "hello\n"})
    git = clone(repo, tmp_path)
    assert git.head() == sha and git._run("config", "remote.origin.partialclonefilter").strip() == "blob:none"
    assert git.show(sha, "a.txt") == "hello\n" and git.size(sha, "a.txt") == 6
    assert git.show(sha, "nope") is None and git.size(sha, "nope") is None


def test_steps_are_the_first_parent_commits_oldest_first(tmp_path):
    repo = Repo(tmp_path / "src")
    start = repo.head()
    inner, merged = feature(repo, {"b": "1\n", "c": "2\n"})
    last = repo.commit({"d": "3\n"})
    git = clone(repo, tmp_path)
    assert git.steps(start, git.head(), 50) == [merged, last]
    assert git.steps(start, git.head(), 1) == [merged]
    assert git.commits(start, merged) == [*inner, merged] and git.count(start, merged) == 3
    assert git.is_merge(merged) and not git.is_merge(last)
    assert git.parent(merged) == start and git.parent(start) == EMPTY_TREE
    assert "+++ b/b" in git.diff(start, merged)


def test_a_checkpoint_on_a_merged_branch_starts_at_the_merge(tmp_path):
    repo = Repo(tmp_path / "src")
    (side, _), merged = feature(repo, {"b": "1\n", "c": "2\n"})
    git = clone(repo, tmp_path)
    assert git.is_ancestor(side, git.head()) and not git.on_first_parent(side, git.head())
    assert git.on_first_parent(merged, git.head())
    assert git.steps(side, git.head(), 50) == [merged]


def test_a_rewritten_commit_is_found_and_has_a_merge_base(tmp_path):
    repo = Repo(tmp_path / "src")
    start = repo.head()
    dropped = repo.commit({"a": "old\n"})
    repo.git("reset", "-q", "--hard", start)
    repo.commit({"a": "new\n"})
    git = clone(repo, tmp_path)
    assert git.exists(dropped) and not git.is_ancestor(dropped, git.head())
    assert git.merge_base(dropped, git.head()) == start
    assert not git.exists("1" * 40)


def test_upstream_commits_are_left_out_and_a_pinned_commit_keeps_the_list(tmp_path):
    upstream = Repo(tmp_path / "upstream")
    ours = Repo(tmp_path / "src", empty=True)
    ours.git("pull", "-q", upstream.url, "main")
    start = ours.head()
    own = ours.commit({"mine": "1\n"})
    upstream.commit({"theirs": "2\n"})
    ours.git("fetch", "-q", upstream.url, "main")
    merged = ours.merge("FETCH_HEAD")
    git = clone(ours, tmp_path)
    pin = git.fetch_upstream(upstream.url, "main")
    assert git.commits(start, merged, exclude=pin) == [own, merged]
    upstream.commit({"later": "3\n"})
    again = clone(ours, tmp_path, "again")
    again.fetch_upstream(upstream.url, "main")
    assert again.commits(start, merged, exclude=pin) == [own, merged]


def test_combined_diff_holds_only_what_the_merge_changed(tmp_path):
    repo = Repo(tmp_path / "src")
    repo.commit({"f": "one\ntwo\nthree\n"})
    repo.checkout("side", new=True)
    repo.commit({"f": "one\nside\nthree\n", "g": "from side\n"})
    repo.checkout("main")
    repo.commit({"f": "one\nmain\nthree\n"})
    merged = repo.merge("side", {"f": "one\nresolved\nthree\n"})
    combined = clone(repo, tmp_path).combined(merged)
    assert "resolved" in combined and "from side" not in combined


def test_empty_repository_has_no_head(tmp_path):
    assert clone(Repo(tmp_path / "src", empty=True), tmp_path).head() is None


def test_the_token_is_only_in_the_header_value_and_not_in_errors(tmp_path):
    env = token_env("sekret-token")
    header = env["GIT_CONFIG_VALUE_0"].removeprefix("Authorization: Basic ")
    assert base64.b64decode(header) == b"x-access-token:sekret-token"
    assert env["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
    assert not any("sekret" in value for value in env.values())
    with pytest.raises(GitError) as failure:
        Git.clone(f"file://{tmp_path}/sekret-token", tmp_path / "x", env, 60)
    assert str(failure.value) == "git clone failed (128)"


def test_no_time_left_is_an_error(tmp_path):
    git = clone(Repo(tmp_path / "src"), tmp_path)
    git.deadline = 0
    with pytest.raises(GitError, match="timeout"):
        git.head()
