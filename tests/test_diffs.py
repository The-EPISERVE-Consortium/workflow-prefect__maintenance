from maintenance.diffs import excluded, fingerprint, parse, parse_combined, parts

DIFF = """diff --git a/src/a b.py b/src/a b.py
index 1..2 100644
--- a/src/a b.py
+++ b/src/a b.py
@@ -1,3 +1,3 @@ def f():
 one
-two
+TWO
 three
@@ -10,2 +10,3 @@
 ten
+ten and a half, a longer line
 eleven
diff --git a/old.py b/old.py
deleted file mode 100644
index 1..0
--- a/old.py
+++ /dev/null
@@ -1,2 +0,0 @@
-check_login()
--- not a header
diff --git a/logo.bin b/logo.bin
index 1..2 100644
Binary files a/logo.bin and b/logo.bin differ
diff --git a/run.sh b/run.sh
old mode 100644
new mode 100755
"""


def test_paths_line_numbers_deleted_binary_and_mode_only():
    changed, deleted, binary, mode = parse(DIFF)
    assert changed.path == "src/a b.py" and not changed.deleted and not changed.binary
    first, second = changed.hunks
    assert first.old_lines == {1, 2, 3} and first.new_lines == {1, 2, 3}
    assert second.old_lines == {10, 11} and second.new_lines == {10, 11, 12}
    assert first.header == "@@ -1,3 +1,3 @@ def f():" and "-two\n+TWO\n" in first.text
    assert deleted.path == "old.py" and deleted.deleted
    assert deleted.hunks[0].old_lines == {1, 2} and deleted.hunks[0].new_lines == set()
    assert (binary.path, binary.binary, binary.hunks) == ("logo.bin", True, [])
    assert (mode.path, mode.binary, mode.hunks) == ("run.sh", False, [])


def test_parts_pack_in_order_and_set_the_oversized_hunk_apart():
    changed = parse(DIFF)[0]
    first, second = changed.hunks
    assert parts(changed, 10_000) == ([[first, second]], [])
    assert parts(changed, max(len(first.text), len(second.text))) == ([[first], [second]], [])
    assert len(first.text) < len(second.text)
    assert parts(changed, len(first.text)) == ([[first]], [second])


def test_combined_diff_gives_the_resolved_lines():
    text = """diff --cc f
index 1,2..3
--- a/f
+++ b/f
@@@ -1,3 -1,3 +1,3 @@@
  one
- main
 -side
++resolved
  three
"""
    (file,) = parse_combined(text)
    assert file.path == "f" and file.hunks[0].new_lines == {1, 2, 3} and file.hunks[0].old_lines == set()
    assert "++resolved" in file.hunks[0].text


def test_excluded_paths():
    patterns = ["*.lock", ".env*", "*sealed-secret*.yaml", "*.csv"]
    assert excluded("src/.env.local", patterns) and excluded("apps/x/mail-sealed-secret.yaml", patterns)
    assert excluded("data/a.csv", patterns) and not excluded("src/environment.py", patterns)


def test_fingerprint_changes_with_the_question_but_not_the_model():
    settings = {"max_chunk_chars": 100, "model": "m1", "exclude": ["*.lock"]}
    review = {"question": "q"}
    base = fingerprint(settings, review)
    assert len(base) == 8 and fingerprint(dict(settings, model="m2"), review) == base
    assert fingerprint(settings, {"question": "other"}) != base
    assert fingerprint(dict(settings, max_chunk_chars=101), review) != base
    assert fingerprint(settings, {"question": "q", "context": ["README.md"]}) != base
