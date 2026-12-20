from pr_secguard.diff_parser import normalize_path, parse_diff


def test_parses_modified_new_and_deleted_files(sample_diff):
    files = parse_diff(sample_diff)
    assert set(files) == {"app/auth.py", "app/config.py", "static/search.js", "tests/test_auth.py"}
    assert files["app/config.py"].is_new
    assert not files["app/auth.py"].is_new
    assert "docs/legacy.md" not in files  # deleted files carry no new lines


def test_added_line_numbers_match_new_side(sample_diff):
    files = parse_diff(sample_diff)
    auth = files["app/auth.py"]
    assert auth.added_lines[10] == 'API_TOKEN = "EXAMPLE_DUMMY_TOKEN_DO_NOT_USE"'
    assert auth.added_lines[15].strip().startswith("query = ")
    assert auth.added_lines[20].strip().startswith("return hashlib.md5")
    assert auth.added_lines[24].strip().startswith("subprocess.run")
    # Removed lines and unchanged context are not "added".
    assert 14 not in auth.added_lines
    assert 'conn = sqlite3.connect("app.db")' in auth.new_lines[14]


def test_context_lines_are_tracked(sample_diff):
    js = parse_diff(sample_diff)["static/search.js"]
    assert sorted(js.added_lines) == [7, 8]
    ctx = js.context(8, radius=2)
    assert "+    8 | " in ctx
    assert "container.appendChild(row);" in ctx


def test_multi_hunk_and_no_newline_marker():
    diff = (
        "diff --git a/x.py b/x.py\n"
        "--- a/x.py\n"
        "+++ b/x.py\n"
        "@@ -1,2 +1,3 @@\n"
        " a = 1\n"
        "+b = 2\n"
        " c = 3\n"
        "@@ -10,2 +11,3 @@ def f():\n"
        " d = 4\n"
        "+e = 5\n"
        "\\ No newline at end of file\n"
    )
    fd = parse_diff(diff)["x.py"]
    assert fd.added_lines == {2: "b = 2", 12: "e = 5"}
    assert fd.hunks[1].header == "def f():"


def test_plain_diff_without_git_header():
    diff = "--- a/app.py\n+++ b/app.py\n@@ -1 +1,2 @@\n x = 1\n+y = 2\n"
    assert parse_diff(diff)["app.py"].added_lines == {2: "y = 2"}


def test_normalize_path():
    assert normalize_path("./app/auth.py") == "app/auth.py"
    assert normalize_path("file:///app\\auth.py") == "app/auth.py"
