import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from pr_secguard.github_client import GitHubClient, pr_number_from_event
from pr_secguard.reporter import MARKER


class FakeGitHub(BaseHTTPRequestHandler):
    comments: list[dict] = []
    calls: list[tuple[str, str]] = []

    def log_message(self, *args):  # silence
        pass

    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.calls.append(("GET", self.path))
        self._send(200, self.comments)

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.calls.append(("POST", self.path))
        assert self.headers["Authorization"] == "Bearer EXAMPLE_DUMMY_TOKEN_DO_NOT_USE"
        comment = {"id": 100 + len(self.comments), "body": data["body"], "html_url": "https://example.invalid/c"}
        self.comments.append(comment)
        self._send(201, comment)

    def do_PATCH(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.calls.append(("PATCH", self.path))
        cid = int(self.path.rsplit("/", 1)[1])
        for c in self.comments:
            if c["id"] == cid:
                c["body"] = data["body"]
                self._send(200, c)
                return
        self._send(404, {})


@pytest.fixture
def fake_github():
    FakeGitHub.comments = [{"id": 1, "body": "unrelated comment"}]
    FakeGitHub.calls = []
    server = HTTPServer(("127.0.0.1", 0), FakeGitHub)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_creates_then_updates_existing_comment(fake_github):
    client = GitHubClient("EXAMPLE_DUMMY_TOKEN_DO_NOT_USE", api_url=fake_github)
    first = client.upsert_pr_comment("owner/repo", 7, f"{MARKER}\nfirst")
    assert first.action == "created"
    second = client.upsert_pr_comment("owner/repo", 7, f"{MARKER}\nsecond")
    assert second.action == "updated"
    marked = [c for c in FakeGitHub.comments if MARKER in c["body"]]
    assert len(marked) == 1 and marked[0]["body"].endswith("second")
    assert ("POST", "/repos/owner/repo/issues/7/comments") in FakeGitHub.calls
    assert any(m == "PATCH" for m, _ in FakeGitHub.calls)


def test_dry_run_and_missing_token_do_not_call_api(fake_github):
    client = GitHubClient("EXAMPLE_DUMMY_TOKEN_DO_NOT_USE", api_url=fake_github)
    assert client.upsert_pr_comment("owner/repo", 7, "body", dry_run=True).action == "dry-run"
    assert GitHubClient(None, api_url=fake_github).upsert_pr_comment("owner/repo", 7, "body").action == "skipped"
    assert FakeGitHub.calls == []


def test_pr_number_from_event(tmp_path):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 42}}))
    assert pr_number_from_event(str(event)) == 42
    assert pr_number_from_event(None) is None
    assert pr_number_from_event(str(tmp_path / "missing.json")) is None
