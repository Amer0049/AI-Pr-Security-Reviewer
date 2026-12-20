"""Minimal GitHub REST client for posting or updating the PR review comment.

Uses only the standard library. The comment carries an HTML marker so repeated
runs update the existing comment instead of adding new ones.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from typing import Any

from .reporter import MARKER

API_VERSION = "2022-11-28"


@dataclass
class CommentResult:
    action: str  # "created", "updated", "dry-run", "skipped"
    url: str | None = None
    detail: str = ""


class GitHubClient:
    def __init__(self, token: str | None, api_url: str = "https://api.github.com", timeout: float = 30.0):
        self.token = token
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "pr-secguard",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{self.api_url}{path}", data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
            body = resp.read().decode("utf-8")
            return json.loads(body) if body else None

    def find_existing_comment(self, repo: str, pr_number: int) -> dict[str, Any] | None:
        page = 1
        while True:
            comments = self._request(
                "GET", f"/repos/{repo}/issues/{pr_number}/comments?per_page=100&page={page}"
            ) or []
            for c in comments:
                if MARKER in (c.get("body") or ""):
                    return c
            if len(comments) < 100:
                return None
            page += 1

    def upsert_pr_comment(
        self, repo: str, pr_number: int, body: str, dry_run: bool = False
    ) -> CommentResult:
        if MARKER not in body:
            body = f"{MARKER}\n{body}"
        if dry_run:
            return CommentResult("dry-run", detail=f"Would post {len(body)} chars to {repo}#{pr_number}")
        if not self.token:
            return CommentResult("skipped", detail="GITHUB_TOKEN is not set")
        existing = self.find_existing_comment(repo, pr_number)
        if existing:
            updated = self._request(
                "PATCH", f"/repos/{repo}/issues/comments/{existing['id']}", {"body": body}
            )
            return CommentResult("updated", url=(updated or {}).get("html_url"))
        created = self._request("POST", f"/repos/{repo}/issues/{pr_number}/comments", {"body": body})
        return CommentResult("created", url=(created or {}).get("html_url"))


def pr_number_from_event(event_path: str | None) -> int | None:
    """Read the pull request number from the GitHub Actions event payload."""
    if not event_path:
        return None
    try:
        with open(event_path, encoding="utf-8") as fh:
            event = json.load(fh)
    except (OSError, ValueError):
        return None
    pr = event.get("pull_request") or {}
    number = pr.get("number") or event.get("number")
    return int(number) if number else None
