from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import importlib.util


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "label_rerun.py"
_SPEC = importlib.util.spec_from_file_location("label_rerun_under_test", SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
label_rerun = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = label_rerun
_SPEC.loader.exec_module(label_rerun)


def _live_pr_head(*, sha: str = "abc123", repo: str = "Nesseth-Inc/hermes-agent") -> dict:
    return {
        "number": 123,
        "head": {
            "sha": sha,
            "repo": {"full_name": repo},
        },
    }


def _workflow_pr_entry(
    *,
    number: int = 123,
    sha: str = "abc123",
    repo_id: int = 1319398240,
    repo_name: str = "hermes-agent",
    repo_url: str = "https://api.github.com/repos/Nesseth-Inc/hermes-agent",
) -> dict:
    # Mirrors the live Actions workflow-run shape observed in PR #8 review:
    # pull_requests[].head.repo has id/name/url, but no full_name.
    return {
        "number": number,
        "head": {
            "sha": sha,
            "repo": {"id": repo_id, "name": repo_name, "url": repo_url},
        },
    }


def _workflow_run(
    *,
    run_id: int = 987,
    status: str = "completed",
    created_at: str = "2026-08-02T10:00:00Z",
    head_sha: str = "abc123",
    head_repo: str = "Nesseth-Inc/hermes-agent",
    pull_requests: list[dict] | None = None,
) -> dict:
    return {
        "id": run_id,
        "status": status,
        "created_at": created_at,
        "head_sha": head_sha,
        "head_repository": {"full_name": head_repo},
        "pull_requests": pull_requests if pull_requests is not None else [_workflow_pr_entry(sha=head_sha)],
    }


class _GitHubHandler(BaseHTTPRequestHandler):
    pr_payload: object = _live_pr_head()
    runs_payload: object = {"workflow_runs": [_workflow_run()]}
    paginated_runs: list[tuple[object, int]] | None = None
    next_url_override: str | None = None
    run_status_payload: object = {"id": 987, "status": "completed", "head_sha": "abc123"}
    status = 200
    rerun_status = 201
    requests: list[dict[str, Any]] = []

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        type(self).requests.append(
            {
                "method": "GET",
                "path": parsed.path,
                "query": parse_qs(parsed.query),
                "authorization": self.headers.get("Authorization", ""),
            }
        )
        if type(self).status != 200:
            self._send(type(self).status, {"message": "unavailable"})
            return
        if parsed.path == "/repos/Nesseth-Inc/hermes-agent/pulls/123":
            self._send(200, type(self).pr_payload)
            return
        if parsed.path == "/repos/Nesseth-Inc/hermes-agent/actions/workflows/ci.yaml/runs":
            page = int(parse_qs(parsed.query).get("page", ["1"])[0])
            if type(self).paginated_runs is not None:
                payload, status = type(self).paginated_runs[page - 1]
                next_url = None
                if type(self).next_url_override is not None:
                    next_url = type(self).next_url_override
                elif page < len(type(self).paginated_runs):
                    next_url = (
                        f"http://127.0.0.1:{self.server.server_port}{parsed.path}"
                        f"?head_sha=abc123&event=pull_request&per_page=10&page={page + 1}"
                    )
                self._send(status, payload, next_url=next_url)
                return
            self._send(200, type(self).runs_payload)
            return
        if parsed.path == "/repos/Nesseth-Inc/hermes-agent/actions/runs/987":
            self._send(200, type(self).run_status_payload)
            return
        self._send(404, {"message": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8") if length else ""
        type(self).requests.append(
            {
                "method": "POST",
                "path": parsed.path,
                "body": body,
                "authorization": self.headers.get("Authorization", ""),
            }
        )
        if parsed.path == "/repos/Nesseth-Inc/hermes-agent/actions/runs/987/rerun-failed-jobs":
            self._send(type(self).rerun_status, {})
            return
        self._send(404, {"message": "not found"})

    def _send(self, status: int, payload: object, *, next_url: str | None = None) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if next_url:
            self.send_header("Link", f'<{next_url}>; rel="next"')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class LabelRerunTests(unittest.TestCase):
    def setUp(self) -> None:
        _GitHubHandler.pr_payload = _live_pr_head()
        _GitHubHandler.runs_payload = {"workflow_runs": [_workflow_run()]}
        _GitHubHandler.paginated_runs = None
        _GitHubHandler.next_url_override = None
        _GitHubHandler.run_status_payload = {"id": 987, "status": "completed", "head_sha": "abc123"}
        _GitHubHandler.status = 200
        _GitHubHandler.rerun_status = 201
        _GitHubHandler.requests = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _GitHubHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def _run(
        self,
        *,
        token: str = "secret-token",
        path: str = "",
        wait_seconds: int = 0,
        poll_interval: int = 1,
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory():
            env = os.environ.copy()
            env["GH_TOKEN"] = token
            env["PATH"] = path
            return subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--api-url",
                    f"http://127.0.0.1:{self.server.server_port}",
                    "--repository",
                    "Nesseth-Inc/hermes-agent",
                    "--pull-request",
                    "123",
                    "--head-sha",
                    "abc123",
                    "--workflow",
                    "ci.yaml",
                    "--wait-seconds",
                    str(wait_seconds),
                    "--poll-interval",
                    str(poll_interval),
                ],
                check=False,
                capture_output=True,
                text=True,
                env=env,
            )

    def test_succeeds_with_live_actions_payload_shape_and_no_github_cli(self) -> None:
        result = self._run(path="")

        self.assertNotIn("full_name", _workflow_pr_entry()["head"]["repo"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Rerun requested for failed jobs in CI run 987.", result.stdout)
        paths = [(r["method"], r["path"]) for r in _GitHubHandler.requests]
        self.assertIn(("GET", "/repos/Nesseth-Inc/hermes-agent/pulls/123"), paths)
        self.assertIn(("GET", "/repos/Nesseth-Inc/hermes-agent/actions/workflows/ci.yaml/runs"), paths)
        self.assertIn(("POST", "/repos/Nesseth-Inc/hermes-agent/actions/runs/987/rerun-failed-jobs"), paths)
        run_lookup = next(r for r in _GitHubHandler.requests if r["path"].endswith("/workflows/ci.yaml/runs"))
        self.assertEqual(run_lookup["query"].get("head_sha"), ["abc123"])
        self.assertEqual(run_lookup["query"].get("event"), ["pull_request"])
        for request in _GitHubHandler.requests:
            self.assertEqual(request["authorization"], "Bearer secret-token")
        self.assertNotIn("secret-token", result.stdout)
        self.assertNotIn("secret-token", result.stderr)

    def test_no_matching_run_fails_closed_instead_of_false_success(self) -> None:
        _GitHubHandler.runs_payload = {"workflow_runs": []}

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("No matching CI run found", result.stderr)
        self.assertNotIn(("POST", "/repos/Nesseth-Inc/hermes-agent/actions/runs/987/rerun-failed-jobs"), [(r["method"], r["path"]) for r in _GitHubHandler.requests])

    def test_api_auth_failure_fails_closed_and_does_not_rerun(self) -> None:
        _GitHubHandler.status = 401

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("unable to rerun failed CI jobs", result.stderr)
        self.assertNotIn("secret-token", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))

    def test_malformed_run_response_fails_closed(self) -> None:
        _GitHubHandler.runs_payload = {"workflow_runs": "not-a-list"}

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("malformed workflow_runs payload", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))

    def test_live_pr_head_mismatch_fails_closed(self) -> None:
        _GitHubHandler.pr_payload = _live_pr_head(sha="different")

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("Live PR head does not match event head", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))

    def test_run_must_be_bound_to_the_same_pr_head_and_repo(self) -> None:
        _GitHubHandler.runs_payload = {"workflow_runs": [_workflow_run(head_repo="other/repo")]}

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("No matching CI run found", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))


    def test_in_progress_run_is_rechecked_before_rerun(self) -> None:
        _GitHubHandler.runs_payload = {"workflow_runs": [_workflow_run(status="in_progress")]}
        _GitHubHandler.run_status_payload = {"id": 987, "status": "completed", "head_sha": "abc123"}

        result = self._run(wait_seconds=2, poll_interval=1)

        self.assertEqual(result.returncode, 0, result.stderr)
        paths = [(r["method"], r["path"]) for r in _GitHubHandler.requests]
        self.assertIn(("GET", "/repos/Nesseth-Inc/hermes-agent/actions/runs/987"), paths)
        self.assertIn(("POST", "/repos/Nesseth-Inc/hermes-agent/actions/runs/987/rerun-failed-jobs"), paths)


    def test_run_must_be_bound_to_pr_number_and_head_sha(self) -> None:
        _GitHubHandler.runs_payload = {
            "workflow_runs": [
                _workflow_run(run_id=986, pull_requests=[_workflow_pr_entry(number=124)]),
                _workflow_run(run_id=987, head_sha="different", pull_requests=[_workflow_pr_entry(sha="different")]),
            ]
        }

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("No matching CI run found", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))

    def test_matching_run_on_later_page_is_rerun(self) -> None:
        _GitHubHandler.paginated_runs = [
            ({"workflow_runs": [_workflow_run(run_id=986, head_sha="abc123", pull_requests=[_workflow_pr_entry(number=124)])]}, 200),
            ({"workflow_runs": [_workflow_run(run_id=987)]}, 200),
        ]

        result = self._run(path="")

        self.assertEqual(result.returncode, 0, result.stderr)
        lookup_pages = [
            r["query"].get("page", ["1"])[0]
            for r in _GitHubHandler.requests
            if r["path"].endswith("/workflows/ci.yaml/runs")
        ]
        self.assertEqual(lookup_pages, ["1", "2"])
        self.assertTrue(any(r["method"] == "POST" for r in _GitHubHandler.requests))

    def test_later_page_no_match_fails_closed(self) -> None:
        _GitHubHandler.paginated_runs = [
            ({"workflow_runs": [_workflow_run(run_id=986, pull_requests=[_workflow_pr_entry(number=124)])]}, 200),
            ({"workflow_runs": [_workflow_run(run_id=985, pull_requests=[_workflow_pr_entry(number=125)])]}, 200),
        ]

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("No matching CI run found", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))

    def test_later_page_api_failure_fails_closed(self) -> None:
        _GitHubHandler.paginated_runs = [
            ({"workflow_runs": [_workflow_run(run_id=986, pull_requests=[_workflow_pr_entry(number=124)])]}, 200),
            ({"message": "rate limited"}, 503),
        ]

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("GitHub API returned HTTP 503", result.stderr)
        self.assertNotIn("secret-token", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))

    def test_off_origin_absolute_pagination_link_is_rejected_without_forwarding_auth(self) -> None:
        attacker_requests: list[dict[str, str]] = []

        class AttackerHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                attacker_requests.append({"path": self.path, "authorization": self.headers.get("Authorization", "")})
                self.send_response(200)
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        attacker = ThreadingHTTPServer(("127.0.0.1", 0), AttackerHandler)
        thread = threading.Thread(target=attacker.serve_forever, daemon=True)
        thread.start()
        try:
            _GitHubHandler.paginated_runs = [({"workflow_runs": []}, 200), ({"workflow_runs": [_workflow_run()]}, 200)]
            _GitHubHandler.next_url_override = f"http://127.0.0.1:{attacker.server_port}/steal?page=2"

            result = self._run()

            self.assertEqual(result.returncode, 2)
            self.assertIn("outside the configured API origin", result.stderr)
            self.assertEqual(attacker_requests, [])
            self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))
        finally:
            attacker.shutdown()
            attacker.server_close()
            thread.join()

    def test_scheme_relative_pagination_link_is_rejected(self) -> None:
        _GitHubHandler.paginated_runs = [({"workflow_runs": []}, 200), ({"workflow_runs": [_workflow_run()]}, 200)]
        _GitHubHandler.next_url_override = f"//127.0.0.1:{self.server.server_port}/repos/Nesseth-Inc/hermes-agent/actions/workflows/ci.yaml/runs?page=2"

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("scheme-relative", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))

    def test_userinfo_pagination_link_is_rejected(self) -> None:
        _GitHubHandler.paginated_runs = [({"workflow_runs": []}, 200), ({"workflow_runs": [_workflow_run()]}, 200)]
        _GitHubHandler.next_url_override = (
            f"http://token@127.0.0.1:{self.server.server_port}"
            "/repos/Nesseth-Inc/hermes-agent/actions/workflows/ci.yaml/runs?page=2"
        )

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("must not contain credentials", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))

    def test_malformed_pagination_link_is_rejected(self) -> None:
        _GitHubHandler.paginated_runs = [({"workflow_runs": []}, 200), ({"workflow_runs": [_workflow_run()]}, 200)]
        _GitHubHandler.next_url_override = "not-a-url"

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("request path is malformed", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))

    def test_malformed_next_link_header_is_rejected(self) -> None:
        headers = Message()
        headers["Link"] = 'not-bracketed; rel="next"'

        with self.assertRaisesRegex(label_rerun.RerunError, "malformed pagination Link"):
            label_rerun._next_link(headers, api_url="https://api.github.com")

    def test_http_downgrade_pagination_link_is_rejected(self) -> None:
        headers = Message()
        headers["Link"] = '<http://api.github.com/repos/Nesseth-Inc/hermes-agent/actions/workflows/ci.yaml/runs?page=2>; rel="next"'

        with self.assertRaisesRegex(label_rerun.RerunError, "outside the configured API origin"):
            label_rerun._next_link(headers, api_url="https://api.github.com")

    def test_lookalike_host_pagination_link_is_rejected(self) -> None:
        headers = Message()
        headers["Link"] = '<https://api.github.com.evil.test/repos/Nesseth-Inc/hermes-agent/actions/workflows/ci.yaml/runs?page=2>; rel="next"'

        with self.assertRaisesRegex(label_rerun.RerunError, "outside the configured API origin"):
            label_rerun._next_link(headers, api_url="https://api.github.com")

    def test_valid_same_origin_absolute_pagination_link_is_accepted(self) -> None:
        _GitHubHandler.paginated_runs = [
            ({"workflow_runs": [_workflow_run(run_id=986, pull_requests=[_workflow_pr_entry(number=124)])]}, 200),
            ({"workflow_runs": [_workflow_run(run_id=987)]}, 200),
        ]
        _GitHubHandler.next_url_override = (
            f"http://127.0.0.1:{self.server.server_port}"
            "/repos/Nesseth-Inc/hermes-agent/actions/workflows/ci.yaml/runs"
            "?head_sha=abc123&event=pull_request&per_page=10&page=2"
        )

        result = self._run(path="")

        self.assertEqual(result.returncode, 0, result.stderr)
        lookup_pages = [
            r["query"].get("page", ["1"])[0]
            for r in _GitHubHandler.requests
            if r["path"].endswith("/workflows/ci.yaml/runs")
        ]
        self.assertEqual(lookup_pages, ["1", "2"])
        for request in _GitHubHandler.requests:
            self.assertEqual(request["authorization"], "Bearer secret-token")

    def test_rerun_api_failure_fails_closed(self) -> None:
        _GitHubHandler.rerun_status = 403

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("unable to rerun failed CI jobs", result.stderr)

    def test_missing_token_fails_closed(self) -> None:
        result = self._run(token="")

        self.assertEqual(result.returncode, 2)
        self.assertIn("GH_TOKEN is required", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))


if __name__ == "__main__":
    unittest.main()
