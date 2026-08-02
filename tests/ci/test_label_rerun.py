from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "label_rerun.py"


class _GitHubHandler(BaseHTTPRequestHandler):
    pr_payload: object = {
        "number": 123,
        "head": {
            "sha": "abc123",
            "repo": {"full_name": "Nesseth-Inc/hermes-agent"},
        },
    }
    runs_payload: object = {
        "workflow_runs": [
            {
                "id": 987,
                "status": "completed",
                "created_at": "2026-08-02T10:00:00Z",
                "head_sha": "abc123",
                "head_repository": {"full_name": "Nesseth-Inc/hermes-agent"},
                "pull_requests": [
                    {
                        "number": 123,
                        "head": {
                            "sha": "abc123",
                            "repo": {"full_name": "Nesseth-Inc/hermes-agent"},
                        },
                    }
                ],
            }
        ]
    }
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
        if parsed.path == "/repos/Nesseth-Inc/hermes-agent/actions/workflows/ci.yml/runs":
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

    def _send(self, status: int, payload: object) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class LabelRerunTests(unittest.TestCase):
    def setUp(self) -> None:
        _GitHubHandler.pr_payload = {
            "number": 123,
            "head": {
                "sha": "abc123",
                "repo": {"full_name": "Nesseth-Inc/hermes-agent"},
            },
        }
        _GitHubHandler.runs_payload = {
            "workflow_runs": [
                {
                    "id": 987,
                    "status": "completed",
                    "created_at": "2026-08-02T10:00:00Z",
                    "head_sha": "abc123",
                    "head_repository": {"full_name": "Nesseth-Inc/hermes-agent"},
                    "pull_requests": [
                        {
                            "number": 123,
                            "head": {
                                "sha": "abc123",
                                "repo": {"full_name": "Nesseth-Inc/hermes-agent"},
                            },
                        }
                    ],
                }
            ]
        }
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
                    "ci.yml",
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

    def test_succeeds_without_github_cli_and_posts_rerun_failed_jobs(self) -> None:
        result = self._run(path="")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Rerun requested for failed jobs in CI run 987.", result.stdout)
        paths = [(r["method"], r["path"]) for r in _GitHubHandler.requests]
        self.assertIn(("GET", "/repos/Nesseth-Inc/hermes-agent/pulls/123"), paths)
        self.assertIn(("GET", "/repos/Nesseth-Inc/hermes-agent/actions/workflows/ci.yml/runs"), paths)
        self.assertIn(("POST", "/repos/Nesseth-Inc/hermes-agent/actions/runs/987/rerun-failed-jobs"), paths)
        run_lookup = next(r for r in _GitHubHandler.requests if r["path"].endswith("/workflows/ci.yml/runs"))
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
        _GitHubHandler.pr_payload = {
            "number": 123,
            "head": {
                "sha": "different",
                "repo": {"full_name": "Nesseth-Inc/hermes-agent"},
            },
        }

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("Live PR head does not match event head", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))

    def test_run_must_be_bound_to_the_same_pr_head_and_repo(self) -> None:
        _GitHubHandler.runs_payload = {
            "workflow_runs": [
                {
                    "id": 987,
                    "status": "completed",
                    "created_at": "2026-08-02T10:00:00Z",
                    "head_sha": "abc123",
                    "head_repository": {"full_name": "other/repo"},
                    "pull_requests": [{"number": 123}],
                }
            ]
        }

        result = self._run()

        self.assertEqual(result.returncode, 2)
        self.assertIn("No matching CI run found", result.stderr)
        self.assertFalse(any(r["method"] == "POST" for r in _GitHubHandler.requests))


    def test_in_progress_run_is_rechecked_before_rerun(self) -> None:
        _GitHubHandler.runs_payload = {
            "workflow_runs": [
                {
                    "id": 987,
                    "status": "in_progress",
                    "created_at": "2026-08-02T10:00:00Z",
                    "head_sha": "abc123",
                    "head_repository": {"full_name": "Nesseth-Inc/hermes-agent"},
                    "pull_requests": [
                        {
                            "number": 123,
                            "head": {
                                "sha": "abc123",
                                "repo": {"full_name": "Nesseth-Inc/hermes-agent"},
                            },
                        }
                    ],
                }
            ]
        }
        _GitHubHandler.run_status_payload = {"id": 987, "status": "completed", "head_sha": "abc123"}

        result = self._run(wait_seconds=2, poll_interval=1)

        self.assertEqual(result.returncode, 0, result.stderr)
        paths = [(r["method"], r["path"]) for r in _GitHubHandler.requests]
        self.assertIn(("GET", "/repos/Nesseth-Inc/hermes-agent/actions/runs/987"), paths)
        self.assertIn(("POST", "/repos/Nesseth-Inc/hermes-agent/actions/runs/987/rerun-failed-jobs"), paths)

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
