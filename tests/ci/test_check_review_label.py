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


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "check_review_label.py"


class _LabelsHandler(BaseHTTPRequestHandler):
    status = 200
    payload: object = [{"name": "ci-reviewed"}]
    authorization = ""

    def do_GET(self) -> None:  # noqa: N802
        type(self).authorization = self.headers.get("Authorization", "")
        body = json.dumps(type(self).payload).encode()
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class ReviewLabelCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        _LabelsHandler.status = 200
        _LabelsHandler.payload = [{"name": "ci-reviewed"}]
        _LabelsHandler.authorization = ""
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _LabelsHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def _run(self, *, path: str = "", token: str = "test-token") -> tuple[subprocess.CompletedProcess[str], str]:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "github-output"
            env = os.environ.copy()
            env["PATH"] = path
            env["GH_TOKEN"] = token
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--api-url",
                    f"http://127.0.0.1:{self.server.server_port}",
                    "--repository",
                    "Nesseth-Inc/hermes-agent",
                    "--pull-request",
                    "1",
                    "--label",
                    "ci-reviewed",
                    "--output",
                    str(output),
                ],
                check=False,
                capture_output=True,
                text=True,
                env=env,
            )
            return result, output.read_text() if output.exists() else ""

    def test_succeeds_without_github_cli_and_records_present_label(self) -> None:
        result, output = self._run(path="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output, "ci_reviewed=true\n")
        self.assertEqual(_LabelsHandler.authorization, "Bearer test-token")

    def test_records_missing_label_only_after_successful_api_read(self) -> None:
        _LabelsHandler.payload = [{"name": "other"}]
        result, output = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output, "ci_reviewed=false\n")

    def test_api_failure_is_fail_closed_and_writes_no_output(self) -> None:
        _LabelsHandler.status = 503
        _LabelsHandler.payload = {"message": "unavailable"}
        result, output = self._run()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(output, "")
        self.assertIn("unable to read live pull request labels", result.stderr)

    def test_missing_token_is_fail_closed(self) -> None:
        result, output = self._run(token="")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(output, "")
        self.assertIn("GH_TOKEN is required", result.stderr)


if __name__ == "__main__":
    unittest.main()
