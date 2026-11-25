import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import web_app
from web_app import app


class WebAppTests(unittest.TestCase):
    def setUp(self):
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        temporary_root = Path(temporary_directory.name)
        settings_patch = patch.multiple(
            web_app,
            DEFAULT_REPORTS=temporary_root / "reports",
            DEFAULT_DATABASE=temporary_root / "history.sqlite3",
        )
        settings_patch.start()
        self.addCleanup(settings_patch.stop)
        self.client = TestClient(app)
        login = self.client.post("/login", data={"username": "admin", "password": "admin"}, follow_redirects=False)
        self.assertIn(login.status_code, (303, 200))

    def test_health_endpoint(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertIn("status", response.json())

    def test_index_page_loads(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("LogMind AI", response.text)

    def test_invalid_extension_is_rejected(self):
        response = self.client.post(
            "/api/analyze",
            files={"file": ("bad.bin", b"not a log", "application/octet-stream")},
        )
        self.assertEqual(response.status_code, 400)

    def test_empty_file_is_rejected(self):
        response = self.client.post(
            "/api/analyze",
            files={"file": ("empty.log", b"", "text/plain")},
        )
        self.assertEqual(response.status_code, 400)

    def test_valid_upload_analysis(self):
        sample = Path(__file__).resolve().parents[1] / "sample_logs" / "sample.log"
        with sample.open("rb") as handle:
            response = self.client.post("/api/analyze", files={"file": (sample.name, handle.read(), "text/plain")})
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["source_name"], sample.name)
        self.assertIn("summary", payload)
        self.assertIn("report_paths", payload)
        self.assertEqual(set(payload["report_paths"]), {"json", "csv", "txt"})
        for report_format in ("json", "csv", "txt"):
            path = Path(payload["report_paths"][report_format])
            self.assertTrue(path.is_file())
            self.assertEqual(path.suffix, f".{report_format}")

    def test_history_endpoint(self):
        response = self.client.get("/api/history")
        self.assertEqual(response.status_code, 200)
        self.assertIsInstance(response.json(), list)

    def test_report_download_endpoint(self):
        sample = Path(__file__).resolve().parents[1] / "sample_logs" / "sample.log"
        with sample.open("rb") as handle:
            analyzed = self.client.post("/api/analyze", files={"file": (sample.name, handle.read(), "text/plain")})
        self.assertEqual(analyzed.status_code, 200)
        analysis_id = analyzed.json()["id"]

        for fmt in ("txt", "json", "csv"):
            response = self.client.get(f"/api/reports/{analysis_id}/download", params={"format": fmt})
            self.assertEqual(response.status_code, 200)
            self.assertGreater(len(response.content), 0)
            self.assertIn(f".{fmt}", response.headers.get("content-disposition", ""))

    def test_latest_report_download_returns_latest_exports(self):
        sample = Path(__file__).resolve().parents[1] / "sample_logs" / "sample.log"
        analysis_ids = []
        for _ in range(2):
            with sample.open("rb") as handle:
                response = self.client.post("/api/analyze", files={"file": (sample.name, handle.read(), "text/plain")})
            self.assertEqual(response.status_code, 200)
            analysis_ids.append(response.json()["id"])

        latest_id = analysis_ids[-1]
        for report_format in ("json", "csv", "txt"):
            with self.subTest(format=report_format):
                latest_response = self.client.get(
                    "/api/reports/latest/download",
                    params={"format": report_format},
                )
                direct_response = self.client.get(
                    f"/api/reports/{latest_id}/download",
                    params={"format": report_format},
                )
                self.assertEqual(latest_response.status_code, 200)
                self.assertEqual(latest_response.content, direct_response.content)
                self.assertIn(f".{report_format}", latest_response.headers["content-disposition"])

    def test_latest_report_download_without_history_returns_404(self):
        response = self.client.get("/api/reports/latest/download", params={"format": "json"})
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["detail"], "No analysis has been performed yet.")

    def test_latest_analysis_restore_payload(self):
        sample = Path(__file__).resolve().parents[1] / "sample_logs" / "sample.log"
        with sample.open("rb") as handle:
            analyzed = self.client.post("/api/analyze", files={"file": (sample.name, handle.read(), "text/plain")})
        self.assertEqual(analyzed.status_code, 200)
        history = self.client.get("/api/analysis/latest")
        self.assertEqual(history.status_code, 200)
        self.assertEqual(history.json()["id"], analyzed.json()["id"])
        self.assertEqual(set(history.json()["report_paths"]), {"json", "csv", "txt"})

    def test_login_page_and_logout(self):
        anonymous = TestClient(app)
        login_page = anonymous.get("/login")
        self.assertEqual(login_page.status_code, 200)
        self.assertIn("Sign in", login_page.text)

        rejected = anonymous.post("/login", data={"username": "admin", "password": "wrong"})
        self.assertEqual(rejected.status_code, 401)

        accepted = anonymous.post("/login", data={"username": "admin", "password": "admin"}, follow_redirects=False)
        self.assertEqual(accepted.status_code, 303)
        self.assertIn("logmind_session", accepted.cookies)

        protected = anonymous.get("/", follow_redirects=False)
        self.assertEqual(protected.status_code, 200)

        logged_out = anonymous.post("/logout", follow_redirects=False)
        self.assertEqual(logged_out.status_code, 303)


if __name__ == "__main__":
    unittest.main()
