"""Testes unitários para proof-of-concept/forensic_report.py."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from forensic_report import (  # noqa: E402
    build_forensic_summary,
    main,
    render_html,
    render_markdown,
)


class ForensicReportTests(unittest.TestCase):
    def test_resumo_deterministico_markdown_e_html_escapado(self) -> None:
        payload = {
            "verdict": "PASS",
            "bundle_id": "msg-<script>alert(1)</script>",
            "checks": {
                "author_signature": {"status": "PASS", "detail": "Ed25519 OK"},
                "merkle_inclusion": True,
            },
        }
        s1 = build_forensic_summary(payload)
        s2 = build_forensic_summary(payload)
        self.assertEqual(s1["report_sha256"], s2["report_sha256"])

        md = render_markdown(s1)
        self.assertIn("Limites Honestos", md)
        self.assertIn(s1["report_sha256"], md)

        doc = render_html(s1)
        self.assertNotIn("<script>alert(1)</script>", doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", doc)
        self.assertIn("Limites Honestos", doc)

    def test_cli_markdown_e_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "v.json"
            p.write_text(json.dumps({"verdict": "FAILED", "checks": {"sig": False}}), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main([str(p), "--format", "html"]), 0)
            self.assertIn("FAILED", buf.getvalue())

    def test_cli_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.json"
            p.write_text("{not-valid-json", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main([str(p)]), 2)


if __name__ == "__main__":
    unittest.main()
