import tempfile
import unittest
import zipfile
from pathlib import Path

from bugbane import scanner, web

DEMO = Path(__file__).resolve().parents[1] / "examples" / "vulnerable_demo"


def scan(path):
    return scanner.scan(str(path), history=False, report_no_git=False)[0]


class ScannerTests(unittest.TestCase):
    def test_demo_project_findings(self):
        rules = {f.rule for f in scan(DEMO).findings}
        for expected in ["DB001", "INJ001", "KEY001", "COR001", "DBG001", "UPD001", "XSS002", "INF002", "PY009"]:
            self.assertIn(expected, rules)

    def test_clean_code_has_no_serious_findings(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "ok.py").write_text("def add(a, b):\n    return a + b\n")
            bad = [f for f in scan(d).findings if scanner.SEV[f.severity] >= 3]
            self.assertEqual(bad, [])

    def test_ignore_marker(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.py").write_text("import os\nos.system('ls')  # bugbane:ignore\n")
            self.assertNotIn("INJ001", {f.rule for f in scan(d).findings})

    def test_secret_in_unknown_file_type(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "notes.xyz").write_text("password = 'Sup3rS3cretPassw0rd!'\n")
            self.assertIn("KEY002", {f.rule for f in scan(d).findings})


class WebSafetyTests(unittest.TestCase):
    def test_zip_slip_is_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            z, dest = Path(d) / "x.zip", Path(d) / "out"
            dest.mkdir()
            with zipfile.ZipFile(z, "w") as f:
                f.writestr("../evil.txt", "x")
                f.writestr("proj/app.py", "print(1)")
            web.extract_archive(z, dest, keep_git=False)
            self.assertFalse((Path(d) / "evil.txt").exists())
            self.assertTrue((dest / "proj" / "app.py").exists())


if __name__ == "__main__":
    unittest.main()
