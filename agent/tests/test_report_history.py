import os
import tempfile
import unittest
from pathlib import Path

from agent.contracts import read_json, write_json
from agent.report_history import list_reports, read_report


class ReportHistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.runs = self.root / "out" / "runs"
        self.demo = self.root / "build" / "demo-bench"
        self.runs.mkdir(parents=True)

    def folder(self, name: str) -> Path:
        path = self.runs / name
        path.mkdir()
        return path

    def history(self) -> list[dict]:
        return list_reports(self.runs, self.demo, "test-session")

    def test_mixed_formats_and_newest_first(self) -> None:
        old = self.folder("sample-old") / "report.json"
        write_json(old, {})
        os.utime(old, (100, 100))
        new = self.folder("ui-new") / "report.html"
        new.write_text("<h1>Ready</h1>", encoding="utf-8")
        os.utime(new, (200, 200))
        (self.folder("ui-incomplete") / "run-info.json").write_text("{}", encoding="utf-8")
        (self.folder("ui-empty") / "report.html").touch()

        first, second = self.history()
        self.assertGreater(first["generated_at"], second["generated_at"])
        self.assertIsNone(first["mode"])
        self.assertIsNone(first["target"])
        self.assertTrue(first["html"].endswith("/ui-new/report.html"))
        self.assertIsNone(first["json"])
        self.assertEqual(second["mode"], "sample")
        self.assertIsNone(second["html"])
        self.assertTrue(second["json"].endswith("/sample-old/report.json"))

    def test_legacy_sample_and_explicit_capture_metadata(self) -> None:
        sample = read_json(Path(__file__).with_name("fixtures") / "trace_symbolized.json")
        preview = self.folder("早期报告")
        write_json(preview / "report.json", {"plan_id": sample["plan_id"], "capture": {"mode": "launch"}})
        newer = self.folder("ui-newer")
        write_json(newer / "report.json", {})
        write_json(newer / "run-info.json", {"mode": "launch", "target": "./my-program"})

        reports = {report["mode"]: report for report in self.history()}
        self.assertEqual(reports["sample"]["target"], "内置样例")
        self.assertIn("%E6%97%A9", reports["sample"]["json"])
        self.assertEqual(reports["launch"]["target"], "./my-program")

    def test_cli_capture_uses_program_name_without_arguments(self) -> None:
        pid = self.folder("run-pid")
        write_json(pid / "report.json", {"capture": {"mode": "pid", "pid": 72}})
        program = self.folder("run-launch")
        write_json(program / "report.json", {})
        write_json(program / "baseline.json", {"target": {"cmd": ["/opt/program", "--private-option"]}})
        demo = self.folder("run-demo")
        write_json(demo / "report.json", {})
        write_json(demo / "baseline.json", {"target": {"cmd": [str(self.demo)]}})

        reports = {report["mode"]: report["target"] for report in self.history()}
        self.assertEqual(reports, {"pid": "PID 72", "launch": "/opt/program", "demo": "内置演示程序"})

    def test_only_regular_reports_in_local_run_directories(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "report.html").write_text("outside", encoding="utf-8")
        (self.runs / "linked-dir").symlink_to(outside)
        folder = self.folder("local")
        (folder / "report.html").symlink_to(outside / "report.html")
        write_json(folder / "report.json", {"capture": {"mode": "pid", "pid": 40}})

        report, = self.history()
        self.assertIsNone(report["html"])
        self.assertEqual(report["target"], "PID 40")
        self.assertEqual(read_report(self.runs, "local", "json"), (folder / "report.json").read_bytes())
        for name in ("linked-dir", "local", "../../outside"):
            with self.assertRaises(FileNotFoundError):
                read_report(self.runs, name, "html")


if __name__ == "__main__":
    unittest.main()
