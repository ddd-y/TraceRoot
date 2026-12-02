import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent.contracts import InputError
from agent.web import run_arguments
from agent.web_capture import capture_readiness, find_processes


class ProcessPickerTests(unittest.TestCase):
    def test_search_shows_process_identity_without_command_arguments(self):
        with tempfile.TemporaryDirectory() as temp:
            proc = Path(temp)
            for pid, started in ((609, 800), (610, 300)):
                folder = proc / str(pid)
                folder.mkdir()
                fields = ["S", "128", *(["0"] * 17), str(started), "1024"]
                (folder / "stat").write_text(f"{pid} (api (worker)) {' '.join(fields)}")
                (folder / "exe").symlink_to("/srv/example app/bin/server")
                (folder / "cmdline").write_bytes(b"server\x00--secret-key\x00")
            (proc / "611").mkdir()  # Process ended while the list was being read.

            listing = find_processes("SERvER", proc)
            self.assertEqual(listing, {"total": 2, "processes": [
                {"pid": pid, "parent_pid": 128, "start_time_ticks": started,
                 "name": "api (worker)", "executable": "/srv/example app/bin/server"}
                for pid, started in ((609, 800), (610, 300))
            ]})

    @patch("agent.web.os.geteuid", return_value=1000)
    @patch("agent.web.can_capture", return_value=True)
    def test_selected_process_sets_expected_start_time(self, *_):
        data = {"mode": "pid", "pid": 609, "duration": 5}
        self.assertEqual(run_arguments(data), ["--pid", "609", "--duration", "5"])
        data["start_time_ticks"] = 800
        with patch("agent.web.process_info", return_value={"start_time_ticks": 800}):
            self.assertEqual(run_arguments(data)[-2:], ["--start-time", "800"])
        with patch("agent.web.process_info", return_value={"start_time_ticks": 801}):
            with self.assertRaisesRegex(InputError, "重新选择"):
                run_arguments(data)


class LaunchDirectoryTests(unittest.TestCase):
    @patch("agent.web.os.geteuid", return_value=1000)
    @patch("agent.web.can_capture", return_value=True)
    def test_launch_preserves_spaces_and_resolves_directory(self, *_):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp).resolve()
            cwd = repo / "test app"
            cwd.mkdir()
            data = {"mode": "launch", "command": './bin/server --config "my config.yaml"'}
            default = ["--", "./bin/server", "--config", "my config.yaml"]
            self.assertEqual(run_arguments(data, repo), default)
            self.assertEqual(run_arguments({**data, "cwd": "test app"}, repo), ["--cwd", str(cwd), *default])
            with self.assertRaisesRegex(InputError, "工作目录不存在"):
                run_arguments({**data, "cwd": "missing"}, repo)


class CaptureReadinessTests(unittest.TestCase):
    @patch("agent.web_capture.can_capture", return_value=False)
    def test_non_linux_runs_only_samples(self, _):
        status = capture_readiness(Path.cwd())
        self.assertEqual(status["sample"], "可运行")
        self.assertEqual((status["capture"], status["initial"], status["deep"]), (False, "不可用", "不可用"))

    @patch("agent.web_capture.can_capture", return_value=True)
    @patch("agent.web_capture.os.geteuid", return_value=1000)
    @patch("agent.web_capture.shutil.which", side_effect=lambda name: name if name != "cmake" else None)
    @patch("agent.web_capture._command_ok", return_value=True)
    def test_missing_build_tool_shows_before_running(self, *_):
        status = capture_readiness(Path.cwd())
        self.assertEqual(status["initial"], "缺少依赖")
        self.assertIn("cmake", status["hint"])
