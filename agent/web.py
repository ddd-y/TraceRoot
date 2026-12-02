"""Local browser interface for the existing TraceRoot CLI."""

import argparse
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import threading
import uuid
from collections import deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote_to_bytes

from .contracts import InputError, decode_json, write_json
from .provider import ModelError
from .report_history import list_reports, read_report, signature
from .web_capture import PROC, can_capture, capture_readiness, find_processes, process_info
from .web_config import FIELDS, dotenv, public_config, save_config, test_model


_REPO = Path(__file__).resolve().parent.parent
_WEB_FILES = Path(__file__).with_name("web_ui")
_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
_REPORT = re.compile(r"/reports/(?:([0-9a-f]{32})|saved/([0-9a-f]{64})/([^/]+))/report\.(html|json)")
_MAX_REQUEST = 32_768


def run_arguments(data: dict[str, Any], repo: Path = _REPO) -> list[str]:
    mode = data.get("mode")
    if mode == "sample":
        return ["--sample"]
    if not can_capture():
        raise InputError("真实采集需要 x86_64 Linux。这台机器可以运行样例。")
    if os.geteuid() == 0:
        raise InputError("请用普通用户启动网页。")
    if mode == "demo":
        return []
    if mode == "pid":
        pid = data.get("pid")
        duration = data.get("duration")
        if type(pid) is not int or not 1 <= pid <= 2_147_483_647:
            raise InputError("请输入有效的 PID。")
        if type(duration) is not int or not 2 <= duration <= 2_147_483_647:
            raise InputError("采集时间至少为 2 秒。")
        arguments = ["--pid", str(pid), "--duration", str(duration)]
        if (start := data.get("start_time_ticks")) is not None:
            if type(start) is not int or not 0 <= start < 1 << 64:
                raise InputError("进程启动标识无效，请重新选择进程。")
            process = process_info(PROC / str(pid))
            if not process or process["start_time_ticks"] != start:
                raise InputError("所选进程已退出或进程号已被复用，请刷新列表后重新选择。")
            arguments.extend(("--start-time", str(start)))
        return arguments
    if mode == "launch":
        command = data.get("command")
        if not isinstance(command, str) or "\0" in command:
            raise InputError("请填写程序路径与参数。")
        try:
            arguments = shlex.split(command)
        except ValueError:
            raise InputError("请检查程序路径和参数里的引号。") from None
        if not arguments or not arguments[0]:
            raise InputError("请填写程序路径与参数。")
        directory = data.get("cwd", "")
        if not isinstance(directory, str) or "\0" in directory:
            raise InputError("工作目录应填写文件夹路径。")
        if directory:
            try:
                cwd = (repo / Path(directory).expanduser()).resolve(strict=True)
            except (OSError, RuntimeError):
                raise InputError("工作目录不存在或无法访问。") from None
            if not cwd.is_dir() or not os.access(cwd, os.X_OK):
                raise InputError("工作目录需要是可访问的文件夹。")
            return ["--cwd", str(cwd), "--", *arguments]
        return ["--", *arguments]
    raise InputError("请选择采集方式。")


class RunInProgress(InputError):
    pass


class Runs:
    def __init__(self, repo: Path):
        self.repo = repo
        self.directory = repo / "out" / "runs"
        self.lock = threading.Lock()
        self.current: dict[str, Any] = {"status": "idle"}
        self.logs: deque[str] = deque(maxlen=160)

    def state(self) -> dict[str, Any]:
        with self.lock:
            return {**self.current, "log": "".join(self.logs)}

    def start(self, data: dict[str, Any], settings: dict[str, str]) -> dict[str, Any]:
        arguments = run_arguments(data, self.repo)
        with self.lock:
            if self.current["status"] == "running":
                raise RunInProgress("已有诊断正在运行。")
            identifier = uuid.uuid4().hex
            output = self.directory / f"ui-{identifier}"
            output.mkdir(mode=0o700, parents=True)
            mode = data["mode"]
            info = {"mode": mode}
            if mode == "pid":
                info["target"] = f"PID {data['pid']}"
            elif mode == "launch":
                info["target"] = arguments[arguments.index("--") + 1]
            write_json(output / "run-info.json", info)
            self.current = {"status": "running", "mode": mode, "id": identifier}
            self.logs.clear()
            worker = threading.Thread(target=self._collect, args=(arguments, output, settings), daemon=True)
            worker.start()
            return dict(self.current)

    def _collect(self, arguments: list[str], output: Path, settings: dict[str, str]) -> None:
        environment = {**os.environ, **settings, "KERNSIGHT_WEB_RUN_DIR": str(output)}
        secret = settings[FIELDS["api_key"]].strip()
        error = None
        try:
            with subprocess.Popen(
                [str(self.repo / "run.sh"), *arguments], cwd=self.repo, env=environment,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                encoding="utf-8", errors="replace",
            ) as process:
                assert process.stdout is not None
                while chunk := process.stdout.readline(4096):
                    if secret:
                        chunk = chunk.replace(secret, "[已隐藏]")
                    with self.lock:
                        self.logs.append(chunk)
                if process.wait():
                    error = "运行失败。请查看下方日志。"
        except OSError:
            error = "无法启动 run.sh。请检查执行权限。"
        if not error and not (output / "report.html").is_file():
            error = "运行结束，未生成 HTML 报告。"
        with self.lock:
            if error:
                self.current.update(status="failed", message=error)
            else:
                link = f"/reports/{self.current['id']}/report"
                self.current.update(status="complete", html=f"{link}.html", json=f"{link}.json")

class WebServer(ThreadingHTTPServer):
    def __init__(self, port: int, repo: Path):
        self.config_path = repo / ".env"
        self.config_lock = threading.Lock()
        self.runs = Runs(repo)
        self.session_token = secrets.token_urlsafe(24)
        super().__init__(("127.0.0.1", port), Handler)


class Handler(BaseHTTPRequestHandler):
    server: WebServer

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _respond(self, status: HTTPStatus, body: bytes, content_type: str, *, report: bool = False) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if report:
            self.send_header("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'")
            if content_type.startswith("application/json"):
                self.send_header("Content-Disposition", 'attachment; filename="report.json"')
        else:
            self.send_header("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: HTTPStatus, value: dict[str, Any]) -> None:
        self._respond(status, json.dumps(value, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _allowed(self, path: str, *, post: bool = False) -> bool:
        port = self.server.server_port
        host = self.headers.get("Host")
        if host not in (f"127.0.0.1:{port}", f"localhost:{port}") or (
            post and self.headers.get("Origin") != f"http://{host}"
        ):
            self._json(HTTPStatus.FORBIDDEN, {"error": "请在本机地址打开网页。"})
            return False
        if post or path.startswith("/api/"):
            provided = self.headers.get("X-TraceRoot-Session", "").encode()
            if not secrets.compare_digest(provided, self.server.session_token.encode()):
                self._json(HTTPStatus.UNAUTHORIZED, {"error": "请使用终端打印的完整链接打开网页。"})
                return False
        return True

    def _read_json(self) -> dict[str, Any]:
        length = self.headers.get("Content-Length", "")
        if not length.isascii() or not length.isdecimal() or len(length) > 5 or not 0 < int(length) <= _MAX_REQUEST:
            raise InputError("请求大小无效。")
        if self.headers.get_content_type() != "application/json":
            raise InputError("请求需要使用 JSON。")
        try:
            data = decode_json(self.rfile.read(int(length)).decode("utf-8"))
        except (ValueError, RecursionError):
            raise InputError("请求 JSON 无效。") from None
        if not isinstance(data, dict):
            raise InputError("请求 JSON 必须是对象。")
        return data

    def do_GET(self) -> None:
        path, _, query = self.path.partition("?")
        if not self._allowed(path):
            return
        try:
            if path in _ASSETS:
                name, content_type = _ASSETS[path]
                self._respond(HTTPStatus.OK, (_WEB_FILES / name).read_bytes(), content_type)
                return
            if path == "/api/config":
                _, settings = dotenv(self.server.config_path)
                self._json(HTTPStatus.OK, {**public_config(settings), "system": platform.system(), "capture": can_capture()})
                return
            if path == "/api/capabilities":
                self._json(HTTPStatus.OK, capture_readiness(self.server.runs.repo))
                return
            if path == "/api/processes":
                if not can_capture():
                    raise InputError("本机的进程采集需要 x86_64 Linux。")
                term = parse_qs(query).get("q", [""])[0]
                self._json(HTTPStatus.OK, find_processes(term))
                return
            if path == "/api/run":
                self._json(HTTPStatus.OK, self.server.runs.state())
                return
            if path == "/api/history":
                runs = self.server.runs
                reports = list_reports(runs.directory, runs.repo / "build" / "demo-bench", self.server.session_token)
                self._json(HTTPStatus.OK, {"reports": reports})
                return
            match = _REPORT.fullmatch(path)
            if match:
                identifier, signed, encoded_name, extension = match.groups()
                if identifier:
                    name = f"ui-{identifier}"
                else:
                    name = os.fsdecode(unquote_to_bytes(encoded_name))
                    if not secrets.compare_digest(signed, signature(self.server.session_token, name)):
                        raise FileNotFoundError
                content_type = "text/html" if extension == "html" else "application/json"
                self._respond(HTTPStatus.OK, read_report(self.server.runs.directory, name, extension),
                              f"{content_type}; charset=utf-8", report=True)
                return
        except FileNotFoundError:
            pass
        except InputError as error:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
            return
        except (OSError, UnicodeError):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "无法读取本地配置或报告。请检查文件格式及权限。"})
            return
        self._json(HTTPStatus.NOT_FOUND, {"error": "找不到页面或报告。"})

    do_HEAD = do_GET

    def do_POST(self) -> None:
        path = self.path.partition("?")[0]
        if not self._allowed(path, post=True):
            return
        try:
            data = self._read_json()
            if path == "/api/config":
                with self.server.config_lock:
                    settings = save_config(self.server.config_path, data)
                self._json(HTTPStatus.OK, settings)
                return
            _, settings = dotenv(self.server.config_path)
            if path == "/api/model-test":
                test_model(settings, data)
                self._json(HTTPStatus.OK, {"message": "连接成功，模型返回了有效响应。"})
                return
            if path == "/api/run":
                self._json(HTTPStatus.ACCEPTED, self.server.runs.start(data, settings))
                return
        except RunInProgress as error:
            self._json(HTTPStatus.CONFLICT, {"error": str(error)})
            return
        except InputError as error:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
            return
        except ModelError as error:
            self._json(HTTPStatus.BAD_GATEWAY, {"error": f"连接检测失败。{error}"})
            return
        except (OSError, UnicodeError):
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "无法访问本地文件。请检查文件格式及权限。"})
            return
        self._json(HTTPStatus.NOT_FOUND, {"error": "找不到接口。"})


def main() -> int:
    parser = argparse.ArgumentParser(prog="./run.sh --ui", description="启动 TraceRoot 本地网页")
    parser.add_argument("--port", default=8765, type=int, help="本机端口，默认 8765")
    parser.add_argument("--sudo", action="store_true", help="在终端提前授权 Linux 深度采集")
    args = parser.parse_args()
    if not 1 <= args.port <= 65_535:
        parser.error("port 必须在 1 到 65535 之间")
    if args.sudo:
        sudo = shutil.which("sudo")
        if not can_capture() or os.geteuid() == 0 or not sudo:
            parser.error("请用支持采集的 Linux 普通用户运行，并安装 sudo")
        if subprocess.run([sudo, "-v"]).returncode:
            return 1
    try:
        with WebServer(args.port, _REPO) as server:
            print(f"在浏览器打开 http://127.0.0.1:{server.server_port}/#{server.session_token}", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except OSError as error:
        print(f"网页启动失败（端口 {args.port}）。{error.strerror}。可以用 --port 指定其他端口。", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
