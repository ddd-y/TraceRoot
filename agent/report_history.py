"""Find reports saved by the CLI and the local web interface."""

import hmac
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote_from_bytes

from .contracts import InputError, read_json


_SAMPLE = Path(__file__).with_name("tests") / "fixtures" / "trace_symbolized.json"
_MODES = ("sample", "pid", "launch", "demo")
_BUILT_IN_TARGETS = {"sample": "内置样例", "demo": "内置演示程序"}


def signature(token: str, directory_name: str) -> str:
    return hmac.digest(token.encode("ascii"), os.fsencode(directory_name), "sha256").hex()


def _file_info(path: Path) -> Optional[os.stat_result]:
    try:
        info = path.lstat()
    except OSError:
        return None
    return info if stat.S_ISREG(info.st_mode) else None


def read_report(directory: Path, name: str, extension: str) -> bytes:
    if name in ("", ".", "..") or Path(name).name != name or "\0" in name or extension not in ("html", "json"):
        raise FileNotFoundError
    folder = directory.resolve() / name
    path = folder / f"report.{extension}"
    if folder.is_symlink() or _file_info(path) is None:
        raise FileNotFoundError
    return path.read_bytes()


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _read_object(path: Path) -> dict[str, Any]:
    if _file_info(path) is not None:
        try:
            return _object(read_json(path))
        except (InputError, OSError):
            pass
    return {}


def _details(folder: Path, sample_plan: Any, demo: Path) -> tuple[Optional[str], Optional[str]]:
    info = _read_object(folder / "run-info.json")
    mode = info.get("mode")
    if mode in _MODES:
        target = info.get("target")
        return mode, target if isinstance(target, str) and target.strip() else _BUILT_IN_TARGETS.get(mode)

    report = _read_object(folder / "report.json")
    if folder.name.startswith("sample-") or (sample_plan and report.get("plan_id") == sample_plan):
        return "sample", _BUILT_IN_TARGETS["sample"]

    capture = _object(report.get("capture"))
    target = _object(_read_object(folder / "baseline.json").get("target"))
    if capture.get("mode") == "pid" or target.get("mode") == "pid":
        for pid in (capture.get("pid"), target.get("pid")):
            if type(pid) is int and pid > 0:
                return "pid", f"PID {pid}"
        return "pid", None

    command = target.get("cmd")
    if isinstance(command, list) and command and isinstance(command[0], str) and command[0].strip():
        if command[0] == str(demo):
            return "demo", _BUILT_IN_TARGETS["demo"]
        return "launch", command[0]
    return None, None


def list_reports(directory: Path, demo: Path, token: str) -> list[dict[str, Any]]:
    try:
        folders = list(directory.iterdir())
    except FileNotFoundError:
        return []

    sample_plan = _read_object(_SAMPLE).get("plan_id")
    records = []
    for folder in folders:
        if folder.is_symlink() or not folder.is_dir():
            continue
        html = _file_info(folder / "report.html")
        json_report = _file_info(folder / "report.json")
        timestamps = [info.st_mtime_ns for info in (html, json_report) if info and info.st_size > 0]
        if not timestamps:
            continue
        newest = max(timestamps)
        mode, target = _details(folder, sample_plan, demo)
        name = quote_from_bytes(os.fsencode(folder.name), safe="")
        link = f"/reports/saved/{signature(token, folder.name)}/{name}/report"
        generated_at = datetime.fromtimestamp(newest // 1_000_000_000, timezone.utc)
        records.append((newest, folder.name, {
            "generated_at": generated_at.isoformat(),
            "mode": mode,
            "target": target,
            "html": f"{link}.html" if html and html.st_size > 0 else None,
            "json": f"{link}.json" if json_report and json_report.st_size > 0 else None,
        }))

    records.sort(key=lambda record: record[:2], reverse=True)
    return [record for _, _, record in records]
