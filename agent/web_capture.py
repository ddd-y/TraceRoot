"""Check the local capture environment and list Linux processes by name."""

import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any, Optional

from .contracts import InputError


PROC = Path("/proc")
_PROCESS_LIMIT = 50


def can_capture() -> bool:
    return platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}


def _command_ok(*args: str) -> bool:
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=2).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def capture_readiness(repo: Path) -> dict[str, Any]:
    status = {"system": platform.system(), "capture": False, "sample": "可运行",
              "initial": "不可用", "deep": "不可用", "hint": "", "authorize": False}
    if not can_capture():
        status["hint"] = "真实采集需要 x86_64 Linux。"
        return status
    if os.geteuid() == 0:
        status["hint"] = "请用普通用户启动网页，再授权深挖。"
        return status

    status["capture"] = True
    missing = [tool for tool in ("cmake", "clang", "pkg-config", "sudo", "flock") if not shutil.which(tool)]
    if "pkg-config" not in missing and not _command_ok("pkg-config", "--exists", "libbpf"):
        missing.append("libbpf")
    if not shutil.which("bpftool") and not any(Path("/usr/lib/linux-tools").glob("*/bpftool")):
        if not (repo / "TraceRoot" / "bpf" / "vmlinux.h").is_file():
            missing.append("bpftool")
    if missing:
        status.update(initial="缺少依赖", deep="缺少依赖", hint=f"还需安装 {', '.join(missing)}。")
        return status

    collector = repo / "build" / "TraceRoot" / "TraceRoot"
    authorized = _command_ok("sudo", "-n", "-v") or (
        collector.is_file() and _command_ok("sudo", "-n", "-l", "--", str(collector), "--deep")
    )
    status.update(initial="条件已就绪", deep="已检测到授权" if authorized else "待确认授权",
                  authorize=not authorized)
    if not Path("/sys/kernel/btf/vmlinux").is_file():
        status.update(initial="内核条件待确认", deep="内核条件待确认",
                      hint="未找到当前内核的 BTF 信息，构建或挂载探针可能受限。")
    return status


def process_info(directory: Path) -> Optional[dict[str, Any]]:
    try:
        stat = (directory / "stat").read_text(encoding="utf-8", errors="replace")
        left, right = stat.find("("), stat.rfind(")")
        fields = stat[right + 1:].split()
        # comm can contain spaces and parentheses. The fields after it start at stat field 3.
        if left < 0 or right <= left or len(fields) < 21 or fields[0] in {"Z", "X", "x"}:
            return None
        if int(fields[20]) == 0:  # No userspace address space, such as a kernel worker.
            return None
        info = {"pid": int(directory.name), "name": stat[left + 1:right],
                "parent_pid": int(fields[1]), "start_time_ticks": int(fields[19])}
    except (OSError, ValueError):
        return None
    try:
        info["executable"] = os.readlink(os.fsencode(directory / "exe")).decode("utf-8", errors="replace")
    except OSError:
        info["executable"] = ""
    return info


def find_processes(query: str, proc: Path = PROC) -> dict[str, Any]:
    term = query.strip().casefold()
    try:
        matches = []
        for folder in proc.iterdir():
            if not folder.name.isascii() or not folder.name.isdecimal():
                continue
            if (info := process_info(folder)) is not None:
                if any(term in str(info[key]).casefold() for key in ("pid", "name", "executable")):
                    matches.append(info)
    except OSError:
        raise InputError("无法读取本机进程列表。可以手动填写 PID。") from None
    matches.sort(key=lambda info: (info["start_time_ticks"], info["pid"]), reverse=True)
    return {"processes": matches[:_PROCESS_LIMIT], "total": len(matches)}
