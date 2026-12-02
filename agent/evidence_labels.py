"""Readable labels and units for the evidence recorded in HTML reports."""

import json
from typing import Any, Optional

from .report import latency_bucket_bounds


_Field = tuple[str, str, str]

_FIELDS: dict[str, _Field] = {
    "/baseline/metrics/cpu/cpu_total_ms": ("累计 CPU 用时", "毫秒", "进程在用户态和内核态合计使用的 CPU 时间。"),
    "/baseline/metrics/cpu/avg_cores_used": ("平均占用 CPU 核数", "核", "累计 CPU 用时除以采集时长。1 核表示平均用满一个核心。"),
    "/baseline/metrics/memory/rss_peak_bytes": ("常驻内存峰值", "字节", "采集期间观察到的进程物理内存占用峰值。"),
    "/baseline/metrics/memory/minflt_per_sec": ("次缺页速率", "次/秒", "进程计数中每秒发生的次缺页次数。这类缺页通常可以在内存中处理。"),
    "/baseline/metrics/memory/majflt_per_sec": ("主缺页速率", "次/秒", "进程计数中每秒发生的主缺页次数。这类缺页通常需要从存储读入页面。"),
    "/baseline/metrics/io/read_bytes": ("进程读取量", "字节", "初筛期间，系统归到目标进程的存储读取量。"),
    "/baseline/metrics/io/write_bytes": ("进程写入量", "字节", "初筛期间，系统归到目标进程的存储写入量。"),
    "/baseline/metrics/sched/voluntary_cs_per_sec": ("主动上下文切换速率", "次/秒", "目标进程因主动等待等原因让出 CPU 的频率。"),
    "/baseline/metrics/sched/involuntary_cs_per_sec": ("被动上下文切换速率", "次/秒", "目标进程被调度器暂停并切换到其他任务的频率。"),
    "/baseline/metrics/perf/cycles": ("CPU 周期数", "个周期", "硬件计数器在初筛期间统计的 CPU 时钟周期。"),
    "/baseline/metrics/perf/instructions": ("完成的指令数", "条", "硬件计数器在初筛期间统计的已完成指令。"),
    "/baseline/metrics/perf/cache_miss_pct": ("缓存未命中率", "%", "缓存未命中次数占计数器所记录缓存访问次数的比例。"),
    "/baseline/metrics/perf/branch_miss_pct": ("分支预测失误率", "%", "分支预测失误次数占计数器所记录分支次数的比例。"),
    "/baseline/assessment/primary_bottleneck": ("优先排查方向", "", "初筛规则根据观测指标给出的首要排查方向。"),
    "/baseline/ambient_during_run/cpu/iowait_pct": ("全机 I/O 等待占比", "%", "整机统计的 I/O 等待占比，用于了解采集时的主机负载。"),
    "/run/wall_time_ms": ("深挖耗时", "毫秒", "第二阶段从开始采集到结束实际经过的时间。"),
    "/run/exit_code": ("程序退出码", "", "程序退出时返回的整数。0 通常表示正常结束。"),
}

_HOTSPOT: dict[str, _Field] = {
    "samples": ("热点采样次数", "次", "采样器每次观测到程序正在执行这个位置，就记一个样本。"),
    "ip": ("指令地址", "", "采样时记录的指令位置，以十六进制显示。"),
    "function": ("函数名", "", "从符号信息解析出的函数。"),
    "file": ("源文件", "", "从调试信息定位到的源文件路径。"),
    "line": ("源码行号", "", "从调试信息定位到的源代码行。"),
    "minor": ("保护类缺页次数", "次", "缺页探针按错误码近似归类为保护类的事件次数。"),
    "major": ("页不存在类缺页次数", "次", "缺页探针按错误码近似归类为页不存在的事件次数。"),
}

_IO: dict[str, _Field] = {
    "dev": ("块设备标识", "", "内核中用于标识这条延迟记录所属块设备的编号。"),
    "total": ("I/O 延迟记录数", "次", "这台机器上该块设备记录到的 I/O 延迟事件数。"),
    "slots": ("I/O 延迟分布", "", "列出有记录的耗时区间，以及落入各区间的 I/O 次数。"),
    "window_ms": ("记录时长", "毫秒", "记录这一组 I/O 延迟所用的采样时间。"),
}

_SCHEDULING: dict[str, _Field] = {
    "total": ("等待记录数", "次", "统计线程从就绪到获得 CPU 的等待事件数。"),
    "slots": ("等待时间分布", "", "列出有记录的等待时间区间，以及落入各区间的次数。"),
    "window_ms": ("记录时长", "毫秒", "记录这组调度等待数据所用的采样时间。"),
}

_DIRECTIONS = {"cpu": "CPU", "cache": "缓存", "memory": "内存", "io": "I/O", "sched": "调度"}


def _field(path: str) -> Optional[_Field]:
    if not path.startswith("/probes/"):
        return _FIELDS.get(path)
    parts = path.split("/")
    probe, name = parts[2], parts[-1]
    if probe in ("cpu_hotspot", "page_fault"):
        return _HOTSPOT.get(name)
    if probe == "block_io":
        return _IO.get(name)
    if probe == "sched_latency" and len(parts) >= 4 and name in _SCHEDULING:
        label, unit, note = _SCHEDULING[name]
        scope = {"target": "目标线程", "idle": "空载整机"}.get(parts[3], "整机")
        return scope + label, unit, note
    return None


def _buckets(values: list[int]) -> str:
    rows = []
    for index, count in enumerate(values):
        if not count:
            continue
        lower, upper = latency_bucket_bounds(index)
        if upper is None:
            interval = f"至少 {lower:,} 纳秒"
        else:
            interval = f"{lower:,} 至小于 {upper:,} 纳秒"
        rows.append(f"{interval}，{count:,} 次")
    return "\n".join(rows) or "0 次"


def _display_value(path: str, value: Any, unit: str) -> str:
    if value is None:
        return "采样不足"
    if path.endswith("/slots") and isinstance(value, list) and 0 < len(value) <= 32:
        if all(type(count) is int and count >= 0 for count in value):
            return _buckets(value)
    if path.endswith("/ip") and type(value) is int:
        return f"0x{value:x}"
    if type(value) in (int, float):
        number = f"{value:,}"
        if unit == "%":
            return number + unit
        return f"{number} {unit}" if unit else number
    if isinstance(value, str):
        if path == "/baseline/assessment/primary_bottleneck":
            return _DIRECTIONS.get(value, value)
        return value
    return json.dumps(value, ensure_ascii=False)


def describe(path: str, value: Any) -> tuple[str, str, str]:
    """Return a label, explanation, and display value without changing the source data."""
    field = _field(path)
    if field is None:
        return "", "", json.dumps(value, ensure_ascii=False)
    label, unit, note = field
    return label, note, _display_value(path, value, unit)
