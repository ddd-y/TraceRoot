import math
from pathlib import Path
from typing import Any, Optional

from .contracts import InputError, read_json, validate_document
from .provider import ChatCompletionsProvider, ModelError, ModelProvider

_BASELINE_SCHEMA = "kernsight.baseline/1.0"
_SUGGESTION_SCHEMA = "kernsight.suggestion/1.0"
_CATALOG_PATH = Path(__file__).with_name("probe_catalog.json")
_MAX_COUNTER = (1 << 64) - 1

_SYSTEM_PROMPT = """你负责为 KernSight 的第二阶段性能诊断推荐探针。
baseline 是初筛观测数据，probe_catalog 是可选探针和参数的白名单。
仅推荐有指标或规则命中支持的探针，每个探针只出现一次。根据采集价值排序，
priority_hint 为 1..9 的整数，越小越优先。无法从初筛区分的根因要写成待验证假设。
区分目标进程指标和系统背景。整机 I/O 等待占比只用于环境对照，不能据此判定目标有 I/O 瓶颈。
硬件计数器不可用时，将相关指标视为缺失。
params 只给 catalog 声明的整数参数，范围含两端。没有调参依据时使用空对象。
探针启用、能力检查和预算由 C++ 规划器负责。不要输出命令或执行指令。
输出一个 JSON 对象，字段为 summary（字符串）、probes（数组）、watch_points（字符串数组）。
每项 probes 包含 probe、priority_hint、params、rationale。可以返回空数组。
简述所引用的指标和需要确认的问题。最多给 6 条 watch_points，不要猜测源码位置。
"""

_PROCESS_FIELDS = {
    "cpu": ("user_ms", "sys_ms", "cpu_total_ms", "avg_cores_used"),
    "perf": (
        "available", "cycles", "instructions", "cache_references", "cache_misses",
        "cache_miss_pct", "branches", "branch_misses", "branch_miss_pct",
    ),
    "memory": ("rss_peak_bytes", "minflt_per_sec", "majflt_per_sec"),
    "io": ("read_bytes", "write_bytes"),
    "sched": ("voluntary_cs_per_sec", "involuntary_cs_per_sec"),
}


def _scalar_fields(value: Any, fields: tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    result = {}
    for field in fields:
        item = value.get(field)
        if isinstance(item, (bool, int)) or isinstance(item, float) and math.isfinite(item):
            result[field] = item
        elif isinstance(item, str) and len(item) <= 128:
            result[field] = item
    return result


def _baseline_context(baseline: dict[str, Any]) -> dict[str, Any]:
    metrics = baseline["metrics"]
    process = {
        group: _scalar_fields(metrics.get(group), fields) for group, fields in _PROCESS_FIELDS.items()
    }
    perf = process["perf"]
    if perf.get("available") is False:
        process["perf"] = {"available": False}
    else:
        cycles, instructions = perf.get("cycles"), perf.get("instructions")
        # Derive IPC from counters because older C++ baselines report the reciprocal.
        if (
            type(cycles) is int and 0 < cycles <= _MAX_COUNTER
            and type(instructions) is int and 0 <= instructions <= _MAX_COUNTER
        ):
            perf["ipc"] = instructions / cycles

    environment = baseline.get("environment")
    capabilities = environment.get("capabilities") if isinstance(environment, dict) else None
    context: dict[str, Any] = {
        "metrics": {"scope": "process", **process},
        "environment": {"capabilities": _scalar_fields(
            capabilities, ("btf_available", "tracefs_mounted", "perf_events_available")
        )},
        "assessment": _scalar_fields(baseline["assessment"], ("primary_bottleneck",)),
    }
    for label in ("idle_baseline", "ambient_during_run"):
        window = baseline.get(label)
        if not isinstance(window, dict) or window.get("available") is False or window.get("samples") == 0:
            continue
        # C++ groups CPU fields under `cpu`. The initial contract example has them at the top level.
        context[label] = {
            "scope": "system",
            "cpu": _scalar_fields(window.get("cpu", window), ("busy_pct", "iowait_pct", "steal_pct")),
            "disk": _scalar_fields(window.get("disk"), ("read_iops", "write_iops", "util_pct")),
            "contention": _scalar_fields(window.get("contention"), ("level",)),
        }
    for key, fields in (
        ("bottlenecks", ("type", "score", "confidence")),
        ("recommended_probes", ("probe", "priority", "source")),
    ):
        entries = baseline["assessment"].get(key)
        if isinstance(entries, list):
            context["assessment"][key] = [_scalar_fields(entry, fields) for entry in entries[:16]]
    return context


def _parameter_bounds(catalog: Any) -> dict[str, dict[str, tuple[int, int]]]:
    if not isinstance(catalog, list) or not catalog:
        raise InputError("探针 catalog 必须是非空 JSON 数组")
    bounds: dict[str, dict[str, tuple[int, int]]] = {}
    for probe in catalog:
        if not isinstance(probe, dict):
            raise InputError("catalog 的探针条目必须是 JSON 对象")
        key, params = probe.get("probe"), probe.get("params")
        if not isinstance(key, str) or not key or key in bounds or not isinstance(params, list):
            raise InputError("catalog 的探针名必须唯一且 params 必须是数组")
        bounds[key] = {}
        for param in params:
            if not isinstance(param, dict):
                raise InputError("catalog 参数条目必须是 JSON 对象")
            name, minimum, default, maximum = (param.get(k) for k in ("name", "min", "default", "max"))
            if (
                not isinstance(name, str) or not name or name in bounds[key]
                or any(type(v) is not int for v in (minimum, default, maximum))
                or not minimum <= default <= maximum
            ):
                raise InputError(f"catalog 中 {key} 的参数名、类型或范围无效")
            bounds[key][name] = (minimum, maximum)
    return bounds


def _short_text(value: Any, max_length: int) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= max_length


def _validate_suggestions(
    response: Any, bounds: dict[str, dict[str, tuple[int, int]]]
) -> dict[str, Any]:
    if not isinstance(response, dict):
        raise ValueError("探针建议必须是 JSON 对象")
    summary, probes, watch_points = (response.get(k) for k in ("summary", "probes", "watch_points"))
    if not _short_text(summary, 600) or not isinstance(probes, list) or not isinstance(watch_points, list):
        raise ValueError("探针建议缺少必需字段")
    if len(watch_points) > 6 or not all(_short_text(point, 300) for point in watch_points):
        raise ValueError("watch_points 无效")
    validated = []
    seen = set()
    for probe in probes:
        if not isinstance(probe, dict):
            raise ValueError("探针条目必须是 JSON 对象")
        key, priority, params, rationale = (
            probe.get(k) for k in ("probe", "priority_hint", "params", "rationale")
        )
        if not isinstance(key, str) or key not in bounds or key in seen:
            raise ValueError("探针不在 catalog 中或重复出现")
        if type(priority) is not int or not 1 <= priority <= 9 or not _short_text(rationale, 600):
            raise ValueError("探针优先级或推荐理由无效")
        if not isinstance(params, dict):
            raise ValueError("params 必须是 JSON 对象")
        for name, value in params.items():
            interval = bounds[key].get(name)
            if interval is None or type(value) is not int or not interval[0] <= value <= interval[1]:
                raise ValueError("探针参数不在 catalog 允许的范围内")
        seen.add(key)
        validated.append({"probe": key, "priority_hint": priority, "params": params, "rationale": rationale})
    return {"summary": summary, "probes": validated, "watch_points": watch_points}


def analyze_baseline(
    baseline: Any, provider: Optional[ModelProvider] = None, *, catalog: Optional[Any] = None
) -> dict[str, Any]:
    """Convert a C++ baseline into suggestions tied to its scan ID."""
    validate_document(baseline, _BASELINE_SCHEMA, "scan_id")
    for field in ("metrics", "assessment"):
        if not isinstance(baseline.get(field), dict):
            raise InputError(f"baseline.{field} 必须是 JSON 对象")
    if catalog is None:
        catalog = read_json(_CATALOG_PATH)
    bounds = _parameter_bounds(catalog)
    metadata = {"schema_version": _SUGGESTION_SCHEMA, "based_on": baseline["scan_id"]}
    try:
        model = provider if provider is not None else ChatCompletionsProvider.from_env()
        response = model.complete(
            _SYSTEM_PROMPT, {"baseline": _baseline_context(baseline), "probe_catalog": catalog}
        )
    except (ModelError, TimeoutError):
        return {
            **metadata, "summary": "模型不可用，已回退为纯规则建议。",
            "probes": [], "watch_points": [],
        }
    try:
        suggestions = _validate_suggestions(response, bounds)
    except ValueError:
        return {
            **metadata, "summary": "模型建议未通过校验，已回退为纯规则建议。",
            "probes": [], "watch_points": [],
        }
    return {**metadata, **suggestions}
