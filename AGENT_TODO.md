# AGENT TODO —— LLM / Python Agent 接入说明

> 给接手 LLM 侧（用 Python 写 Agent）的同学。
> 本文档说明：C++ 侧已经写好了什么、LLM 需要接在哪两个点、JSON 契约是什么、你要实现什么。

---

## 1. 背景

KernSight（TraceRoot）是一个 eBPF 性能诊断工具，流程分两段：

```
第一阶段初筛 ─▶ 大模型 ─▶ 第二阶段 eBPF 深挖 ─▶ 大模型 ─▶ 最终报告
```

C++ 侧**已经写好了除「真正调大模型」以外的全部衔接逻辑**，LLM 部分留了两个桩，等你（Python）来接。

## 2. C++ 侧已经写好的东西（文件位置）

| 目录 | 内容 |
|---|---|
| `TraceRoot/scan/` | 第一阶段初筛：`ScanSession` 产出 `baseline.json` |
| `TraceRoot/probe/` | 4 个 BPF 探针 + `ProbeManager`（已可运行） |
| `TraceRoot/decision/` | **决策层**：`ProbeCatalog`（探针白名单）、`SuggestionBundle`（解析 LLM 返回）、`ProbePlanner`（融合规则+LLM → 决定开哪些探针）、`ProbePlan` |
| `TraceRoot/agent/` | **LLM 接口 + 桩**：`ILlmClient`（接口）、`FileLlmClient`（从文件读 LLM 返回的离线桩） |
| `TraceRoot/orchestrate/` | **衔接主流程**：`DiagnoseSession` 把上面全部串起来 |

## 3. 数据流（DiagnoseSession::run）

```
1. ScanSession.run()                 → baseline.json（初筛指标）
2. llm->analyzeBaseline(baseline)    → suggestions.json（你的 Python 输出）
3. ProbePlanner.build(...)           → plan.json（决定开哪些探针）
4. runDeep(plan)                     → trace.json（探针采集结果）
5. llm->generateReport(trace)        → report.json（最终报告）
```

其中 **第 2 步和第 5 步是 LLM 调用点**，现在用 `FileLlmClient` 占位（从磁盘读文件）。

## 4. 两个 LLM 调用点的 JSON 契约

### 调用点 1：baseline.json（入）→ suggestions.json（出）

**入参 baseline.json**（C++ 生成，你不用改，只需读）关键字段：

```jsonc
{
  "schema_version": "kernsight.baseline/1.0",
  "scan_id": "scan-...",
  "environment": { "cpu": {...}, "memory": {...}, "capabilities": {...} },
  "idle_baseline": { "busy_pct": 3.4, "iowait_pct": 0.2, ... },
  "metrics": { "scope":"process", "cpu": {...}, "perf": {...}, "memory": {...}, "io": {...}, "sched": {...} },
  "assessment": {
    "primary_bottleneck": "cpu",
    "bottlenecks": [ {"type":"cpu","score":0.85,"evidence":["..."]} ],
    "recommended_probes": [ {"probe":"cpu_hotspot","priority":1,"source":"rule","reason":"..."} ]
  }
}
```

**出参 suggestions.json**（你的 Python 要输出这个结构，C++ 用 `SuggestionBundle::parse` 解析）：

```jsonc
{
  "schema_version": "kernsight.suggestion/1.0",
  "based_on": "scan-...",              // 必须等于 baseline.scan_id
  "summary": "CPU 密集，疑似缓存失效",
  "probes": [
    {
      "probe": "cpu_hotspot",          // 必须是白名单里的（见 §6）
      "priority_hint": 1,              // 1..9，越小越优先
      "params": { "sample_freq_hz": 499 },  // 只能给白名单里定义的参数
      "rationale": "需要函数级热点确认"
    }
  ],
  "watch_points": ["检查 bench.cpp 内层循环是否按列访问"]
}
```

约束（C++ 会校验，越界/未知会被丢弃或钳制）：
- `probe` 只能是 §6 白名单里的 key。
- `params` 只能给 catalog 里声明的参数，值会被钳制到 `[min, max]`。
- 规则命中的探针（`recommended_probes`）不能被 LLM 关掉，但可以被 LLM 调参、加理由。

### 调用点 2：trace.json（入）→ report.json（出）

**入参 trace.json**（C++ 生成）：

```jsonc
{
  "schema_version": "kernsight.trace/1.0",
  "plan_id": "plan-...",
  "run": { "cmd": ["./bench"], "wall_time_ms": 512.3, "exit_code": 0 },
  "probes": {
    "cpu_hotspot": {
      "key": "cpu_hotspot", "event": "cpu_clock", "sample_freq_hz": 199,
      "top": [ {"ip": 140115, "samples": 45}, ... ]      // ← 注意：现在是裸 IP 地址！
    },
    "page_fault": { "key":"page_fault", "top":[{"ip":...,"minor":1,"major":0}] },
    "block_io":     { "key":"block_io", "devices":[{"dev":...,"total":...,"slots":[...]}] },
    "sched_latency":{ "key":"sched_latency", "total":..., "slots":[...] }
  },
  "baseline": { /* 完整 baseline.json 副本，供参考 */ }
}
```

**出参 report.json**（你的 Python 输出，结构自由，C++ 只是透传写文件）。建议包含：

```jsonc
{
  "schema_version": "kernsight.report/1.0",
  "定位": "...", "根因": "...", "建议": "...", "代码示例": "...", "预期收益": "..."
}
```

## 5. 你要实现什么（Python Agent 任务清单）

- [ ] **实现两个函数/两个脚本**，对应两个调用点：
  - `analyze_baseline(baseline.json) -> suggestions.json`
  - `generate_report(trace.json) -> report.json`
- [ ] **接一个真实 LLM**（配置 API key / 模型 / base_url）。
- [ ] **写 Prompt**：
  - 调用点 1 的 Prompt：把 baseline 指标 + §6 白名单喂给模型，约束它只从白名单选探针、输出合法 JSON。
  - 调用点 2 的 Prompt：把 trace 热点 + baseline 上下文喂给模型，输出「定位—根因—建议—代码示例—预期收益」。
- [ ] **保证输出是合法 JSON**（建议用 `response_format: json_object` 或让模型输出后自己解析校验）。
- [ ] **IP → 函数名/源码行**：见 §7，这一步目前 C++ 没做，要么你侧调 `addr2line`，要么等 C++ 补 `symbol/` 层。

## 6. 探针白名单（catalog，LLM 只能选这些）

| key | 用途 | 可调参数 |
|---|---|---|
| `cpu_hotspot` | CPU 热点采样（必做） | `sample_freq_hz`（默认 199，范围 1..9999） |
| `page_fault` | 缺页分析 | 无 |
| `block_io` | 块 IO 延迟 | 无 |
| `sched_latency` | 调度延迟 | 无 |

对应代码：`TraceRoot/decision/probe_catalog.cpp`（`ProbeCatalog::toJsonForPrompt()` 可直接生成给 Prompt 用的 catalog 段）。

## 7. 注意事项

1. **热点现在是裸 IP 地址**：`cpu_hotspot` / `page_fault` 的 `top[].ip` 是机器指令地址，还没翻译成函数名/源码行。要出「改哪一行」的报告，必须做符号解析（`addr2line` 或 `libdw`）。C++ 的 `symbol/` 层还没写，你可以先在 Python 侧用 `addr2line -f -C -e <bench> 0xIP` 顶一下，或者等 C++ 补上。
2. **report.json 结构由你定**，C++ 不校验，只写文件。
3. **集成方式二选一**（见 §8）。

## 8. 集成方式（推荐先 A 后 B）

**方式 A（离线文件桩，先用这个联调）**：C++ 用 `FileLlmClient`，它从磁盘读 LLM 返回：

- 你写一个 Python 脚本，输入 `baseline.json` 路径，输出 `suggestions.json`；
- 跑两步：C++ `scan` 出 baseline → 你脚本出 suggestions → C++ `plan`/`deep` 出 trace → 你脚本出 report。
- `FileLlmClient` 的路径在 `TraceRoot/agent/file_llm_client.cpp` 里（`suggestionPath_` / `reportPath_`）。

**方式 B（HTTP 服务）**：你写一个 HTTP 服务，C++ 侧实现一个 `HttpLlmClient`（继承 `ILlmClient`，用 libcurl 或手写 socket 调你的服务），替换 `FileLlmClient`。接口就两个：

```
POST /analyze   {baseline.json}  -> {suggestions.json}
POST /report    {trace.json}     -> {report.json}
```

## 9. 怎么跑（C++ 侧已就绪）

`DiagnoseSession` 已把全链路写好，等 `ILlmClient` 换成真实实现即可。目前用文件桩跑：

```bash
sudo ./TraceRoot --diagnose ./demo/bench   # 或从 DiagnoseSession 入口跑
# 会依次产出 baseline.json / plan.json / trace.json / report.json
```

（`--diagnose` 子命令如果还没接进 `TraceRoot.cpp` 的 main，就先用 `FileLlmClient` + 一个测试入口，或让 C++ 侧同学接一下。）
