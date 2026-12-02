# AGENT TODO —— LLM / Python Agent 接入说明

> 本文记录 TraceRoot 的诊断流程、Python Agent 接口和当前实现状态。

---

## 1. 背景

KernSight（TraceRoot）是一个 eBPF 性能诊断工具，流程分两段：

```
第一阶段初筛 ─▶ 大模型 ─▶ 第二阶段 eBPF 深挖 ─▶ 大模型 ─▶ 最终报告
```

`./run.sh` 已将 C++ 采集器和 Python Agent 串联起来。Python Agent 负责调用模型生成探针建议和报告，也支持离线降级。

## 2. C++ 侧已经写好的东西（文件位置）

| 目录 | 内容 |
|---|---|
| `TraceRoot/scan/` | 第一阶段初筛：`ScanSession` 产出 `baseline.json` |
| `TraceRoot/probe/` | 4 个 BPF 探针 + `ProbeManager`（已可运行） |
| `TraceRoot/decision/` | **决策层**：`ProbeCatalog`（探针白名单）、`SuggestionBundle`（解析 LLM 返回）、`ProbePlanner`（融合规则+LLM → 决定开哪些探针）、`ProbePlan` |
| `TraceRoot/agent/` | **LLM 接口 + 桩**：`ILlmClient`（接口）、`FileLlmClient`（从文件读 LLM 返回的离线桩） |
| `TraceRoot/orchestrate/` | **衔接主流程**：`DiagnoseSession` 把上面全部串起来 |
| `TraceRoot/symbol/` | 已编入 Linux 构建的模块映射、`addr2line` 解析、热点聚合和源码片段提取组件 |

## 3. 数据流（`run.sh`）

```
1. C++ 初筛                          → baseline.json（初筛指标）
2. python3 -m agent analyze          → suggestions.json（探针建议）
3. TraceRoot --deep                  → plan.json、trace.json（探针计划和采集数据）
4. python3 -m agent report           → report.json、report.html（最终报告）
```

第 2 步和第 4 步由 Python Agent 调用模型。C++ 的 `--diagnose` 入口使用 `FileLlmClient` 做离线联调，见第 9 节。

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
      "top": [ {"ip": 140115, "samples": 45, "function": "main", "file": "demo/bench.cpp", "line": 18}, ... ]
    },
    "page_fault": { "key":"page_fault", "top":[{"ip":...,"minor":1,"major":0}] },
    "block_io":     { "key":"block_io", "devices":[{"dev":...,"total":...,"slots":[...]}] },
    "sched_latency":{ "key":"sched_latency", "total":..., "slots":[...] }
  },
  "baseline": { /* 完整 baseline.json 副本，供参考 */ }
}
```

**出参 report.json** 由 Python Agent 生成，包含采集状态、分阶段观测和诊断发现。以下省略了部分字段。

```jsonc
{
  "schema_version": "kernsight.report/1.0",
  "plan_id": "plan-...",
  "status": "ok",
  "findings": [{"location": "...", "root_cause": "...", "recommendation": "..."}]
}
```

## 5. Python Agent 与符号解析进度

- [x] **实现两个函数和文件 CLI**，对应两个调用点：
  - `analyze_baseline(baseline.json) -> suggestions.json`
  - `generate_report(trace.json) -> report.json`
- [x] **实现模型 API 适配器**，支持配置 API key、模型和 base URL。
- [x] **实现两套 Prompt**。
  - 调用点 1 的 Prompt：把 baseline 指标 + §6 白名单喂给模型，约束它只从白名单选探针、输出合法 JSON。
  - 调用点 2 的 Prompt：把 trace 热点 + baseline 上下文喂给模型，输出「定位—根因—建议—代码示例—预期收益」。
- [x] **校验模型返回的 JSON 和字段契约**，失败时生成降级结果。
- [x] **实现 IP 到函数名和源码行的解析组件**，见 `TraceRoot/symbol/` 和 `TraceRoot/test/second/test_symbol.cpp`。
- [x] **将符号解析接入真实采集流程**，将解析到的函数名和源码行随热点一起写入 `trace.json`。

## 6. 探针白名单（catalog，LLM 只能选这些）

| key | 用途 | 可调参数 |
|---|---|---|
| `cpu_hotspot` | CPU 热点采样（必做） | `sample_freq_hz`（默认 199，范围 1..9999） |
| `page_fault` | 缺页分析 | 无 |
| `block_io` | 块 IO 延迟 | 无 |
| `sched_latency` | 调度延迟 | 无 |

对应代码：`TraceRoot/decision/probe_catalog.cpp`（`ProbeCatalog::toJsonForPrompt()` 可直接生成给 Prompt 用的 catalog 段）。

## 7. 注意事项

1. **真实采集解析 CPU 热点和缺页热点。** 采集期间保留目标程序和共享库的地址映射，结束后用 `addr2line` 补充可解析的函数名、文件和行号。C/C++ 程序编译时加 `-g` 可保留文件和行号所需的调试信息。没有可用的映射或符号时，报告会显示已有的函数名或原始地址。
2. **报告显示代码位置。** `agent/tests/fixtures/trace_symbolized.json` 预填了 `function`、`file` 和 `line`，用来验证报告展示。真实报告将可解析的热点位置写入本地报告。

## 8. 运行与集成

**方式 A（现有文件流程）**

在仓库根目录运行 `./run.sh` 即可编译并诊断内置 demo。要测自己的程序，运行 `./run.sh ./你的程序 参数`。完整采集使用 x86_64 Linux，从普通用户终端启动，脚本会在深度采集时调用 `sudo`。每次运行会在 `out/runs/` 下保存 `report.html`、`report.json` 和原始数据，并打印 HTML 的路径。HTML 可以直接用浏览器打开。

程序需要从自己的目录读取配置文件时，可以运行 `./run.sh --cwd '/srv/my app' -- ./bin/server --config 'config file.yaml'`。初筛和深挖都会从指定目录启动目标。

首次运行时在仓库根目录配置 `.env`。Debian 上可用以下命令安装编译依赖。

```bash
sudo apt update
sudo apt install build-essential binutils cmake clang libbpf-dev bpftool pkg-config python3 sudo util-linux
```

构建使用 `libbpf` 0.8.0 或更新版本。自动生成 `vmlinux.h` 时，CMake 优先尝试运行中内核对应的 `bpftool`。重新配置时会比对内核版本和 BTF 内容，变化后会重新生成。常规的 `./run.sh` 会先配置再构建。

Mac 上可运行 `./run.sh --sample`，用内置的初筛数据和 CPU 热点样例生成报告。报告分别显示「第一阶段初筛」和「第二阶段深挖」。展开「查看实测证据」可以看到指标含义、数值单位和原始字段。脚本会自动加载仓库根目录 `.env` 中的模型配置。

对已经启动的 Linux 程序，可以按进程号限时采集。

```bash
./run.sh --pid 1234 --duration 30
```

把 `1234` 换成实际处理任务的进程号。默认采样时长为 30 秒，其中初筛 5 秒，深挖 25 秒。较短的时长会缩短初筛，最少为 2 秒以便两段都能采样。两段之间会等待模型建议和探针准备。请在终端提示每段采集开始后复现同一操作。采样结束后，目标程序会继续运行。这个模式观察指定进程，初筛读取 `/proc` 的进程指标。使用 Docker 时，请在能看到目标 PID 的 Linux 环境中运行 TraceRoot。

需要单独查看每个阶段时，可以按以下步骤手动运行。

在 Linux 上从仓库根目录运行。将 `TRACEROOT_BIN` 指向已编译的 TraceRoot，Python CLI 需要 Python 3.9 或更新版本。

```bash
TRACEROOT_BIN=./build/TraceRoot/TraceRoot
"$TRACEROOT_BIN" ./demo/bench &&
python3 -m agent analyze --input baseline.json --output suggestions.json &&
sudo "$TRACEROOT_BIN" --deep --baseline baseline.json --suggestions suggestions.json -- ./demo/bench &&
python3 -m agent report --input trace.json --output report.json
```

`--deep` 沿用既有的 `baseline.json`，核对目标命令和工作目录，并输出 `plan.json` 和 `trace.json`。建议的 `based_on` 必须对应 `baseline.scan_id`。过期或无效建议会回退到纯规则，并在 `plan.json` 的 `warnings` 中记录原因。要让初筛规则用上修正后的 IPC，请用新版本重新初筛。

初筛数据的 `metrics.samples` 记录进程状态、I/O 和上下文切换各自的有效采样次数。报告将值为 `null` 的指标显示为「采样不足」，保留实测的 `0`。整机 I/O 等待占比显示在「主机 I/O 背景」。

规则和模型建议没有选出可用探针时，初筛平均占用至少 0.5 个 CPU 核的目标会尝试 CPU 热点采样，探针来源在 `plan.json` 中记为 `fallback`。深挖未能启动时，报告仍会展示已取得的初筛数据和失败环节。

请从普通用户终端运行 `sudo`。采集器保留挂载探针所需的权限，被测程序使用调用者的用户和组身份。直接从 root 会话启动且无法确认普通用户身份时，TraceRoot 会拒绝启动目标。

带载耗时从放行目标开始计时。选中 `sched_latency` 时，探针会先记录约一秒的空载整机等待，再测带载整机等待和目标线程等待。`trace.json` 的 `sched_latency.idle` 是空载基准，`sched_latency.target` 是目标线程数据，顶层 `total` 和 `slots` 是带载整机数据。报告将两组整机数据放在 `scheduling_context`。

配置 `KERNSIGHT_LLM_API_KEY`、`KERNSIGHT_LLM_MODEL` 和 `KERNSIGHT_LLM_BASE_URL` 后，Agent 请求兼容 Chat Completions JSON 模式的服务。base URL 应指向 API 根路径（例如 `https://example.com/v1`）。Agent 会追加 `/chat/completions`。`KERNSIGHT_LLM_TIMEOUT_SECONDS` 控制单次尝试的网络超时，默认为 30 秒。`analyze` 默认使用仓库中的探针目录，也可以用 `--catalog` 读取 `ProbeCatalog::toJsonForPrompt()` 导出的目录。

模型缺少配置、请求失败或返回无效内容时，`analyze` 写出绑定当前 `scan_id` 的空建议。生成报告时，Agent 逐条核对模型分析引用的证据，允许 L1、L2、L3 等技术术语，实测数字仍由程序填写。部分分析通过校验时会保留有效内容并标为 `partial`。模型请求失败或没有分析通过时，报告生成 `degraded` 的实测数据摘要。终端和 HTML 会显示具体原因。离线样例位于 `agent/tests/fixtures/`，运行 `python3 -m unittest discover -s agent/tests -v` 可验证 Python Agent。

### 自动测试

[Linux CI](.github/workflows/linux-ci.yml) 在推送和拉取请求时使用 Ubuntu 24.04 构建 C++ 与 BPF 探针，运行 `kernsight_test` 和 Python 单测，并检查实测 CPU 热点能否在报告里定位到源码行。测试使用本地数据和建议文件。

### 本地网页

运行 `./run.sh --ui`，打开终端打印的本机地址。可以在网页中设置 API 地址、模型和 API Key，或先测试连接再保存。保存会更新仓库根目录的 `.env`。API Key 留空时沿用现有配置。修改到另一个 API 服务时需要填写对应的 Key。

页面上方会检测样例、初筛和深挖的条件。macOS 可以生成样例报告。x86_64 Linux 会显示缺少的依赖和检测到的授权状态。用普通用户在终端运行 `./run.sh --ui --sudo` 可以提前授权深挖。

- 「程序已在运行」支持按名称、可执行文件路径或 PID 搜索。选中一项会自动填入进程号，也可以手动填写。
- 「启动一个程序」可以填写工作目录和启动命令。工作目录留空时使用 TraceRoot 项目目录。

网页会显示运行日志，并提供 HTML 报告和 JSON 下载。

「历史报告」会从 `out/runs/` 列出终端和网页生成的报告，最近保存的报告排在最前。这次诊断结束后列表会自动更新。可以刷新列表查看刚在终端生成的报告，并打开 HTML 或下载 JSON。

本地网页由 Python 标准库提供，默认使用 `127.0.0.1:8765`。终端打印的完整链接包含本次启动的访问凭证。端口被占用时可以运行 `./run.sh --ui --port 8766`。

**方式 B（可选扩展）**。若需要改成 HTTP 集成，可以提供 Agent 服务，再由 C++ 的 `HttpLlmClient` 实现 `ILlmClient` 接口。服务可提供以下两个端点。

```
POST /analyze   {baseline.json}  -> {suggestions.json}
POST /report    {trace.json}     -> {report.json}
```

## 9. C++ 离线联调

`--diagnose` 入口可用于单独验证 C++ 采集流程。编译后从仓库根目录运行：

```bash
sudo ./build/TraceRoot/TraceRoot --diagnose /bin/sleep 0.3
# 会依次产出 baseline.json / plan.json / trace.json / report.json
```

`--diagnose` 从初筛开始，使用规则生成计划并写出带本次 `plan_id` 的占位报告。真实模型报告通过 §8 的文件流程生成。并行诊断时请为每次诊断使用独立的工作目录，以保留各自的输出文件。
