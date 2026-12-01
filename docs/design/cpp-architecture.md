# KernSight C++ 侧类设计（初筛 → 决策 → eBPF 深挖）

> 版本：v0.1 · 对应《核镜 KernSight 参赛方案与开发计划》第 5—7 章
> 目标：把「C++ 写两段 —— 初筛出指标 JSON；拿到大模型建议后决定开哪些 eBPF 程序」落成可编码的类结构。

---

## 0. 设计约束（先对齐，再谈类）

| 约束 | 来源 | 对设计的影响 |
|---|---|---|
| 非侵入，不改目标程序、不重新编译 | 方案 §1 | 只能 fork/exec 拉起 + perf_event / tracepoint，禁止 uprobe、USDT |
| 采样层自研，不封装 perf 命令行 | 方案 §7.1 | 必须有 `PerfCounterGroup` 这类直接调 `perf_event_open` 的封装 |
| 初筛与深挖分层，深挖按需挂载 | 方案 §5.1 | 两段必须能独立运行，中间只靠 JSON 通信 |
| 规则定方向，AI 只解读、不决策 | 方案 §7.6 | LLM 建议不能直接变成挂载动作，中间必须夹一层可审计的 `ProbePlanner` |
| 两周交付，第 7 天要有无界面闭环 | 方案 §8 | 第一版只做 `cpu_hotspot` 一个探针，其余留插件位 |
| 演示机 5.15+ 内核，需要 sudo | 方案 §10 | 能力检测 + 自动降级是必做项，不是加分项 |

**结论：C++ 侧拆成两个子命令 + 一个决策层，而不是一个大 `main`。**

```
kernsight scan   -- <目标命令>        → baseline.json      （初筛，普通权限即可跑大部分指标）
        ↓  （外部：Qt / 脚本 / 可选内置 client 调大模型）
   suggestions.json                    （大模型输出，受 schema 约束）
        ↓
kernsight plan   --scan baseline.json --suggestions suggestions.json  → plan.json（可审计）
        ↓
kernsight deep   --plan plan.json -- <目标命令>              → trace.json + hotspots 源码片段
        ↓  （外部：第二次调大模型出报告）
   report.md / report.json
```

拆成三个子命令而不是一个常驻进程，有四个实际好处：

1. **权限分离**：`scan` 大部分指标走 `/proc` 和软件事件，普通用户能跑；`deep` 才需要 root。root 进程里不跑网络请求（不调 LLM），少一个攻击面，答辩也好讲。
2. **产物可复现、可审计**：`baseline.json → plan.json → trace.json` 每一跳都落盘，出问题能定位是"初筛错、决策错、还是探针没采到"，而不是一锅粥。
3. **LLM 边界清晰**：C++ 只认 `suggestions.json` 这个契约，谁生成都行（Qt 里调、Python 脚本调、手工写一份 mock 都能演示），离线也能跑通全流程。
4. **Qt 只读 JSON，不链接核心库**：界面用 `QProcess` 起子命令、解析 JSON，C++ 核心崩了界面不崩。

> 如果后面想省事，可以加一个 `kernsight diagnose` 把三步串起来，内部复用同样的类，不让 `main.cpp` 长成一棵 if 树。只是便利入口，不是新逻辑。

---

## 1. 代码目录与构建边界

现有仓库是 Visual Studio 的 CMake 工程，同时有 Windows 和 Linux preset。**Linux 专属代码必须整体隔离**，否则 Windows 上连编译都过不去（`perf_event_open`、`libbpf` 都不存在）。

```
TraceRoot/
├─ CMakeLists.txt                  # 只做 add_subdirectory，按平台分流
├─ TraceRoot/
│  ├─ CMakeLists.txt               # 公共库 kernsight_core + Linux 可执行文件
│  ├─ main.cpp                     # 子命令分发（30 行以内）
│  ├─ common/                      # 跨平台，无系统依赖
│  │   ├─ result.h                 # Result<T> / Error（GCC 11 没有 std::expected）
│  │   ├─ json_io.h                # 所有 to_json / from_json 的唯一入口
│  │   ├─ version.h                # schema_version 常量
│  │   ├─ log.h                    # 分级日志，输出到 stderr，不污染 stdout 的 JSON
│  │   └─ clock.h                  # 单调时钟、毫秒工具
│  ├─ scan/                        # 第一阶段：初筛
│  │   ├─ environment.h/.cpp       # /proc/cpuinfo、meminfo、os-release、uname
│  │   ├─ capabilities.h/.cpp      # root / perf_event_paranoid / btf / tracefs
│  │   ├─ procfs.h/.cpp            # /proc/[pid]/{stat,io,status,schedstat} 快照
│  │   ├─ perf_counters.h/.cpp     # perf_event_open 计数组
│  │   ├─ process_runner.h/.cpp    # fork/exec + go-pipe 暂停（两段共用）
│  │   ├─ metric_accumulator.h/.cpp# 差分、IPC、miss%、派生指标
│  │   ├─ rule_engine.h/.cpp       # 阈值 + 权重 → 瓶颈排序 + 探针建议
│  │   ├─ baseline_report.h/.cpp   # 聚合结构 + to_json
│  │   └─ scan_session.h/.cpp      # 串联上面所有东西
│  ├─ decision/                    # 决策层：建议 → 探针清单
│  │   ├─ probe_catalog.h/.cpp     # 探针白名单、参数范围、开销估算、能力要求
│  │   ├─ suggestion.h/.cpp        # 大模型输出契约 + 校验 + 拒绝项
│  │   ├─ probe_plan.h/.cpp        # 可挂载计划 + plan.json
│  │   └─ probe_planner.h/.cpp     # 融合算法（规则 ∪ LLM，再裁预算）
│  ├─ probe/                       # 第二阶段：eBPF 深挖
│  │   ├─ i_probe.h                # 探针插件接口
│  │   ├─ probe_manager.h/.cpp     # 生命周期、并发、失败隔离
│  │   ├─ cpu_hotspot_probe.cpp    # 必做
│  │   ├─ page_fault_probe.cpp     # 次选
│  │   ├─ block_io_probe.cpp       # 扩展
│  │   └─ sched_latency_probe.cpp  # 扩展
│  ├─ bpf/                         # 内核侧资源的 RAII 封装
│  │   ├─ bpf_object.h/.cpp        # bpf_object / bpf_link 生命周期
│  │   ├─ bpf_map.h                # 类型化 Map 读取 + 遍历
│  │   ├─ bpf_ringbuf.h/.cpp       # ring_buffer__new + 轮询
│  │   └─ bpf_loader.h/.cpp        # open/load/attach，BTF 校验
│  ├─ symbol/                      # 地址 → 函数/文件/行号 → 源码片段
│  │   ├─ i_symbol_resolver.h
│  │   ├─ addr2line_resolver.h/.cpp# MVP：批量喂 stdin
│  │   ├─ libdw_resolver.h/.cpp    # 进阶：原生 DWARF
│  │   ├─ perf_map_resolver.h/.cpp # Java 兼容分支
│  │   ├─ symbol_resolver_factory.h/.cpp
│  │   ├─ source_extractor.h/.cpp  # 读源文件截取片段 + LRU 缓存
│  │   └─ hotspot_aggregator.h/.cpp# 合并 per-CPU Map、排序 Top N、补源码
│  └─ report/
│      ├─ baseline_writer.h        # 原子写（tmp + rename）
│      └─ trace_report.h/.cpp      # 深挖结果聚合 + trace.json
├─ bpf/                            # BPF C 源码，clang -target bpf 单独编译
│  ├─ vmlinux.h                    # bpftool btf dump 生成，不入库
│  ├─ cpu_hotspot.bpf.c
│  ├─ page_fault.bpf.c
│  ├─ block_io.bpf.c
│  └─ sched_latency.bpf.c
├─ config/rules.json               # 阈值配置，可现场调，不用重编
├─ tests/                          # 规则与决策层的纯离线单测（不碰内核）
└─ docs/design/cpp-architecture.md # 本文
```

顶层 `CMakeLists.txt` 的平台分流：

```cmake
project(TraceRoot CXX)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_subdirectory(TraceRoot)          # 完整功能
else()
  add_subdirectory(TraceRoot)          # 只编 common/ + 一个 stub main，保证 IDE 不红
endif()
```

Linux 依赖（`TraceRoot/CMakeLists.txt`）：

```cmake
pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf>=1.0)
pkg_check_modules(LIBELF REQUIRED IMPORTED_TARGET libelf)
pkg_check_modules(ZLIB  REQUIRED IMPORTED_TARGET zlib)
pkg_check_modules(LIBDW IMPORTED_TARGET libdw)      # 可选，进阶用
pkg_check_modules(LIBCURL IMPORTED_TARGET libcurl)  # 可选，只有内置 LLM client 才需要
```

BPF 对象编译：

```cmake
# 每个 .bpf.c 生成一个 .bpf.o，运行时由 bpf_object__open_file 加载
add_custom_command(OUTPUT ${BPF_OBJ}
  COMMAND clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I${BPF_DIR} -c ${BPF_SRC} -o ${BPF_OBJ}
  DEPENDS ${BPF_SRC} ${BPF_DIR}/vmlinux.h)
```

> 说明：BPF 程序**不链进可执行文件**，编成 `.o` 留在 `build/bpf/` 下，用 `-D KERNSIGHT_BPF_DIR` 把路径编进去。好处是改探针逻辑不用重编整个 C++ 工程，现场调参也方便。

---

## 2. 公共基础设施

### 2.1 `Result<T>`（不要用 `std::expected`）

Ubuntu 22.04 默认 GCC 11，`<expected>` 要 C++23 才有。自己写 40 行，比拖 `tl::expected` 一个 header 更省事，也避免和 nlohmann 的异常风格打架。

```cpp
// common/result.h
enum class ErrCode { Ok, NotFound, PermissionDenied, Unsupported, Io, Parse, Timeout, Internal };

struct Error {
  ErrCode     code{ErrCode::Internal};
  std::string message;   // 给人看的
  std::string context;   // 给日志/JSON 的：哪个文件、哪个探针、哪个 errno
  static Error fromErrno(ErrCode c, std::string msg, std::string ctx);
};

template <class T>
class Result {
public:
  Result(T v) : ok_(true), value_(std::move(v)) {}
  Result(Error e) : ok_(false), error_(std::move(e)) {}
  bool ok() const { return ok_; }
  explicit operator bool() const { return ok_; }
  const T& value() const { return value_; }        // 调用前必须检查 ok()
  T& value() { return value_; }
  const Error& error() const { return error_; }
private:
  bool  ok_;
  T     value_{};
  Error error_{};
};

using Status = Result<std::monostate>;
```

约定：**内核资源、文件、解析一律返回 `Result`，不抛异常**；nlohmann 只在最外层 `try/catch` 一次，把 `json::exception` 转成 `ErrCode::Parse`。这样上层能写出「探针 A 失败 → 记录 warning → 继续探针 B」的分支。

### 2.2 `json_io.h`：契约只写一遍

所有 `to_json` / `from_json` 和字段名字面量集中在一对 header，禁止在 `.cpp` 里散落 `j["ipc"]`。这样 schema 演进时只有一处要改，而且 tests 可以直接对拍 golden JSON。

```cpp
// common/json_io.h
namespace tr::json_keys {
  constexpr auto kSchemaVersion = "schema_version";
  constexpr auto kTool          = "tool";
  constexpr auto kEnvironment   = "environment";
  constexpr auto kTarget        = "target";
  constexpr auto kMetrics       = "metrics";
  constexpr auto kAssessment    = "assessment";
  constexpr auto kProbes        = "probes";
  constexpr auto kHotspots      = "hotspots";
  constexpr auto kWarnings      = "warnings";
} // namespace

constexpr std::string_view kBaselineSchema = "kernsight.baseline/1.0";
constexpr std::string_view kSuggestionSchema = "kernsight.suggestion/1.0";
constexpr std::string_view kPlanSchema = "kernsight.plan/1.0";
constexpr std::string_view kTraceSchema = "kernsight.trace/1.0";
```

---

## 3. 第一阶段：初筛（`scan/`）

### 3.1 类一览

| 类 | 职责 | 关键点 |
|---|---|---|
| `EnvironmentInfo` | 硬件/OS/内核/能力快照 | 进程启动采一次，缓存；`to_json` 直接进报告 |
| `CapabilityChecker` | root、`perf_event_paranoid`、BTF、tracefs | 决定第二段能不能开，输出 `missing[]` 给人看 |
| `SystemSampler` | 整机级快照：`/proc/stat`、`meminfo`、`loadavg`、`vmstat`、`diskstats` | 与目标进程采集**完全不同源**；空载基线与运行期环境快照共用 |
| `collectIdleBaseline()` | 目标启动前约 1s 的整机空载负载（**自由函数，不是类**） | 自己不读文件，只驱动窗口 + 判污染，**不参与数值修正**（方案 §7.5） |
| `ProcFsReader` | 读 `/proc/<pid>/{stat,io,status,schedstat}` | 一次采样一个 `ProcSample`，无状态、可重复调用 |
| `PerfCounterGroup` | `perf_event_open` 计数组 | 组读、`inherit=1`、`TIME_ENABLED/RUNNING` 做多路复用缩放 |
| `ProcessRunner` | fork/exec，支持"暂停启动" | 两段共用，保证 `RunSpec` 指纹一致 |
| `MetricAccumulator` | 两次采样差分 → 派生指标 | IPC、cache miss%、CPU 利用率、缺页/秒 |
| `sampleWindow<T>` | 通用采集窗口（首尾快照、周期、超时、提前退出） | 模板，三处复用同一段控制流 |
| `CpuMeter` | CPU 时间差分归一化（整机 % / 进程核数） | 公式只写一遍，`Cores`/`Percent` 强类型防混用 |
| `RuleEngine` | 阈值 + 权重 → 瓶颈排序 + 探针建议 | 读 `config/rules.json`，纯函数，可单测 |
| `BaselineReport` | 全部结果的聚合体 | 唯一的 `to_json` 出口 |
| `ScanSession` | 编排：环境 → 空载 → 拉起 → 采样循环 → 收尾 | 主线程阻塞，内部起采样线程 |

### 3.2 核心接口

```cpp
// scan/procfs.h
struct ProcSample {
  int64_t  t_mono_ms{0};

  // /proc/<pid>/stat 的 utime/stime 是 clock ticks，需除 sysconf(_SC_CLK_TCK)
  uint64_t utime_ticks{0}, stime_ticks{0};
  uint64_t minflt{0}, majflt{0}, cminflt{0}, cmajflt{0};
  uint64_t vsize_bytes{0}, rss_pages{0};
  int32_t  num_threads{0};
  uint32_t last_cpu{0};
  int      exit_code{0};        // 已退出时的退出码，供 ScanSession 判断目标是否提前结束

  // /proc/<pid>/io
  uint64_t read_bytes{0}, write_bytes{0}, read_syscalls{0}, write_syscalls{0};

  // /proc/<pid>/status
  uint64_t vm_rss_bytes{0}, vm_hwm_bytes{0}, vm_swap_bytes{0};
  uint64_t voluntary_ctxt{0}, nonvoluntary_ctxt{0};
};

class ProcFsReader {
public:
  explicit ProcFsReader(pid_t pid);
  Result<ProcSample> sample() const;                 // 任一子文件读失败 → Error
  Result<std::vector<pid_t>> threads() const;        // /proc/<pid>/task
  double ticksToMs(uint64_t ticks) const;            // 缓存 _SC_CLK_TCK
private:
  pid_t pid_;
  long  clk_tck_;
};
```

```cpp
// scan/perf_counters.h
enum class HwEvent {
  Cycles, Instructions, CacheReferences, CacheMisses, Branches, BranchMisses,
  ContextSwitches, PageFaults,   // software 事件，普通权限可开
};

struct CounterSnapshot {
  std::vector<uint64_t> values;   // 与 open 时传入的顺序一致
  uint64_t time_enabled_ns{0};
  uint64_t time_running_ns{0};
  double   scale() const {         // 多路复用时把计数放大回真实值
    return time_running_ns ? double(time_enabled_ns) / double(time_running_ns) : 1.0;
  }
};

class PerfCounterGroup {
public:
  static Result<PerfCounterGroup> open(pid_t pid,
                                       const std::vector<HwEvent>& events,
                                       bool include_kernel);
  Result<CounterSnapshot> read() const;
  // 析构里 close(fd)；禁用拷贝，允许移动
  PerfCounterGroup(PerfCounterGroup&&) noexcept;
  ~PerfCounterGroup();

private:
  std::vector<int> fds_;    // group leader = fds_[0]，其余 PERF_FORMAT_GROUP
};
```

要点：

- 用 `PERF_FORMAT_GROUP | PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING`，**一次 read 读完整个组**，组内事件保证同窗口，IPC 才有意义。
- `inherit = 1` 覆盖目标自己 `fork` 出来的子进程（多线程是同一线程组，天然覆盖）。
- 硬件事件在 `perf_event_paranoid=2` 且非 root 时会 `EACCES`；`open()` 失败**不致命**：降级为只采 `/proc` 指标，在报告里写 `perf_available: false`，规则引擎自动去掉依赖 IPC/miss% 的规则。这是第一段最重要的降级点。

### 3.3 指标聚合

```cpp
// scan/metric_accumulator.h
struct ProcessMetrics {
  // 时间
  double   wall_ms{0};
  double   cpu_total_ms{0};          // utime+stime 差分
  double   avg_cores_used{0};        // cpu_total_ms / wall_ms
  // perf（可能为空）
  bool     perf_available{false};
  uint64_t cycles{0}, instructions{0}, cache_refs{0}, cache_misses{0};
  uint64_t branches{0}, branch_misses{0};
  double   ipc{0};
  double   cache_miss_pct{0};
  double   branch_miss_pct{0};
  // 内存 / IO / 调度
  uint64_t rss_peak_bytes{0};
  double   minflt_per_sec{0}, majflt_per_sec{0};
  uint64_t read_bytes{0}, write_bytes{0};
  double   involuntary_cs_per_sec{0}, voluntary_cs_per_sec{0};
  int32_t  threads_max{0};
};

class MetricAccumulator {
public:
  void onSample(const ProcSample& s);            // 每 100ms 一次
  void onCounters(const CounterSnapshot& c);
  Result<ProcessMetrics> finish() const;          // 差值 + 归一化
};
```

派生指标**只有一处计算**（`MetricAccumulator::finish`），规则引擎和 JSON 都读它，避免"报告里的 IPC 和规则判断用的 IPC 不一致"这种现场翻车。

### 3.4 规则引擎

规则要能现场调，所以放 JSON，不写死在 C++ 里：

```json
{
  "rules": [
    {
      "id": "cpu_cache_miss",
      "when": { "all": [
        { "metric": "ipc", "op": "<", "value": 1.8, "min_cores": 1.5 },
        { "metric": "cache_miss_pct", "op": ">", "value": 12.0 }
      ]},
      "bottleneck": "cpu",
      "score": 0.85,
      "evidence": "IPC={ipc:.2f} 偏低，cache miss={cache_miss_pct:.1f}% 偏高",
      "suggest_probe": "cpu_hotspot"
    },
    {
      "id": "mem_fault_pressure",
      "when": { "all": [
        { "metric": "majflt_per_sec", "op": ">", "value": 5.0 },
        { "metric": "rss_peak_bytes",  "op": ">", "value": 536870912 }
      ]},
      "bottleneck": "memory",
      "score": 0.7,
      "evidence": "major fault {majflt_per_sec:.1f}/s，峰值 RSS {rss_peak_bytes}",
      "suggest_probe": "page_fault"
    },
    {
      "id": "io_wait",
      "when": { "all": [ { "metric": "io_wait_pct", "op": ">", "value": 10.0 } ]},
      "bottleneck": "io",
      "score": 0.75,
      "evidence": "iowait {io_wait_pct:.1f}%",
      "suggest_probe": "block_io"
    },
    {
      "id": "sched_contention",
      "when": { "all": [
        { "metric": "involuntary_cs_per_sec", "op": ">", "value": 200 },
        { "metric": "avg_cores_used", "op": "<", "value": 1.0 }
      ]},
      "bottleneck": "sched",
      "score": 0.65,
      "evidence": "非自愿切换 {involuntary_cs_per_sec:.0f}/s 但仅用 {avg_cores_used:.2f} 核",
      "suggest_probe": "sched_latency"
    }
  ]
}
```

```cpp
// scan/rule_engine.h
struct BottleneckScore {
  std::string type;        // cpu | memory | io | sched
  double      score;       // 0..1
  double      confidence;  // 命中规则数 / 证据完整度
  std::vector<std::string> evidence;   // 已格式化好的人话，直接进 JSON
};

struct RuleOutcome {
  std::vector<BottleneckScore> ranked;              // 按 score 降序
  std::vector<std::string>     recommended_probes;  // 规则建议的探针 key
  std::vector<std::string>     hits;                // 命中的 rule id，便于审计
};

class RuleEngine {
public:
  static Result<RuleEngine> loadFromFile(const std::string& path);
  RuleOutcome evaluate(const EnvironmentInfo&, const ProcessMetrics&) const;
};
```

`evidence` 里直接是格式化后的句子（`"IPC=1.42 偏低，cache miss=18.3% 偏高"`）而不是裸数字，原因很实际：**大模型拿到人话比拿到裸字段更不容易胡编**，而且报告里可以原样引用。

### 3.5 时序（`ScanSession::run`）

```
main                      sampler thread            target process
 │
 ├─ EnvironmentInfo::collect()
 ├─ collectIdleBaseline(sys, 1000ms)
 ├─ ProcessRunner::startPaused(run_spec)  ──fork──▶ 阻塞在 go-pipe
 ├─ PerfCounterGroup::open(pid)                     （失败则降级，继续）
 ├─ 放行 go-pipe  ────────────────────────────────▶ execv(...)
 ├─ 启动采样线程 ────────▶ loop: 每 100ms ProcFsReader::sample()
 │                              + SystemSampler::sample()   # 运行期环境快照，4 次小文件读
 │                              push 到 MetricAccumulator / AmbientAccumulator
 ├─ waitpid(pid) 阻塞等待退出
 ├─ 通知采样线程停止，join
 ├─ PerfCounterGroup::read() 取最终计数
 ├─ MetricAccumulator::finish()
 ├─ RuleEngine::evaluate()
 └─ BaselineWriter::write("baseline.json")   # tmp + rename，防半截文件
```

关键点：采样线程只做"读文件 → 塞进队列"，所有计算在主线程 `finish()` 里做。这样没有锁竞争，也不会有"报告数值取决于最后一个采样线程什么时候跑"的不确定性。

### 3.6 `baseline.json` 契约

这是第一段唯一的交付物，也是大模型第一次调用的输入。字段设计原则：**带单位、带基准、带结论**。

```json
{
  "schema_version": "kernsight.baseline/1.0",
  "tool": { "name": "kernsight", "version": "0.1.0" },
  "scan_id": "scan-20261107T031500Z-7f3a",
  "created_at": "2026-11-07T11:15:00+08:00",
  "environment": {
    "os":       { "id": "ubuntu", "version_id": "22.04", "pretty": "Ubuntu 22.04.4 LTS" },
    "kernel":   { "release": "5.15.0-105-generic", "arch": "x86_64" },
    "cpu":      { "model": "Intel(R) Core(TM) i7-11800H", "logical_cores": 16,
                  "physical_cores": 8, "max_mhz": 4600, "numa_nodes": 1 },
    "memory":   { "total_bytes": 16777216000, "available_bytes": 9876543210 },
    "capabilities": {
      "is_root": true,
      "perf_event_paranoid": 2,
      "btf_available": true,
      "tracefs_mounted": true,
      "perf_events_available": true,
      "missing": []
    }
  },
  "idle_baseline": {
    "scope": "system",
    "window_ms": 1000,
    "samples": 10,
    "cpu": { "busy_pct": 3.4, "iowait_pct": 0.2, "steal_pct": 0.0 },
    "load_avg_1m": 0.31,
    "memory": { "used_pct": 41.2, "swap_used_pct": 0.0 },
    "disk": { "read_iops": 12.0, "write_iops": 4.0, "util_pct": 1.1 },
    "context_switches_per_sec": 812,
    "contention": { "level": "low", "flags": [] }
  },
  "ambient_during_run": {
    "scope": "system",
    "window_ms": 5012,
    "cpu": { "busy_pct": 4.1, "iowait_pct": 0.2, "steal_pct": 0.0 },
    "memory": { "used_pct": 42.0 },
    "contention": { "level": "low", "flags": [] }
  },
  "target": {
    "cmd": ["./bench", "--mode", "normal"],
    "cwd": "/home/dev/kernsight-demo",
    "pid": 12345,
    "exit_code": 0,
    "run_fingerprint": "sha256:9a1c...e7",   // cmd+cwd+env+affinity 的哈希，两次运行必须一致
    "wall_time_ms": 5012,
    "threads_max": 4
  },
  "metrics": {
    "scope": "process",
    "cpu": {
      "user_ms": 9420.0, "sys_ms": 118.0, "cpu_total_ms": 9538.0,
      "avg_cores_used": 1.90, "context_switches_per_sec": 412.0,
      "involuntary_cs_per_sec": 3.1
    },
    "perf": {
      "available": true, "scale": 1.0,
      "cycles": 18234567890, "instructions": 25902000000, "ipc": 1.42,
      "cache_references": 812340000, "cache_misses": 148900000, "cache_miss_pct": 18.3,
      "branches": 3210000000, "branch_misses": 131600000, "branch_miss_pct": 4.1
    },
    "memory": {
      "rss_peak_bytes": 214958080, "rss_avg_bytes": 198765432,
      "minor_faults_per_sec": 2140.0, "major_faults_per_sec": 0.2
    },
    "io": { "read_bytes": 0, "write_bytes": 0, "io_wait_pct": 0.2 },
    "sched": { "voluntary_cs_per_sec": 409.0, "avg_runqueue_wait_ms": null }
  },
  "assessment": {
    "primary_bottleneck": "cpu",
    "bottlenecks": [
      { "type": "cpu", "score": 0.85, "confidence": 0.9,
        "evidence": ["IPC=1.42 偏低（<1.8）", "cache miss=18.3%（>12%）"] },
      { "type": "memory", "score": 0.30, "confidence": 0.6,
        "evidence": ["peak RSS=205MB，major fault 0.2/s，未见压力"] }
    ],
    "recommended_probes": [
      { "probe": "cpu_hotspot", "priority": 1, "source": "rule",
        "reason": "规则 cpu_cache_miss 命中，需函数级热点验证遍历访存模式" }
    ],
    "rule_hits": ["cpu_cache_miss"]
  }
}
```

注意 `"avg_runqueue_wait_ms": null` —— 拿不到的值必须是 `null` 而不是 `0`，否则大模型会把"没测"读成"很好"。这条约定写进 `json_io.h` 的注释里，所有可选字段统一遵守。

### 3.7 空载基线 vs 目标运行采集：不是同一批指标

这是最容易想歪的一处：两者只是**维度分类的名字**相同（CPU / 内存 / IO / 调度），测的对象、数据源、字段、用途全都不同。

| | 空载基线（`idle_baseline`） | 目标运行采集（`metrics`） |
|---|---|---|
| 测量对象 | 整机 | 目标进程 + 其子进程 |
| 数据源 | `/proc/stat`、`meminfo`、`loadavg`、`vmstat`、`diskstats` | `/proc/<pid>/{stat,io,status,schedstat}` + `perf_event_open(pid)` |
| 粒度 | 1s 内 10 次差分 | 100ms 一次，整段运行 |
| 典型字段 | `cpu.busy_pct`、`iowait_pct`、`steal_pct`、`disk.util_pct` | `ipc`、`cache_miss_pct`、`majflt_per_sec`、进程 `read_bytes`、非自愿切换 |
| 回答的问题 | 这台机器现在干净吗？ | 目标程序的瓶颈在哪？ |
| 能否与另一侧相减 | **不能** | **不能** |

最硬的理由：空载窗口里**没有目标进程**，所以 `IPC`、`cache miss`、进程 IO 这些指标不是"测出来是 0"，而是**根本不存在**。反过来，整机的 `disk.util_pct` 是设备级吞吐占用，目标进程的 `read_bytes` 是进程级字节数，量纲不同，相减没有任何物理意义。

**但有一类指标确实是同一测法：CPU 时间比率。** 两者都是"两次读累计计数器，除以时间窗口"：

| 测量实例 | 分子 | 分母 | 输出单位 | 与谁可比 |
|---|---|---|---|---|
| `system@idle` | `/proc/stat` 的 Δ(busy) | Δt | `busy_pct`（占全部核的百分比） | `system@run` |
| `system@run`（`ambient_during_run`） | 同上 | Δt | `busy_pct` | `system@idle` |
| `process@run` | `/proc/<pid>/stat` 的 Δ(utime+stime+cutime+cstime) | Δt | `avg_cores_used`（核） | 只与自身、优化前后比 |

前两者**可比**：scope、公式、分母完全一致，差值是"目标带来的增量负载 + 其他噪声"。第三者**不可比**：单位是"核"而不是"占全机的百分比"——这正是报告里写 `avg_cores_used: 1.90` 而不写 `cpu_usage: 95%` 的原因，百分比的分母有歧义（一核的 95%？还是整机的 95%？）。用两种单位，从类型上就防止了误减。

所以设计上不是"空载探测器 + 负载探测器"，而是**一个 CPU 时间测量原语，三处实例化**：

```cpp
// scan/metric_primitives.h
// 第一层：通用采集窗口。三处共用同一段控制流（首尾快照、周期、超时、目标提前退出）
template <class Snapshot>
Result<Window<Snapshot>> sampleWindow(std::chrono::milliseconds total,
                                      std::chrono::milliseconds period,
                                      const std::function<Result<Snapshot>()>& source);

// 第二层：差分 + 强类型归一化。公式只写一遍，单位由类型保证
struct Cores   { double v{0}; };   // 1.90 核
struct Percent { double v{0}; };   // 34.0%

struct ProcCpuTimes { uint64_t utime, stime, cutime, cstime; };  // clock ticks
struct SysCpuTimes  { uint64_t user, nice, system, idle, iowait, irq, softirq, steal; };

Cores   processCores(const Window<ProcSample>&,   std::chrono::milliseconds dt);
Percent systemBusy  (const Window<SystemSample>&);

// 第三层：只有"运行时需要换实现"的地方才上接口
class ISymbolResolver { /* addr2line / libdw / perf-map 三选一 */ };
```

三处调用点因此都只有一行：

```cpp
auto idle    = sampleWindow<SystemSample>(1000ms,   100ms, [&]{ return sys.sample(); });
Percent idleBusy = systemBusy(idle);

auto ambient = sampleWindow<SystemSample>(runWindow, 100ms, [&]{ return sys.sample(); });
Percent ambBusy  = systemBusy(ambient);

auto proc    = sampleWindow<ProcSample>(runWindow, 100ms, [&]{ return procSource.sample(); });
Cores   used  = processCores(proc, runWindow);
```

**为什么测量层用模板、不用虚函数策略。** 测量算法是唯一的（累计计数差分），不存在运行时切换需求。如果做成 `ISampler` + 三个实现，就得把 `SystemSample` 和 `ProcSample` 塞进同一个基类或 `std::variant`，每个采样点多一次间接调用，单测还要 mock 三个类——换来零收益。虚接口留给真正有三份实现的符号解析层（`Addr2Line` / `libdw` / `perf-map`）。**抽象放在"有多个实现"的地方，不放在"有多个调用点"的地方。**

差异只有三处，全是工程细节而非概念差异：

- **分子**：整机是 `user+nice+system+irq+softirq+steal`，进程是 `utime+stime+cutime+cstime`。`guest` 已经含在 `user` 里，不能再加一遍（`/proc/stat` 的坑）；`iowait` 单独输出，不混进 busy。
- **分母**：整机是 `ncpu × Δt`，进程是 `Δt`（所以得到"核数"）。
- **生命周期**：进程退出后 `/proc/<pid>` 立刻消失，最后一段必须用 `wait4()` 的 `rusage.ru_utime/ru_stime`（含子进程时再用 `RUSAGE_CHILDREN`）补齐，否则永远丢尾巴；整机没有这个问题。
- **窗口长度**：整机空载固定 1s；进程是"目标活多久测多久"，2s 的演示程序和 30s 的服务不能用同一个采样周期。

perf 计数器则**只在进程 scope 有意义**（`perf_event_open(pid)`）；整机级计数技术上能开，但按方案 §7.5 不做校准，不引入。

所以空载基线只做三件事，不做第四件：

1. **污染判定**：机器本身就忙（`busy_pct > 20`）、IO 重（`iowait_pct > 5`）、被宿主抢占（`steal_pct > 2`）时，打 `contention.level = "high"` 标记，报告里注明"本次结论受外部负载干扰"，**但不改任何分数、不扣任何数值**。
2. **给大模型的环境注解**：模型需要知道"同样 18% 的 cache miss，在空载机器上是访存模式问题，在 90% 忙的机器上可能只是被挤出了缓存"。
3. **两次运行的可比性参照**：`scan` 与 `deep` 的空载基线都落盘，偏差过大时提示"环境变了，结论慎用"。

第 4 件事**不做**：数值扣减 / 多次采样平均 / 噪音扣除。方案 §7.5 已经明确砍掉，投入产出比不划算。

数据源具体读哪些文件，两边仍然分开（共享的是窗口与归一化，不是字段）：

```cpp
// scan/system_sampler.h
struct SystemSample {
  int64_t  t_mono_ms{0};
  // /proc/stat 聚合，差分后得 busy/iowait/steal
  uint64_t cpu_user{0}, cpu_nice{0}, cpu_system{0}, cpu_idle{0};
  uint64_t cpu_iowait{0}, cpu_irq{0}, cpu_softirq{0}, cpu_steal{0};
  // /proc/meminfo
  uint64_t mem_total_bytes{0}, mem_available_bytes{0};
  uint64_t swap_total_bytes{0}, swap_free_bytes{0};
  // /proc/vmstat
  uint64_t pgmajfault{0}, pswpin{0}, pswpout{0};
  // /proc/loadavg + /proc/diskstats 聚合
  double   load1{0};
  uint64_t disk_reads_done{0}, disk_writes_done{0}, disk_io_ticks_ms{0};
};

class SystemSampler {
public:
  static Result<SystemSampler> open();          // 打开失败 → 空载基线整体降级为 null
  Result<SystemSample> sample() const;
};

// scan/idle_baseline_collector.h
struct IdleBaseline {
  bool     available{false};
  int      samples{0};
  int      window_ms{0};
  double   cpu_busy_pct{0}, iowait_pct{0}, steal_pct{0};
  double   mem_used_pct{0}, swap_used_pct{0};
  double   read_iops{0}, write_iops{0}, disk_util_pct{0};
  double   context_switches_per_sec{0};
  std::string contention_level;   // "low" | "moderate" | "high"
  std::vector<std::string> flags; // {"host_cpu_busy","host_io_busy","vm_steal"}
};

// 自由函数，不是类：它不读任何文件，只驱动一个采样窗口 + 判污染
Result<IdleBaseline> collectIdleBaseline(SystemSampler&, std::chrono::milliseconds window);
```

`ScanSession` 的 100ms 循环里顺带调一次 `SystemSampler::sample()`（4 个小文件读，成本可忽略），得到 `ambient_during_run`。它比"运行前 1s"更能说明问题：**运行期间机器有没有被别的进程抢**，是判断"这次测量可不可信"的直接证据。`deep` 阶段也复用 `collectIdleBaseline()`，把 `ambient` 写进 `trace.json`。

**类归属：按"数据从哪来"分，不按"空载 / 非空载"分。** 空载和运行中是**运行阶段**，应该体现在 `ScanSession` 的调用顺序里，不是类层次里。

| 职责 | 归谁 | 数量 |
|---|---|---|
| 读整机文件（`/proc/stat`、`meminfo`、`loadavg`、`vmstat`、`diskstats`）并解析 | `SystemSampler` | 1 个类，**空载和运行中各调一次** |
| 读进程文件（`/proc/<pid>/{stat,io,status}`）并解析 | `ProcFsReader` | 1 个类，只在运行期用 |
| 驱动采样窗口（首尾快照、周期、超时、提前退出） | `sampleWindow<T>` | 1 个模板，两处共用 |
| 差分、归一化（CPU 核数 / busy%、IPC、miss%） | `CpuMeter`、`MetricAccumulator` | 静态函数，与数据源无关 |
| 决定"先空载、再拉起、再运行期采集、最后出报告" | `ScanSession` | 1 个类，唯一知道阶段顺序的地方 |

两项都不能合：

- **`SystemSampler` 和 `ProcFsReader` 合并不了**：路径、字段、失败模式全不同（整机没有 "/proc/<pid> 消失" 问题，进程没有 ncpu 分母），硬合只能写成 `if (mode == Idle)` 的拼贴类。
- **空载和运行中不能各写一个类**：那样 fork、窗口、差分、收尾都要写两遍，才是真正的重复。而且空载和运行中读的是**同一批整机文件**，本来就该是同一个类。

JSON 里所有指标块都带 `scope` 字段（`system` / `process`），任何报告、图表、Prompt 都必须先看 `scope` 再做比较——这是防止"拿整机 CPU 利用率去解释进程 IPC"这类错误的结构性约束。

---

## 4. 决策层：从"建议"到"开哪些 eBPF 程序"（`decision/`）

这是你说的第二段的核心，也是方案 §7.6 和大模型建议之间最容易打架的地方，所以单独成层。

### 4.1 为什么必须有这一层

三种做法都不行：

- **直接按大模型说的开**：模型可能编出不存在的探针名、给出 10000Hz 的采样率、把 4 个探针全开导致目标程序慢一倍。演示现场只要失手一次就没法解释。
- **纯 if-else 硬编码**：方案 §2.2 和 §7.6 已经自我批判过，本质是"AI 装样子"，答辩会被问穿。
- **完全不让模型参与**：用户（你）明确希望模型能"提建议决定开哪些"，而且模型的先验判断确实有价值（比如"低 CPU 高耗时更像锁竞争"）。

正解：**LLM 只能从白名单里选、只能在参数区间内调、只能"加"不能"减"，最终由规则 + 预算 + 能力三重闸门产出计划。** 决策结果每一行都带 `source`（rule / llm / rule+llm）和理由，可审计、可复现。

### 4.2 `ProbeCatalog`：探针白名单

探针是有限集合，写成代码里的静态表，同时导出成 `catalog.json` 给大模型当"可选项说明"（进 Prompt），两头同源。

```cpp
// decision/probe_catalog.h
struct ParamSpec {
  std::string name;
  json        default_value;
  json        min_value, max_value;   // 数值参数的钳制区间
  std::string unit;                   // "Hz" / "ms" / "frames"
  std::string doc;                    // 进 Prompt 的一句话说明
};

struct ProbeDescriptor {
  std::string key;                     // "cpu_hotspot"，LLM 只能输出这个
  std::string title;                   // "CPU 热点采样"
  std::string purpose;                 // 一句话给模型看
  std::vector<std::string> signals;    // {"cpu","cache"}，用于和瓶颈类型对齐
  std::vector<std::string> requires;   // {"perf_event_open","root"}
  double est_overhead_pct{0};          // 经验值，用于预算裁剪
  bool   mandatory_for_demo{false};    // cpu_hotspot = true，LLM 不得关闭
  bool   llm_enableable{true};         // false 表示只能规则/用户启用
  std::vector<ParamSpec> params;
};

class ProbeCatalog {
public:
  static const ProbeCatalog& instance();
  const ProbeDescriptor* find(std::string_view key) const;   // 未知 → nullptr
  const std::vector<ProbeDescriptor>& all() const;
  nlohmann::json toJsonForPrompt() const;                    // 塞进 LLM 的 catalog 段
};
```

初始目录：

| key | 事件来源 | 估开销 | 必做 | LLM 可开 | 规则对应信号 |
|---|---|---|---|---|---|
| `cpu_hotspot` | `PERF_COUNT_HW_CPU_CYCLES` 采样 + BPF | 2.0% | ✅ | 可（不能关） | cpu / cache / branch |
| `page_fault` | tracepoint `exceptions:page_fault_user` | 3.0% | ❌ | 可 | memory |
| `block_io` | tracepoint `block:block_rq_issue` / `block_rq_complete` | 1.5% | ❌ | 可 | io |
| `sched_latency` | tracepoint `sched:sched_switch` / `sched:sched_wakeup` | 1.5% | ❌ | 可 | sched |

### 4.3 `SuggestionBundle`：大模型输出的契约

模型输出**必须是这个结构**，多一个字段不管，少一个必填字段就整份拒收（退回规则结果，不中断流程）。

```cpp
// decision/suggestion.h
struct LlmSuggestion {
  std::string probe;                 // 必填，必须在 catalog 里
  int         priority_hint{5};      // 1..9，越小越优先
  json        params;                // 可选，键必须在 descriptor.params 里
  std::string rationale;             // 必填，为什么要开
};

struct SuggestionBundle {
  std::string schema_version;
  std::string based_on;              // 必须等于 baseline 的 scan_id，防串场
  std::string summary;               // 给报告用
  std::vector<LlmSuggestion> probes;
  std::vector<std::string> watch_points;
  json raw;                          // 原始 JSON 留档，便于复盘

  // 校验不通过不会让整份失败：未知探针、越界参数会被记入 rejected
  static Result<SuggestionBundle> parse(const nlohmann::json& j);
};
```

对应的 `suggestions.json`（大模型第一次调用的输出，交给 `kernsight plan`）：

```json
{
  "schema_version": "kernsight.suggestion/1.0",
  "based_on": "scan-20261107T031500Z-7f3a",
  "summary": "CPU 密集且 IPC 偏低、缓存未命中率高，疑似二维数组按列遍历导致 cache 失效；缺页与 IO 无压力。",
  "bottlenecks": [
    { "type": "cpu", "confidence": 0.82, "reason": "IPC 1.42 + cache miss 18.3%，符合缓存失效特征" },
    { "type": "memory", "confidence": 0.35, "reason": "RSS 稳定，major fault 接近 0，暂不成立" }
  ],
  "probes": [
    { "probe": "cpu_hotspot", "priority_hint": 1,
      "params": { "sample_freq_hz": 499, "max_stack_depth": 32 },
      "rationale": "需要函数级热点确认耗时是否集中在二维数组遍历函数" },
    { "probe": "page_fault", "priority_hint": 7,
      "params": { "sample_period": 1 },
      "rationale": "次选，若热点函数内未见异常再补测缺页" }
  ],
  "watch_points": ["检查 bench.cpp 内层循环是否按列访问", "确认 -O2 下编译器是否向量化"]
}
```

### 4.4 `ProbePlanner`：融合算法

```cpp
// decision/probe_planner.h
struct PlannerPolicy {
  double max_overhead_pct = 5.0;            // 总开销上限
  bool   allow_llm_enable = true;           // 允许 LLM 追加探针
  bool   allow_llm_disable_rule_probe = false; // 不允许 LLM 关掉规则命中的探针
  bool   allow_llm_param_override = true;
};

class ProbePlanner {
public:
  explicit ProbePlanner(const ProbeCatalog&, PlannerPolicy);
  // baseline 提供规则结果；suggestions 可为 nullptr（纯规则模式）
  ProbePlan build(const BaselineReport& baseline,
                  const SuggestionBundle* suggestions,
                  const Capabilities& caps) const;
};
```

`build()` 的六步（顺序不能换）：

1. **种子**：规则结果 `recommended_probes` 全部置为候选，`source=rule`，优先级取规则分。
2. **准入**：LLM 候选逐个查 `ProbeCatalog::find`。未知 → 进 `rejected`（`code=unknown_probe`），不报错。已知但 `llm_enableable=false` → `rejected`（`code=llm_not_allowed`）。
3. **参数钳制**：LLM 给的每个参数查 `ParamSpec`，超出 `[min,max]` 就 clamp 并记 warning；未知参数直接丢弃。**默认值永远来自 catalog，不来自 LLM。**
4. **能力过滤**：查 `requires` 是否被 `caps` 满足（root / perf_event / tracefs / kernel 版本）。不满足 → `enabled=false`，`reason=capability_missing:root`，并写进最终报告的 `warnings`。
5. **合并**：同 key 合并，`source` 变 `rule+llm`，优先级取更小的值，参数用 LLM 覆盖后的值（若策略允许）。
6. **预算裁剪**：按 `priority` 升序、`est_overhead_pct` 升序贪心装入，累计超过 `max_overhead_pct` 的候选 → `enabled=false`，`reason=overhead_budget`。`mandatory_for_demo` 的探针先占预算，永远不被裁掉。

第 6 步的取舍要显式写进日志和 `plan.json`，答辩时能指着说"模型还想开缺页探针，但预算只有 5%，所以裁掉了，这是为什么"。

`ProbePlan` 本身就是可执行文件，`deep` 子命令只认它，不再自己判断：

```cpp
// decision/probe_plan.h
struct ProbeSelection {
  std::string key;
  bool        enabled{false};
  int         priority{5};
  nlohmann::json params;         // 已钳制、已合并默认值
  std::string source;            // "rule" | "llm" | "rule+llm" | "user"
  std::string reason;            // 为什么开 / 为什么关
};

struct DroppedProbe { std::string key, code, detail; };

struct ProbePlan {
  std::string plan_id;
  std::string based_on_scan;     // 引用 baseline.scan_id
  std::string run_fingerprint;   // 必须与 baseline 一致，不一致直接拒绝执行
  nlohmann::json run;            // 第二次运行完全复用 baseline.target 的 cmd/cwd/env/affinity
  PlannerPolicy policy;
  std::vector<ProbeSelection> probes;
  std::vector<DroppedProbe>   dropped;
  std::vector<Warning>        warnings;

  nlohmann::json toJson() const;
  static Result<ProbePlan> fromJson(const nlohmann::json&);
  std::optional<ProbeSelection> find(std::string_view key) const;
};
```

`plan.json` 示例：

```json
{
  "schema_version": "kernsight.plan/1.0",
  "plan_id": "plan-20261107T031620Z-2b91",
  "based_on_scan": "scan-20261107T031500Z-7f3a",
  "run_fingerprint": "sha256:9a1c...e7",
  "run": { "cmd": ["./bench", "--mode", "normal"], "cwd": "/home/dev/kernsight-demo",
           "env": {}, "cpu_affinity": [2], "repeat": 1 },
  "policy": { "max_overhead_pct": 5.0, "llm_may_enable": true,
              "llm_may_disable_rule_probe": false },
  "probes": [
    { "key": "cpu_hotspot", "enabled": true, "priority": 1,
      "params": { "sample_freq_hz": 499, "max_stack_depth": 32, "pid_filter": true },
      "source": "rule+llm", "reason": "规则 cpu_cache_miss 命中；LLM 下调采样率至 499Hz 以控开销" },
    { "key": "page_fault", "enabled": false, "priority": 7,
      "params": {}, "source": "llm", "reason": "overhead_budget：加装后预计 5.0% > 上限 4.9%" }
  ],
  "dropped": [
    { "key": "page_fault", "code": "overhead_budget", "detail": "est 3.0% + 已有 2.0% = 5.0%" }
  ],
  "warnings": []
}
```

> **和方案 §7.6 的关系**：规则命中决定"必须开什么"（下限），LLM 只能决定"额外还想开什么、参数怎么调"（上限），并且被预算和能力两把闸门夹住。这样"AI 提建议决定开哪些探针"是真的，但不是"AI 说了算"。答辩时这句话可以直接讲。

---

## 5. 第二阶段：eBPF 深挖（`probe/` + `bpf/` + `symbol/`）

### 5.1 探针插件接口

四个探针的共同骨架：加载 BPF 对象 → 附着到 perf_event / tracepoint → 跑一段 → 收 Map → 转 JSON。差异只在"事件源、Map 结构、聚合逻辑"，所以用统一接口 + 模板方法，避免四份复制粘贴。

```cpp
// probe/i_probe.h
struct ProbeContext {
  pid_t                      pid{0};
  std::string                target_path;      // /proc/<pid>/exe，去符号化用
  ProbeSelection             selection;        // plan 中的条目，含钳制后的参数
  const ProbeDescriptor*     descriptor{nullptr};
  std::shared_ptr<ISymbolResolver> symbols;    // 可能为空（降级为只报地址）
  std::string                bpf_dir;          // -DKERNSIGHT_BPF_DIR
  std::atomic<bool>*         stop{nullptr};
  std::function<void(std::string)> warn;       // 非致命问题上报
};

struct ProbeStats {
  uint64_t samples{0};
  uint64_t lost{0};
  double   self_cpu_pct{0};
};

class IProbe {
public:
  virtual ~IProbe() = default;

  virtual std::string_view key() const = 0;

  virtual Status load()   = 0;   // bpf_object__open_file + load，失败带 errno
  virtual Status attach() = 0;   // perf_event / tracepoint 附着，返回 link
  virtual Status start()  = 0;   // 使能采样
  virtual Status stop()   = 0;   // 停止采样（可重复调用）
  virtual Result<nlohmann::json> collect() = 0;  // 读 Map → 聚合 → JSON 片段

  virtual ProbeStats stats() const = 0;
};
```

`ProbeManager` 只做四件事：按 plan 造探针、按序加载、统一 start/stop、逐个 collect 并**隔离失败**。

```cpp
// probe/probe_manager.h
class ProbeManager {
public:
  ProbeManager(const ProbeCatalog&, const std::string& bpf_dir);
  Result<nlohmann::json> run(const ProbePlan&, const RunSpec&);
private:
  std::vector<std::unique_ptr<IProbe>> build(const ProbePlan&, ProbeContext&);
  // 某个探针失败 → 记 warning，从结果里剔除，不影响其他探针
};
```

### 5.2 挂载时序：先挂探针，再 exec

方案 §5.2 写的是"预先挂载对应 eBPF 探针，第二次运行目标程序"。实现上不能"先跑起来再挂"——目标程序可能 200ms 就跑完关键阶段了。做法是复用 `ProcessRunner` 的 go-pipe：

```
parent                          child (pid = P)                kernel
 │
 ├─ fork ───────────────────────▶ 阻塞 read(pipe)
 ├─ 对每个 enabled 探针：
 │     load() → attach(pid=P) ───────────────────────────────▶ 链接已建立
 ├─ write(pipe, "go") ──────────▶ read 返回 → execv(target)
 ├─ waitpid 循环 + ringbuf 轮询                                BPF 程序开始出数
 ├─ 目标退出 → stop() 全部探针
 └─ collect() 逐个读 Map
```

因为 BPF 程序内部按 `pid == P` 过滤，attach 先于 exec 是安全的：exec 前后是同一个 tgid，不会漏掉 `main` 之前的初始化阶段（那往往正是演示程序的热身阶段，不能丢）。

多线程问题：目标可能在我 attach 之后才 `pthread_create`。所以 `cpu_hotspot` **不要按线程逐个 attach**，改成 `perf_event_open(pid=-1, cpu=i)` 每 CPU 一个系统级采样事件，BPF 里用 `bpf_get_current_pid_tgid() >> 32` 和 P 比对，不匹配直接返回。这样后创建的线程天然被覆盖，代价是别的进程的采样点也会进 BPF——但只是一个比较 + 返回，开销可忽略，比"维护线程列表 + 定时刷新"简单一个数量级。

### 5.3 四个探针的实现要点

| 探针 | 内核事件 | Map 结构 | 用户态聚合 | 5.15 兼容性 |
|---|---|---|---|---|
| `cpu_hotspot` | `perf_event_open(PERF_TYPE_HARDWARE, CPU_CYCLES, sample_freq=499)` + `BPF_PROG_TYPE_PERF_EVENT` | `HASH<u64 ip, u64 count>` + `STACK_TRACE`（可选） | 按 ip 降序；`symbol` 解析成函数 + 源码行；`hotspots[]` | ✅ 需 root 或 `perf_event_paranoid ≤ 1` |
| `page_fault` | tracepoint `exceptions:page_fault_user` | `HASH<u64 stack_id, u64 count>` + `STACK_TRACE` | 按用户栈聚合，区分 `minflt/majflt`（error_code bit 0） | ✅ |
| `block_io` | tracepoint `block:block_rq_issue` / `block_rq_complete` | `HASH<u32 dev, Hist>`（log2 延迟桶） | 每设备 p50/p95/p99 延迟 + IOPS | ✅ |
| `sched_latency` | tracepoint `sched:sched_wakeup` / `sched:sched_switch` | `HASH<u32 pid, Hist>`（等 CPU 时长） | 目标线程的 runqueue 等待直方图 | ✅ |

`cpu_hotspot` 的内核态最小实现（MVP 就这 20 行，先跑通再加栈）：

```c
// bpf/cpu_hotspot.bpf.c
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __type(key, __u64);      // ip
  __type(value, __u64);    // 采样计数
} ip_counts SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u32);    // 目标 tgid
} target SEC(".maps");

SEC("perf_event")
int on_cycles(struct bpf_perf_event_data *ctx) {
  __u32 key = 0;
  __u32 *tgid = bpf_map_lookup_elem(&target, &key);
  if (!tgid) return 0;
  if ((bpf_get_current_pid_tgid() >> 32) != *tgid) return 0;

  __u64 ip = PT_REGS_IP(&ctx->regs);
  __u64 *cnt = bpf_map_lookup_elem(&ip_counts, &ip);
  if (cnt) __sync_fetch_and_add(cnt, 1);
  else { __u64 one = 1; bpf_map_update_elem(&ip_counts, &ip, &one, BPF_NOEXIST); }
  return 0;
}
char LICENSE[] SEC("license") = "GPL";
```

> 采样型 perf 事件每 CPU 一个，`ip_counts` 是全局 Map，多 CPU 并发写同 key 用 `__sync_fetch_and_add` 保证不丢计数。Map 读取在 `collect()` 里做，`bpf_map_get_next_key` 遍历。

### 5.4 符号解析与源码片段

地址 → 源码是方案的差异化点，也是跌跟头最多的地方，所以接口先抽象、MVP 用 `addr2line` 兜底。

```cpp
// symbol/i_symbol_resolver.h
struct SymbolLocation {
  std::string function;     // 可能为空（stripped）
  std::string module;       // 目标 ELF 路径
  std::string file;         // 源文件绝对路径（DWARF 里的）
  uint32_t    line{0};
  bool        has_source{false};
  bool        inlined{false};
};

class ISymbolResolver {
public:
  virtual ~ISymbolResolver() = default;
  // 批量解析，避免 addr2line 每地址起一个进程
  virtual Result<std::vector<SymbolLocation>>
  resolveBatch(const std::vector<uint64_t>& addrs, const std::string& module) = 0;
  virtual std::string_view backendName() const = 0;   // "addr2line" / "libdw" / "perf-map"
};

// symbol/addr2line_resolver.h
class Addr2LineResolver final : public ISymbolResolver {
public:
  static Result<std::shared_ptr<Addr2LineResolver>> create();
  // 一次性 write 所有地址到 addr2line -f -C -i -e <module> 的 stdin，按行读回
  Result<std::vector<SymbolLocation>> resolveBatch(
      const std::vector<uint64_t>&, const std::string& module) override;
};

// symbol/symbol_resolver_factory.h
class SymbolResolverFactory {
public:
  // 有 DWARF → libdw/addr2line；只有符号表 → 函数级；有 perf-map → perf-map 分支
  static Result<std::shared_ptr<ISymbolResolver>>
  forTarget(const std::string& exe_path, pid_t pid);
};
```

`HotspotAggregator` 负责把颗粒度收拢成"给模型看的样子"：

```cpp
// symbol/hotspot_aggregator.h
class HotspotAggregator {
public:
  struct Options {
    int  top_n{10};
    int  snippet_context_lines{6};
    bool filter_runtime{false};   // Go 时过滤 runtime.*，Java 时过滤 interpreter stub
  };
  // 输入：ip -> 采样数；输出：带源码片段的 hotspots JSON 数组
  Result<nlohmann::json> build(const std::map<uint64_t, uint64_t>& ip_counts,
                               const std::string& module,
                               ISymbolResolver& resolver,
                               SourceSnippetExtractor& snippets,
                               const Options&) const;
};
```

`SourceSnippetExtractor` 要做三件事：路径不存在就返回 `has_source=false`（不报错）；按行号截取上下文；LRU 缓存已读文件（一个热点函数可能被调用上千次，不能每次都读盘）。

### 5.5 `trace.json` 契约

```json
{
  "schema_version": "kernsight.trace/1.0",
  "plan_id": "plan-20261107T031620Z-2b91",
  "run_fingerprint": "sha256:9a1c...e7",
  "ambient": { "scope": "system", "cpu_busy_pct": 4.3, "iowait_pct": 0.2,
               "contention": "low", "flags": [] },
  "target": { "pid": 12390, "exit_code": 0, "wall_time_ms": 4980 },
  "probes": {
    "cpu_hotspot": {
      "status": "ok",
      "sample_freq_hz": 499,
      "samples": 2491,
      "lost": 3,
      "hotspots": [
        {
          "rank": 1,
          "function": "matmul_col_major(int**, int**, int)",
          "module": "/home/dev/kernsight-demo/bench",
          "self_pct": 61.2,
          "samples": 1524,
          "source": {
            "available": true,
            "file": "/home/dev/kernsight-demo/bench.cpp",
            "line": 42,
            "start_line": 37,
            "snippet": "  for (int j = 0; j < N; ++j)\n    for (int i = 0; i < N; ++i)\n      c[i][j] += a[i][k] * b[k][j];"
          },
          "callers": [ { "function": "main", "pct": 100.0 } ]
        },
        {
          "rank": 2,
          "function": "std::vector<int, ...>::at(unsigned long)",
          "module": "/usr/lib/x86_64-linux-gnu/libstdc++.so.6",
          "self_pct": 8.4,
          "samples": 209,
          "source": { "available": false }
        }
      ]
    },
    "page_fault": { "status": "skipped", "reason": "overhead_budget" }
  },
  "overhead": { "self_cpu_pct": 1.4, "events_dropped": 3 },
  "symbol_backend": "addr2line",
  "warnings": []
}
```

`status` 只有四个值，`skipped` / `ok` / `failed` / `partial`，让上层不用猜。`source.available=false` 时**不要**塞空字符串或假行号，直接省略 `snippet`，提示上层"补 `-g` 重新编译"。

---

## 6. 线程模型与资源管理

| 阶段 | 线程 | 说明 |
|---|---|---|
| scan | 主线程 + 1 采样线程 | 采样线程只读 `/proc` 入队；主线程 `waitpid`，最后统一计算 |
| deep | 主线程 + 1 ringbuf 轮询线程 | 轮询线程读 ring buffer；Map 在 `stop()` 之后由主线程读 |
| 两段共用 | `waitpid` 在主线程 | 避免 SIGCHLD handler 与 waitpid 竞争 |

- 所有内核资源用 RAII：`PerfCounterGroup` 析构 `close(fd)`；`BpfObject` 析构 `bpf_object__close`；`BpfLink` 析构 `bpf_link__destroy`；`BpfRingBuffer` 析构 `ring_buffer__free`。**错误路径不写 `goto cleanup`**。
- 主线程阻塞在 `waitpid` 时，采样线程通过 `std::jthread` + `std::stop_token` 退出（C++20，项目已设 `CXX_STANDARD 20`）。没有 `jthread` 的编译器退化为 `std::thread` + `std::atomic<bool>`。
- `SIGINT` 处理只做一件事：把 `stop` 置位，让主循环走正常收尾路径，保证已采到的数据能落盘。演示时 `Ctrl-C` 不能丢数据。

## 7. 错误处理与降级矩阵

这张表决定了"演示现场出意外时还能不能讲下去"，比任何特性都重要：

| 故障 | 检测点 | 行为 | 报告里写什么 |
|---|---|---|---|
| 非 root，硬件事件打不开 | `PerfCounterGroup::open` → `EACCES` | 只采 `/proc`，规则自动丢弃依赖 IPC/miss% 的规则 | `perf.available=false`，`warnings[].code=perf_denied` |
| 目标程序 stripped | `SymbolResolverFactory` 找不到 DWARF | 退化为函数级（甚至地址级） | `symbol_backend=addr2line`，`source.available=false`，提示补 `-g` |
| 某个探针 load 失败 | `IProbe::load` | 该探针 `status=failed`，其他照常 | `failed_reason` 原样带 errno 和 libbpf 的 `libbpf_strerror` |
| 未知探针名 / 参数越界（LLM） | `ProbePlanner` 第 2、3 步 | 拒绝该条，记 `dropped[]`，不中断 | `dropped[].code=unknown_probe` / `param_clamped` |
| 两次运行指纹不一致 | `plan.run_fingerprint != baseline.run_fingerprint` | 拒绝执行 `deep`，返回错误 | 明确提示"参数变了，结论不可比" |
| 内核版本过低 | `CapabilityChecker` | 对应探针 `enabled=false`，理由 `kernel<5.8` | 启动即提示，不等到 attach 才炸 |
| LLM 输出不是合法 JSON | `SuggestionBundle::parse` | 整份拒收，退回纯规则计划 | `warnings[].code=llm_parse_failed`，附原始响应前 200 字符 |

## 8. 类图（精简）

```
                    ┌──────────────────────────────┐
                    │         main.cpp             │
                    │  scan | plan | deep | diagnose│
                    └──────────┬───────────────────┘
             ┌─────────────────┼──────────────────────┐
             ▼                 ▼                      ▼
      ┌────────────┐   ┌────────────────┐    ┌────────────────┐
      │ ScanSession│   │  ProbePlanner  │    │  ProbeManager  │
      └─────┬──────┘   └───────┬────────┘    └───────┬────────┘
            │                  │                     │
  ┌─────────┼──────────┐       │              ┌──────┴───────┐
  ▼         ▼          ▼       ▼              ▼              ▼
Environment Process  Rule  ProbeCatalog   IProbe        BpfLoader
  Info     Runner   Engine  Suggestion     ├ CpuHotspot  BpfObject
    │         │       │      ProbePlan      ├ PageFault   BpfMap
    ▼         ▼       ▼         │           ├ BlockIo     BpfRingBuf
Capability ProcFs  Baseline     │           └ SchedLatency
Checker   Reader   Report       │                  │
                │               │                  ▼
                ▼               ▼           HotspotAggregator
        MetricAccumulator  ProbePlan              │
                │                  │        ISymbolResolver
                ▼                  ▼        ├ Addr2Line
        PerfCounterGroup      Baseline       ├ Libdw
                              Writer         └ PerfMap
```

依赖方向严格单向：`scan → common`、`decision → common + scan`（只读 `BaselineReport`）、`probe → decision + symbol + bpf`、`main → 全部`。`probe` 不反向依赖 `scan` 的运行态，只读 JSON，这样"两次运行"天然解耦。

## 9. 与两周排期的对应

| 天 | 交付 | 本设计中的类 |
|---|---|---|
| 1—2 | 能拉起目标并输出 `baseline.json` | `ProcessRunner`、`ProcFsReader`、`EnvironmentInfo`、`MetricAccumulator`、`ScanSession`、`BaselineWriter` |
| 3 | 指标 → 探针清单 | `RuleEngine`、`ProbeCatalog`、`SuggestionBundle`、`ProbePlanner`、`plan.json` |
| 4—5 | 函数级热点 | `BpfLoader`、`BpfMap`、`CpuHotspotProbe`、`HotspotAggregator`、`Addr2LineResolver` |
| 6—7 | 无界面全链路 | `ProbeManager`、`SourceSnippetExtractor`、`TraceReport` + `kernsight diagnose` |
| 8—9 | 报告 | （LLM 侧，C++ 只提供 JSON 与 `--suggestions` 入口） |
| 10—11 | 界面 | Qt 用 `QProcess` 调子命令，不新增 C++ 类 |
| 12 | 演示联调 | 全部 + `config/rules.json` 调参 |
| 13—14 | 异常与文档 | 第 7 节降级矩阵逐条实测 |

第 7 天硬检查点正好等于：`scan → plan（含 LLM 建议）→ deep（cpu_hotspot）→ trace.json + 源码片段` 跑通，其余三个探针是空实现也能交付。

## 10. 需要你拍板的四个点

1. **LLM 调用放哪**：推荐放在 C++ 之外（Qt 或脚本），C++ 只吃 `suggestions.json`。好处是 root 进程不联网、离线可演示、换模型不用重编。如果你坚持单二进制，我加 `ILlmClient` + `HttpLlmClient`（libcurl），但建议默认关。
2. **LLM 能否关掉规则命中的探针**：当前设计是「不能」，`allow_llm_disable_rule_probe=false`。这最符合方案 §7.6，也最稳。
3. **深挖是"第二次运行"还是"attach 到已在跑的进程"**：文档写的是第二次运行，本设计按两跑一致（`run_fingerprint`）实现。如果现场想演示"attach 到正在运行的服务"，需要额外支持 `--pid`，`ProcessRunner` 换成直接使用外部 pid，其余不变。
4. **演示内核固定 5.15**：所有探针按 5.15 的 BTF/tracepoint 写；低于 5.8 直接禁用 eBPF 分支，只留初筛。

---

**下一步建议**：先按第 3 节把 `scan` 的类骨架和 `baseline.json` 落出来（不碰 BPF，一天能出可运行版本），然后用一份手写的 `suggestions.json` 把 `ProbePlanner` 跑通、对拍 `plan.json`。这两步做完，第二段就只剩"按 plan 开探针"这一件机械工作了。
