#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "../third_party/nlohmann/json.hpp"
#include "cpu_meter.h"
#include "perf_counters.h"

namespace tr {

// 进程级派生指标（scope = process）。与整机的 SystemWindowSummary 量纲不同，勿混用。
struct ProcessMetrics {
  double wall_ms{0};
  std::optional<double> user_ms, sys_ms, cpu_total_ms, avg_cores_used;

  bool perf_available{false};
  uint64_t cycles{0}, instructions{0}, cache_refs{0}, cache_misses{0};
  uint64_t branches{0}, branch_misses{0};
  std::optional<double> ipc, cache_miss_pct, branch_miss_pct;

  std::optional<uint64_t> rss_peak_bytes, read_bytes, write_bytes;
  std::optional<double> minflt_per_sec, majflt_per_sec, voluntary_cs_per_sec, involuntary_cs_per_sec;
  std::optional<int32_t> threads_max;
  int stat_samples{0}, io_samples{0}, sched_samples{0};

  nlohmann::json toJson() const;
};

// 累加进程快照流，finish() 时做差分。
class MetricAccumulator {
public:
  void onSample(const ProcSample& s);

  // wall_ms：目标运行时长；ru_* 用于退出后补 CPU 时间（可选，优先于 /proc 差分）
  ProcessMetrics finish(double wall_ms,
                        std::optional<int64_t> ru_utime_us = std::nullopt,
                        std::optional<int64_t> ru_stime_us = std::nullopt) const;

private:
  Window<ProcSample> stat_, io_, sched_;
  uint64_t   rss_peak_pages_{0};
  uint64_t   vm_hwm_bytes_{0};
  int32_t    threads_max_{0};
};

// 把 perf 计数映射进 metrics（按 events 顺序，内部已做 scale）
void applyPerfCounters(ProcessMetrics& m,
                       const CounterSnapshot& snap,
                       const std::vector<HwEvent>& events);

} // namespace tr
