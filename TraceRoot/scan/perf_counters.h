#pragma once

#include <cstdint>
#include <vector>

#include "../common/result.h"

namespace tr {

enum class HwEvent {
  Cycles,
  Instructions,
  CacheReferences,
  CacheMisses,
  Branches,
  BranchMisses,
  ContextSwitches,   // software
  PageFaults,        // software
};

struct CounterSnapshot {
  std::vector<uint64_t> values;    // 与 open 顺序一致（已按 scale 缩放）
  uint64_t time_enabled_ns{0};
  uint64_t time_running_ns{0};

  double scale() const {
    return time_running_ns ? double(time_enabled_ns) / double(time_running_ns) : 1.0;
  }
};

// 直接调 perf_event_open 的计数组（非命令行封装）。
// 组读一次读完，保证 IPC 等比率来自同一时间窗口；inherit=1 覆盖子进程。
class PerfCounterGroup {
public:
  static Result<PerfCounterGroup> open(pid_t pid,
                                       const std::vector<HwEvent>& events,
                                       bool include_kernel);

  Status enable();    // PERF_EVENT_IOC_ENABLE（组）
  Status disable();   // PERF_EVENT_IOC_DISABLE（组）
  Result<CounterSnapshot> read() const;

  bool valid() const { return !fds_.empty(); }

  PerfCounterGroup() = default;
  PerfCounterGroup(PerfCounterGroup&&) noexcept;
  PerfCounterGroup& operator=(PerfCounterGroup&&) noexcept;
  PerfCounterGroup(const PerfCounterGroup&) = delete;
  PerfCounterGroup& operator=(const PerfCounterGroup&) = delete;
  ~PerfCounterGroup();

private:
  std::vector<int> fds_;   // fds_[0] 为 group leader
};

} // namespace tr
