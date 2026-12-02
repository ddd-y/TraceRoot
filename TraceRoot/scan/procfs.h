#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <unistd.h>

#include "../common/result.h"

namespace tr {

// 目标进程一次快照（/proc/<pid>/...）。
struct ProcSample {
  int64_t t_mono_ms{0};

  // /proc/<pid>/stat（clock ticks，除以 sysconf(_SC_CLK_TCK) 转秒）
  uint64_t utime_ticks{0}, stime_ticks{0}, cutime_ticks{0}, cstime_ticks{0};
  uint64_t minflt{0}, cminflt{0}, majflt{0}, cmajflt{0};
  uint64_t start_time_ticks{0};                   // /proc/<pid>/stat 字段 22
  uint64_t vsize_bytes{0}, rss_pages{0};
  int32_t  num_threads{0};
  uint32_t last_cpu{0};

  // /proc/<pid>/io
  std::optional<uint64_t> read_bytes, write_bytes;
  uint64_t read_syscalls{0}, write_syscalls{0};

  // /proc/<pid>/status
  uint64_t vm_rss_bytes{0}, vm_hwm_bytes{0}, vm_swap_bytes{0};
  std::optional<uint64_t> voluntary_ctxt, nonvoluntary_ctxt;
};

class ProcFsReader {
public:
  explicit ProcFsReader(pid_t pid);

  Result<ProcSample> sample() const;

  // /proc/<pid>/task 下的线程号
  Result<std::vector<pid_t>> threads() const;

  pid_t pid() const { return pid_; }
  long  clkTck() const { return clk_tck_; }
  double ticksToMs(uint64_t ticks) const { return double(ticks) * 1000.0 / double(clk_tck_); }

private:
  pid_t pid_;
  long  clk_tck_;
};

} // namespace tr
