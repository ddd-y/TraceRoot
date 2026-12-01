#pragma once

#include <cstdint>

#include "../common/result.h"

namespace tr {

// 整机级一次快照。与 ProcSample（进程级）完全不同的数据源，勿混用。
struct SystemSample {
  int64_t t_mono_ms{0};

  // /proc/stat：聚合 "cpu" 行（8 个字段）+ "ctxt" 行
  uint64_t cpu_user{0}, cpu_nice{0}, cpu_system{0}, cpu_idle{0};
  uint64_t cpu_iowait{0}, cpu_irq{0}, cpu_softirq{0}, cpu_steal{0};
  uint64_t ctxt{0};

  // /proc/meminfo（字节）
  uint64_t mem_total_bytes{0}, mem_available_bytes{0};
  uint64_t swap_total_bytes{0}, swap_free_bytes{0};

  // /proc/vmstat
  uint64_t pgmajfault{0}, pswpin{0}, pswpout{0};

  // /proc/loadavg
  double load1{0};

  // /proc/diskstats（聚合，跳过 loop/ram/zram/dm）
  uint64_t disk_reads_done{0}, disk_writes_done{0};
  uint64_t disk_io_ticks_ms{0};
  uint64_t disk_sectors_read{0}, disk_sectors_written{0};
};

class SystemSampler {
public:
  SystemSampler() = default;

  // open = 校验关键文件可读一次；失败即返回错误（用于早期发现环境问题）
  static Result<SystemSampler> open();

  Result<SystemSample> sample() const;
};

} // namespace tr
