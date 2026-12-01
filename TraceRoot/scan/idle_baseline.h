#pragma once

#include <chrono>
#include <string>
#include <vector>

#include "../common/result.h"
#include <nlohmann/json.hpp>
#include "cpu_meter.h"
#include "system_sampler.h"

namespace tr {

// 一段系统窗口的汇总（空载基线与运行期环境共用同一结构，scope 区分）
struct SystemWindowSummary {
  std::string scope{"system"};
  bool        available{false};
  int         samples{0};
  double      window_ms{0};

  double busy_pct{0}, iowait_pct{0}, steal_pct{0};
  double mem_used_pct{0}, swap_used_pct{0};
  double read_iops{0}, write_iops{0}, disk_util_pct{0};
  double context_switches_per_sec{0};

  std::string              contention_level;   // "low" | "moderate" | "high"
  std::vector<std::string> flags;              // {"host_cpu_busy","host_io_busy","vm_steal"}

  nlohmann::json toJson() const;
};

// 由采样窗口汇总（不含任何文件读取，纯函数）
SystemWindowSummary summarizeWindow(const Window<SystemSample>& w);

// 空载基线：约 1s 的整机窗口（自由函数，不是类：它不读文件，只驱动窗口 + 判污染）
Result<SystemWindowSummary> collectIdleBaseline(SystemSampler& sys,
                                                std::chrono::milliseconds window);

} // namespace tr
