#pragma once

#include <cstdint>
#include <optional>

#include "../common/result.h"
#include "baseline_report.h"
#include "metric_accumulator.h"
#include "perf_counters.h"
#include "procfs.h"
#include "process_runner.h"
#include "rule_engine.h"
#include "system_sampler.h"

namespace tr {

struct ScanOptions {
  RunSpec target;
  int  sample_period_ms{100};
  int  idle_baseline_ms{1000};
  bool use_perf{true};
  std::string rules_path{"config/rules.json"};
};

// 第一阶段编排：环境 → 空载 → 拉起 → 运行期采集 → 规则 → 报告
class ScanSession {
public:
  explicit ScanSession(ScanOptions opts);

  Result<BaselineReport> run();
  Result<BaselineReport> observe(pid_t pid, std::chrono::milliseconds duration,
                                 std::optional<uint64_t> expectedStartTime = std::nullopt);

private:
  ScanOptions opts_;
};

} // namespace tr
