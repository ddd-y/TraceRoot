#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <unistd.h>

#include "../common/json_io.h"
#include "../common/result.h"
#include <nlohmann/json.hpp>
#include "environment.h"
#include "idle_baseline.h"
#include "live_process.h"
#include "metric_accumulator.h"
#include "process_runner.h"
#include "rule_engine.h"

namespace tr {

struct TargetReport {
  std::vector<std::string> cmd;
  std::string cwd;
  pid_t  pid{0};
  int    exit_code{0};
  std::string run_fingerprint;
  double wall_time_ms{0};
  std::optional<int32_t> threads_max;
  std::optional<ProcessIdentity> process_identity;

  nlohmann::json toJson() const;
};

// cmd+cwd+env+affinity 的哈希，两次运行必须一致才可比
std::string computeRunFingerprint(const RunSpec& spec);

struct BaselineReport {
  std::string scan_id;
  std::string created_at;

  EnvironmentInfo     environment;
  SystemWindowSummary idle_baseline;
  SystemWindowSummary ambient_during_run;
  TargetReport        target;
  ProcessMetrics      metrics;
  RuleOutcome         assessment;
  std::vector<std::string> warnings;

  nlohmann::json toJson() const;
  Status writeTo(const std::string& path) const;   // 原子写（tmp + rename）
};

} // namespace tr
