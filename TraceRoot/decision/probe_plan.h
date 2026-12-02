#pragma once

// 可执行计划（plan.json）：ProbePlanner 融合规则 + LLM 建议后产出，deep 阶段只认它。

#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "../common/result.h"

namespace tr {

struct ProbeSelection {
  std::string    key;
  bool           enabled{false};
  int            priority{5};
  nlohmann::json params;      // 已钳制、已补默认值
  std::string    source;      // "rule" | "llm" | "rule+llm" | "fallback"
  std::string    reason;      // 为什么开 / 为什么关
};

struct DroppedProbe {
  std::string key;
  std::string code;    // unknown_probe / llm_not_allowed / capability_missing / overhead_budget
  std::string detail;
};

struct ProbePlan {
  std::string plan_id;
  std::string based_on_scan;          // 引用 baseline.scan_id
  std::vector<ProbeSelection> probes;
  std::vector<DroppedProbe> dropped;
  std::vector<std::string> warnings;

  nlohmann::json toJson() const;
  static Result<ProbePlan> fromJson(const nlohmann::json& j);
  std::vector<std::string> enabledKeys() const;
};

} // namespace tr
