#pragma once

// 融合算法：规则结果 ∪ LLM 建议 → 白名单校验 → 参数钳制 → 能力过滤 → 预算裁剪 → ProbePlan。
// 决策权在规则 + 预算 + 能力，LLM 只"加"不"减"，保证可审计、可复现。

#include <nlohmann/json.hpp>

#include "../common/result.h"
#include "probe_catalog.h"
#include "probe_plan.h"
#include "suggestion.h"

namespace tr {

struct PlannerPolicy {
  double max_overhead_pct{5.0};
  bool   allow_llm_enable{true};
  bool   allow_llm_disable_rule_probe{false};   // LLM 不得关闭规则命中的探针
  bool   allow_llm_param_override{true};
};

class ProbePlanner {
public:
  explicit ProbePlanner(PlannerPolicy policy = {});

  // suggestions 可为空。分阶段深挖使用当前进程的能力，其他调用默认沿用 baseline。
  ProbePlan build(const nlohmann::json& baseline, const SuggestionBundle* suggestions,
                  const nlohmann::json* runtimeCapabilities = nullptr) const;

private:
  PlannerPolicy policy_;
  const ProbeCatalog& catalog_;
};

} // namespace tr
