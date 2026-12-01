#pragma once

// LLM 第一次调用的返回契约（suggestions.json）：
//   LLM 读 baseline.json，输出瓶颈判断 + 建议启用的探针。
// 由 Python Agent 生成，C++ 解析（SuggestionBundle::parse），再做白名单/参数/能力校验。

#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "../common/result.h"

namespace tr {

struct LlmSuggestion {
  std::string    probe;          // 必须在 ProbeCatalog 白名单里
  int            priority_hint{5}; // 1..9，越小越优先
  nlohmann::json params;         // 可选，键必须在 descriptor.params 里
  std::string    rationale;      // 为什么开
};

struct SuggestionBundle {
  std::string schema_version;
  std::string based_on;          // 应等于 baseline.scan_id
  std::string summary;           // 给报告用的一句话
  std::vector<LlmSuggestion> probes;
  std::vector<std::string> watch_points;
  nlohmann::json raw;            // 原始 JSON 留档

  static Result<SuggestionBundle> parse(const nlohmann::json& j);
};

} // namespace tr
