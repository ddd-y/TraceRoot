#pragma once

// LLM / Agent 的抽象接口。真正的实现（HTTP 调用 / Python agent）由别人来写，
// 这里只定义 C++ 侧需要的两个调用点 + JSON 契约。

#include <nlohmann/json.hpp>

#include "../common/result.h"

namespace tr {

class ILlmClient {
public:
  virtual ~ILlmClient() = default;

  // 第一次调用：输入 baseline.json（初筛指标），输出 suggestions.json（瓶颈判断 + 建议探针）。
  // 契约详见 AGENT_TODO.md。
  virtual Result<nlohmann::json> analyzeBaseline(const nlohmann::json& baseline) = 0;

  // 第二次调用：输入 trace.json（探针采集结果），输出 report.json（最终诊断报告）。
  virtual Result<nlohmann::json> generateReport(const nlohmann::json& trace) = 0;
};

} // namespace tr
