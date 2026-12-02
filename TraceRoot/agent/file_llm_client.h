#pragma once

// 文件桩：从磁盘文件读 LLM 返回的 JSON，便于离线联调（没有真实 LLM 也能跑通全流程）。
// - analyzeBaseline 读 suggestionPath_
// - generateReport   读 reportPath_
// 未指定文件时返回绑定本次编号的空建议和占位报告。

#include <string>

#include "llm_client.h"

namespace tr {

class FileLlmClient : public ILlmClient {
public:
  FileLlmClient(std::string suggestionPath = {}, std::string reportPath = {});

  Result<nlohmann::json> analyzeBaseline(const nlohmann::json& baseline) override;
  Result<nlohmann::json> generateReport(const nlohmann::json& trace) override;

private:
  std::string suggestionPath_;
  std::string reportPath_;
};

} // namespace tr
