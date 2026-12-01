#include "file_llm_client.h"

#include <utility>

#include "../common/fs.h"
#include "../common/json_io.h"

namespace tr {

FileLlmClient::FileLlmClient(std::string suggestionPath, std::string reportPath)
    : suggestionPath_(std::move(suggestionPath)), reportPath_(std::move(reportPath)) {}

Result<nlohmann::json> FileLlmClient::analyzeBaseline(const nlohmann::json& baseline) {
  (void)baseline;
  auto text = readWholeFile(suggestionPath_);
  if (!text) {
    // 没有 suggestions 文件 → 空建议（退化为纯规则模式）
    return nlohmann::json{
        {"schema_version", std::string(kSuggestionSchema)},
        {"summary", "no llm (file stub)"},
        {"probes", nlohmann::json::array()},
    };
  }
  try {
    return nlohmann::json::parse(text.value());
  } catch (const std::exception& e) {
    return Error::make(ErrCode::Parse, std::string("parse suggestions: ") + e.what(), suggestionPath_);
  }
}

Result<nlohmann::json> FileLlmClient::generateReport(const nlohmann::json& trace) {
  (void)trace;
  auto text = readWholeFile(reportPath_);
  if (!text) {
    return nlohmann::json{
        {"schema_version", "kernsight.report/1.0"},
        {"status", "placeholder"},
        {"summary", "no llm (file stub)"},
    };
  }
  try {
    return nlohmann::json::parse(text.value());
  } catch (const std::exception& e) {
    return Error::make(ErrCode::Parse, std::string("parse report: ") + e.what(), reportPath_);
  }
}

} // namespace tr
