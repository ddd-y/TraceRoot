#include "file_llm_client.h"

#include <utility>

#include "../common/fs.h"
#include "../common/json_io.h"

namespace tr {

FileLlmClient::FileLlmClient(std::string suggestionPath, std::string reportPath)
    : suggestionPath_(std::move(suggestionPath)), reportPath_(std::move(reportPath)) {}

Result<nlohmann::json> FileLlmClient::analyzeBaseline(const nlohmann::json& baseline) {
  if (!suggestionPath_.empty()) {
    auto text = readWholeFile(suggestionPath_);
    if (text) return nlohmann::json::parse(text.value(), nullptr, false);
    if (text.error().code != ErrCode::NotFound) return text.error();
  }
  return nlohmann::json{
      {"schema_version", std::string(kSuggestionSchema)},
      {"based_on", baseline.value("scan_id", "")},
      {"summary", "no llm (file stub)"},
      {"probes", nlohmann::json::array()},
  };
}

Result<nlohmann::json> FileLlmClient::generateReport(const nlohmann::json& trace) {
  const auto planId = trace.value("plan_id", "");
  nlohmann::json placeholder = {
      {"schema_version", std::string(kReportSchema)},
      {"plan_id", planId},
      {"status", "placeholder"},
      {"summary", "no llm (file stub)"},
  };
  if (!reportPath_.empty()) {
    auto text = readWholeFile(reportPath_);
    if (text) {
      auto report = nlohmann::json::parse(text.value(), nullptr, false);
      if (report.is_object() && !planId.empty() && report.contains("plan_id") &&
          report["plan_id"] == planId && report.contains("schema_version") &&
          report["schema_version"] == std::string(kReportSchema)) return report;
      placeholder["summary"] = "report fixture does not match the current plan or report schema";
    } else if (text.error().code != ErrCode::NotFound) {
      return text.error();
    }
  }
  return placeholder;
}

} // namespace tr
