#pragma once

// 所有 to_json / from_json 的字段名字面量与 schema 版本集中在这里，禁止在 .cpp 里散落 "ipc" 这种裸字符串。

#include <string_view>

namespace tr::json_keys {

inline constexpr std::string_view kSchemaVersion = "schema_version";
inline constexpr std::string_view kTool          = "tool";
inline constexpr std::string_view kEnvironment   = "environment";
inline constexpr std::string_view kIdleBaseline  = "idle_baseline";
inline constexpr std::string_view kAmbient       = "ambient_during_run";
inline constexpr std::string_view kTarget        = "target";
inline constexpr std::string_view kMetrics       = "metrics";
inline constexpr std::string_view kAssessment    = "assessment";
inline constexpr std::string_view kProbes        = "probes";
inline constexpr std::string_view kHotspots      = "hotspots";
inline constexpr std::string_view kWarnings      = "warnings";
inline constexpr std::string_view kScope         = "scope";

} // namespace tr::json_keys

namespace tr {

inline constexpr std::string_view kBaselineSchema   = "kernsight.baseline/1.0";
inline constexpr std::string_view kSuggestionSchema = "kernsight.suggestion/1.0";
inline constexpr std::string_view kPlanSchema       = "kernsight.plan/1.0";
inline constexpr std::string_view kTraceSchema      = "kernsight.trace/1.0";
inline constexpr std::string_view kReportSchema     = "kernsight.report/1.0";

} // namespace tr
