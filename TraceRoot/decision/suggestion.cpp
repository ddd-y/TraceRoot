#include "suggestion.h"

namespace tr {

Result<SuggestionBundle> SuggestionBundle::parse(const nlohmann::json& j) {
  SuggestionBundle s;
  s.raw = j;
  s.schema_version = j.value("schema_version", "");
  s.based_on = j.value("based_on", "");
  s.summary = j.value("summary", "");

  if (j.contains("watch_points") && j["watch_points"].is_array()) {
    for (const auto& w : j["watch_points"])
      if (w.is_string()) s.watch_points.push_back(w.get<std::string>());
  }

  if (j.contains("probes") && j["probes"].is_array()) {
    for (const auto& p : j["probes"]) {
      LlmSuggestion sug;
      sug.probe = p.value("probe", "");
      sug.priority_hint = p.value("priority_hint", 5);
      if (p.contains("params") && p["params"].is_object()) sug.params = p["params"];
      sug.rationale = p.value("rationale", "");
      if (!sug.probe.empty()) s.probes.push_back(std::move(sug));
    }
  }
  return s;
}

} // namespace tr
