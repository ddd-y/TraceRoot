#include "probe_plan.h"

namespace tr {

nlohmann::json ProbePlan::toJson() const {
  nlohmann::json probes_arr = nlohmann::json::array();
  for (const auto& p : this->probes) {
    probes_arr.push_back({{"probe", p.key}, {"enabled", p.enabled},
                          {"priority", p.priority}, {"params", p.params},
                          {"source", p.source}, {"reason", p.reason}});
  }
  nlohmann::json dropped_arr = nlohmann::json::array();
  for (const auto& d : this->dropped) {
    dropped_arr.push_back({{"probe", d.key}, {"code", d.code}, {"detail", d.detail}});
  }
  return nlohmann::json{
      {"plan_id", plan_id},
      {"based_on_scan", based_on_scan},
      {"probes", probes_arr},
      {"dropped", dropped_arr},
      {"warnings", warnings},
  };
}

Result<ProbePlan> ProbePlan::fromJson(const nlohmann::json& j) {
  ProbePlan p;
  p.plan_id = j.value("plan_id", "");
  p.based_on_scan = j.value("based_on_scan", "");
  if (j.contains("probes") && j["probes"].is_array()) {
    for (const auto& e : j["probes"]) {
      ProbeSelection s;
      s.key = e.value("probe", "");
      s.enabled = e.value("enabled", false);
      s.priority = e.value("priority", 5);
      if (e.contains("params") && e["params"].is_object()) s.params = e["params"];
      s.source = e.value("source", "");
      s.reason = e.value("reason", "");
      if (!s.key.empty()) p.probes.push_back(std::move(s));
    }
  }
  if (j.contains("dropped") && j["dropped"].is_array()) {
    for (const auto& e : j["dropped"]) {
      DroppedProbe d;
      d.key = e.value("probe", "");
      d.code = e.value("code", "");
      d.detail = e.value("detail", "");
      if (!d.key.empty()) p.dropped.push_back(std::move(d));
    }
  }
  if (j.contains("warnings") && j["warnings"].is_array()) {
    for (const auto& w : j["warnings"])
      if (w.is_string()) p.warnings.push_back(w.get<std::string>());
  }
  return p;
}

std::vector<std::string> ProbePlan::enabledKeys() const {
  std::vector<std::string> keys;
  for (const auto& p : probes)
    if (p.enabled) keys.push_back(p.key);
  return keys;
}

} // namespace tr
