#include "probe_planner.h"

#include <algorithm>
#include <map>
#include <utility>

#include "../common/clock.h"

namespace tr {

ProbePlanner::ProbePlanner(PlannerPolicy policy)
    : policy_(std::move(policy)), catalog_(ProbeCatalog::instance()) {}

namespace {

// 无能力数据时保留原有行为，由探针在加载时检查。
bool hasCapability(const nlohmann::json& caps, const std::string& req) {
  if (!caps.is_object()) return true;
  if (req == "perf_event_open") return caps.value("perf_events_available", true);
  if (req == "tracefs") return caps.value("tracefs_mounted", true);
  if (req == "btf") return caps.value("btf_available", true);
  return true;
}

bool hasCpuActivity(const nlohmann::json& baseline) {
  const auto metrics = baseline.find("metrics");
  if (metrics == baseline.end()) return false;
  const auto cpu = metrics->find("cpu");
  if (cpu == metrics->end()) return false;
  const auto cores = cpu->find("avg_cores_used");
  return cores != cpu->end() && cores->is_number() && cores->get<double>() >= 0.5;
}

} // namespace

ProbePlan ProbePlanner::build(const nlohmann::json& baseline,
                              const SuggestionBundle* suggestions,
                              const nlohmann::json* runtimeCapabilities) const {
  ProbePlan plan;
  plan.plan_id = runId("plan-");
  plan.based_on_scan = baseline.value("scan_id", "");

  std::map<std::string, ProbeSelection> merged;

  // 1) 种子：规则 recommended_probes（baseline.assessment.recommended_probes）
  if (baseline.contains("assessment") && baseline["assessment"].contains("recommended_probes")) {
    const auto& recs = baseline["assessment"]["recommended_probes"];
    if (recs.is_array()) {
      for (const auto& r : recs) {
        std::string key = r.value("probe", "");
        const auto* desc = catalog_.find(key);
        if (!desc) continue;
        ProbeSelection s;
        s.key = key;
        s.enabled = true;
        s.priority = r.value("priority", 1);
        s.source = "rule";
        s.reason = r.value("reason", "");
        for (const auto& p : desc->params) s.params[p.name] = p.default_value;
        merged[key] = std::move(s);
      }
    }
  }

  // 2-3) LLM 准入 + 参数钳制
  if (suggestions && policy_.allow_llm_enable) {
    for (const auto& sug : suggestions->probes) {
      const auto* desc = catalog_.find(sug.probe);
      if (!desc) {
        plan.dropped.push_back({sug.probe, "unknown_probe", "探针不在白名单"});
        continue;
      }
      if (!desc->llm_enableable) {
        plan.dropped.push_back({sug.probe, "llm_not_allowed", "该探针不允许 LLM 启用"});
        continue;
      }

      // 参数钳制：先填默认值，再按 ParamSpec 覆盖 LLM 给的、钳制到 [min,max]、丢未知
      nlohmann::json params = nlohmann::json::object();
      for (const auto& p : desc->params) params[p.name] = p.default_value;
      if (policy_.allow_llm_param_override && sug.params.is_object()) {
        for (auto it = sug.params.begin(); it != sug.params.end(); ++it) {
          bool known = false;
          for (const auto& p : desc->params) {
            if (p.name != it.key()) continue;
            known = true;
            nlohmann::json v = it.value();
            if (p.default_value.is_number_integer() && !v.is_number_integer()) {
              plan.warnings.push_back("忽略非整数参数 " + sug.probe + "." + it.key());
              break;
            }
            if (v.is_number() && p.min_value.is_number() && p.max_value.is_number()) {
              if (v.get<double>() < p.min_value.get<double>()) v = p.min_value;
              if (v.get<double>() > p.max_value.get<double>()) v = p.max_value;
            }
            params[p.name] = v;
            break;
          }
          if (!known) plan.warnings.push_back("忽略未知参数 " + sug.probe + "." + it.key());
        }
      }

      if (merged.count(sug.probe)) {
        auto& s = merged[sug.probe];
        s.source = "rule+llm";
        s.priority = std::min(s.priority, sug.priority_hint);
        if (policy_.allow_llm_param_override) s.params = params;
        if (!sug.rationale.empty()) s.reason = sug.rationale;
      } else {
        ProbeSelection s;
        s.key = sug.probe;
        s.enabled = true;
        s.priority = sug.priority_hint;
        s.params = params;
        s.source = "llm";
        s.reason = sug.rationale;
        merged[sug.probe] = std::move(s);
      }
    }
  }

  // 4) 能力过滤
  if (!runtimeCapabilities && baseline.contains("environment") &&
      baseline["environment"].contains("capabilities")) {
    runtimeCapabilities = &baseline["environment"]["capabilities"];
  }
  const auto available = [&](const ProbeDescriptor& desc) {
    for (const auto& req : desc.requirements) {
      if (runtimeCapabilities && !hasCapability(*runtimeCapabilities, req)) {
        plan.dropped.push_back({desc.key, "capability_missing", req});
        return false;
      }
    }
    return true;
  };

  // 5) 收集 enabled 候选
  std::vector<ProbeSelection> candidates;
  for (auto& [key, s] : merged) {
    const auto* desc = catalog_.find(key);
    if (s.enabled && desc && available(*desc)) candidates.push_back(std::move(s));
  }

  // 6) 预算裁剪：priority 升序，贪心装入；mandatory 探针永远不被裁
  std::sort(candidates.begin(), candidates.end(),
            [](const ProbeSelection& a, const ProbeSelection& b) {
              if (a.priority != b.priority) return a.priority < b.priority;
              return a.key < b.key;
            });

  double budget = policy_.max_overhead_pct;
  for (auto& s : candidates) {
    const auto* desc = catalog_.find(s.key);
    double cost = desc ? desc->est_overhead_pct : 0.0;
    if (desc && desc->mandatory_for_demo) {
      plan.probes.push_back(std::move(s));
      budget -= cost;
    } else if (cost <= budget) {
      plan.probes.push_back(std::move(s));
      budget -= cost;
    } else {
      plan.dropped.push_back({s.key, "overhead_budget", "超出预算上限"});
    }
  }

  if (plan.probes.empty() && !merged.contains("cpu_hotspot") && hasCpuActivity(baseline)) {
    const auto* desc = catalog_.find("cpu_hotspot");
    if (desc && available(*desc)) {
      ProbeSelection fallback{desc->key, true, 1, nlohmann::json::object(), "fallback",
                              "未选出可用探针，按初筛 CPU 活动补采热点。"};
      for (const auto& p : desc->params) fallback.params[p.name] = p.default_value;
      plan.probes.push_back(std::move(fallback));
    }
  }
  return plan;
}

} // namespace tr
