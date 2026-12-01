#include "probe_planner.h"

#include <algorithm>
#include <map>
#include <utility>

#include "../common/clock.h"

namespace tr {

ProbePlanner::ProbePlanner(PlannerPolicy policy)
    : policy_(std::move(policy)), catalog_(ProbeCatalog::instance()) {}

namespace {

// 从 baseline.environment.capabilities 判断某能力是否满足；无该字段时默认满足（不过滤）
bool hasCapability(const nlohmann::json& baseline, const std::string& req) {
  if (!baseline.contains("environment") || !baseline["environment"].contains("capabilities"))
    return true;
  const auto& caps = baseline["environment"]["capabilities"];
  if (req == "perf_event_open") return caps.value("perf_events_available", true);
  if (req == "tracefs") return caps.value("tracefs_mounted", true);
  return true;
}

} // namespace

ProbePlan ProbePlanner::build(const nlohmann::json& baseline,
                              const SuggestionBundle* suggestions) const {
  ProbePlan plan;
  plan.plan_id = "plan-" + std::to_string(monoNowMs());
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
  for (auto& [key, s] : merged) {
    const auto* desc = catalog_.find(key);
    if (!desc) continue;
    for (const auto& req : desc->requirements) {
      if (!hasCapability(baseline, req)) {
        s.enabled = false;
        s.reason = "capability_missing: " + req;
        plan.dropped.push_back({key, "capability_missing", req});
        break;
      }
    }
  }

  // 5) 收集 enabled 候选
  std::vector<ProbeSelection> candidates;
  for (auto& [key, s] : merged) {
    if (s.enabled) candidates.push_back(std::move(s));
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

  return plan;
}

} // namespace tr
