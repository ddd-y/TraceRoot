#include "rule_engine.h"

#include <algorithm>
#include <cmath>
#include <iomanip>
#include <optional>
#include <sstream>
#include <utility>

#include "../common/fs.h"

namespace tr {

namespace {

bool opHolds(const std::string& op, double lhs, double rhs) {
  if (op == "<") return lhs < rhs;
  if (op == "<=") return lhs <= rhs;
  if (op == ">") return lhs > rhs;
  if (op == ">=") return lhs >= rhs;
  if (op == "==") return std::fabs(lhs - rhs) < 1e-9;
  if (op == "!=") return std::fabs(lhs - rhs) >= 1e-9;
  return false;
}

// 把 evidence 里的 {metric} / {metric:.2f} 替换成数值
std::string formatEvidence(const std::string& tmpl, const std::map<std::string, double>& m) {
  std::string out = tmpl;
  size_t i = 0;
  while ((i = out.find('{', i)) != std::string::npos) {
    size_t j = out.find('}', i);
    if (j == std::string::npos) break;
    std::string body = out.substr(i + 1, j - i - 1);
    std::string name = body;
    std::string fmt;
    size_t c = body.find(':');
    if (c != std::string::npos) { name = body.substr(0, c); fmt = body.substr(c + 1); }

    std::string rep;
    auto it = m.find(name);
    if (it != m.end()) {
      std::ostringstream ss;
      if (fmt == ".0f") ss << std::fixed << std::setprecision(0) << it->second;
      else if (fmt == ".1f") ss << std::fixed << std::setprecision(1) << it->second;
      else if (fmt == ".2f") ss << std::fixed << std::setprecision(2) << it->second;
      else ss << it->second;
      rep = ss.str();
    } else {
      rep = "?";
    }
    out.replace(i, j - i + 1, rep);
    i += rep.size();
  }
  return out;
}

} // namespace

std::map<std::string, double> buildMetricValues(const ProcessMetrics& proc,
                                                const SystemWindowSummary& idle,
                                                const SystemWindowSummary& ambient) {
  std::map<std::string, double> m;
  m["wall_time_ms"] = proc.wall_ms;
  m["cpu_total_ms"] = proc.cpu_total_ms;
  m["avg_cores_used"] = proc.avg_cores_used;
  m["rss_peak_bytes"] = double(proc.rss_peak_bytes);
  m["minflt_per_sec"] = proc.minflt_per_sec;
  m["majflt_per_sec"] = proc.majflt_per_sec;
  m["read_bytes"] = double(proc.read_bytes);
  m["write_bytes"] = double(proc.write_bytes);
  m["voluntary_cs_per_sec"] = proc.voluntary_cs_per_sec;
  m["involuntary_cs_per_sec"] = proc.involuntary_cs_per_sec;
  if (proc.perf_available) {
    m["ipc"] = proc.ipc;
    m["cache_miss_pct"] = proc.cache_miss_pct;
    m["branch_miss_pct"] = proc.branch_miss_pct;
  }
  m["io_wait_pct"] = ambient.iowait_pct;   // 运行期整机 iowait 作为 IO 争用代理
  m["host_busy_pct"] = ambient.busy_pct;
  m["idle_busy_pct"] = idle.busy_pct;
  m["idle_iowait_pct"] = idle.iowait_pct;
  m["idle_steal_pct"] = idle.steal_pct;
  return m;
}

RuleOutcome RuleEngine::evaluate(const std::map<std::string, double>& metrics) const {
  RuleOutcome out;
  std::map<std::string, double> scoreByType;
  std::map<std::string, int> firedByType, totalByType;
  std::map<std::string, std::vector<std::string>> evidenceByType;

  // true 命中 / false 未命中 / nullopt 指标缺失
  auto evalCond = [&](const Cond& c) -> std::optional<bool> {
    auto it = metrics.find(c.metric);
    if (it == metrics.end()) return std::nullopt;
    return opHolds(c.op, it->second, c.value);
  };

  for (const auto& r : rules_) {
    totalByType[r.bottleneck]++;

    // all：每个已知条件都必须成立；任一缺失 → 不成立（保守）
    bool allOk = true, allKnown = true;
    for (const auto& c : r.all) {
      auto v = evalCond(c);
      if (!v) { allKnown = false; break; }
      if (!*v) { allOk = false; break; }
    }
    if (!allKnown || !allOk) continue;

    // any：至少一个已知条件成立；全部缺失 → 不成立
    bool anyOk = false, anyKnown = false;
    for (const auto& c : r.any) {
      auto v = evalCond(c);
      if (!v) continue;
      anyKnown = true;
      if (*v) { anyOk = true; break; }
    }
    if (!r.any.empty() && (!anyKnown || !anyOk)) continue;

    out.hits.push_back(r.id);
    scoreByType[r.bottleneck] += r.score;
    firedByType[r.bottleneck]++;
    std::string ev = formatEvidence(r.evidence, metrics);
    evidenceByType[r.bottleneck].push_back(ev);

    if (!r.suggest_probe.empty()) {
      bool dup = false;
      for (const auto& p : out.recommended_probes) {
        if (p.probe == r.suggest_probe) { dup = true; break; }
      }
      if (!dup) {
        ProbeRecommendation rec;
        rec.probe = r.suggest_probe;
        rec.priority = (int)out.recommended_probes.size() + 1;
        rec.source = "rule";
        rec.reason = ev;
        out.recommended_probes.push_back(std::move(rec));
      }
    }
  }

  for (const auto& [type, score] : scoreByType) {
    BottleneckScore b;
    b.type = type;
    b.score = score;
    int total = totalByType[type];
    b.confidence = total > 0 ? double(firedByType[type]) / double(total) : 0.0;
    b.evidence = evidenceByType[type];
    out.ranked.push_back(std::move(b));
  }
  std::sort(out.ranked.begin(), out.ranked.end(),
            [](const BottleneckScore& a, const BottleneckScore& b) { return a.score > b.score; });
  return out;
}

Result<RuleEngine> RuleEngine::loadFromFile(const std::string& path) {
  auto text = readWholeFile(path);
  if (!text) return text.error();

  nlohmann::json j;
  try {
    j = nlohmann::json::parse(text.value());
  } catch (const std::exception& e) {
    return Error::make(ErrCode::Parse, std::string("json parse: ") + e.what(), path);
  }

  RuleEngine engine;
  if (!j.contains("rules") || !j["rules"].is_array()) {
    return Error::make(ErrCode::Parse, "missing 'rules' array", path);
  }
  for (const auto& rj : j["rules"]) {
    Rule r;
    r.id = rj.value("id", "");
    r.bottleneck = rj.value("bottleneck", "");
    r.score = rj.value("score", 0.0);
    r.evidence = rj.value("evidence", "");
    r.suggest_probe = rj.value("suggest_probe", "");
    if (rj.contains("when") && rj["when"].is_object()) {
      const auto& when = rj["when"];
      auto readConds = [&](const char* key, std::vector<Cond>& out) {
        if (when.contains(key) && when[key].is_array()) {
          for (const auto& cj : when[key]) {
            Cond c;
            c.metric = cj.value("metric", "");
            c.op = cj.value("op", "");
            c.value = cj.value("value", 0.0);
            if (!c.metric.empty() && !c.op.empty()) out.push_back(c);
          }
        }
      };
      readConds("all", r.all);
      readConds("any", r.any);
    }
    if (r.id.empty() || r.bottleneck.empty()) continue;
    engine.rules_.push_back(std::move(r));
  }
  if (engine.rules_.empty()) {
    return Error::make(ErrCode::Parse, "no usable rules", path);
  }
  return engine;
}

RuleEngine RuleEngine::builtin() {
  RuleEngine e;
  auto add = [&](std::string id, std::string type, double score,
                 std::vector<Cond> all, std::vector<Cond> any,
                 std::string evidence, std::string probe) {
    Rule r;
    r.id = std::move(id);
    r.bottleneck = std::move(type);
    r.score = score;
    r.all = std::move(all);
    r.any = std::move(any);
    r.evidence = std::move(evidence);
    r.suggest_probe = std::move(probe);
    e.rules_.push_back(std::move(r));
  };

  add("cpu_cache_miss", "cpu", 0.85,
      {{"ipc", "<", 1.8}, {"cache_miss_pct", ">", 12.0}}, {},
      "IPC={ipc:.2f} 偏低，cache miss={cache_miss_pct:.1f}% 偏高", "cpu_hotspot");
  add("cpu_branch_miss", "cpu", 0.70,
      {{"ipc", "<", 1.5}, {"branch_miss_pct", ">", 8.0}}, {},
      "IPC={ipc:.2f} 偏低，branch miss={branch_miss_pct:.1f}% 偏高", "cpu_hotspot");
  add("mem_fault_pressure", "memory", 0.70,
      {{"majflt_per_sec", ">", 5.0}, {"rss_peak_bytes", ">", 536870912.0}}, {},
      "major fault={majflt_per_sec:.1f}/s，峰值 RSS={rss_peak_bytes:.0f}B", "page_fault");
  add("io_wait", "io", 0.75,
      {{"io_wait_pct", ">", 10.0}}, {},
      "iowait={io_wait_pct:.1f}%", "block_io");
  add("sched_contention", "sched", 0.65,
      {{"involuntary_cs_per_sec", ">", 200.0}, {"avg_cores_used", "<", 1.0}}, {},
      "非自愿切换={involuntary_cs_per_sec:.0f}/s 但仅用 {avg_cores_used:.2f} 核", "sched_latency");

  return e;
}

nlohmann::json RuleOutcome::toJson() const {
  using nlohmann::json;
  std::string primary = ranked.empty() ? "unknown" : ranked.front().type;
  json bottlenecks = json::array();
  for (const auto& b : ranked) {
    bottlenecks.push_back({{"type", b.type}, {"score", b.score},
                           {"confidence", b.confidence}, {"evidence", b.evidence}});
  }
  json probes = json::array();
  for (const auto& p : recommended_probes) {
    probes.push_back({{"probe", p.probe}, {"priority", p.priority},
                      {"source", p.source}, {"reason", p.reason}});
  }
  return json{
      {"primary_bottleneck", primary},
      {"bottlenecks", bottlenecks},
      {"recommended_probes", probes},
      {"rule_hits", hits},
  };
}

} // namespace tr
