// 决策层 + LLM 桩的测试：探针白名单、suggestions 解析、探针决策（融合/校验/钳制）、文件桩。

#include "../test_harness.h"

#include <nlohmann/json.hpp>

#include "../../agent/file_llm_client.h"
#include "../../decision/probe_catalog.h"
#include "../../decision/probe_planner.h"
#include "../../decision/suggestion.h"
#include "../../scan/rule_engine.h"

using namespace tr;

namespace {

// 一个"规则命中 cpu_hotspot"的假 baseline
nlohmann::json makeBaseline() {
  return nlohmann::json{
      {"scan_id", "scan-test"},
      {"environment", {{"capabilities", {
          {"is_root", true},
          {"perf_events_available", true},
          {"tracefs_mounted", true},
          {"btf_available", true},
          {"missing", nlohmann::json::array()},
      }}}},
      {"assessment", {{"recommended_probes", nlohmann::json::array({
          {{"probe", "cpu_hotspot"}, {"priority", 1}, {"source", "rule"}, {"reason", "cpu 瓶颈"}},
      })}}},
  };
}

} // namespace

TR_TEST(probe_catalog_has_four) {
  const auto& all = ProbeCatalog::instance().all();
  TR_ASSERT_EQ(all.size(), size_t(4));
  TR_ASSERT(ProbeCatalog::instance().find("cpu_hotspot") != nullptr);
  TR_ASSERT(ProbeCatalog::instance().find("not_exist") == nullptr);
}

TR_TEST(suggestion_parse) {
  nlohmann::json j = {
      {"schema_version", "kernsight.suggestion/1.0"},
      {"based_on", "scan-test"},
      {"summary", "cpu 密集"},
      {"probes", nlohmann::json::array({
          {{"probe", "cpu_hotspot"}, {"priority_hint", 2},
           {"params", {{"sample_freq_hz", 499}}}, {"rationale", "需要热点"}},
      })},
      {"watch_points", nlohmann::json::array({"检查循环"})},
  };
  auto s = SuggestionBundle::parse(j);
  TR_ASSERT(bool(s));
  TR_ASSERT_EQ(s.value().probes.size(), size_t(1));
  TR_ASSERT_EQ(s.value().probes[0].probe, std::string("cpu_hotspot"));
  TR_ASSERT_EQ(s.value().probes[0].priority_hint, 2);
}

TR_TEST(planner_rule_seed) {
  ProbePlanner planner;
  auto plan = planner.build(makeBaseline(), nullptr);
  bool found = false;
  for (const auto& p : plan.probes)
    if (p.key == "cpu_hotspot") found = p.enabled && p.source == "rule";
  TR_ASSERT(found);
}

TR_TEST(planner_unknown_probe_dropped) {
  nlohmann::json j = {
      {"schema_version", "kernsight.suggestion/1.0"},
      {"probes", nlohmann::json::array({
          {{"probe", "not_exist"}, {"priority_hint", 1}, {"rationale", "x"}},
      })},
  };
  auto s = SuggestionBundle::parse(j);
  TR_ASSERT(bool(s));
  ProbePlanner planner;
  auto plan = planner.build(makeBaseline(), &s.value());
  bool dropped = false;
  for (const auto& d : plan.dropped)
    if (d.key == "not_exist" && d.code == "unknown_probe") dropped = true;
  TR_ASSERT(dropped);
}

TR_TEST(planner_param_clamp) {
  nlohmann::json j = {
      {"schema_version", "kernsight.suggestion/1.0"},
      {"probes", nlohmann::json::array({
          {{"probe", "cpu_hotspot"}, {"priority_hint", 1},
           {"params", {{"sample_freq_hz", 999999}}}, {"rationale", "x"}},
      })},
  };
  auto s = SuggestionBundle::parse(j);
  TR_ASSERT(bool(s));
  ProbePlanner planner;
  auto plan = planner.build(makeBaseline(), &s.value());
  for (const auto& p : plan.probes) {
    if (p.key == "cpu_hotspot") {
      TR_ASSERT_EQ(p.params["sample_freq_hz"].get<int>(), 9999);   // 被钳制到 max
    }
  }
}

TR_TEST(host_io_wait_does_not_rank_as_a_target_bottleneck) {
  ProcessMetrics proc;
  proc.cpu_total_ms = 0;
  SystemWindowSummary ambient;
  ambient.available = true;
  ambient.iowait_pct = 20;
  const auto values = buildMetricValues(proc, {}, ambient);
  TR_ASSERT(!values.contains("read_bytes"));
  TR_ASSERT_EQ(values.at("cpu_total_ms"), 0.0);
  auto configured = RuleEngine::loadFromFile("config/rules.json");
  TR_ASSERT(bool(configured));
  for (const auto& rules : {RuleEngine::builtin(), configured.value()}) {
    const auto assessment = rules.evaluate(values);
    TR_ASSERT(assessment.ranked.empty());
    TR_ASSERT(assessment.recommended_probes.empty());
  }
}

TR_TEST(planner_falls_back_to_cpu_hotspot_when_no_usable_probe_is_selected) {
  auto baseline = makeBaseline();
  baseline["assessment"]["recommended_probes"].clear();
  baseline["metrics"]["cpu"]["avg_cores_used"] = 0.94;
  const ProbePlanner planner;
  const auto plan = planner.build(baseline, nullptr);
  TR_ASSERT_EQ(plan.probes.size(), size_t(1));
  TR_ASSERT_EQ(plan.probes.front().key, "cpu_hotspot");
  TR_ASSERT_EQ(plan.probes.front().source, "fallback");
  TR_ASSERT_EQ(plan.probes.front().params.at("sample_freq_hz"), 199);

  const nlohmann::json caps = {{"perf_events_available", false}};
  const auto blocked = planner.build(baseline, nullptr, &caps);
  TR_ASSERT(blocked.probes.empty());
  TR_ASSERT_EQ(blocked.dropped.at(0).code, "capability_missing");

  baseline["metrics"]["cpu"]["avg_cores_used"] = nullptr;
  TR_ASSERT(planner.build(baseline, nullptr).probes.empty());
}

TR_TEST(file_llm_client_missing_returns_empty) {
  FileLlmClient c("/tmp/kernsight_no_sugg.json", "/tmp/kernsight_no_report.json");
  auto r1 = c.analyzeBaseline(nlohmann::json::object());
  TR_ASSERT(bool(r1));
  TR_ASSERT(r1.value().contains("probes"));
  auto r2 = c.generateReport(nlohmann::json::object());
  TR_ASSERT(bool(r2));
  TR_ASSERT(r2.value().is_object());
}
