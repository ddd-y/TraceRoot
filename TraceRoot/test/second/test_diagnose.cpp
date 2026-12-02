// DiagnoseSession 冒烟测试：完整链路（初筛 → LLM桩 → 选探针 → 深挖 → LLM桩 → 报告）。

#include "../test_harness.h"

#include <sys/stat.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>

#include <nlohmann/json.hpp>

#include "../../agent/file_llm_client.h"
#include "../../orchestrate/diagnose_session.h"
#include "../../scan/baseline_report.h"
#include "../../scan/capabilities.h"
#include "../../scan/scan_session.h"

using namespace tr;

namespace {

class DeepTestDirectory {
public:
  DeepTestDirectory()
      : path_((std::filesystem::temp_directory_path() / "kernsight-deep-XXXXXX").string()) {
    TR_ASSERT(::mkdtemp(path_.data()) != nullptr);
  }

  ~DeepTestDirectory() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
  }

  DiagnoseOptions options() const {
    DiagnoseOptions opts;
    opts.target.argv = {"/bin/sleep", "0.1"};
    opts.target.cwd = "/";
    opts.outputDir = path_;
    return opts;
  }

  std::filesystem::path file(const std::string& name) const {
    return std::filesystem::path(path_) / name;
  }

private:
  std::string path_;
};

nlohmann::json baselineFor(const RunSpec& target) {
  BaselineReport report;
  report.scan_id = "saved-scan";
  report.target.cmd = target.argv;
  report.target.cwd = target.cwd;
  report.target.run_fingerprint = computeRunFingerprint(target);
  return report.toJson();
}

nlohmann::json savedSuggestions() {
  return {
      {"schema_version", std::string(kSuggestionSchema)},
      {"based_on", "saved-scan"},
      {"probes", {{{"probe", "unknown_probe"}, {"priority_hint", 1}}}},
  };
}

nlohmann::json readOutput(const std::filesystem::path& path) {
  std::ifstream input(path);
  TR_ASSERT(input.is_open());
  nlohmann::json result;
  input >> result;
  return result;
}

} // namespace

TR_TEST(diagnose_smoke) {
  const DeepTestDirectory output;
  auto opts = output.options();
  std::ofstream(output.file("suggestions.json")) << savedSuggestions();
  std::ofstream(output.file("report.json")) << nlohmann::json{
      {"schema_version", std::string(kReportSchema)}, {"plan_id", "old-plan"}, {"summary", "old-report"},
  };
  auto llm = std::make_shared<FileLlmClient>(
      output.file("suggestions.json").string(), output.file("report.json").string());
  opts.llm = llm;
#ifdef KERNSIGHT_BPF_DIR
  opts.bpfDir = KERNSIGHT_BPF_DIR;
#else
  opts.bpfDir = "bpf";
#endif
  DiagnoseSession session(std::move(opts));
  auto report = session.run();
  TR_ASSERT(bool(report));
  const auto plan = readOutput(output.file("plan.json"));
  TR_ASSERT(!plan.at("warnings").empty());
  TR_ASSERT(plan.at("dropped").empty());
  TR_ASSERT_EQ(report.value().at("status"), "placeholder");
  TR_ASSERT_EQ(report.value().at("plan_id"), plan.at("plan_id"));
  TR_ASSERT_EQ(report.value(), readOutput(output.file("report.json")));
}

TR_TEST(deep_reuses_baseline_and_matching_suggestions) {
  const DeepTestDirectory output;
  auto opts = output.options();
  const auto baseline = baselineFor(opts.target);
  DiagnoseSession session(std::move(opts));

  auto trace = session.runFromBaseline(baseline, savedSuggestions());
  TR_ASSERT(bool(trace));
  const auto plan = readOutput(output.file("plan.json"));
  TR_ASSERT_EQ(plan.at("based_on_scan"), baseline.at("scan_id"));
  TR_ASSERT_EQ(plan.at("dropped").at(0).at("code"), "unknown_probe");
  TR_ASSERT_EQ(trace.value().at("plan_id"), plan.at("plan_id"));
  TR_ASSERT_EQ(trace.value().at("baseline"), baseline);
  TR_ASSERT_EQ(trace.value(), readOutput(output.file("trace.json")));
  TR_ASSERT(!std::filesystem::exists(output.file("baseline.json")));
  TR_ASSERT(!std::filesystem::exists(output.file("report.json")));
}

TR_TEST(failed_probe_keeps_the_initial_data_and_writes_a_trace) {
  auto caps = CapabilityChecker::check();
  if (!caps || !caps.value().perf_events_available) TR_SKIP("performance events unavailable");
  const DeepTestDirectory output;
  auto opts = output.options();
  opts.bpfDir = output.file("missing-bpf").string();
  auto baseline = baselineFor(opts.target);
  baseline["metrics"]["cpu"]["avg_cores_used"] = 0.94;
  DiagnoseSession session(std::move(opts));

  auto trace = session.runFromBaseline(baseline, savedSuggestions());
  TR_ASSERT(bool(trace));
  TR_ASSERT_EQ(trace.value().at("note"), "no probes could start");
  TR_ASSERT_EQ(trace.value().at("probes").at("cpu_hotspot").at("stage"), "load");
  TR_ASSERT(!trace.value().contains("run"));
  TR_ASSERT_EQ(trace.value().at("baseline"), baseline);
  TR_ASSERT_EQ(trace.value(), readOutput(output.file("trace.json")));
}

TR_TEST(deep_accepts_legacy_baseline_with_implicit_working_directory) {
  const DeepTestDirectory output;
  auto opts = output.options();
  RunSpec legacyTarget = opts.target;
  legacyTarget.cwd.clear();
  const auto baseline = baselineFor(legacyTarget);
  DiagnoseSession session(std::move(opts));

  auto trace = session.runFromBaseline(baseline, savedSuggestions());
  TR_ASSERT(bool(trace));
  TR_ASSERT_EQ(trace.value().at("baseline"), baseline);
}

TR_TEST(deep_ignores_stale_or_malformed_suggestions) {
  const DeepTestDirectory output;
  auto opts = output.options();
  const auto baseline = baselineFor(opts.target);
  DiagnoseSession session(std::move(opts));

  auto stale = savedSuggestions();
  stale["based_on"] = "another-scan";
  auto malformed = savedSuggestions();
  malformed["probes"][0]["priority_hint"] = "high";
  auto wrongSchema = savedSuggestions();
  wrongSchema["schema_version"] = "unknown-schema";

  for (const auto& suggestions : {stale, malformed, wrongSchema}) {
    auto trace = session.runFromBaseline(baseline, suggestions);
    TR_ASSERT(bool(trace));
    const auto plan = readOutput(output.file("plan.json"));
    TR_ASSERT(plan.at("probes").empty());
    TR_ASSERT(plan.at("dropped").empty());
    TR_ASSERT(!plan.at("warnings").empty());
    TR_ASSERT_EQ(trace.value().at("baseline"), baseline);
  }
}

TR_TEST(deep_rejects_different_command_or_working_directory) {
  const DeepTestDirectory output;
  auto opts = output.options();
  RunSpec differentCommand = opts.target;
  differentCommand.argv.back() = "0.2";
  RunSpec differentDirectory = opts.target;
  differentDirectory.cwd = "/tmp";
  DiagnoseSession session(std::move(opts));

  for (const auto& target : {differentCommand, differentDirectory}) {
    auto trace = session.runFromBaseline(baselineFor(target), savedSuggestions());
    TR_ASSERT(!trace);
    TR_ASSERT_EQ(trace.error().code, ErrCode::Parse);
  }
  TR_ASSERT(!std::filesystem::exists(output.file("plan.json")));
  TR_ASSERT(!std::filesystem::exists(output.file("trace.json")));
}

TR_TEST(observe_pid_records_identity_and_rejects_process_mismatch) {
  const DeepTestDirectory output;
  DiagnoseSession session(output.options());
  const auto duration = std::chrono::milliseconds(100);
  const auto pid = ::getpid();
  ScanSession scan(ScanOptions{});
  auto baseline = scan.observe(pid, duration);
  TR_ASSERT(bool(baseline));
  auto saved = baseline.value().toJson();
  auto& target = saved.at("target");
  TR_ASSERT_EQ(target.at("mode"), "pid");
  TR_ASSERT_EQ(target.at("pid"), pid);
  TR_ASSERT(!target.contains("exit_code"));
  TR_ASSERT(target.at("wall_time_ms").get<double>() >= 100.0);
  const auto differentStartTime = target["identity"]["start_time_ticks"].get<uint64_t>() + 1;
  const auto staleSelection = scan.observe(pid, duration, differentStartTime);
  TR_ASSERT(!staleSelection);
  TR_ASSERT_EQ(staleSelection.error().code, ErrCode::NotFound);
  target["identity"]["start_time_ticks"] = differentStartTime;

  auto trace = session.observeFromBaseline(saved, savedSuggestions(), pid, duration);
  TR_ASSERT(!trace);
  TR_ASSERT_EQ(trace.error().code, ErrCode::Parse);
  TR_ASSERT(!std::filesystem::exists(output.file("plan.json")));
  TR_ASSERT(!std::filesystem::exists(output.file("trace.json")));
}
