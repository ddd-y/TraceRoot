// TraceRoot.cpp: 初筛、分阶段深挖和完整诊断的命令行入口。

#include "TraceRoot.h"

#if defined(__linux__)

#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "agent/file_llm_client.h"
#include "common/fs.h"
#include "orchestrate/diagnose_session.h"
#include "scan/scan_session.h"

namespace {

#ifdef KERNSIGHT_BPF_DIR
constexpr auto kBpfDir = KERNSIGHT_BPF_DIR;
#else
constexpr auto kBpfDir = "bpf";
#endif

int usage() {
  std::fprintf(stderr,
               "usage:\n"
               "  TraceRoot <target...>\n"
               "  TraceRoot --cwd <directory> -- <target...>\n"
               "  TraceRoot --scan-pid <pid> <seconds> [--start-time <ticks>]\n"
               "  TraceRoot --deep --baseline <file> --suggestions <file> [--cwd <directory>] -- <target...>\n"
               "  TraceRoot --deep --baseline <file> --suggestions <file> --pid <pid> --seconds <seconds>\n"
               "  TraceRoot --diagnose <target...>\n");
  return 2;
}

int positiveInt(std::string_view input) {
  int value = 0;
  const auto [end, error] = std::from_chars(input.data(), input.data() + input.size(), value);
  return error == std::errc{} && end == input.data() + input.size() && value > 0 ? value : 0;
}

tr::Result<tr::RunSpec> targetSpec(int argc, char** argv, int start, const std::string& directory = {}) {
  std::error_code error;
  const auto cwd = directory.empty() ? std::filesystem::current_path(error)
                                     : std::filesystem::canonical(directory, error);
  if (error || !std::filesystem::is_directory(cwd, error))
    return tr::Error::make(tr::ErrCode::Io, "cannot access the target working directory", directory);

  tr::RunSpec spec;
  for (int i = start; i < argc; ++i) spec.argv.emplace_back(argv[i]);
  spec.cwd = cwd.string();
  return spec;
}

int fail(const char* stage, const tr::Error& error) {
  std::fprintf(stderr, "%s failed: %s\n", stage, error.message.c_str());
  if (!error.context.empty()) std::fprintf(stderr, "  %s\n", error.context.c_str());
  return 1;
}

tr::Result<nlohmann::json> readArtifact(const std::string& path) {
  auto contents = tr::readWholeFile(path);
  if (!contents) return contents.error();
  return nlohmann::json::parse(contents.value(), nullptr, false);
}

bool isDeepOutput(const std::string& path) {
  std::error_code error;
  return std::filesystem::equivalent(path, "plan.json", error) ||
         std::filesystem::equivalent(path, "trace.json", error);
}

int runStagedDeep(int argc, char** argv) {
  std::string baselinePath;
  std::string suggestionsPath;
  std::string directory;
  int pid = 0;
  int seconds = 0;
  int index = 2;
  while (index < argc && std::string_view(argv[index]) != "--") {
    const std::string_view flag = argv[index++];
    if (index >= argc || std::string_view(argv[index]).empty() || std::string_view(argv[index]) == "--")
      return usage();
    if (flag == "--baseline" && baselinePath.empty()) baselinePath = argv[index++];
    else if (flag == "--suggestions" && suggestionsPath.empty()) suggestionsPath = argv[index++];
    else if (flag == "--cwd" && directory.empty()) directory = argv[index++];
    else if (flag == "--pid" && pid == 0) {
      pid = positiveInt(argv[index++]);
      if (!pid) return usage();
    } else if (flag == "--seconds" && seconds == 0) {
      seconds = positiveInt(argv[index++]);
      if (!seconds) return usage();
    }
    else return usage();
  }
  if (baselinePath.empty() || suggestionsPath.empty()) return usage();
  if (pid ? (index != argc || !seconds || !directory.empty()) : (index + 1 >= argc || seconds)) return usage();

  if (isDeepOutput(baselinePath) || isDeepOutput(suggestionsPath)) {
    return fail("deep", tr::Error::make(tr::ErrCode::Io, "input file would be overwritten by plan.json or trace.json"));
  }
  auto baseline = readArtifact(baselinePath);
  if (!baseline) return fail("deep", baseline.error());
  if (baseline.value().is_discarded()) {
    return fail("deep", tr::Error::make(tr::ErrCode::Parse, "invalid baseline JSON", baselinePath));
  }
  auto suggestions = readArtifact(suggestionsPath);
  if (!suggestions) return fail("deep", suggestions.error());

  tr::DiagnoseOptions opts;
  if (!pid) {
    auto spec = targetSpec(argc, argv, index + 1, directory);
    if (!spec) return fail("deep", spec.error());
    opts.target = std::move(spec.value());
  }
  opts.bpfDir = kBpfDir;
  tr::DiagnoseSession session(std::move(opts));
  auto trace = pid
      ? session.observeFromBaseline(baseline.value(), suggestions.value(), pid, std::chrono::seconds(seconds))
      : session.runFromBaseline(baseline.value(), suggestions.value());
  if (!trace) return fail("deep", trace.error());
  std::printf("deep done. outputs: plan.json / trace.json\n");
  return 0;
}

int saveScan(tr::Result<tr::BaselineReport> rep) {
  if (!rep) {
    std::fprintf(stderr, "scan failed: %s\n", rep.error().message.c_str());
    return 1;
  }

  auto& r = rep.value();
  auto w = r.writeTo("baseline.json");
  if (!w) {
    std::fprintf(stderr, "write failed: %s\n", w.error().message.c_str());
    return 1;
  }

  std::printf("scan_id           : %s\n", r.scan_id.c_str());
  std::printf("wall_time_ms      : %.1f\n", r.target.wall_time_ms);
  const auto printMetric = [](const char* name, const std::optional<double>& value, int precision,
                              const char* unit = "") {
    std::printf("%-18s: ", name);
    if (value) std::printf("%.*f%s\n", precision, *value, unit);
    else std::puts("unavailable");
  };
  printMetric("cpu_total_ms", r.metrics.cpu_total_ms, 1);
  printMetric("avg_cores_used", r.metrics.avg_cores_used, 2);
  if (r.metrics.perf_available) {
    printMetric("ipc", r.metrics.ipc, 3);
    printMetric("cache_miss_pct", r.metrics.cache_miss_pct, 1, "%");
  } else {
    std::printf("perf              : unavailable\n");
  }
  std::printf("primary bottleneck: %s\n",
              r.assessment.ranked.empty() ? "unknown"
                                          : r.assessment.ranked.front().type.c_str());
  std::printf("recommended probes:");
  for (const auto& p : r.assessment.recommended_probes) std::printf(" %s", p.probe.c_str());
  std::printf("\noutput            : baseline.json\n");
  if (!r.warnings.empty()) {
    std::printf("warnings:\n");
    for (const auto& w : r.warnings) std::printf("  - %s\n", w.c_str());
  }
  return 0;
}

} // namespace

int main(int argc, char** argv) {
  if (argc < 2) return usage();
  const std::string_view command = argv[1];
  if (command == "--deep") return runStagedDeep(argc, argv);
  if (command == "--scan-pid") {
    if (argc != 4 && (argc != 6 || std::string_view(argv[4]) != "--start-time")) return usage();
    const int pid = positiveInt(argv[2]);
    const int seconds = positiveInt(argv[3]);
    if (!pid || !seconds) return usage();
    std::optional<uint64_t> startTime;
    if (argc == 6) {
      const std::string_view value(argv[5]);
      uint64_t ticks = 0;
      const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), ticks);
      if (error != std::errc{} || end != value.data() + value.size()) return usage();
      startTime = ticks;
    }
    tr::ScanSession session(tr::ScanOptions{});
    return saveScan(session.observe(pid, std::chrono::seconds(seconds), startTime));
  }

  const bool withDirectory = command == "--cwd";
  const bool diagnose = command == "--diagnose";
  if (diagnose && argc < 3) return usage();
  if (withDirectory && (argc < 5 || !*argv[2] || std::string_view(argv[3]) != "--")) return usage();
  auto spec = withDirectory ? targetSpec(argc, argv, 4, argv[2])
                            : targetSpec(argc, argv, diagnose ? 2 : 1);
  if (!spec) return fail(diagnose ? "diagnose" : "scan", spec.error());

  // ---- 完整诊断：初筛 → LLM(桩) → 选探针 → 深挖 → LLM(桩) → 报告 ----
  if (diagnose) {
    tr::DiagnoseOptions dopts;
    dopts.target = std::move(spec.value());
    dopts.llm = std::make_shared<tr::FileLlmClient>();
    dopts.bpfDir = kBpfDir;
    tr::DiagnoseSession session(std::move(dopts));
    auto report = session.run();
    if (!report) {
      std::fprintf(stderr, "diagnose failed: %s\n", report.error().message.c_str());
      return 1;
    }
    std::printf("diagnose done. outputs: baseline.json / plan.json / trace.json / report.json\n");
    return 0;
  }

  tr::ScanOptions opts;
  opts.target = std::move(spec.value());
  tr::ScanSession session(std::move(opts));
  return saveScan(session.run());
}

#else

#include <cstdio>

int main() {
  std::fprintf(stderr, "TraceRoot requires Linux (perf_event / eBPF).\n");
  return 1;
}

#endif
