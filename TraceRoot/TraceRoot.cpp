// TraceRoot.cpp: 应用程序入口 —— 第一阶段：初筛
// 用法: ./TraceRoot <目标程序> [参数...]
// 产出: baseline.json

#include "TraceRoot.h"

#if defined(__linux__)

#include <cstdio>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "agent/file_llm_client.h"
#include "orchestrate/diagnose_session.h"
#include "scan/scan_session.h"

int main(int argc, char** argv) {
  if (argc < 2) {
    std::fprintf(stderr,
                 "usage:\n"
                 "  TraceRoot <target...>            # 第一阶段初筛\n"
                 "  TraceRoot --diagnose <target...>  # 完整诊断（初筛+LLM+深挖+报告）\n");
    return 2;
  }

  bool diagnose = (std::string(argv[1]) == "--diagnose");
  int  start = diagnose ? 2 : 1;
  if (diagnose && argc < 3) {
    std::fprintf(stderr, "usage: TraceRoot --diagnose <target...>\n");
    return 2;
  }

  tr::RunSpec spec;
  for (int i = start; i < argc; ++i) spec.argv.emplace_back(argv[i]);

  // ---- 完整诊断：初筛 → LLM(桩) → 选探针 → 深挖 → LLM(桩) → 报告 ----
  if (diagnose) {
    tr::DiagnoseOptions dopts;
    dopts.target = std::move(spec);
    dopts.llm = std::make_shared<tr::FileLlmClient>("suggestions.json", "report.json");
#ifdef KERNSIGHT_BPF_DIR
    dopts.bpfDir = KERNSIGHT_BPF_DIR;
#else
    dopts.bpfDir = "bpf";
#endif
    tr::DiagnoseSession session(std::move(dopts));
    auto report = session.run();
    if (!report) {
      std::fprintf(stderr, "diagnose failed: %s\n", report.error().message.c_str());
      return 1;
    }
    std::printf("diagnose done. outputs: baseline.json / plan.json / trace.json / report.json\n");
    return 0;
  }

  // ---- 第一阶段初筛 ----
  tr::ScanOptions opts;
  opts.target = std::move(spec);
  opts.rules_path = "config/rules.json";   // 找不到会回退到内置规则

  tr::ScanSession session(std::move(opts));
  auto rep = session.run();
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
  std::printf("cpu_total_ms      : %.1f\n", r.metrics.cpu_total_ms);
  std::printf("avg_cores_used    : %.2f\n", r.metrics.avg_cores_used);
  if (r.metrics.perf_available) {
    std::printf("ipc               : %.3f\n", r.metrics.ipc);
    std::printf("cache_miss_pct    : %.1f%%\n", r.metrics.cache_miss_pct);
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

#else

#include <cstdio>

int main() {
  std::fprintf(stderr, "TraceRoot requires Linux (perf_event / eBPF).\n");
  return 1;
}

#endif
