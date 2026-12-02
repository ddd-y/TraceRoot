#include "full_flow.h"

#include <cstdio>
#include <utility>

#include "../scan/scan_session.h"

namespace tr {

int runFullPhase1Flow(const std::vector<std::string>& targetArgv,
                      const std::string& outPath) {
  RunSpec spec;
  spec.argv = targetArgv;

  ScanOptions opts;
  opts.target = std::move(spec);
  opts.idle_baseline_ms = 300;               // 缩短空载阶段，方便快速跑通
  opts.sample_period_ms = 100;
  opts.rules_path = "config/rules.json";     // 找不到会回退到内置规则

  ScanSession session(std::move(opts));
  auto rep = session.run();
  if (!rep) {
    std::fprintf(stderr, "[full flow] ScanSession failed: %s\n", rep.error().message.c_str());
    return 1;
  }

  auto& r = rep.value();
  auto w = r.writeTo(outPath);
  if (!w) {
    std::fprintf(stderr, "[full flow] write failed: %s\n", w.error().message.c_str());
    return 1;
  }

  std::printf("\n===== phase1 full flow =====\n");
  std::printf("scan_id           : %s\n", r.scan_id.c_str());
  std::printf("target wall_ms    : %.1f\n", r.target.wall_time_ms);
  if (r.metrics.cpu_total_ms) std::printf("cpu_total_ms      : %.1f\n", *r.metrics.cpu_total_ms);
  if (r.metrics.avg_cores_used) std::printf("avg_cores_used    : %.2f\n", *r.metrics.avg_cores_used);
  if (r.metrics.rss_peak_bytes)
    std::printf("rss_peak_bytes    : %llu\n", static_cast<unsigned long long>(*r.metrics.rss_peak_bytes));
  if (r.metrics.perf_available) {
    if (r.metrics.ipc) std::printf("ipc               : %.3f\n", *r.metrics.ipc);
    if (r.metrics.cache_miss_pct) std::printf("cache_miss_pct    : %.1f%%\n", *r.metrics.cache_miss_pct);
    if (r.metrics.branch_miss_pct) std::printf("branch_miss_pct   : %.1f%%\n", *r.metrics.branch_miss_pct);
  } else {
    std::printf("perf              : unavailable\n");
  }
  std::printf("primary bottleneck: %s\n",
              r.assessment.ranked.empty() ? "unknown"
                                          : r.assessment.ranked.front().type.c_str());
  std::printf("recommended probes:");
  for (const auto& p : r.assessment.recommended_probes) {
    std::printf(" %s", p.probe.c_str());
  }
  std::printf("\noutput            : %s\n", outPath.c_str());
  std::printf("============================\n\n");
  return 0;
}

} // namespace tr
