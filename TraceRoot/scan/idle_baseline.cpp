#include "idle_baseline.h"

#include <algorithm>

namespace tr {

SystemWindowSummary summarizeWindow(const Window<SystemSample>& w) {
  SystemWindowSummary s;
  s.available = w.samples >= 1;
  s.samples = w.samples;
  s.window_ms = w.duration_ms;

  double secs = w.duration_ms / 1000.0;
  if (secs <= 0) secs = 1.0;

  s.busy_pct = systemBusy(w.before, w.after).v;
  s.iowait_pct = systemIowait(w.before, w.after).v;
  s.steal_pct = systemSteal(w.before, w.after).v;

  if (w.after.mem_total_bytes > 0) {
    uint64_t used = w.after.mem_total_bytes > w.after.mem_available_bytes
                        ? w.after.mem_total_bytes - w.after.mem_available_bytes
                        : 0;
    s.mem_used_pct = 100.0 * double(used) / double(w.after.mem_total_bytes);
  }
  if (w.after.swap_total_bytes > 0) {
    uint64_t used = w.after.swap_total_bytes > w.after.swap_free_bytes
                        ? w.after.swap_total_bytes - w.after.swap_free_bytes
                        : 0;
    s.swap_used_pct = 100.0 * double(used) / double(w.after.swap_total_bytes);
  }

  auto d = [](uint64_t a, uint64_t b) { return double(a > b ? a - b : 0); };
  s.read_iops = d(w.after.disk_reads_done, w.before.disk_reads_done) / secs;
  s.write_iops = d(w.after.disk_writes_done, w.before.disk_writes_done) / secs;
  double io_ticks_delta = d(w.after.disk_io_ticks_ms, w.before.disk_io_ticks_ms);
  s.disk_util_pct = std::min(100.0, io_ticks_delta / (w.duration_ms > 0 ? w.duration_ms : 1.0) * 100.0);

  s.context_switches_per_sec = d(w.after.ctxt, w.before.ctxt) / secs;

  // 污染判定（只做标记，不改数值）
  s.flags.clear();
  if (s.busy_pct > 20.0) s.flags.push_back("host_cpu_busy");
  if (s.iowait_pct > 5.0) s.flags.push_back("host_io_busy");
  if (s.steal_pct > 2.0) s.flags.push_back("vm_steal");
  if (s.flags.empty()) s.contention_level = "low";
  else if (s.busy_pct > 20.0 || s.steal_pct > 2.0) s.contention_level = "high";
  else s.contention_level = "moderate";

  return s;
}

Result<SystemWindowSummary> collectIdleBaseline(SystemSampler& sys,
                                                std::chrono::milliseconds window) {
  auto w = sampleWindow<SystemSample>(window, std::chrono::milliseconds(100),
                                      [&]() { return sys.sample(); });
  if (!w) return w.error();
  SystemWindowSummary s = summarizeWindow(w.value());
  s.available = true;
  return s;
}

nlohmann::json SystemWindowSummary::toJson() const {
  using nlohmann::json;
  return json{
      {"scope", scope},
      {"window_ms", window_ms},
      {"samples", samples},
      {"cpu", {{"busy_pct", busy_pct}, {"iowait_pct", iowait_pct}, {"steal_pct", steal_pct}}},
      {"memory", {{"used_pct", mem_used_pct}, {"swap_used_pct", swap_used_pct}}},
      {"disk", {{"read_iops", read_iops}, {"write_iops", write_iops}, {"util_pct", disk_util_pct}}},
      {"context_switches_per_sec", context_switches_per_sec},
      {"contention", {{"level", contention_level}, {"flags", flags}}},
  };
}

} // namespace tr
