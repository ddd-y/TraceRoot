#include "metric_accumulator.h"

#include <algorithm>
#include <unistd.h>

namespace tr {

void MetricAccumulator::onSample(const ProcSample& s) {
  if (!has_) {
    first_ = s;
    has_ = true;
  }
  last_ = s;
  if (s.rss_pages > rss_peak_pages_) rss_peak_pages_ = s.rss_pages;
  if (s.vm_hwm_bytes > vm_hwm_bytes_) vm_hwm_bytes_ = s.vm_hwm_bytes;
  if (s.num_threads > threads_max_) threads_max_ = s.num_threads;
}

ProcessMetrics MetricAccumulator::finish(double wall_ms,
                                         std::optional<int64_t> ru_utime_us,
                                         std::optional<int64_t> ru_stime_us) const {
  ProcessMetrics m;
  m.wall_ms = wall_ms;
  double secs = wall_ms > 0 ? wall_ms / 1000.0 : 0.0;

  long clk = ::sysconf(_SC_CLK_TCK);
  if (clk <= 0) clk = 100;

  if (ru_utime_us && ru_stime_us) {
    m.user_ms = double(*ru_utime_us) / 1000.0;
    m.sys_ms = double(*ru_stime_us) / 1000.0;
    m.cpu_total_ms = m.user_ms + m.sys_ms;
  } else if (has_) {
    auto dticks = [](uint64_t a, uint64_t b) { return double(a > b ? a - b : 0); };
    m.user_ms = dticks(last_.utime_ticks + last_.cutime_ticks, first_.utime_ticks + first_.cutime_ticks)
                * 1000.0 / double(clk);
    m.sys_ms = dticks(last_.stime_ticks + last_.cstime_ticks, first_.stime_ticks + first_.cstime_ticks)
               * 1000.0 / double(clk);
    m.cpu_total_ms = m.user_ms + m.sys_ms;
  }
  if (wall_ms > 0) m.avg_cores_used = m.cpu_total_ms / wall_ms;

  long pg = ::sysconf(_SC_PAGESIZE);
  if (pg <= 0) pg = 4096;
  m.rss_peak_bytes = std::max(rss_peak_pages_ * (uint64_t)pg, vm_hwm_bytes_);

  if (has_) {
    auto d = [](uint64_t a, uint64_t b) { return a > b ? a - b : 0; };
    m.read_bytes = d(last_.read_bytes, first_.read_bytes);
    m.write_bytes = d(last_.write_bytes, first_.write_bytes);
    if (secs > 0) {
      m.minflt_per_sec = double(d(last_.minflt + last_.cminflt, first_.minflt + first_.cminflt)) / secs;
      m.majflt_per_sec = double(d(last_.majflt + last_.cmajflt, first_.majflt + first_.cmajflt)) / secs;
      m.voluntary_cs_per_sec = double(d(last_.voluntary_ctxt, first_.voluntary_ctxt)) / secs;
      m.involuntary_cs_per_sec = double(d(last_.nonvoluntary_ctxt, first_.nonvoluntary_ctxt)) / secs;
    }
  }
  m.threads_max = threads_max_;

  return m;
}

void applyPerfCounters(ProcessMetrics& m,
                       const CounterSnapshot& snap,
                       const std::vector<HwEvent>& events) {
  if (snap.values.empty()) {
    m.perf_available = false;
    return;
  }
  m.perf_available = true;
  auto val = [&](HwEvent e) -> uint64_t {
    for (size_t i = 0; i < events.size() && i < snap.values.size(); ++i) {
      if (events[i] == e) return snap.values[i];
    }
    return 0;
  };
  m.cycles = val(HwEvent::Cycles);
  m.instructions = val(HwEvent::Instructions);
  m.cache_refs = val(HwEvent::CacheReferences);
  m.cache_misses = val(HwEvent::CacheMisses);
  m.branches = val(HwEvent::Branches);
  m.branch_misses = val(HwEvent::BranchMisses);
  if (m.instructions > 0) m.ipc = double(m.cycles) / double(m.instructions);
  if (m.cache_refs > 0) m.cache_miss_pct = 100.0 * double(m.cache_misses) / double(m.cache_refs);
  if (m.branches > 0) m.branch_miss_pct = 100.0 * double(m.branch_misses) / double(m.branches);
}

nlohmann::json ProcessMetrics::toJson() const {
  using nlohmann::json;
  json perf = json::object();
  if (perf_available) {
    perf = {
        {"available", true},
        {"cycles", cycles},
        {"instructions", instructions},
        {"ipc", ipc},
        {"cache_references", cache_refs},
        {"cache_misses", cache_misses},
        {"cache_miss_pct", cache_miss_pct},
        {"branches", branches},
        {"branch_misses", branch_misses},
        {"branch_miss_pct", branch_miss_pct},
    };
  } else {
    perf = {{"available", false}};
  }
  return json{
      {"scope", "process"},
      {"cpu", {{"user_ms", user_ms}, {"sys_ms", sys_ms}, {"cpu_total_ms", cpu_total_ms},
               {"avg_cores_used", avg_cores_used}}},
      {"perf", perf},
      {"memory", {{"rss_peak_bytes", rss_peak_bytes},
                  {"minflt_per_sec", minflt_per_sec},
                  {"majflt_per_sec", majflt_per_sec}}},
      {"io", {{"read_bytes", read_bytes}, {"write_bytes", write_bytes}}},
      {"sched", {{"voluntary_cs_per_sec", voluntary_cs_per_sec},
                 {"involuntary_cs_per_sec", involuntary_cs_per_sec}}},
      {"threads_max", threads_max},
  };
}

} // namespace tr
