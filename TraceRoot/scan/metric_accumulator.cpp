#include "metric_accumulator.h"

#include <algorithm>
#include <unistd.h>

namespace tr {

void MetricAccumulator::onSample(const ProcSample& s) {
  stat_.add(s);
  if (s.read_bytes && s.write_bytes) io_.add(s);
  if (s.voluntary_ctxt && s.nonvoluntary_ctxt) sched_.add(s);
  if (s.rss_pages > rss_peak_pages_) rss_peak_pages_ = s.rss_pages;
  if (s.vm_hwm_bytes > vm_hwm_bytes_) vm_hwm_bytes_ = s.vm_hwm_bytes;
  if (s.num_threads > threads_max_) threads_max_ = s.num_threads;
}

ProcessMetrics MetricAccumulator::finish(double wall_ms,
                                         std::optional<int64_t> ru_utime_us,
                                         std::optional<int64_t> ru_stime_us) const {
  ProcessMetrics m;
  m.wall_ms = wall_ms;
  m.stat_samples = stat_.samples;
  m.io_samples = io_.samples;
  m.sched_samples = sched_.samples;
  const auto delta = [](uint64_t first, uint64_t last) { return last > first ? last - first : 0; };
  const auto stat_ms = stat_.after.t_mono_ms - stat_.before.t_mono_ms;
  const auto& first = stat_.before;
  const auto& last = stat_.after;

  double cpu_window_ms = wall_ms;

  if (ru_utime_us && ru_stime_us) {
    m.user_ms = double(*ru_utime_us) / 1000.0;
    m.sys_ms = double(*ru_stime_us) / 1000.0;
  } else if (stat_.samples >= 2 && stat_ms > 0) {
    const long clk = ::sysconf(_SC_CLK_TCK);
    const double tick_ms = 1000.0 / (clk > 0 ? clk : 100);
    m.user_ms = tick_ms * delta(first.utime_ticks + first.cutime_ticks, last.utime_ticks + last.cutime_ticks);
    m.sys_ms = tick_ms * delta(first.stime_ticks + first.cstime_ticks, last.stime_ticks + last.cstime_ticks);
    cpu_window_ms = static_cast<double>(stat_ms);
  }
  if (m.user_ms && m.sys_ms) {
    m.cpu_total_ms = *m.user_ms + *m.sys_ms;
    if (cpu_window_ms > 0) m.avg_cores_used = *m.cpu_total_ms / cpu_window_ms;
  }

  if (stat_.samples > 0) {
    const long pg = ::sysconf(_SC_PAGESIZE);
    m.rss_peak_bytes = std::max(rss_peak_pages_ * uint64_t(pg > 0 ? pg : 4096), vm_hwm_bytes_);
    m.threads_max = threads_max_;
  }
  if (stat_.samples >= 2 && stat_ms > 0) {
    const double per_second = 1000.0 / stat_ms;
    m.minflt_per_sec = per_second * delta(first.minflt + first.cminflt, last.minflt + last.cminflt);
    m.majflt_per_sec = per_second * delta(first.majflt + first.cmajflt, last.majflt + last.cmajflt);
  }
  if (io_.samples >= 2) {
    m.read_bytes = delta(*io_.before.read_bytes, *io_.after.read_bytes);
    m.write_bytes = delta(*io_.before.write_bytes, *io_.after.write_bytes);
  }
  const auto sched_ms = sched_.after.t_mono_ms - sched_.before.t_mono_ms;
  if (sched_.samples >= 2 && sched_ms > 0) {
    const double per_second = 1000.0 / sched_ms;
    m.voluntary_cs_per_sec = per_second * delta(*sched_.before.voluntary_ctxt, *sched_.after.voluntary_ctxt);
    m.involuntary_cs_per_sec = per_second * delta(*sched_.before.nonvoluntary_ctxt, *sched_.after.nonvoluntary_ctxt);
  }

  return m;
}

void applyPerfCounters(ProcessMetrics& m,
                       const CounterSnapshot& snap,
                       const std::vector<HwEvent>& events) {
  if (snap.time_running_ns == 0 || snap.values.empty() || snap.values.size() != events.size()) {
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
  const auto ratio = [](uint64_t numerator, uint64_t denominator, double factor) -> std::optional<double> {
    if (denominator == 0) return std::nullopt;
    return factor * double(numerator) / double(denominator);
  };
  m.ipc = ratio(m.instructions, m.cycles, 1.0);
  m.cache_miss_pct = ratio(m.cache_misses, m.cache_refs, 100.0);
  m.branch_miss_pct = ratio(m.branch_misses, m.branches, 100.0);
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
      {"samples", {{"stat", stat_samples}, {"io", io_samples}, {"sched", sched_samples}}},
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
