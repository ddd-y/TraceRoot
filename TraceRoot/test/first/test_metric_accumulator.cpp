// MetricAccumulator + applyPerfCounters：进程指标差分的纯逻辑测试

#include "../test_harness.h"

#include <unistd.h>

#include "../../scan/metric_accumulator.h"

using namespace tr;

TR_TEST(accumulator_cpu_time_from_rusage) {
  MetricAccumulator acc;
  // 没喂样本，只给 rusage：应以 rusage 为准算 CPU 时间
  auto m = acc.finish(/*wall_ms=*/1000.0,
                      /*ru_utime_us=*/500000,
                      /*ru_stime_us=*/100000);
  TR_ASSERT_NEAR(m.user_ms.value(), 500.0, 1e-6);
  TR_ASSERT_NEAR(m.sys_ms.value(), 100.0, 1e-6);
  TR_ASSERT_NEAR(m.cpu_total_ms.value(), 600.0, 1e-6);
  TR_ASSERT_NEAR(m.avg_cores_used.value(), 0.6, 1e-6);   // 600ms / 1000ms
  TR_ASSERT(!m.rss_peak_bytes);
}

TR_TEST(accumulator_peak_and_deltas) {
  MetricAccumulator acc;

  ProcSample s1, s2;
  s1.rss_pages = 100;
  s1.minflt = 100;
  s1.read_bytes = 1000;
  s1.write_bytes = 0;
  s1.num_threads = 1;

  s2.rss_pages = 200;      // 峰值 200 页
  s2.minflt = 150;         // +50 次缺页
  s2.read_bytes = 2000;    // +1000 字节读
  s2.write_bytes = 0;
  s2.t_mono_ms = 1000;
  s2.num_threads = 4;

  acc.onSample(s1);
  acc.onSample(s2);

  auto m = acc.finish(1000.0);   // 1 秒窗口

  long pg = ::sysconf(_SC_PAGESIZE);
  if (pg <= 0) pg = 4096;

  TR_ASSERT_EQ(m.rss_peak_bytes, (uint64_t)200 * (uint64_t)pg);
  TR_ASSERT_NEAR(m.minflt_per_sec.value(), 50.0, 1e-6);
  TR_ASSERT_EQ(m.read_bytes, uint64_t(1000));
  TR_ASSERT_EQ(m.threads_max, 4);
}

TR_TEST(accumulator_distinguishes_missing_io_from_measured_zero) {
  MetricAccumulator acc;
  ProcSample readable;
  readable.read_bytes = 1048576;
  readable.write_bytes = 0;
  acc.onSample(readable);
  const auto single = acc.finish(20.0).toJson();
  TR_ASSERT(single.at("io").at("read_bytes").is_null());
  TR_ASSERT(single.at("memory").at("majflt_per_sec").is_null());

  ProcSample unavailable;
  unavailable.t_mono_ms = 20;
  acc.onSample(unavailable);
  TR_ASSERT(!acc.finish(20.0).read_bytes);

  readable.t_mono_ms = 30;
  acc.onSample(readable);
  const auto enough = acc.finish(30.0).toJson();
  TR_ASSERT_EQ(enough.at("samples").at("io"), 2);
  TR_ASSERT_EQ(enough.at("io").at("read_bytes"), 0);
  TR_ASSERT_EQ(enough.at("memory").at("majflt_per_sec"), 0.0);
  TR_ASSERT(enough.at("sched").at("involuntary_cs_per_sec").is_null());
}

TR_TEST(apply_perf_counters) {
  ProcessMetrics m;
  std::vector<HwEvent> events = {
      HwEvent::Cycles, HwEvent::Instructions,
      HwEvent::CacheReferences, HwEvent::CacheMisses,
      HwEvent::Branches, HwEvent::BranchMisses,
  };
  CounterSnapshot snap;
  snap.values = {1000, 2000, 100, 10, 50, 5};   // 与 events 顺序一致
  snap.time_running_ns = 100;

  applyPerfCounters(m, snap, events);

  TR_ASSERT(m.perf_available);
  TR_ASSERT_EQ(m.cycles, uint64_t(1000));
  TR_ASSERT_EQ(m.instructions, uint64_t(2000));
  TR_ASSERT_NEAR(m.ipc.value(), 2.0, 1e-9);              // 2000/1000
  TR_ASSERT_NEAR(m.cache_miss_pct.value(), 10.0, 1e-9);  // 10/100*100
  TR_ASSERT_NEAR(m.branch_miss_pct.value(), 10.0, 1e-9); // 5/50*100

  snap.values[0] = 0;
  applyPerfCounters(m, snap, events);
  TR_ASSERT(!m.ipc);
}

TR_TEST(apply_perf_counters_empty_marks_unavailable) {
  ProcessMetrics m;
  CounterSnapshot snap;   // 空 values
  applyPerfCounters(m, snap, {});
  TR_ASSERT(!m.perf_available);
}

TR_TEST(apply_perf_counters_that_never_ran_are_unavailable) {
  ProcessMetrics m;
  CounterSnapshot snap;
  snap.values = {0, 0};
  snap.time_enabled_ns = 100;
  applyPerfCounters(m, snap, {HwEvent::Cycles, HwEvent::Instructions});
  TR_ASSERT(!m.perf_available);
}
