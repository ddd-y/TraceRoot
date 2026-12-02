// idle_baseline：summarizeWindow 纯逻辑 + collectIdleBaseline 真实跑一次

#include "../test_harness.h"

#include <chrono>

#include "../../scan/idle_baseline.h"

using namespace tr;

TR_TEST(summarize_window_busy_and_memory) {
  Window<SystemSample> w;
  // before 全 0
  // after：user=30 → busy 30%；内存 total=1000, available=400 → used 60%
  w.after.cpu_user = 30;
  w.after.cpu_idle = 70;
  w.after.mem_total_bytes = 1000;
  w.after.mem_available_bytes = 400;
  w.duration_ms = 1000;
  w.samples = 10;

  auto s = summarizeWindow(w);
  TR_ASSERT_NEAR(s.busy_pct, 30.0, 1e-6);
  TR_ASSERT_NEAR(s.mem_used_pct, 60.0, 1e-6);
}

TR_TEST(summarize_window_contention_high) {
  Window<SystemSample> w;
  w.after.cpu_user = 30;   // busy 30% > 20% → host_cpu_busy
  w.after.cpu_idle = 70;
  w.duration_ms = 1000;
  w.samples = 10;

  auto s = summarizeWindow(w);
  TR_ASSERT_EQ(s.contention_level, std::string("high"));
  TR_ASSERT(s.flags.size() == 1);
  TR_ASSERT_EQ(s.flags[0], std::string("host_cpu_busy"));
}

TR_TEST(summarize_window_contention_low) {
  Window<SystemSample> w;
  w.after.cpu_user = 5;    // busy 5%
  w.after.cpu_idle = 95;
  w.duration_ms = 1000;
  w.samples = 10;

  auto s = summarizeWindow(w);
  TR_ASSERT_EQ(s.contention_level, std::string("low"));
  TR_ASSERT(s.flags.empty());
}

TR_TEST(single_system_snapshot_cannot_measure_wait) {
  SystemSample snapshot;
  snapshot.cpu_iowait = 20;
  Window<SystemSample> window;
  window.add(snapshot);
  const auto summary = summarizeWindow(window);
  TR_ASSERT_EQ(summary.samples, 1);
  TR_ASSERT(!summary.available);
}

TR_TEST(collect_idle_baseline_runs) {
  auto sys = SystemSampler::open();
  TR_ASSERT(bool(sys));
  auto idle = collectIdleBaseline(sys.value(), std::chrono::milliseconds(100));
  TR_ASSERT(bool(idle));
  auto& s = idle.value();
  TR_ASSERT(s.available);
  TR_ASSERT(s.samples >= 1);
  TR_ASSERT(s.busy_pct >= 0.0 && s.busy_pct <= 100.0);
}
