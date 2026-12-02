// PerfCounterGroup：真实打开 perf_event 计数器（环境不允许则 SKIP）

#include "../test_harness.h"

#include <unistd.h>

#include "../../scan/perf_counters.h"

using namespace tr;

TR_TEST(perf_group_software_events) {
  // 软件事件（上下文切换 / 页错误）普通权限通常可开
  auto g = PerfCounterGroup::open(::getpid(),
                                  {HwEvent::ContextSwitches, HwEvent::PageFaults},
                                  /*include_kernel=*/true);
  if (!g) TR_SKIP("perf_event_open unavailable: " + g.error().message);

  // 第三个事件必须继续用首个事件作为组长。
  auto triple = PerfCounterGroup::open(::getpid(),
                                       {HwEvent::ContextSwitches, HwEvent::PageFaults, HwEvent::PageFaults},
                                       /*include_kernel=*/true);
  TR_ASSERT(bool(triple));
  auto group = std::move(triple.value());
  TR_ASSERT(bool(group.enable()));
  volatile int x = 0;
  for (int i = 0; i < 1000000; ++i) x += i;   // 制造一点 CPU 活动
  (void)x;
  TR_ASSERT(bool(group.disable()));

  auto snap = group.read();
  TR_ASSERT(bool(snap));
  TR_ASSERT_EQ(snap.value().values.size(), size_t(3));
  TR_ASSERT(snap.value().time_enabled_ns > 0);
  TR_ASSERT(snap.value().values[1] >= 0);   // 页错误计数可读
}

TR_TEST(perf_group_hardware_events) {
  // 硬件事件（cycles / instructions）在 paranoid=2 非 root 下可能 EACCES，故 SKIP
  auto g = PerfCounterGroup::open(::getpid(),
                                  {HwEvent::Cycles, HwEvent::Instructions},
                                  /*include_kernel=*/false);
  if (!g) TR_SKIP("hardware perf events unavailable: " + g.error().message);

  auto group = std::move(g.value());
  group.enable();
  volatile int x = 0;
  for (int i = 0; i < 100000; ++i) x += i;
  (void)x;
  group.disable();

  auto snap = group.read();
  TR_ASSERT(bool(snap));
  TR_ASSERT_EQ(snap.value().values.size(), size_t(2));
  TR_ASSERT(snap.value().values[1] > 0);   // values[1] = instructions，跑了 10 万次循环必有指令
}
