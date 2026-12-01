// cpu_meter.h 里的纯逻辑测试：采样窗口 + CPU 差分归一化（不依赖 /proc，可离线跑）

#include "../test_harness.h"

#include <chrono>
#include <unistd.h>

#include "../../scan/cpu_meter.h"

using namespace tr;

namespace {

// 构造一个 SystemSample，只关心 CPU 字段
SystemSample makeSys(uint64_t user, uint64_t system, uint64_t idle,
                     uint64_t iowait, uint64_t steal) {
  SystemSample s;
  s.cpu_user = user;
  s.cpu_system = system;
  s.cpu_idle = idle;
  s.cpu_iowait = iowait;
  s.cpu_steal = steal;
  return s;
}

} // namespace

// ---- 采样窗口 ----

TR_TEST(sampleWindow_collects_first_and_last) {
  int calls = 0;
  auto src = [&]() -> Result<int> {
    ++calls;
    return calls;   // 返回 1,2,3,...
  };
  auto w = sampleWindow<int>(std::chrono::milliseconds(30),
                             std::chrono::milliseconds(10), src);
  TR_ASSERT(bool(w));
  TR_ASSERT_EQ(w.value().before, 1);      // 首帧 = 第一次采样
  TR_ASSERT(w.value().after >= 2);        // 末帧 >= 第二次采样
  TR_ASSERT(w.value().samples >= 2);
}

TR_TEST(sampleWindow_shouldStop) {
  int calls = 0;
  auto src = [&]() -> Result<int> { ++calls; return calls; };
  auto w = sampleWindow<int>(std::chrono::milliseconds(1000),
                             std::chrono::milliseconds(10), src,
                             [&]() { return calls >= 3; });
  TR_ASSERT(bool(w));
  TR_ASSERT_EQ(w.value().before, 1);
  TR_ASSERT_EQ(w.value().after, 3);       // 第 3 次采样后触发提前停止
}

// ---- 系统 CPU 差分 ----

TR_TEST(system_busy_percent) {
  SystemSample b = makeSys(0, 0, 0, 0, 0);
  SystemSample a = makeSys(50, 0, 50, 0, 0);   // busy=50, total=100
  TR_ASSERT_NEAR(systemBusy(b, a).v, 50.0, 1e-9);
  TR_ASSERT_NEAR(systemIowait(b, a).v, 0.0, 1e-9);
  TR_ASSERT_NEAR(systemSteal(b, a).v, 0.0, 1e-9);
}

TR_TEST(system_iowait_percent) {
  SystemSample b = makeSys(0, 0, 0, 0, 0);
  SystemSample a = makeSys(40, 0, 50, 10, 0);  // busy=40, iowait=10, idle=60 → total=100
  TR_ASSERT_NEAR(systemBusy(b, a).v, 40.0, 1e-9);
  TR_ASSERT_NEAR(systemIowait(b, a).v, 10.0, 1e-9);
}

TR_TEST(system_steal_percent) {
  SystemSample b = makeSys(0, 0, 0, 0, 0);
  SystemSample a = makeSys(30, 0, 60, 0, 10);  // busy=40, steal=10 → total=100
  TR_ASSERT_NEAR(systemSteal(b, a).v, 10.0, 1e-9);
  TR_ASSERT_NEAR(systemBusy(b, a).v, 40.0, 1e-9);
}

TR_TEST(system_delta_saturates_on_decrease) {
  // 计数器理论上只增不减；若异常倒退，饱和减应得到 0 而不是负数
  SystemSample b = makeSys(100, 0, 100, 0, 0);
  SystemSample a = makeSys(50, 0, 50, 0, 0);
  TR_ASSERT_NEAR(systemBusy(b, a).v, 0.0, 1e-9);   // total<=0 → 返回 0
}

TR_TEST(system_cpu_delta_compute) {
  SystemSample b = makeSys(0, 0, 0, 0, 0);
  SystemSample a = makeSys(30, 0, 60, 5, 5);
  auto d = SystemCpuDelta::compute(b, a);
  TR_ASSERT_NEAR(d.busy, 35.0, 1e-9);    // user 30 + steal 5
  TR_ASSERT_NEAR(d.iowait, 5.0, 1e-9);
  TR_ASSERT_NEAR(d.steal, 5.0, 1e-9);
  TR_ASSERT_NEAR(d.total, 100.0, 1e-9);  // busy 35 + idle(60+5)=65
}

// ---- 进程 CPU ----

TR_TEST(process_cores_uses_clk_tck) {
  ProcSample b, a;
  a.utime_ticks = 100;   // 100 ticks
  long clk = ::sysconf(_SC_CLK_TCK);
  if (clk <= 0) clk = 100;
  double expected = (100.0 * 1000.0 / double(clk)) / 1000.0;   // = 100 / clk
  TR_ASSERT_NEAR(processCores(b, a, 1000.0).v, expected, 1e-9);
}

TR_TEST(process_cores_includes_children) {
  ProcSample b, a;
  a.utime_ticks = 50;      // 自己
  a.cutime_ticks = 50;     // 子进程，合计 100 ticks
  long clk = ::sysconf(_SC_CLK_TCK);
  if (clk <= 0) clk = 100;
  double expected = (100.0 * 1000.0 / double(clk)) / 1000.0;
  TR_ASSERT_NEAR(processCores(b, a, 1000.0).v, expected, 1e-9);
}
