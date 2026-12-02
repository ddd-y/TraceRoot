#pragma once

// 测量层复用：
//   1) sampleWindow<T>   —— 通用采集窗口（模板，三处共用同一段控制流）
//   2) 归一化函数         —— 公式只写一遍，单位由强类型保证
//   3) 数据源（SystemSampler / ProcFsReader）—— 真正按"从哪取数"分，见各自头文件

#include <chrono>
#include <functional>
#include <thread>

#include <unistd.h>

#include "../common/clock.h"
#include "../common/result.h"
#include "procfs.h"
#include "system_sampler.h"

namespace tr {

struct Cores   { double v{0}; };   // 单位：核，如 1.90 核
struct Percent { double v{0}; };   // 单位：占全部核的百分比

template <class Snapshot>
struct Window {
  Snapshot before{};
  Snapshot after{};
  double    duration_ms{0};
  int       samples{0};

  void add(const Snapshot& value) {
    if (samples++ == 0) before = value;
    after = value;
  }
};

// 通用采集窗口。total 为上限，shouldStop 为提前结束谓词（如目标已退出）。
template <class Snapshot>
Result<Window<Snapshot>> sampleWindow(
    std::chrono::milliseconds total,
    std::chrono::milliseconds period,
    const std::function<Result<Snapshot>()>& source,
    const std::function<bool()>& shouldStop = {}) {
  if (period <= std::chrono::milliseconds(0)) {
    return Error::make(ErrCode::Internal, "sampleWindow: period must be > 0", "sampleWindow");
  }
  auto b = source();
  if (!b) return b.error();

  Window<Snapshot> w;
  w.add(b.value());

  auto t0 = monoNow();
  while (true) {
    if (shouldStop && shouldStop()) break;
    if (monoMs(t0, monoNow()) >= double(total.count())) break;
    std::this_thread::sleep_for(period);
    auto a = source();
    if (!a) return a.error();
    w.add(a.value());
  }
  w.duration_ms = monoMs(t0, monoNow());
  return w;
}

// ---- 系统 CPU 差分 ----
struct SystemCpuDelta {
  double busy{0}, idle{0}, iowait{0}, steal{0}, total{0};

  static SystemCpuDelta compute(const SystemSample& b, const SystemSample& a) {
    SystemCpuDelta d;
    auto sub = [](uint64_t x, uint64_t y) { return double(x > y ? x - y : 0); };
    d.busy = sub(a.cpu_user, b.cpu_user) + sub(a.cpu_nice, b.cpu_nice)
           + sub(a.cpu_system, b.cpu_system) + sub(a.cpu_irq, b.cpu_irq)
           + sub(a.cpu_softirq, b.cpu_softirq) + sub(a.cpu_steal, b.cpu_steal);
    d.idle = sub(a.cpu_idle, b.cpu_idle) + sub(a.cpu_iowait, b.cpu_iowait);
    d.iowait = sub(a.cpu_iowait, b.cpu_iowait);
    d.steal = sub(a.cpu_steal, b.cpu_steal);
    d.total = d.busy + d.idle;
    return d;
  }
};

inline Percent systemBusy(const SystemSample& before, const SystemSample& after) {
  auto d = SystemCpuDelta::compute(before, after);
  if (d.total <= 0) return Percent{0};
  return Percent{100.0 * d.busy / d.total};
}

inline Percent systemIowait(const SystemSample& before, const SystemSample& after) {
  auto d = SystemCpuDelta::compute(before, after);
  if (d.total <= 0) return Percent{0};
  return Percent{100.0 * d.iowait / d.total};
}

inline Percent systemSteal(const SystemSample& before, const SystemSample& after) {
  auto d = SystemCpuDelta::compute(before, after);
  if (d.total <= 0) return Percent{0};
  return Percent{100.0 * d.steal / d.total};
}

// 进程 CPU：返回"核数"，含子进程（cutime/cstime）
inline Cores processCores(const ProcSample& before, const ProcSample& after, double dt_ms) {
  if (dt_ms <= 0) return Cores{0};
  long clk = ::sysconf(_SC_CLK_TCK);
  if (clk <= 0) clk = 100;
  uint64_t t0 = before.utime_ticks + before.stime_ticks + before.cutime_ticks + before.cstime_ticks;
  uint64_t t1 = after.utime_ticks + after.stime_ticks + after.cutime_ticks + after.cstime_ticks;
  double dticks = double(t1 > t0 ? t1 - t0 : 0);
  double cpu_ms = dticks * 1000.0 / double(clk);
  return Cores{cpu_ms / dt_ms};
}

} // namespace tr
