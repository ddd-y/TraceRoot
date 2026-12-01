// 两个数据源的真实读取测试：SystemSampler（整机）、ProcFsReader（进程）

#include "../test_harness.h"

#include <unistd.h>

#include "../../scan/procfs.h"
#include "../../scan/system_sampler.h"

using namespace tr;

TR_TEST(system_sampler_open_and_sample) {
  auto sys = SystemSampler::open();
  TR_ASSERT(bool(sys));

  auto s = sys.value().sample();
  TR_ASSERT(bool(s));
  auto& v = s.value();

  TR_ASSERT(v.mem_total_bytes > 0);
  // 系统自开机以来总有 CPU 时间，8 个状态之和应 > 0
  uint64_t cpu_sum = v.cpu_user + v.cpu_nice + v.cpu_system + v.cpu_idle
                   + v.cpu_iowait + v.cpu_irq + v.cpu_softirq + v.cpu_steal;
  TR_ASSERT(cpu_sum > 0);
}

TR_TEST(procfs_read_self) {
  // 先烧一点 CPU，确保 utime/stime 至少累积 1 个 clock tick（否则刚启动的进程可能还是 0）
  volatile unsigned long x = 0;
  for (unsigned long i = 0; i < 50000000; ++i) x += i;
  (void)x;

  ProcFsReader reader(::getpid());
  auto s = reader.sample();
  TR_ASSERT(bool(s));
  auto& v = s.value();

  TR_ASSERT(v.num_threads >= 1);
  TR_ASSERT(v.vsize_bytes > 0);
  // 烧过 CPU 后，utime/stime 应 > 0
  TR_ASSERT(v.utime_ticks + v.stime_ticks > 0);
}

TR_TEST(procfs_threads_contains_self) {
  ProcFsReader reader(::getpid());
  auto tids = reader.threads();
  TR_ASSERT(bool(tids));

  bool found = false;
  for (pid_t t : tids.value()) {
    if (t == ::getpid()) { found = true; break; }
  }
  TR_ASSERT(found);
}

TR_TEST(procfs_missing_pid_returns_error) {
  ProcFsReader reader(99999999);   // 几乎不可能存在的 pid
  auto s = reader.sample();
  TR_ASSERT(!bool(s));             // 应返回 NotFound 错误
}
