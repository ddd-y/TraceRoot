// ProcessRunner：fork/exec + go-pipe + wait4 的真实运行测试

#include "../test_harness.h"

#include <thread>

#include "../../scan/process_runner.h"

using namespace tr;

TR_TEST(process_runner_true) {
  ProcessRunner r(RunSpec{{"/bin/true"}});
  auto pid = r.startPaused();
  TR_ASSERT(bool(pid));
  r.release();

  auto pr = r.wait();
  TR_ASSERT(bool(pr));
  TR_ASSERT(pr.value().exited);
  TR_ASSERT_EQ(pr.value().exit_code, 0);
}

TR_TEST(process_runner_false) {
  ProcessRunner r(RunSpec{{"/bin/false"}});
  auto pid = r.startPaused();
  TR_ASSERT(bool(pid));
  r.release();

  auto pr = r.wait();
  TR_ASSERT(bool(pr));
  TR_ASSERT(pr.value().exited);
  TR_ASSERT_EQ(pr.value().exit_code, 1);
}

TR_TEST(process_runner_sleep_walltime) {
  ProcessRunner r(RunSpec{{"/bin/sleep", "0.1"}});
  auto pid = r.startPaused();
  TR_ASSERT(bool(pid));
  std::this_thread::sleep_for(std::chrono::milliseconds(250));
  const auto releasedAt = monoNow();
  TR_ASSERT(bool(r.release()));

  auto pr = r.wait();
  TR_ASSERT(bool(pr));
  TR_ASSERT(pr.value().exited);
  TR_ASSERT_EQ(pr.value().exit_code, 0);
  TR_ASSERT(pr.value().wall_ms >= 50.0);   // sleep 0.1s，至少 50ms
  TR_ASSERT(pr.value().wall_ms <= monoMs(releasedAt, monoNow()));
}

TR_TEST(process_runner_rusage_present) {
  ProcessRunner r(RunSpec{{"/bin/sh", "-c", "i=0; while [ $i -lt 100000 ]; do i=$((i+1)); done"}});
  auto pid = r.startPaused();
  TR_ASSERT(bool(pid));
  r.release();

  auto pr = r.wait();
  TR_ASSERT(bool(pr));
  // 跑了 10 万次 shell 循环，一定有用户态 CPU 时间
  TR_ASSERT(pr.value().ru_utime_us > 0);
}
