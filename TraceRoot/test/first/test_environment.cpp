// 环境采集 + 能力探测的真实运行测试

#include "../test_harness.h"

#include "../../scan/capabilities.h"
#include "../../scan/environment.h"

using namespace tr;

TR_TEST(environment_collect) {
  auto env = EnvironmentInfo::collect();
  TR_ASSERT(bool(env));
  auto& e = env.value();

  TR_ASSERT(!e.kernel.release.empty());   // 如 "5.15.0-105-generic"
  TR_ASSERT(e.cpu.logical_cores > 0);
  TR_ASSERT(e.cpu.physical_cores > 0);
  TR_ASSERT(e.memory.total_bytes > 0);
}

TR_TEST(capability_check) {
  auto caps = CapabilityChecker::check();
  TR_ASSERT(bool(caps));
  auto& c = caps.value();

  // perf_event_paranoid 正常范围 0..4（Linux 目前只用到 0/1/2/3，留 4 容错）
  TR_ASSERT(c.perf_event_paranoid >= 0 && c.perf_event_paranoid <= 4);
  // missing 里只能出现这三种，且不重复出现合法值以外的内容
  for (const auto& m : c.missing) {
    TR_ASSERT(m == "btf" || m == "tracefs" || m == "perf_event_open");
  }
}
