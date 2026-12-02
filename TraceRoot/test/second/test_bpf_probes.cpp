// 第二阶段 BPF 探针的功能测试：load / attach / start / stop / collect 生命周期。
// 需要 root + 已编译的 .bpf.o（KERNSIGHT_BPF_DIR 指向 build 目录下的 bpf/）；不满足则 SKIP。

#include "../test_harness.h"

#include <unistd.h>

#include <chrono>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "../../probe/block_io_probe.h"
#include "../../probe/cpu_hotspot_probe.h"
#include "../../probe/page_fault_probe.h"
#include "../../probe/probe_manager.h"
#include "../../probe/sched_latency_probe.h"

using namespace tr;

namespace {

std::string bpfDir() {
#ifdef KERNSIGHT_BPF_DIR
  return KERNSIGHT_BPF_DIR;
#else
  return "bpf";
#endif
}

ProbeContext makeCtx() {
  ProbeContext ctx;
  ctx.pid = ::getpid();
  ctx.bpfDir = bpfDir();
  return ctx;
}

// 烧 CPU + 触内存，给采样 / 缺页探针制造活动
void burnCpuAndMemory(std::chrono::milliseconds dur) {
  auto t0 = std::chrono::steady_clock::now();
  volatile unsigned long x = 0;
  std::vector<char> buf(1 << 20);
  while (std::chrono::steady_clock::now() - t0 < dur) {
    x += 1;
    for (size_t i = 0; i < buf.size(); i += 4096)
      buf[i] = (char)x;
  }
  (void)x;
}

} // namespace

TR_TEST(bpf_cpu_hotspot) {
  if (::geteuid() != 0) TR_SKIP("需要 root 挂载 perf_event");

  CpuHotspotProbe probe(makeCtx());
  if (auto s = probe.load(); !s) TR_SKIP("load failed: " + s.error().message);
  if (auto s = probe.attach(); !s) TR_SKIP("attach failed: " + s.error().message);
  probe.start();

  burnCpuAndMemory(std::chrono::milliseconds(300));

  probe.stop();
  auto r = probe.collect();
  TR_ASSERT(bool(r));
  TR_ASSERT(r.value().contains("top"));
  TR_ASSERT(r.value()["top"].is_array());
}

TR_TEST(bpf_page_fault) {
  if (::geteuid() != 0) TR_SKIP("需要 root 挂载 tracepoint");

  PageFaultProbe probe(makeCtx());
  if (auto s = probe.load(); !s) TR_SKIP("load failed: " + s.error().message);
  if (auto s = probe.attach(); !s) TR_SKIP("attach failed: " + s.error().message);
  probe.start();

  burnCpuAndMemory(std::chrono::milliseconds(300));

  probe.stop();
  auto r = probe.collect();
  TR_ASSERT(bool(r));
  TR_ASSERT(r.value().contains("top"));
}

TR_TEST(bpf_block_io) {
  if (::geteuid() != 0) TR_SKIP("需要 root 挂载 tracepoint");

  BlockIoProbe probe(makeCtx());
  if (auto s = probe.load(); !s) TR_SKIP("load failed: " + s.error().message);
  if (auto s = probe.attach(); !s) TR_SKIP("attach failed: " + s.error().message);
  probe.start();

  std::this_thread::sleep_for(std::chrono::milliseconds(300));

  probe.stop();
  auto r = probe.collect();
  TR_ASSERT(bool(r));
  TR_ASSERT(r.value().contains("devices"));
}

TR_TEST(bpf_sched_latency) {
  if (::geteuid() != 0) TR_SKIP("需要 root 挂载 tracepoint");

  SchedLatencyProbe probe(makeCtx());
  if (auto s = probe.load(); !s) TR_SKIP("load failed: " + s.error().message);
  if (auto s = probe.attach(); !s) TR_SKIP("attach failed: " + s.error().message);
  TR_ASSERT(bool(probe.captureBaseline(std::chrono::milliseconds(100))));
  TR_ASSERT(bool(probe.start()));

  std::thread worker([] {
    for (int i = 0; i < 10; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
  });
  worker.join();

  TR_ASSERT(bool(probe.stop()));
  auto r = probe.collect();
  TR_ASSERT(bool(r));
  const auto& target = r.value().at("target");
  TR_ASSERT_EQ(r.value().at("scope"), "system");
  TR_ASSERT_EQ(r.value().at("idle").at("scope"), "system");
  TR_ASSERT_EQ(target.at("scope"), "process");
  TR_ASSERT_EQ(target.at("available"), true);
  TR_ASSERT(target.at("total").get<uint64_t>() >= 10);
  TR_ASSERT(r.value().at("total").get<uint64_t>() >= target.at("total").get<uint64_t>());
}

TR_TEST(bpf_probe_manager_run) {
  if (::geteuid() != 0) TR_SKIP("需要 root");

  std::vector<std::string> keys = {"cpu_hotspot", "page_fault", "block_io", "sched_latency"};
  ProbeContext ctx = makeCtx();

  auto r = ProbeManager::run(keys, ctx, std::chrono::milliseconds(200));
  TR_ASSERT(bool(r));
  TR_ASSERT(r.value().is_object());
}
