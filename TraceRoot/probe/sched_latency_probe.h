#pragma once

#include <vector>

#include "../bpf/bpf_loader.h"
#include "i_probe.h"

namespace tr {

// 调度延迟探针，采集空载、带载和目标线程各自的就绪等待。
class SchedLatencyProbe : public IProbe {
public:
  explicit SchedLatencyProbe(ProbeContext ctx);

  std::string_view key() const override { return "sched_latency"; }
  Status load() override;
  Status attach() override;
  Status captureBaseline(std::chrono::milliseconds duration) override;
  Status start() override;
  Status stop() override;
  Result<nlohmann::json> collect() override;

private:
  Status setPhase(uint32_t phase);

  ProbeContext ctx_;
  BpfObject obj_;
  std::vector<BpfLink> links_;
  double idleWallMs_{0};
};

} // namespace tr
