#pragma once

#include <vector>

#include "../bpf/bpf_loader.h"
#include "i_probe.h"

namespace tr {

// 调度延迟探针：tracepoint sched/sched_wakeup + sched/sched_switch。
class SchedLatencyProbe : public IProbe {
public:
  explicit SchedLatencyProbe(ProbeContext ctx);

  std::string_view key() const override { return "sched_latency"; }
  Status load() override;
  Status attach() override;
  Status start() override { return Ok(); }
  Status stop() override { return Ok(); }
  Result<nlohmann::json> collect() override;

private:
  ProbeContext ctx_;
  BpfObject obj_;
  std::vector<BpfLink> links_;
};

} // namespace tr
