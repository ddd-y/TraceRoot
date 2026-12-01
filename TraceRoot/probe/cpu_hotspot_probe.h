#pragma once

#include <string>
#include <vector>

#include "../bpf/bpf_loader.h"
#include "i_probe.h"

namespace tr {

// CPU 热点采样探针：perf_event 采样（硬件 cycles 优先，降级软件 cpu-clock）。
class CpuHotspotProbe : public IProbe {
public:
  explicit CpuHotspotProbe(ProbeContext ctx);
  ~CpuHotspotProbe() override;

  std::string_view key() const override { return "cpu_hotspot"; }
  Status load() override;
  Status attach() override;
  Status start() override;
  Status stop() override;
  Result<nlohmann::json> collect() override;

  void setSampleFreq(int hz) { sample_freq_hz_ = hz; }

private:
  ProbeContext ctx_;
  BpfObject obj_;
  std::vector<BpfLink> links_;
  std::vector<int> perf_fds_;
  int  sample_freq_hz_{199};
  bool used_hw_cycles_{false};
};

} // namespace tr
