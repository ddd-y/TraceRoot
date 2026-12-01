#pragma once

#include <vector>

#include "../bpf/bpf_loader.h"
#include "i_probe.h"

namespace tr {

// 缺页热点探针：tracepoint exceptions/page_fault_user。
class PageFaultProbe : public IProbe {
public:
  explicit PageFaultProbe(ProbeContext ctx);

  std::string_view key() const override { return "page_fault"; }
  Status load() override;
  Status attach() override;
  Status start() override { return Ok(); }   // tracepoint 无 enable/disable
  Status stop() override { return Ok(); }
  Result<nlohmann::json> collect() override;

private:
  ProbeContext ctx_;
  BpfObject obj_;
  std::vector<BpfLink> links_;
};

} // namespace tr
