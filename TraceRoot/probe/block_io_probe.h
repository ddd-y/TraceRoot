#pragma once

#include <vector>

#include "../bpf/bpf_loader.h"
#include "i_probe.h"

namespace tr {

// 块 IO 延迟探针：tracepoint block/block_rq_issue + block/block_rq_complete。
class BlockIoProbe : public IProbe {
public:
  explicit BlockIoProbe(ProbeContext ctx);

  std::string_view key() const override { return "block_io"; }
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
