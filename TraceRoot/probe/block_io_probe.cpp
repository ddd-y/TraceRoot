#include "block_io_probe.h"

#include <utility>

namespace tr {

BlockIoProbe::BlockIoProbe(ProbeContext ctx) : ctx_(std::move(ctx)) {}

Status BlockIoProbe::load() {
  auto o = BpfObject::openFile(ctx_.bpfDir + "/block_io.bpf.o");
  if (!o) return Fail(o.error());
  obj_ = std::move(o.value());
  return obj_.load();
}

Status BlockIoProbe::attach() {
  auto* issue = obj_.findProgram("on_rq_issue");
  if (!issue)
    return Fail(Error::make(ErrCode::Internal, "program 'on_rq_issue' not found", "block_io"));
  auto* complete = obj_.findProgram("on_rq_complete");
  if (!complete)
    return Fail(Error::make(ErrCode::Internal, "program 'on_rq_complete' not found", "block_io"));

  auto* l1 = bpf_program__attach_tracepoint(issue, "block", "block_rq_issue");
  if (!l1) return Fail(Error::make(ErrCode::Internal, "attach block_rq_issue failed", "block_io"));
  links_.emplace_back(l1);

  auto* l2 = bpf_program__attach_tracepoint(complete, "block", "block_rq_complete");
  if (!l2) return Fail(Error::make(ErrCode::Internal, "attach block_rq_complete failed", "block_io"));
  links_.emplace_back(l2);
  return Ok();
}

Result<nlohmann::json> BlockIoProbe::collect() {
  auto* map = obj_.findMap("lat_hist");
  if (!map) return Error::make(ErrCode::Internal, "map 'lat_hist' not found", "block_io");

  struct Hist { uint64_t slots[32]; };

  nlohmann::json j;
  j["key"] = "block_io";
  nlohmann::json devs = nlohmann::json::array();

  forEachKey<uint32_t>(map, [&](uint32_t dev) {
    Hist h{};
    if (bpf_map__lookup_elem(map, &dev, sizeof(dev), &h, sizeof(h), 0) == 0) {
      nlohmann::json slots = nlohmann::json::array();
      uint64_t total = 0;
      for (int i = 0; i < 32; ++i) {
        slots.push_back(h.slots[i]);
        total += h.slots[i];
      }
      devs.push_back({{"dev", dev}, {"total", total}, {"slots", slots}});
    }
    return true;
  });

  j["devices"] = devs;
  return j;
}

} // namespace tr
