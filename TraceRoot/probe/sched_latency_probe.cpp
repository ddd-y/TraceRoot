#include "sched_latency_probe.h"

#include <utility>

namespace tr {

SchedLatencyProbe::SchedLatencyProbe(ProbeContext ctx) : ctx_(std::move(ctx)) {}

Status SchedLatencyProbe::load() {
  auto o = BpfObject::openFile(ctx_.bpfDir + "/sched_latency.bpf.o");
  if (!o) return Fail(o.error());
  obj_ = std::move(o.value());
  return obj_.load();
}

Status SchedLatencyProbe::attach() {
  auto* wake = obj_.findProgram("on_wakeup");
  if (!wake)
    return Fail(Error::make(ErrCode::Internal, "program 'on_wakeup' not found", "sched_latency"));
  auto* sw = obj_.findProgram("on_switch");
  if (!sw)
    return Fail(Error::make(ErrCode::Internal, "program 'on_switch' not found", "sched_latency"));

  auto* l1 = bpf_program__attach_tracepoint(wake, "sched", "sched_wakeup");
  if (!l1) return Fail(Error::make(ErrCode::Internal, "attach sched_wakeup failed", "sched_latency"));
  links_.emplace_back(l1);

  auto* l2 = bpf_program__attach_tracepoint(sw, "sched", "sched_switch");
  if (!l2) return Fail(Error::make(ErrCode::Internal, "attach sched_switch failed", "sched_latency"));
  links_.emplace_back(l2);
  return Ok();
}

Result<nlohmann::json> SchedLatencyProbe::collect() {
  auto* map = obj_.findMap("runq_hist");
  if (!map) return Error::make(ErrCode::Internal, "map 'runq_hist' not found", "sched_latency");

  struct Hist { uint64_t slots[32]; };
  uint32_t key = 0;
  Hist h{};
  if (bpf_map__lookup_elem(map, &key, sizeof(key), &h, sizeof(h), 0) != 0)
    return Error::make(ErrCode::Internal, "lookup runq_hist failed", "sched_latency");

  nlohmann::json j;
  j["key"] = "sched_latency";
  nlohmann::json slots = nlohmann::json::array();
  uint64_t total = 0;
  for (int i = 0; i < 32; ++i) {
    slots.push_back(h.slots[i]);
    total += h.slots[i];
  }
  j["total"] = total;
  j["slots"] = slots;
  return j;
}

} // namespace tr
