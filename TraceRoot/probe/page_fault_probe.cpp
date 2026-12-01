#include "page_fault_probe.h"

#include <algorithm>
#include <utility>

namespace tr {

PageFaultProbe::PageFaultProbe(ProbeContext ctx) : ctx_(std::move(ctx)) {}

Status PageFaultProbe::load() {
  auto o = BpfObject::openFile(ctx_.bpfDir + "/page_fault.bpf.o");
  if (!o) return Fail(o.error());
  obj_ = std::move(o.value());
  return obj_.load();
}

Status PageFaultProbe::attach() {
  auto* prog = obj_.findProgram("on_page_fault");
  if (!prog)
    return Fail(Error::make(ErrCode::Internal, "program 'on_page_fault' not found", "page_fault"));
  auto* tmap = obj_.findMap("target");
  if (!tmap)
    return Fail(Error::make(ErrCode::Internal, "map 'target' not found", "page_fault"));

  __u32 key0 = 0;
  __u32 tgid = (__u32)(ctx_.pid > 0 ? ctx_.pid : 0);
  bpf_map__update_elem(tmap, &key0, sizeof(key0), &tgid, sizeof(tgid), BPF_ANY);

  auto* link = bpf_program__attach_tracepoint(prog, "exceptions", "page_fault_user");
  if (!link)
    return Fail(Error::make(ErrCode::Internal, "attach_tracepoint failed", "page_fault"));
  links_.emplace_back(link);
  return Ok();
}

Result<nlohmann::json> PageFaultProbe::collect() {
  auto* map = obj_.findMap("fault_counts");
  if (!map)
    return Error::make(ErrCode::Internal, "map 'fault_counts' not found", "page_fault");

  struct FaultCount { uint64_t minor; uint64_t major; };
  std::vector<std::pair<uint64_t, FaultCount>> entries;
  forEachKey<uint64_t>(map, [&](uint64_t ip) {
    FaultCount c{};
    if (bpf_map__lookup_elem(map, &ip, sizeof(ip), &c, sizeof(c), 0) == 0)
      entries.emplace_back(ip, c);
    return true;
  });

  std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) {
    return (a.second.minor + a.second.major) > (b.second.minor + b.second.major);
  });

  nlohmann::json j;
  j["key"] = "page_fault";
  nlohmann::json top = nlohmann::json::array();
  size_t n = std::min<size_t>(entries.size(), 20);
  for (size_t i = 0; i < n; ++i) {
    top.push_back({{"ip", entries[i].first},
                   {"minor", entries[i].second.minor},
                   {"major", entries[i].second.major}});
  }
  j["top"] = top;
  return j;
}

} // namespace tr
