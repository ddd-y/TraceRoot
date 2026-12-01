#include "probe_catalog.h"

namespace tr {

const ProbeCatalog& ProbeCatalog::instance() {
  static const ProbeCatalog c;
  return c;
}

ProbeCatalog::ProbeCatalog() {
  descriptors_ = {
    {
      "cpu_hotspot", "CPU 热点采样",
      "函数级 CPU 热点排行（perf_event 采样，按指令地址计数）",
      {"cpu", "cache"},
      {"perf_event_open"},
      2.0, true, true,
      {{"sample_freq_hz", 199, 1, 9999, "Hz", "采样频率，越高开销越大"}},
    },
    {
      "page_fault", "缺页异常分析",
      "按 faulting IP 统计缺页，区分 minor/major",
      {"memory"},
      {"tracefs"},
      3.0, false, true,
      {},
    },
    {
      "block_io", "块 IO 延迟",
      "每设备 block IO 延迟 log2 直方图",
      {"io"},
      {"tracefs"},
      1.5, false, true,
      {},
    },
    {
      "sched_latency", "调度延迟",
      "任务就绪队列等待时长 log2 直方图",
      {"sched"},
      {"tracefs"},
      1.5, false, true,
      {},
    },
  };
}

const ProbeDescriptor* ProbeCatalog::find(std::string_view key) const {
  for (const auto& d : descriptors_)
    if (d.key == key) return &d;
  return nullptr;
}

const std::vector<ProbeDescriptor>& ProbeCatalog::all() const {
  return descriptors_;
}

nlohmann::json ProbeCatalog::toJsonForPrompt() const {
  nlohmann::json arr = nlohmann::json::array();
  for (const auto& d : descriptors_) {
    nlohmann::json params = nlohmann::json::array();
    for (const auto& p : d.params) {
      params.push_back({{"name", p.name}, {"default", p.default_value},
                        {"min", p.min_value}, {"max", p.max_value},
                        {"unit", p.unit}, {"doc", p.doc}});
    }
    arr.push_back({{"probe", d.key}, {"title", d.title}, {"purpose", d.purpose},
                   {"signals", d.signals}, {"params", params}});
  }
  return arr;
}

} // namespace tr
