#include "probe_manager.h"

#include <algorithm>
#include <thread>
#include <utility>

#include "../decision/probe_catalog.h"
#include "../decision/probe_plan.h"
#include "block_io_probe.h"
#include "cpu_hotspot_probe.h"
#include "page_fault_probe.h"
#include "sched_latency_probe.h"

namespace tr {

Result<std::vector<std::unique_ptr<IProbe>>>
ProbeManager::build(const std::vector<std::string>& keys, const ProbeContext& ctx) {
  ProbePlan plan;
  plan.probes.reserve(keys.size());
  for (const auto& key : keys) {
    ProbeSelection selection;
    selection.key = key;
    selection.enabled = true;
    plan.probes.push_back(std::move(selection));
  }
  return build(plan, ctx);
}

Result<std::vector<std::unique_ptr<IProbe>>>
ProbeManager::build(const ProbePlan& plan, const ProbeContext& ctx) {
  std::vector<std::unique_ptr<IProbe>> probes;
  for (const auto& selection : plan.probes) {
    if (!selection.enabled) continue;
    const auto& k = selection.key;
    if (k == "cpu_hotspot") {
      auto probe = std::make_unique<CpuHotspotProbe>(ctx);
      const auto freq = selection.params.find("sample_freq_hz");
      if (freq != selection.params.end()) {
        const auto* descriptor = ProbeCatalog::instance().find(k);
        if (!descriptor)
          return Error::make(ErrCode::Internal, "cpu_hotspot missing from probe catalog", "ProbeManager::build");
        const auto spec = std::find_if(descriptor->params.begin(), descriptor->params.end(),
                                       [](const ParamSpec& p) { return p.name == "sample_freq_hz"; });
        if (spec == descriptor->params.end())
          return Error::make(ErrCode::Internal, "sample_freq_hz missing from probe catalog", "ProbeManager::build");
        if (!freq->is_number_integer() || freq->get<double>() < spec->min_value.get<double>() ||
            freq->get<double>() > spec->max_value.get<double>())
          return Error::make(ErrCode::Parse, "cpu_hotspot.sample_freq_hz must be an integer within the catalog range",
                             "ProbeManager::build");
        probe->setSampleFreq(freq->get<int>());
      }
      probes.push_back(std::move(probe));
    } else if (k == "page_fault") probes.push_back(std::make_unique<PageFaultProbe>(ctx));
    else if (k == "block_io") probes.push_back(std::make_unique<BlockIoProbe>(ctx));
    else if (k == "sched_latency") probes.push_back(std::make_unique<SchedLatencyProbe>(ctx));
    else
      return Error::make(ErrCode::NotFound, "unknown probe key: " + k, "ProbeManager::build");
  }
  return probes;
}

Result<nlohmann::json>
ProbeManager::run(const std::vector<std::string>& keys, const ProbeContext& ctx,
                  std::chrono::milliseconds timeout) {
  auto built = build(keys, ctx);
  if (!built) return built.error();
  auto& probes = built.value();

  for (auto& p : probes) {
    auto s = p->load();
    if (!s) return Error::make(ErrCode::Internal,
                               std::string(p->key()) + " load failed: " + s.error().message, "run");
  }
  for (auto& p : probes) {
    auto s = p->attach();
    if (!s) return Error::make(ErrCode::Internal,
                               std::string(p->key()) + " attach failed: " + s.error().message, "run");
  }
  for (auto& p : probes) {
    auto s = p->start();
    if (!s) return Error::make(ErrCode::Internal,
                               std::string(p->key()) + " start failed: " + s.error().message, "run");
  }

  // 等待：stop 标志置位 或 超时
  auto deadline = std::chrono::steady_clock::now() + timeout;
  while (true) {
    if (ctx.stop && ctx.stop->load()) break;
    if (std::chrono::steady_clock::now() >= deadline) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }

  for (auto& p : probes) p->stop();

  nlohmann::json out = nlohmann::json::object();
  for (auto& p : probes) {
    auto r = p->collect();
    if (r) {
      out[std::string(p->key())] = r.value();
    } else {
      out[std::string(p->key())] = {{"error", r.error().message}};
      if (ctx.warn) ctx.warn(std::string(p->key()) + ": " + r.error().message);
    }
  }
  return out;
}

} // namespace tr
