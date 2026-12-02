#include "sched_latency_probe.h"

#include <sys/stat.h>

#include <thread>
#include <utility>

namespace tr {

namespace {

constexpr uint32_t kIdlePhase = 1;
constexpr uint32_t kRunPhase = 2;

struct TargetIdentity {
  uint64_t device, inode;
  uint32_t localPid, kernelTgid;
};

Result<nlohmann::json> readHistogram(bpf_map* map, uint32_t key, const char* scope) {
  struct Hist { uint64_t slots[32]; };
  Hist h{};
  if (bpf_map__lookup_elem(map, &key, sizeof(key), &h, sizeof(h), 0) != 0)
    return Error::make(ErrCode::Internal, "lookup runq_hist failed", "sched_latency");
  nlohmann::json slots = nlohmann::json::array();
  uint64_t total = 0;
  for (auto count : h.slots) {
    slots.push_back(count);
    total += count;
  }
  return nlohmann::json{{"scope", scope}, {"total", total}, {"slots", std::move(slots)}};
}

} // namespace

SchedLatencyProbe::SchedLatencyProbe(ProbeContext ctx) : ctx_(std::move(ctx)) {}

Status SchedLatencyProbe::load() {
  auto o = BpfObject::openFile(ctx_.bpfDir + "/sched_latency.bpf.o");
  if (!o) return Fail(o.error());
  obj_ = std::move(o.value());
  return obj_.load();
}

Status SchedLatencyProbe::attach() {
  if (!links_.empty()) return Ok();
  if (ctx_.pid > 0) {
    struct stat ns{};
    if (::stat("/proc/self/ns/pid", &ns) < 0)
      return Fail(Error::make(ErrCode::Io, "cannot identify PID namespace", "sched_latency"));
    uint32_t key = 0;
    TargetIdentity target{static_cast<uint64_t>(ns.st_dev), ns.st_ino, static_cast<uint32_t>(ctx_.pid), 0};
    auto* map = obj_.findMap("sched_target");
    if (!map || bpf_map__update_elem(map, &key, sizeof(key), &target, sizeof(target), BPF_ANY) != 0)
      return Fail(Error::make(ErrCode::Internal, "cannot configure scheduler target", "sched_latency"));
  }

  const std::pair<const char*, const char*> events[] = {
      {"on_wakeup", "sched_wakeup"},
      {"on_wakeup_new", "sched_wakeup_new"},
      {"on_exec", "sched_process_exec"},
      {"on_switch", "sched_switch"},
  };
  std::vector<BpfLink> links;
  for (const auto& [program, event] : events) {
    auto* prog = obj_.findProgram(program);
    if (!prog) return Fail(Error::make(ErrCode::Internal, "scheduler program not found", program));
    auto* link = bpf_program__attach_raw_tracepoint(prog, event);
    if (!link || libbpf_get_error(link))
      return Fail(Error::make(ErrCode::Internal, "cannot attach scheduler event", event));
    links.emplace_back(link);
  }
  links_ = std::move(links);
  return Ok();
}

Status SchedLatencyProbe::setPhase(uint32_t phase) {
  auto* map = obj_.findMap("capture_phase");
  uint32_t key = 0;
  if (!map || bpf_map__update_elem(map, &key, sizeof(key), &phase, sizeof(phase), BPF_ANY) != 0)
    return Fail(Error::make(ErrCode::Internal, "cannot set capture phase", "sched_latency"));
  return Ok();
}

Status SchedLatencyProbe::captureBaseline(std::chrono::milliseconds duration) {
  if (auto status = attach(); !status) return status;
  if (auto status = setPhase(kIdlePhase); !status) return status;
  const auto start = std::chrono::steady_clock::now();
  std::this_thread::sleep_for(duration);
  if (auto status = setPhase(0); !status) return status;
  idleWallMs_ = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
  return Ok();
}

Status SchedLatencyProbe::start() { return setPhase(kRunPhase); }

Status SchedLatencyProbe::stop() { return setPhase(0); }

Result<nlohmann::json> SchedLatencyProbe::collect() {
  auto* map = obj_.findMap("runq_hist");
  if (!map) return Error::make(ErrCode::Internal, "map 'runq_hist' not found", "sched_latency");

  auto system = readHistogram(map, 1, "system");
  if (!system) return system.error();
  auto target = readHistogram(map, 2, "process");
  if (!target) return target.error();
  auto* identityMap = obj_.findMap("sched_target");
  uint32_t key = 0;
  TargetIdentity identity{};
  if (!identityMap || bpf_map__lookup_elem(identityMap, &key, sizeof(key), &identity, sizeof(identity), 0) != 0)
    return Error::make(ErrCode::Internal, "cannot read scheduler target", "sched_latency");
  target.value()["available"] = identity.kernelTgid != 0;
  auto& j = system.value();
  j["key"] = "sched_latency";
  j["target"] = std::move(target.value());
  if (idleWallMs_ > 0) {
    auto idle = readHistogram(map, 0, "system");
    if (!idle) return idle.error();
    idle.value()["window_ms"] = idleWallMs_;
    j["idle"] = std::move(idle.value());
  }
  return system;
}

} // namespace tr
