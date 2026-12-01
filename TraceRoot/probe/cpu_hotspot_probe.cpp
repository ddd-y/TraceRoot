#include "cpu_hotspot_probe.h"

#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <utility>

namespace tr {

namespace {

long perf_event_open(struct perf_event_attr* attr, pid_t pid, int cpu, int group_fd, unsigned long flags) {
  return ::syscall(__NR_perf_event_open, attr, pid, cpu, group_fd, flags);
}

int ncpus() {
  long n = ::sysconf(_SC_NPROCESSORS_ONLN);
  return n > 0 ? (int)n : 1;
}

// 打开某个 CPU 的采样事件：先硬件 cycles，失败降级软件 cpu-clock。
Result<int> open_sampling_event(int cpu, int freq_hz, bool& used_hw) {
  struct perf_event_attr attr;
  std::memset(&attr, 0, sizeof(attr));
  attr.size = sizeof(attr);
  attr.type = PERF_TYPE_HARDWARE;
  attr.config = PERF_COUNT_HW_CPU_CYCLES;
  attr.sample_freq = 1;
  attr.freq = freq_hz;
  attr.disabled = 1;
  attr.exclude_hv = 1;

  int fd = (int)perf_event_open(&attr, -1, cpu, -1, 0);
  if (fd >= 0) {
    used_hw = true;
    return fd;
  }

  // 降级：软件 cpu-clock
  std::memset(&attr, 0, sizeof(attr));
  attr.size = sizeof(attr);
  attr.type = PERF_TYPE_SOFTWARE;
  attr.config = PERF_COUNT_SW_CPU_CLOCK;
  attr.sample_freq = 1;
  attr.freq = freq_hz;
  attr.disabled = 1;

  fd = (int)perf_event_open(&attr, -1, cpu, -1, 0);
  if (fd >= 0) {
    used_hw = false;
    return fd;
  }
  return Error::make(ErrCode::PermissionDenied,
                     std::string("perf_event_open: ") + std::strerror(errno), "open_sampling_event");
}

} // namespace

CpuHotspotProbe::CpuHotspotProbe(ProbeContext ctx) : ctx_(std::move(ctx)) {}

CpuHotspotProbe::~CpuHotspotProbe() {
  for (int fd : perf_fds_) if (fd >= 0) ::close(fd);
}

Status CpuHotspotProbe::load() {
  auto o = BpfObject::openFile(ctx_.bpfDir + "/cpu_hotspot.bpf.o");
  if (!o) return Fail(o.error());
  obj_ = std::move(o.value());
  return obj_.load();
}

Status CpuHotspotProbe::attach() {
  auto* prog = obj_.findProgram("on_sample");
  if (!prog) return Fail(Error::make(ErrCode::Internal, "program 'on_sample' not found", "cpu_hotspot"));
  auto* tmap = obj_.findMap("target");
  if (!tmap) return Fail(Error::make(ErrCode::Internal, "map 'target' not found", "cpu_hotspot"));

  __u32 key0 = 0;
  __u32 tgid = (__u32)(ctx_.pid > 0 ? ctx_.pid : 0);
  bpf_map__update_elem(tmap, &key0, sizeof(key0), &tgid, sizeof(tgid), BPF_ANY);

  int n = ncpus();
  for (int cpu = 0; cpu < n; ++cpu) {
    bool hw = false;
    auto fd = open_sampling_event(cpu, sample_freq_hz_, hw);
    if (!fd) return Fail(fd.error());
    perf_fds_.push_back(fd.value());

    auto* link = bpf_program__attach_perf_event(prog, fd.value());
    if (!link)
      return Fail(Error::make(ErrCode::Internal, "attach_perf_event failed", "cpu_hotspot"));
    links_.emplace_back(link);
    used_hw_cycles_ = hw;
  }
  return Ok();
}

Status CpuHotspotProbe::start() {
  for (int fd : perf_fds_) {
    if (::ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) < 0)
      return Fail(Error::make(ErrCode::Io, "PERF_EVENT_IOC_ENABLE failed", "cpu_hotspot"));
  }
  return Ok();
}

Status CpuHotspotProbe::stop() {
  for (int fd : perf_fds_) ::ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
  return Ok();
}

Result<nlohmann::json> CpuHotspotProbe::collect() {
  auto* map = obj_.findMap("ip_counts");
  if (!map) return Error::make(ErrCode::Internal, "map 'ip_counts' not found", "cpu_hotspot");

  std::vector<std::pair<uint64_t, uint64_t>> entries;
  forEachKey<uint64_t>(map, [&](uint64_t ip) {
    uint64_t count = 0;
    if (bpf_map__lookup_elem(map, &ip, sizeof(ip), &count, sizeof(count), 0) == 0)
      entries.emplace_back(ip, count);
    return true;
  });

  std::sort(entries.begin(), entries.end(),
            [](const auto& a, const auto& b) { return a.second > b.second; });

  nlohmann::json j;
  j["key"] = "cpu_hotspot";
  j["event"] = used_hw_cycles_ ? "cycles" : "cpu_clock";
  j["sample_freq_hz"] = sample_freq_hz_;

  nlohmann::json top = nlohmann::json::array();
  size_t n = std::min<size_t>(entries.size(), 20);
  for (size_t i = 0; i < n; ++i) {
    top.push_back({{"ip", entries[i].first}, {"samples", entries[i].second}});
  }
  j["top"] = top;
  return j;
}

} // namespace tr
