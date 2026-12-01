#include "capabilities.h"

#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstring>
#include <string>

#include <linux/perf_event.h>

#include "../common/fs.h"

namespace tr {

namespace {

bool pathExists(const std::string& p) {
  struct stat st;
  return ::stat(p.c_str(), &st) == 0;
}

long perfEventOpen(struct perf_event_attr* attr, pid_t pid, int cpu, int group_fd, unsigned long flags) {
  return ::syscall(__NR_perf_event_open, attr, pid, cpu, group_fd, flags);
}

} // namespace

Result<CapabilityInfo> CapabilityChecker::check() {
  CapabilityInfo c;
  c.is_root = (::geteuid() == 0);

  auto pp = readProcFile("/proc/sys/kernel/perf_event_paranoid");
  if (pp) {
    try { c.perf_event_paranoid = std::stoi(pp.value()); } catch (...) { c.perf_event_paranoid = 3; }
  }

  c.btf_available = pathExists("/sys/kernel/btf/vmlinux");
  c.tracefs_mounted = pathExists("/sys/kernel/tracing") || pathExists("/sys/kernel/debug/tracing");

  // 试开一个软件事件，判断 perf_event_open 是否可用
  {
    struct perf_event_attr attr;
    std::memset(&attr, 0, sizeof(attr));
    attr.size = sizeof(attr);
    attr.type = PERF_TYPE_SOFTWARE;
    attr.config = PERF_COUNT_SW_TASK_CLOCK;
    attr.disabled = 1;
    long fd = perfEventOpen(&attr, 0, -1, -1, 0);
    if (fd >= 0) {
      c.perf_events_available = true;
      ::close(fd);
    } else {
      c.perf_events_available = false;
    }
  }

  if (!c.btf_available) c.missing.push_back("btf");
  if (!c.tracefs_mounted) c.missing.push_back("tracefs");
  if (!c.perf_events_available) c.missing.push_back("perf_event_open");

  return c;
}

nlohmann::json CapabilityInfo::toJson() const {
  using nlohmann::json;
  return json{
      {"is_root", is_root},
      {"perf_event_paranoid", perf_event_paranoid},
      {"btf_available", btf_available},
      {"tracefs_mounted", tracefs_mounted},
      {"perf_events_available", perf_events_available},
      {"missing", missing},
  };
}

} // namespace tr
