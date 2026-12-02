#include "perf_counters.h"

#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string>
#include <utility>

#include <linux/perf_event.h>

namespace tr {

namespace {

long perfEventOpen(struct perf_event_attr* attr, pid_t pid, int cpu, int group_fd, unsigned long flags) {
  return ::syscall(__NR_perf_event_open, attr, pid, cpu, group_fd, flags);
}

bool eventToAttr(HwEvent e, struct perf_event_attr& attr) {
  switch (e) {
    case HwEvent::Cycles:          attr.type = PERF_TYPE_HARDWARE; attr.config = PERF_COUNT_HW_CPU_CYCLES; return true;
    case HwEvent::Instructions:    attr.type = PERF_TYPE_HARDWARE; attr.config = PERF_COUNT_HW_INSTRUCTIONS; return true;
    case HwEvent::CacheReferences: attr.type = PERF_TYPE_HARDWARE; attr.config = PERF_COUNT_HW_CACHE_REFERENCES; return true;
    case HwEvent::CacheMisses:     attr.type = PERF_TYPE_HARDWARE; attr.config = PERF_COUNT_HW_CACHE_MISSES; return true;
    case HwEvent::Branches:        attr.type = PERF_TYPE_HARDWARE; attr.config = PERF_COUNT_HW_BRANCH_INSTRUCTIONS; return true;
    case HwEvent::BranchMisses:    attr.type = PERF_TYPE_HARDWARE; attr.config = PERF_COUNT_HW_BRANCH_MISSES; return true;
    case HwEvent::ContextSwitches: attr.type = PERF_TYPE_SOFTWARE; attr.config = PERF_COUNT_SW_CONTEXT_SWITCHES; return true;
    case HwEvent::PageFaults:      attr.type = PERF_TYPE_SOFTWARE; attr.config = PERF_COUNT_SW_PAGE_FAULTS; return true;
  }
  return false;
}

ErrCode errnoToErr(int e) {
  switch (e) {
    case EACCES:
    case EPERM:  return ErrCode::PermissionDenied;
    case ENODEV:
    case EOPNOTSUPP: return ErrCode::Unsupported;   // 注意：Linux 上 ENOTSUP == EOPNOTSUPP，别重复
    case ESRCH:  return ErrCode::NotFound;
    default:     return ErrCode::Internal;
  }
}

} // namespace

PerfCounterGroup::PerfCounterGroup(PerfCounterGroup&& o) noexcept : fds_(std::move(o.fds_)) {
  o.fds_.clear();
}

PerfCounterGroup& PerfCounterGroup::operator=(PerfCounterGroup&& o) noexcept {
  if (this != &o) {
    for (int fd : fds_) if (fd >= 0) ::close(fd);
    fds_ = std::move(o.fds_);
    o.fds_.clear();
  }
  return *this;
}

PerfCounterGroup::~PerfCounterGroup() {
  for (int fd : fds_) if (fd >= 0) ::close(fd);
}

Result<PerfCounterGroup> PerfCounterGroup::open(pid_t pid,
                                                const std::vector<HwEvent>& events,
                                                bool include_kernel) {
  if (events.empty()) {
    return Error::make(ErrCode::Internal, "no perf events requested", "PerfCounterGroup::open");
  }

  PerfCounterGroup g;
  for (size_t i = 0; i < events.size(); ++i) {
    struct perf_event_attr attr;
    std::memset(&attr, 0, sizeof(attr));
    attr.size = sizeof(attr);
    if (!eventToAttr(events[i], attr)) {
      return Error::make(ErrCode::Unsupported, "unknown hw event", "PerfCounterGroup::open");
    }
    attr.disabled = i == 0;            // 组长停止时，整组均暂停
    attr.inherit = 1;                  // 覆盖子进程
    attr.exclude_hv = 1;
    attr.exclude_kernel = include_kernel ? 0 : 1;
    if (i == 0)
      attr.read_format = PERF_FORMAT_GROUP | PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING;
    const int leader = g.fds_.empty() ? -1 : g.fds_.front();
    const int fd = (int)perfEventOpen(&attr, pid, -1, leader, PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) {
      int err = errno;
      return Error::make(errnoToErr(err), "perf_event_open failed",
                         "event#" + std::to_string(i));
    }
    g.fds_.push_back(fd);
  }
  return std::move(g);   // PerfCounterGroup 不可复制，显式移动
}

Status PerfCounterGroup::enable() {
  if (fds_.empty()) return Fail(Error::make(ErrCode::Internal, "empty group", "enable"));
  if (::ioctl(fds_[0], PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP) < 0) {
    return Fail(Error::make(errnoToErr(errno), "PERF_EVENT_IOC_ENABLE failed", "enable"));
  }
  return Ok();
}

Status PerfCounterGroup::disable() {
  if (fds_.empty()) return Fail(Error::make(ErrCode::Internal, "empty group", "disable"));
  if (::ioctl(fds_[0], PERF_EVENT_IOC_DISABLE, PERF_IOC_FLAG_GROUP) < 0) {
    return Fail(Error::make(errnoToErr(errno), "PERF_EVENT_IOC_DISABLE failed", "disable"));
  }
  return Ok();
}

Result<CounterSnapshot> PerfCounterGroup::read() const {
  if (fds_.empty()) return Error::make(ErrCode::Internal, "empty group", "read");
  size_t n = fds_.size();
  // read_format: nr, time_enabled, time_running, values[n]
  std::vector<uint64_t> buf(3 + n);
  ssize_t got = ::read(fds_[0], buf.data(), buf.size() * sizeof(uint64_t));
  if (got < 0) {
    return Error::make(errnoToErr(errno), "perf group read failed", "read");
  }
  if (got != static_cast<ssize_t>(buf.size() * sizeof(uint64_t)) || buf[0] != n) {
    return Error::make(ErrCode::Io, "incomplete perf group read", "read");
  }
  CounterSnapshot s;
  s.time_enabled_ns = buf[1];
  s.time_running_ns = buf[2];
  double sc = s.scale();
  for (size_t i = 0; i < n; ++i) {
    s.values.push_back((uint64_t)(double(buf[3 + i]) * sc));
  }
  return s;
}

} // namespace tr
