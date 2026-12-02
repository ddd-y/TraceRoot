#include "live_process.h"

#include <sys/poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <utility>

#include "../common/clock.h"
#include "../common/fs.h"
#include "procfs.h"

namespace tr {

nlohmann::json ProcessIdentity::toJson() const {
  return {{"start_time_ticks", startTimeTicks}, {"pid_namespace", pidNamespace}, {"boot_id", bootId}};
}

LiveProcess::LiveProcess(LiveProcess&& other) noexcept
    : pid_(other.pid_), fd_(std::exchange(other.fd_, -1)), identity_(std::move(other.identity_)) {}

LiveProcess::~LiveProcess() {
  if (fd_ >= 0) ::close(fd_);
}

Result<LiveProcess> LiveProcess::open(pid_t pid) {
  if (pid <= 0) return Error::make(ErrCode::Parse, "PID must be positive");
  const auto label = "PID " + std::to_string(pid);
#ifdef SYS_pidfd_open
  const int fd = static_cast<int>(::syscall(SYS_pidfd_open, pid, 0));
  if (fd < 0) {
    const int error = errno;
    if (error == ESRCH) return Error::make(ErrCode::NotFound, "target process does not exist", label);
    if (error == ENOSYS) return Error::make(ErrCode::Unsupported, "pidfd_open requires Linux 5.3 or later", label);
    return Error::make(ErrCode::Io, std::string("pidfd_open: ") + std::strerror(error), label);
  }
  LiveProcess process(pid, fd);
  auto sample = ProcFsReader(pid).sample();
  if (!sample) return sample.error();
  auto bootId = readProcFile("/proc/sys/kernel/random/boot_id");
  if (!bootId) return bootId.error();
  const auto bootEnd = bootId.value().find_last_not_of("\r\n");
  if (bootEnd == std::string::npos) return Error::make(ErrCode::Parse, "missing boot ID", label);
  bootId.value().erase(bootEnd + 1);
  struct stat ns{};
  if (::stat("/proc/self/ns/pid", &ns) < 0)
    return Error::make(ErrCode::Io, "cannot identify collector PID namespace", label);
  auto exited = process.exitedWithin(std::chrono::milliseconds(0));
  if (!exited) return exited.error();
  if (exited.value()) return Error::make(ErrCode::NotFound, "target process has exited", label);
  process.identity_ = {sample.value().start_time_ticks, static_cast<uint64_t>(ns.st_ino), std::move(bootId.value())};
  return process;
#else
  return Error::make(ErrCode::Unsupported, "pidfd_open is missing from the system headers", label);
#endif
}

Result<bool> LiveProcess::exitedWithin(std::chrono::milliseconds timeout) const {
  const auto deadline = monoNow() + timeout;
  struct pollfd observation{fd_, POLLIN, 0};
  for (;;) {
    const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - monoNow());
    const int delay = remaining.count() <= 0 ? 0 : static_cast<int>(std::min<int64_t>(remaining.count(), INT_MAX));
    const int ready = ::poll(&observation, 1, delay);
    if (ready == 0) {
      if (monoNow() < deadline) continue;
      return false;
    }
    if (ready > 0 && (observation.revents & (POLLIN | POLLHUP))) return true;
    if (ready < 0 && errno == EINTR) continue;
    return Error::make(ErrCode::Io, "could not monitor target process", std::to_string(pid_));
  }
}

} // namespace tr
