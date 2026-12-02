#pragma once

#include <chrono>
#include <cstdint>
#include <string>

#include <sys/types.h>

#include <nlohmann/json.hpp>

#include "../common/result.h"

namespace tr {

struct ProcessIdentity {
  uint64_t startTimeTicks{0};
  uint64_t pidNamespace{0};
  std::string bootId;

  nlohmann::json toJson() const;
};

// pidfd 保持对同一个进程实例的引用，只用于等待其退出。
class LiveProcess {
public:
  static Result<LiveProcess> open(pid_t pid);
  LiveProcess(LiveProcess&& other) noexcept;
  ~LiveProcess();

  pid_t pid() const { return pid_; }
  const ProcessIdentity& identity() const { return identity_; }
  Result<bool> exitedWithin(std::chrono::milliseconds timeout) const;

private:
  LiveProcess(pid_t pid, int fd) : pid_(pid), fd_(fd) {}

  pid_t pid_;
  int fd_;
  ProcessIdentity identity_;
};

} // namespace tr
