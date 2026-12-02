#include "process_runner.h"

#include <sys/resource.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <grp.h>
#include <limits>
#include <optional>
#include <pwd.h>
#include <sched.h>
#include <string_view>
#include <utility>

namespace tr {

namespace {

struct TargetUser {
  uid_t uid;
  gid_t gid;
  std::vector<gid_t> groups;
};

template <class Id>
bool readCallerId(const char* variable, Id& id) {
  const char* value = std::getenv(variable);
  if (!value) return false;
  const std::string_view text(value);
  const auto parsed = std::from_chars(text.data(), text.data() + text.size(), id);
  return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() &&
         id != 0 && id != std::numeric_limits<Id>::max();
}

Result<std::optional<TargetUser>> targetUser() {
  if (::geteuid() != 0) return std::optional<TargetUser>{};

  TargetUser user{};
  user.uid = ::getuid();
  user.gid = ::getgid();
  if (user.uid == 0 && (!readCallerId("SUDO_UID", user.uid) || !readCallerId("SUDO_GID", user.gid))) {
    return Error::make(ErrCode::PermissionDenied,
                       "a root collector must be started with sudo by a non-root user", "startPaused");
  }
  ::passwd entry{};
  ::passwd* account = nullptr;
  std::vector<char> accountBuffer(16384);
  if (user.gid == 0 || ::getpwuid_r(user.uid, &entry, accountBuffer.data(), accountBuffer.size(), &account) != 0 ||
      !account) {
    return Error::make(ErrCode::PermissionDenied, "could not identify a non-root target user", "startPaused");
  }
  const std::string name = account->pw_name;
  int n = 0;
  ::getgrouplist(name.c_str(), user.gid, nullptr, &n);
  user.groups.resize(n);
  if (::getgrouplist(name.c_str(), user.gid, user.groups.data(), &n) < 0) {
    return Error::make(ErrCode::PermissionDenied, "could not resolve target user's groups", "startPaused");
  }
  user.groups.resize(n);
  return std::optional<TargetUser>(std::move(user));
}

} // namespace

ProcessRunner::ProcessRunner(RunSpec spec, int stdoutFd, int stderrFd)
    : spec_(std::move(spec)), stdoutFd_(stdoutFd), stderrFd_(stderrFd) {}

ProcessRunner::~ProcessRunner() {
  if (pid_ > 0 && !result_.exited) {
    ::kill(pid_, SIGKILL);
    ::waitpid(pid_, nullptr, 0);
  }
  for (int& fd : pipe_fds_) {
    if (fd >= 0) { ::close(fd); fd = -1; }
  }
}

Result<pid_t> ProcessRunner::startPaused() {
  if (spec_.argv.empty()) {
    return Error::make(ErrCode::Internal, "RunSpec.argv is empty", "startPaused");
  }
  auto user = targetUser();
  if (!user) return user.error();
  if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pipe_fds_) < 0) {
    return Error::make(ErrCode::Io, "socketpair() failed", "startPaused");
  }

  pid_t p = ::fork();
  if (p < 0) {
    ::close(pipe_fds_[0]); ::close(pipe_fds_[1]);
    pipe_fds_[0] = pipe_fds_[1] = -1;
    return Error::make(ErrCode::Io, "fork() failed", "startPaused");
  }

  if (p == 0) {
    // ---- 子进程 ----
    ::close(pipe_fds_[1]);   // 只保留读端

    char go;
    ssize_t received;
    do {
      received = ::read(pipe_fds_[0], &go, 1);
    } while (received < 0 && errno == EINTR);
    ::close(pipe_fds_[0]);
    if (received != 1 || go != 'g') ::_exit(126);

    if (user.value()) {
      const auto& caller = *user.value();
      if (::setgroups(caller.groups.size(), caller.groups.data()) < 0 ||
          ::setresgid(caller.gid, caller.gid, caller.gid) < 0 ||
          ::setresuid(caller.uid, caller.uid, caller.uid) < 0 ||
          ::prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) < 0) {
        constexpr char message[] = "could not drop privileges for the target program\n";
        ::write(STDERR_FILENO, message, sizeof(message) - 1);
        ::_exit(126);
      }
    }
    if (!spec_.cwd.empty() && ::chdir(spec_.cwd.c_str()) < 0) ::_exit(126);
    if (stdoutFd_ >= 0 && ::dup2(stdoutFd_, STDOUT_FILENO) < 0) ::_exit(126);
    if (stderrFd_ >= 0 && ::dup2(stderrFd_, STDERR_FILENO) < 0) ::_exit(126);

    if (!spec_.cpu_affinity.empty()) {
      cpu_set_t set;
      CPU_ZERO(&set);
      for (int c : spec_.cpu_affinity) CPU_SET(c, &set);
      ::sched_setaffinity(0, sizeof(set), &set);
    }

    std::vector<char*> argv;
    for (auto& s : spec_.argv) argv.push_back(const_cast<char*>(s.c_str()));
    argv.push_back(nullptr);

    if (spec_.env.empty()) {
      ::execve(spec_.argv[0].c_str(), argv.data(), environ);
    } else {
      std::vector<char*> envp;
      for (auto& s : spec_.env) envp.push_back(const_cast<char*>(s.c_str()));
      envp.push_back(nullptr);
      ::execve(spec_.argv[0].c_str(), argv.data(), envp.data());
    }
    ::_exit(127);   // exec 失败
  }

  // ---- 父进程 ----
  ::close(pipe_fds_[0]);
  pipe_fds_[0] = -1;
  pid_ = p;
  result_.pid = p;
  return p;
}

Status ProcessRunner::release() {
  if (released_) return Ok();
  if (pipe_fds_[1] < 0) return Fail(Error::make(ErrCode::Io, "target is not waiting", "release"));
  char go = 'g';
  ssize_t sent;
  t0_ = monoNow();
  do {
    sent = ::send(pipe_fds_[1], &go, 1, MSG_NOSIGNAL);
  } while (sent < 0 && errno == EINTR);
  ::close(pipe_fds_[1]);
  pipe_fds_[1] = -1;
  if (sent != 1) return Fail(Error::make(ErrCode::Io, "could not start target", "release"));
  released_ = true;
  return Ok();
}

void ProcessRunner::fillResult(int status, const ::rusage& ru) {
  result_.exited = true;
  result_.wall_ms = released_ ? monoMs(t0_, monoNow()) : 0.0;
  result_.ru_utime_us = (int64_t)ru.ru_utime.tv_sec * 1000000 + ru.ru_utime.tv_usec;
  result_.ru_stime_us = (int64_t)ru.ru_stime.tv_sec * 1000000 + ru.ru_stime.tv_usec;
  if (WIFEXITED(status)) {
    result_.exit_code = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    result_.signaled = true;
    result_.signal = WTERMSIG(status);
    result_.exit_code = 128 + result_.signal;
  }
}

bool ProcessRunner::poll() {
  if (result_.exited) return true;
  if (pid_ <= 0) return false;
  int status = 0;
  ::rusage ru;
  std::memset(&ru, 0, sizeof(ru));
  pid_t r = ::wait4(pid_, &status, WNOHANG, &ru);
  if (r == 0) return false;
  if (r < 0) {
    if (errno == EINTR) return false;
    result_.exited = true;                 // ESRCH 等按已退出处理
    result_.wall_ms = released_ ? monoMs(t0_, monoNow()) : 0.0;
    return true;
  }
  fillResult(status, ru);
  return true;
}

Result<ProcessResult> ProcessRunner::wait() {
  if (result_.exited) return result_;
  int status = 0;
  ::rusage ru;
  std::memset(&ru, 0, sizeof(ru));
  pid_t r;
  do {
    r = ::wait4(pid_, &status, 0, &ru);
  } while (r < 0 && errno == EINTR);
  if (r < 0) {
    return Error::make(ErrCode::Io, "wait4 failed", "wait");
  }
  fillResult(status, ru);
  return result_;
}

} // namespace tr
