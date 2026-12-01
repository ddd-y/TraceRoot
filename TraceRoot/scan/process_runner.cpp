#include "process_runner.h"

#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include <csignal>
#include <cstring>
#include <sched.h>
#include <utility>

namespace tr {

ProcessRunner::ProcessRunner(RunSpec spec) : spec_(std::move(spec)) {}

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
  if (::pipe(pipe_fds_) < 0) {
    return Error::make(ErrCode::Io, "pipe() failed", "startPaused");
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

    if (!spec_.cwd.empty()) ::chdir(spec_.cwd.c_str());

    if (!spec_.cpu_affinity.empty()) {
      cpu_set_t set;
      CPU_ZERO(&set);
      for (int c : spec_.cpu_affinity) CPU_SET(c, &set);
      ::sched_setaffinity(0, sizeof(set), &set);
    }

    char go;
    ::read(pipe_fds_[0], &go, 1);   // 等父进程放行
    ::close(pipe_fds_[0]);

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
  t0_ = monoNow();
  result_.pid = p;
  return p;
}

Status ProcessRunner::release() {
  if (released_) return Ok();
  released_ = true;
  if (pipe_fds_[1] >= 0) {
    char go = 'g';
    ssize_t w = ::write(pipe_fds_[1], &go, 1);
    ::close(pipe_fds_[1]);
    pipe_fds_[1] = -1;
    (void)w;
  }
  return Ok();
}

void ProcessRunner::fillResult(int status, const ::rusage& ru) {
  result_.exited = true;
  result_.wall_ms = monoMs(t0_, monoNow());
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
    result_.exited = true;                 // ESRCH 等按已退出处理
    result_.wall_ms = monoMs(t0_, monoNow());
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
  pid_t r = ::wait4(pid_, &status, 0, &ru);
  if (r < 0) {
    return Error::make(ErrCode::Io, "wait4 failed", "wait");
  }
  fillResult(status, ru);
  return result_;
}

} // namespace tr
