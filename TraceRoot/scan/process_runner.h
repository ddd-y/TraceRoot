#pragma once

#include <string>
#include <vector>

#include <sys/resource.h>
#include <unistd.h>

#include "../common/clock.h"
#include "../common/result.h"

namespace tr {

struct RunSpec {
  std::vector<std::string> argv;      // argv[0] 为可执行文件
  std::string cwd;
  std::vector<std::string> env;       // 空 = 继承父进程环境
  std::vector<int> cpu_affinity;      // 空 = 不绑核
};

struct ProcessResult {
  pid_t   pid{0};
  int     exit_code{0};
  bool    exited{false};
  bool    signaled{false};
  int     signal{0};
  double  wall_ms{0};
  int64_t ru_utime_us{0}, ru_stime_us{0};   // 用于退出后补 CPU 时间
};

// fork/exec + 启动信号。startPaused() 拉起后子进程阻塞等放行，
// release() 之后才 exec —— 保证"先挂探针、再跑目标"，且不丢 main 之前的初始化阶段。
class ProcessRunner {
public:
  explicit ProcessRunner(RunSpec spec, int stdoutFd = -1, int stderrFd = -1);

  Result<pid_t> startPaused();
  Status release();

  // 阻塞等待退出（wait4，含 rusage）
  Result<ProcessResult> wait();

  // 非阻塞轮询
  bool poll();

  const ProcessResult& result() const { return result_; }
  pid_t pid() const { return pid_; }

  ~ProcessRunner();

private:
  void fillResult(int status, const ::rusage& ru);

  RunSpec spec_;
  int stdoutFd_;
  int stderrFd_;
  pid_t   pid_{-1};
  int     pipe_fds_[2]{-1, -1};
  ProcessResult result_;
  SteadyClock::time_point t0_;
  bool released_{false};
};

} // namespace tr
