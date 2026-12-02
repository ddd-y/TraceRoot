#pragma once

// 探针插件接口：统一的 load / attach / start / stop / collect 生命周期。

#include <atomic>
#include <chrono>
#include <functional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "../common/result.h"

namespace tr {

struct ProbeContext {
  pid_t pid{-1};                 // 目标进程 tgid
  std::string bpfDir;            // .bpf.o 所在目录
  std::atomic<bool>* stop{nullptr};
  std::function<void(std::string)> warn;
};

class IProbe {
public:
  virtual ~IProbe() = default;

  virtual std::string_view key() const = 0;

  virtual Status load() = 0;      // 打开 + 加载 BPF 对象
  virtual Status attach() = 0;    // 挂载到 perf_event / tracepoint
  virtual Status captureBaseline(std::chrono::milliseconds) { return Ok(); } // 在带载探针挂载前
  virtual Status start() = 0;     // 使能采样
  virtual Status stop() = 0;      // 停止
  virtual Result<nlohmann::json> collect() = 0;   // 读 map → JSON
};

} // namespace tr
