#pragma once

// 探针白名单：4 个 BPF 探针的元数据（id、用途、能力要求、开销估算、参数规格）。
// LLM 只能从这里挑探针、调参数；ProbePlanner 据此做白名单校验、参数钳制、能力过滤、预算裁剪。

#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace tr {

struct ParamSpec {
  std::string    name;
  nlohmann::json default_value;
  nlohmann::json min_value;
  nlohmann::json max_value;
  std::string    unit;
  std::string    doc;
};

struct ProbeDescriptor {
  std::string key;
  std::string title;
  std::string purpose;              // 一句话给 LLM 看
  std::vector<std::string> signals; // 对应瓶颈维度：cpu/cache/memory/io/sched
  std::vector<std::string> requirements; // 能力要求：perf_event_open / tracefs（C++20 里 requires 是关键字，不能用）
  double est_overhead_pct{0};       // 经验开销估算，用于预算裁剪
  bool   mandatory_for_demo{false}; // cpu_hotspot 必做，LLM 不得关闭
  bool   llm_enableable{true};      // LLM 能否追加启用
  std::vector<ParamSpec> params;
};

class ProbeCatalog {
public:
  static const ProbeCatalog& instance();
  const ProbeDescriptor* find(std::string_view key) const;
  const std::vector<ProbeDescriptor>& all() const;
  nlohmann::json toJsonForPrompt() const;   // 塞进 LLM Prompt 的 catalog 段

private:
  ProbeCatalog();
  std::vector<ProbeDescriptor> descriptors_;
};

} // namespace tr
