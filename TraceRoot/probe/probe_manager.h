#pragma once

#include <chrono>
#include <memory>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "../common/result.h"
#include "i_probe.h"

namespace tr {

struct ProbePlan;

class ProbeManager {
public:
  // 根据 key 列表创建探针实例
  static Result<std::vector<std::unique_ptr<IProbe>>>
  build(const std::vector<std::string>& keys, const ProbeContext& ctx);

  // 按计划创建已启用的探针，并在加载前应用参数。
  static Result<std::vector<std::unique_ptr<IProbe>>>
  build(const ProbePlan& plan, const ProbeContext& ctx);

  // 完整跑一遍：load → attach → start → 等 stop/timeout → stop → collect
  static Result<nlohmann::json>
  run(const std::vector<std::string>& keys, const ProbeContext& ctx,
      std::chrono::milliseconds timeout);
};

} // namespace tr
