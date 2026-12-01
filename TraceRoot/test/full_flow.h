#pragma once

#include <string>
#include <vector>

namespace tr {

// 跑一遍第一阶段的完整流程：
//   环境采集 → 空载基线 → 拉起目标 → 运行期采样 → 指标计算 → 规则 → 写 baseline.json
// 返回 0 成功，非 0 失败。
int runFullPhase1Flow(const std::vector<std::string>& targetArgv,
                      const std::string& outPath);

} // namespace tr
