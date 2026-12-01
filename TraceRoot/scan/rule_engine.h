#pragma once

#include <map>
#include <string>
#include <vector>

#include "../common/result.h"
#include <nlohmann/json.hpp>
#include "idle_baseline.h"
#include "metric_accumulator.h"

namespace tr {

struct BottleneckScore {
  std::string type;
  double      score{0};
  double      confidence{0};
  std::vector<std::string> evidence;
};

struct ProbeRecommendation {
  std::string probe;
  int         priority{1};
  std::string source{"rule"};
  std::string reason;
};

struct RuleOutcome {
  std::vector<BottleneckScore>      ranked;               // 按 score 降序
  std::vector<ProbeRecommendation>  recommended_probes;   // 去重
  std::vector<std::string>          hits;                 // 命中的 rule id

  nlohmann::json toJson() const;
};

// 把进程指标 + 空载/运行期环境摊平成规则引擎认识的 "metric -> value"。
// 拿不到的指标（如 perf 不可用时的 ipc）不写入，规则据此保守跳过。
std::map<std::string, double> buildMetricValues(const ProcessMetrics& proc,
                                                const SystemWindowSummary& idle,
                                                const SystemWindowSummary& ambient);

// 阈值 + 权重规则。纯函数，可离线单测。规则数据来自 config/rules.json。
class RuleEngine {
public:
  static Result<RuleEngine> loadFromFile(const std::string& path);

  // 文件缺失 / 解析失败时的内置兜底规则
  static RuleEngine builtin();

  RuleOutcome evaluate(const std::map<std::string, double>& metrics) const;

private:
  struct Cond {
    std::string metric;
    std::string op;      // < <= > >= == !=
    double      value{0};
  };
  struct Rule {
    std::string id;
    std::string bottleneck;
    double      score{0};
    std::string evidence;            // 含 {metric} / {metric:.2f} 占位符
    std::string suggest_probe;
    std::vector<Cond> all;
    std::vector<Cond> any;
  };

  std::vector<Rule> rules_;
};

} // namespace tr
