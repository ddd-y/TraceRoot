#pragma once

// 衔接主流程：把第一阶段（初筛）和第二阶段（eBPF 深挖）串起来。
//
//   ScanSession.run() ─▶ baseline.json
//        └─ llm->analyzeBaseline(baseline) ─▶ suggestions.json
//        └─ ProbePlanner.build(baseline, suggestions) ─▶ plan.json
//        └─ runDeep(plan) ─▶ trace.json
//        └─ llm->generateReport(trace) ─▶ report.json

#include <memory>
#include <string>

#include <nlohmann/json.hpp>

#include "../agent/llm_client.h"
#include "../common/result.h"
#include "../decision/probe_plan.h"
#include "../scan/live_process.h"
#include "../scan/process_runner.h"

namespace tr {

struct DiagnoseOptions {
  RunSpec target;
  std::shared_ptr<ILlmClient> llm;   // LLM 客户端（可用 FileLlmClient 桩）
  std::string bpfDir;                // .bpf.o 所在目录
  std::string rulesPath{"config/rules.json"};
  std::string outputDir{"."};        // baseline/plan/trace/report 的写出目录
};

class DiagnoseSession {
public:
  explicit DiagnoseSession(DiagnoseOptions opts);

  // 跑完整链路，返回最终 report.json
  Result<nlohmann::json> run();

  // 使用已保存的初筛和建议，写出 plan.json 和 trace.json 并返回 trace。
  Result<nlohmann::json> runFromBaseline(const nlohmann::json& baseline,
                                        const nlohmann::json& suggestions);
  Result<nlohmann::json> observeFromBaseline(const nlohmann::json& baseline,
                                            const nlohmann::json& suggestions,
                                            pid_t pid, std::chrono::milliseconds duration);

private:
  Result<nlohmann::json> planAndCollect(const nlohmann::json& baseline,
                                        const nlohmann::json& suggestions,
                                        const LiveProcess* process = nullptr,
                                        std::chrono::milliseconds duration = {});
  Result<nlohmann::json> collectTrace(const nlohmann::json& baseline, const ProbePlan& plan,
                                      const LiveProcess* process = nullptr,
                                      std::chrono::milliseconds duration = {});
  Result<nlohmann::json> runDeep(const ProbePlan& plan, const LiveProcess* process,
                                 std::chrono::milliseconds duration);

  DiagnoseOptions opts_;
};

} // namespace tr
