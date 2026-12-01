#include "diagnose_session.h"

#include <fstream>
#include <utility>
#include <vector>

#include "../common/json_io.h"
#include "../decision/probe_planner.h"
#include "../decision/suggestion.h"
#include "../probe/probe_manager.h"
#include "../scan/scan_session.h"

namespace tr {

namespace {

Status writeJsonFile(const std::string& path, const nlohmann::json& j) {
  std::ofstream f(path, std::ios::out | std::ios::trunc);
  if (!f) return Fail(Error::make(ErrCode::Io, "cannot open output", path));
  f << j.dump(2) << "\n";
  if (f.bad()) return Fail(Error::make(ErrCode::Io, "write failed", path));
  return Ok();
}

} // namespace

DiagnoseSession::DiagnoseSession(DiagnoseOptions opts) : opts_(std::move(opts)) {}

Result<nlohmann::json> DiagnoseSession::run() {
  // 1) 第一阶段：初筛 → baseline.json
  ScanOptions scanOpts;
  scanOpts.target = opts_.target;
  scanOpts.rules_path = opts_.rulesPath;
  ScanSession scan(scanOpts);
  auto baseline = scan.run();
  if (!baseline) return baseline.error();
  nlohmann::json baselineJson = baseline.value().toJson();
  if (auto w = writeJsonFile(opts_.outputDir + "/baseline.json", baselineJson); !w)
    return w.error();

  // 2) 第一次 LLM：baseline → suggestions
  auto sugJson = opts_.llm->analyzeBaseline(baselineJson);
  if (!sugJson) return sugJson.error();
  auto sug = SuggestionBundle::parse(sugJson.value());
  if (!sug) return sug.error();

  // 3) 决策：suggestions + baseline → plan.json
  ProbePlanner planner;
  ProbePlan plan = planner.build(baselineJson, &sug.value());
  if (auto w = writeJsonFile(opts_.outputDir + "/plan.json", plan.toJson()); !w)
    return w.error();

  // 4) 第二阶段：按 plan 挂探针 → trace.json
  auto trace = runDeep(plan);
  if (!trace) return trace.error();
  trace.value()["baseline"] = baselineJson;   // 带上初筛上下文，给第二次 LLM 参考
  if (auto w = writeJsonFile(opts_.outputDir + "/trace.json", trace.value()); !w)
    return w.error();

  // 5) 第二次 LLM：trace → report.json
  auto report = opts_.llm->generateReport(trace.value());
  if (!report) return report.error();
  if (auto w = writeJsonFile(opts_.outputDir + "/report.json", report.value()); !w)
    return w.error();

  return report.value();
}

Result<nlohmann::json> DiagnoseSession::runDeep(const ProbePlan& plan) {
  std::vector<std::string> keys = plan.enabledKeys();
  nlohmann::json trace;
  trace["schema_version"] = std::string(kTraceSchema);
  trace["plan_id"] = plan.plan_id;

  if (keys.empty()) {
    trace["probes"] = nlohmann::json::object();
    trace["note"] = "no probes enabled";
    return trace;
  }

  // 拉起目标（go-pipe：先挂探针、再 exec，不漏 main 之前阶段）
  ProcessRunner runner(opts_.target);
  auto pid = runner.startPaused();
  if (!pid) return pid.error();

  ProbeContext ctx;
  ctx.pid = pid.value();
  ctx.bpfDir = opts_.bpfDir;
  auto probes = ProbeManager::build(keys, ctx);
  if (!probes) return probes.error();

  for (auto& p : probes.value()) {
    if (auto s = p->load(); !s)
      return Error::make(ErrCode::Internal, std::string(p->key()) + " load: " + s.error().message, "deep");
    if (auto s = p->attach(); !s)
      return Error::make(ErrCode::Internal, std::string(p->key()) + " attach: " + s.error().message, "deep");
    if (auto s = p->start(); !s)
      return Error::make(ErrCode::Internal, std::string(p->key()) + " start: " + s.error().message, "deep");
  }

  runner.release();
  auto pr = runner.wait();
  if (!pr) return pr.error();

  for (auto& p : probes.value()) p->stop();

  trace["run"] = {{"cmd", opts_.target.argv},
                  {"wall_time_ms", pr.value().wall_ms},
                  {"exit_code", pr.value().exit_code}};

  nlohmann::json probeResults = nlohmann::json::object();
  for (auto& p : probes.value()) {
    auto r = p->collect();
    if (r) probeResults[std::string(p->key())] = r.value();
    else probeResults[std::string(p->key())] = {{"error", r.error().message}};
  }
  trace["probes"] = probeResults;
  return trace;
}

} // namespace tr
