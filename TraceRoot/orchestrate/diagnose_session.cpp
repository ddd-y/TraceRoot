#include "diagnose_session.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

#include "../common/fs.h"
#include "../common/json_io.h"
#include "../decision/probe_planner.h"
#include "../decision/suggestion.h"
#include "../probe/probe_manager.h"
#include "../scan/capabilities.h"
#include "../scan/scan_session.h"
#include "../symbol/addr2line_resolver.h"
#include "../symbol/hotspot_aggregator.h"

namespace tr {

namespace {

Status writeJsonFile(const std::string& path, const nlohmann::json& j) {
  const auto json = j.dump(2) + "\n";
  std::string stagingDir = path + ".XXXXXX";
  if (!::mkdtemp(stagingDir.data())) return Fail(Error::make(ErrCode::Io, "cannot stage output", path));
  const auto staged = stagingDir + "/output";
  std::ofstream f(staged);
  f << json;
  f.close();
  const bool written = f && std::rename(staged.c_str(), path.c_str()) == 0;
  if (!written) std::remove(staged.c_str());
  ::rmdir(stagingDir.c_str());
  if (!written) return Fail(Error::make(ErrCode::Io, "cannot write output", path));
  return Ok();
}

Status validateBaseline(const nlohmann::json& baseline, const RunSpec& target) {
  try {
    if (baseline.value("schema_version", "") != kBaselineSchema ||
        baseline.value("scan_id", "").empty()) {
      return Fail(Error::make(ErrCode::Parse, "invalid baseline schema_version or scan_id"));
    }
    const auto& savedTarget = baseline.at("target");
    const auto cwd = savedTarget.at("cwd").get<std::string>();
    RunSpec fingerprintTarget = target;
    // 旧版 CLI 的 baseline 用空 cwd 表示继承工作目录。
    if (cwd.empty()) fingerprintTarget.cwd.clear();
    if ((!cwd.empty() && cwd != target.cwd) ||
        savedTarget.at("cmd").get<std::vector<std::string>>() != target.argv ||
        savedTarget.value("run_fingerprint", "") != computeRunFingerprint(fingerprintTarget)) {
      return Fail(Error::make(ErrCode::Parse, "baseline target does not match the requested command or working directory"));
    }
  } catch (const nlohmann::json::exception&) {
    return Fail(Error::make(ErrCode::Parse, "invalid baseline target or metadata"));
  }
  return Ok();
}

std::optional<SuggestionBundle> suggestionsForScan(const nlohmann::json& input,
                                                    const std::string& scanId,
                                                    std::string& warning) {
  if (input.is_object() && input.contains("probes") && input["probes"].is_array()) {
    try {
      auto parsed = SuggestionBundle::parse(input);
      if (parsed && parsed.value().schema_version == kSuggestionSchema) {
        if (parsed.value().based_on == scanId) return std::move(parsed.value());
        warning = "suggestions based_on does not match baseline scan_id; using rules only";
        return std::nullopt;
      }
    } catch (const nlohmann::json::exception&) {
      // 类型错误和其他无效建议一样退回到规则计划。
    }
  }
  warning = "invalid suggestions JSON or schema_version; using rules only";
  return std::nullopt;
}

Result<bool> waitWithModuleMappings(const LiveProcess& process, ModuleMappings& mappings,
                                    std::optional<std::chrono::milliseconds> duration,
                                    const std::string& pausedMaps = {}) {
  using namespace std::chrono_literals;
  const auto path = "/proc/" + std::to_string(process.pid()) + "/maps";
  const auto start = monoNow();
  const auto deadline = duration ? start + *duration : SteadyClock::time_point::max();
  do {
    auto snapshot = readProcFile(path);
    auto exited = process.exitedWithin(0ms);
    if (!exited || exited.value()) return exited;
    if (snapshot && snapshot.value() != pausedMaps) mappings.record(std::move(snapshot.value()));

    // 启动阶段较密，之后降低读取映射的频率。pidfd 在目标退出时立即唤醒。
    const auto now = monoNow();
    const auto interval = now - start < 25ms ? 2ms : 25ms;
    const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - now);
    if (remaining <= 0ms) return false;
    exited = process.exitedWithin(std::min(interval, remaining));
    if (!exited || exited.value()) return exited;
  } while (monoNow() < deadline);
  return false;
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
  std::string warning;
  auto sug = suggestionsForScan(sugJson.value(), baseline.value().scan_id, warning);

  // 3–4) 规划并深挖，写出 plan.json 和 trace.json
  auto plan = ProbePlanner{}.build(baselineJson, sug ? &*sug : nullptr);
  if (!warning.empty()) plan.warnings.push_back(std::move(warning));
  auto trace = collectTrace(baselineJson, plan);
  if (!trace) return trace.error();

  // 5) 第二次 LLM：trace → report.json
  auto report = opts_.llm->generateReport(trace.value());
  if (!report) return report.error();
  if (auto w = writeJsonFile(opts_.outputDir + "/report.json", report.value()); !w)
    return w.error();

  return report.value();
}

Result<nlohmann::json> DiagnoseSession::runFromBaseline(const nlohmann::json& baseline,
                                                       const nlohmann::json& suggestions) {
  if (auto status = validateBaseline(baseline, opts_.target); !status) return status.error();
  return planAndCollect(baseline, suggestions);
}

Result<nlohmann::json> DiagnoseSession::observeFromBaseline(const nlohmann::json& baseline,
                                                           const nlohmann::json& suggestions,
                                                           pid_t pid, std::chrono::milliseconds duration) {
  if (duration.count() <= 0) return Error::make(ErrCode::Parse, "capture duration must be positive");
  auto process = LiveProcess::open(pid);
  if (!process) return process.error();
  try {
    const auto& target = baseline.at("target");
    if (baseline.value("schema_version", "") != kBaselineSchema || baseline.value("scan_id", "").empty() ||
        target.value("mode", "") != "pid" || target.at("pid") != nlohmann::json(pid) ||
        target.at("identity") != process.value().identity().toJson()) {
      return Error::make(ErrCode::Parse, "target process differs from the initial capture", std::to_string(pid));
    }
  } catch (const nlohmann::json::exception&) {
    return Error::make(ErrCode::Parse, "invalid PID baseline or process identity");
  }
  return planAndCollect(baseline, suggestions, &process.value(), duration);
}

Result<nlohmann::json> DiagnoseSession::planAndCollect(const nlohmann::json& baseline,
                                                       const nlohmann::json& suggestions,
                                                       const LiveProcess* process,
                                                       std::chrono::milliseconds duration) {
  std::string warning;
  auto accepted = suggestionsForScan(suggestions, baseline.at("scan_id").get_ref<const std::string&>(), warning);
  auto capabilities = CapabilityChecker::check();
  if (!capabilities) return capabilities.error();
  const auto runtimeCapabilities = capabilities.value().toJson();
  ProbePlan plan;
  try {
    plan = ProbePlanner{}.build(baseline, accepted ? &*accepted : nullptr, &runtimeCapabilities);
  } catch (const nlohmann::json::exception&) {
    return Error::make(ErrCode::Parse, "invalid baseline probe recommendations");
  }
  if (!warning.empty()) plan.warnings.push_back(std::move(warning));
  return collectTrace(baseline, plan, process, duration);
}

Result<nlohmann::json> DiagnoseSession::collectTrace(const nlohmann::json& baseline,
                                                     const ProbePlan& plan, const LiveProcess* process,
                                                     std::chrono::milliseconds duration) {
  auto planJson = plan.toJson();
  if (auto w = writeJsonFile(opts_.outputDir + "/plan.json", planJson); !w) return w.error();
  auto trace = runDeep(plan, process, duration);
  if (!trace) return trace.error();
  trace.value()["baseline"] = baseline;
  if (!plan.dropped.empty()) trace.value()["dropped_probes"] = std::move(planJson["dropped"]);
  if (auto w = writeJsonFile(opts_.outputDir + "/trace.json", trace.value()); !w) return w.error();
  return trace;
}

Result<nlohmann::json> DiagnoseSession::runDeep(const ProbePlan& plan, const LiveProcess* process,
                                                std::chrono::milliseconds duration) {
  nlohmann::json trace;
  trace["schema_version"] = std::string(kTraceSchema);
  trace["plan_id"] = plan.plan_id;
  trace["probes"] = nlohmann::json::object();
  if (process) {
    trace["run"] = {{"mode", "pid"}, {"pid", process->pid()}, {"wall_time_ms", 0},
                    {"requested_duration_ms", duration.count()}, {"target_exited", false}};
  }

  if (std::none_of(plan.probes.begin(), plan.probes.end(),
                   [](const ProbeSelection& probe) { return probe.enabled; })) {
    trace["note"] = "no probes enabled";
    return trace;
  }

  ProbeContext ctx;
  ctx.bpfDir = opts_.bpfDir;
  std::optional<ProcessRunner> runner;
  if (process) {
    ctx.pid = process->pid();
  } else {
    // 先挂探针、再 exec，保留启动阶段样本。
    runner.emplace(opts_.target);
    auto pid = runner->startPaused();
    if (!pid) return pid.error();
    ctx.pid = pid.value();
  }
  auto probes = ProbeManager::build(plan, ctx);
  if (!probes) return probes.error();

  auto& probeResults = trace["probes"];
  const auto advance = [&](auto action, std::string_view stage) {
    for (auto& probe : probes.value()) {
      if (!probe) continue;
      auto status = std::invoke(action, *probe);
      if (status) continue;
      const auto message = std::string(stage) + ": " + status.error().message;
      const std::string key(probe->key());
      std::fprintf(stderr, "%s %s\n", key.c_str(), message.c_str());
      if (!status.error().context.empty()) std::fprintf(stderr, "  %s\n", status.error().context.c_str());
      probeResults[key] = {{"error", message}, {"stage", stage}};
      probe.reset();
    }
  };
  advance(&IProbe::load, "load");
  if (runner) {
    advance([](IProbe& p) { return p.captureBaseline(std::chrono::seconds(1)); }, "baseline");
  }
  advance(&IProbe::attach, "attach");
  advance(&IProbe::start, "start");

  if (std::none_of(probes.value().begin(), probes.value().end(), [](const auto& p) { return bool(p); })) {
    // 未放行的目标由 ProcessRunner 清理，避免在没有采集的情况下再次执行命令。
    trace["note"] = "no probes could start";
    return trace;
  }

  auto resolver = Addr2LineResolver::create();
  const bool collectLocations = resolver && std::any_of(probes.value().begin(), probes.value().end(), [](const auto& p) {
    return p && (p->key() == "cpu_hotspot" || p->key() == "page_fault");
  });
  ModuleMappings mappings;
  if (process) {
    auto preflight = process->exitedWithin(std::chrono::milliseconds(0));
    if (!preflight) return preflight.error();
    if (preflight.value()) {
      trace["run"]["target_exited"] = true;
      trace["note"] = "target exited before the deep capture started";
      return trace;
    }
    std::fprintf(stderr, "深度采集已开始（PID %d，%.3g 秒），现在可以复现操作。\n",
                 static_cast<int>(ctx.pid), duration.count() / 1000.0);
    const auto start = monoNow();
    auto exited = collectLocations ? waitWithModuleMappings(*process, mappings, duration)
                                   : process->exitedWithin(duration);
    if (!exited) return exited.error();
    trace["run"]["wall_time_ms"] = monoMs(start, monoNow());
    trace["run"]["target_exited"] = exited.value();
  } else {
    std::optional<LiveProcess> target;
    std::string pausedMaps;
    if (collectLocations) {
      if (auto opened = LiveProcess::open(ctx.pid); opened) target.emplace(std::move(opened.value()));
      if (target) {
        auto snapshot = readProcFile("/proc/" + std::to_string(ctx.pid) + "/maps");
        if (snapshot) pausedMaps = std::move(snapshot.value());
      }
    }
    if (auto status = runner->release(); !status) return status.error();
    if (target) (void)waitWithModuleMappings(*target, mappings, std::nullopt, pausedMaps);
    auto pr = runner->wait();
    if (!pr) return pr.error();
    trace["run"] = {{"cmd", opts_.target.argv}, {"wall_time_ms", pr.value().wall_ms},
                    {"exit_code", pr.value().exit_code}};
  }
  advance(&IProbe::stop, "stop");

  for (auto& p : probes.value()) {
    if (!p) continue;
    auto r = p->collect();
    if (r) probeResults[std::string(p->key())] = r.value();
    else probeResults[std::string(p->key())] = {{"error", r.error().message}, {"stage", "collect"}};
  }
  probes.value().clear();
  if (collectLocations) HotspotAggregator::addLocations(probeResults, mappings, *resolver.value());
  return trace;
}

} // namespace tr
