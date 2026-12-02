#include "scan_session.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <optional>
#include <thread>
#include <utility>

#include "../common/clock.h"
#include "environment.h"

namespace tr {

namespace {

BaselineReport newBaseline() {
  BaselineReport rep;
  rep.scan_id = runId("scan-");
  rep.created_at = isoLocalNow();
  auto env = EnvironmentInfo::collect();
  if (env) rep.environment = std::move(env.value());
  else rep.warnings.push_back("environment: " + env.error().message);
  return rep;
}

void assess(BaselineReport& rep, const std::string& rulesPath) {
  auto metrics = buildMetricValues(rep.metrics, rep.idle_baseline, rep.ambient_during_run);
  auto rules = RuleEngine::loadFromFile(rulesPath);
  if (rules) {
    rep.assessment = rules.value().evaluate(metrics);
  } else {
    rep.warnings.push_back("rules_fallback: " + rules.error().message);
    rep.assessment = RuleEngine::builtin().evaluate(metrics);
  }
}

} // namespace

ScanSession::ScanSession(ScanOptions opts) : opts_(std::move(opts)) {}

Result<BaselineReport> ScanSession::run() {
  BaselineReport rep = newBaseline();

  // 2) 空载基线
  auto sysr = SystemSampler::open();
  bool haveSys = (bool)sysr;
  SystemSampler sys;
  if (haveSys) sys = std::move(sysr.value());

  if (haveSys) {
    auto idle = collectIdleBaseline(sys, std::chrono::milliseconds(opts_.idle_baseline_ms));
    if (idle) rep.idle_baseline = idle.value();
    else rep.warnings.push_back("idle_baseline: " + idle.error().message);
  } else {
    rep.warnings.push_back("idle_baseline_unavailable: " + sysr.error().message);
  }

  // 3) 拉起目标（暂停在 exec 前）
  ProcessRunner runner(opts_.target);
  auto pid = runner.startPaused();
  if (!pid) return pid.error();
  ProcFsReader proc(pid.value());

  // 4) perf 计数（失败降级）
  std::vector<HwEvent> events = {
      HwEvent::Cycles, HwEvent::Instructions, HwEvent::CacheReferences,
      HwEvent::CacheMisses, HwEvent::Branches, HwEvent::BranchMisses,
  };
  std::optional<PerfCounterGroup> perf;
  if (opts_.use_perf) {
    auto g = PerfCounterGroup::open(pid.value(), events, /*include_kernel=*/false);
    if (g) {
      auto enabled = g.value().enable();
      if (enabled) perf.emplace(std::move(g.value()));
      else rep.warnings.push_back("perf_unavailable: " + enabled.error().message);
    } else {
      rep.warnings.push_back("perf_unavailable: " + g.error().message);
    }
  }

  if (auto status = runner.release(); !status) return status.error();

  // 5) 采样线程：同时采进程 + 整机（运行期环境）
  MetricAccumulator acc;
  Window<SystemSample> ambient;
  std::atomic<bool> stop{false};
  std::thread sampler([&]() {
    while (!stop.load()) {
      if (auto ps = proc.sample(); ps) acc.onSample(ps.value());
      if (haveSys) {
        auto ss = sys.sample();
        if (ss) ambient.add(ss.value());
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(opts_.sample_period_ms));
    }
  });

  // 6) 主线程等待目标退出
  auto pr = runner.wait();
  stop.store(true);
  if (sampler.joinable()) sampler.join();
  if (!pr) return pr.error();
  ProcessResult pres = pr.value();

  // 7) perf 收尾
  CounterSnapshot snap;
  if (perf) {
    perf->disable();
    auto r = perf->read();
    if (r) snap = r.value();
    else rep.warnings.push_back("perf_read_failed: " + r.error().message);
  }

  ProcessMetrics pm = acc.finish(pres.wall_ms, pres.ru_utime_us, pres.ru_stime_us);
  applyPerfCounters(pm, snap, events);

  ambient.duration_ms = static_cast<double>(ambient.after.t_mono_ms - ambient.before.t_mono_ms);
  rep.ambient_during_run = summarizeWindow(ambient);

  // 8) 规则
  rep.metrics = pm;
  assess(rep, opts_.rules_path);

  // 9) 目标信息
  rep.target.cmd = opts_.target.argv;
  rep.target.cwd = opts_.target.cwd;
  rep.target.pid = pres.pid;
  rep.target.exit_code = pres.exit_code;
  rep.target.wall_time_ms = pres.wall_ms;
  rep.target.threads_max = pm.threads_max;
  rep.target.run_fingerprint = computeRunFingerprint(opts_.target);

  return rep;
}

Result<BaselineReport> ScanSession::observe(pid_t pid, std::chrono::milliseconds duration,
                                            std::optional<uint64_t> expectedStartTime) {
  if (duration.count() <= 0) return Error::make(ErrCode::Parse, "capture duration must be positive");
  auto process = LiveProcess::open(pid);
  if (!process) return process.error();
  if (expectedStartTime && *expectedStartTime != process.value().identity().startTimeTicks)
    return Error::make(ErrCode::NotFound, "所选进程已退出或进程号已被复用，请重新选择。", std::to_string(pid));

  auto rep = newBaseline();
  auto sys = SystemSampler::open();
  Window<SystemSample> ambient{};
  ProcFsReader proc(pid);
  MetricAccumulator acc;
  const auto start = monoNow();
  const auto deadline = start + duration;
  const auto interval = std::chrono::milliseconds(std::max(1, opts_.sample_period_ms));
  std::fprintf(stderr, "初筛已开始（PID %d，%.3g 秒），现在可以复现操作。\n",
               static_cast<int>(pid), duration.count() / 1000.0);

  for (;;) {
    auto sample = proc.sample();
    if (!sample) return sample.error();
    auto exited = process.value().exitedWithin(std::chrono::milliseconds(0));
    if (!exited) return exited.error();
    if (exited.value() || sample.value().start_time_ticks != process.value().identity().startTimeTicks)
      return Error::make(ErrCode::NotFound, "target process exited during the initial capture", std::to_string(pid));

    // PID 采集只报告窗口内的内存峰值和该进程的计数增量。
    auto& snapshot = sample.value();
    snapshot.cutime_ticks = snapshot.cstime_ticks = snapshot.cminflt = snapshot.cmajflt = 0;
    snapshot.vm_hwm_bytes = 0;
    acc.onSample(snapshot);
    if (sys) {
      auto system = sys.value().sample();
      if (system) ambient.add(system.value());
    }
    const auto now = monoNow();
    if (now >= deadline) break;
    exited = process.value().exitedWithin(std::min(interval, std::chrono::ceil<std::chrono::milliseconds>(deadline - now)));
    if (!exited) return exited.error();
    if (exited.value())
      return Error::make(ErrCode::NotFound, "target process exited during the initial capture", std::to_string(pid));
  }

  ambient.duration_ms = static_cast<double>(ambient.after.t_mono_ms - ambient.before.t_mono_ms);
  rep.ambient_during_run = summarizeWindow(ambient);
  rep.metrics = acc.finish(monoMs(start, monoNow()));
  rep.target.pid = pid;
  rep.target.wall_time_ms = rep.metrics.wall_ms;
  rep.target.threads_max = rep.metrics.threads_max;
  rep.target.process_identity = process.value().identity();
  assess(rep, opts_.rules_path);
  if (rep.assessment.recommended_probes.empty()) {
    rep.assessment.recommended_probes.push_back({"cpu_hotspot", 1, "rule", "default probe for an observed process"});
  }
  return rep;
}

} // namespace tr
