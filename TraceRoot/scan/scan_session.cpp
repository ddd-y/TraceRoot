#include "scan_session.h"

#include <atomic>
#include <chrono>
#include <optional>
#include <thread>
#include <utility>

#include "../common/clock.h"
#include "environment.h"

namespace tr {

ScanSession::ScanSession(ScanOptions opts) : opts_(std::move(opts)) {}

Result<BaselineReport> ScanSession::run() {
  BaselineReport rep;
  rep.scan_id = "scan-" + std::to_string(monoNowMs());
  rep.created_at = isoLocalNow();

  // 1) 环境（尽力而为，失败不阻断）
  auto env = EnvironmentInfo::collect();
  if (env) rep.environment = env.value();
  else rep.warnings.push_back("environment: " + env.error().message);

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
      perf.emplace(std::move(g.value()));
      perf->enable();
    } else {
      rep.warnings.push_back("perf_unavailable: " + g.error().message);
    }
  }

  runner.release();

  // 5) 采样线程：同时采进程 + 整机（运行期环境）
  MetricAccumulator acc;
  std::optional<Window<SystemSample>> ambientWin;
  std::atomic<bool> stop{false};
  std::thread sampler;

  if (haveSys) {
    sampler = std::thread([&]() {
      SystemSample sysBefore, sysLast;
      bool sysFirst = true;
      while (!stop.load()) {
        auto ps = proc.sample();
        if (ps) acc.onSample(ps.value());
        auto ss = sys.sample();
        if (ss) {
          if (sysFirst) { sysBefore = ss.value(); sysFirst = false; }
          sysLast = ss.value();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(opts_.sample_period_ms));
      }
      if (!sysFirst) {
        Window<SystemSample> w;
        w.before = sysBefore;
        w.after = sysLast;
        w.duration_ms = (double)(sysLast.t_mono_ms - sysBefore.t_mono_ms);
        w.samples = 1;
        ambientWin = w;
      }
    });
  } else {
    sampler = std::thread([&]() {
      while (!stop.load()) {
        auto ps = proc.sample();
        if (ps) acc.onSample(ps.value());
        std::this_thread::sleep_for(std::chrono::milliseconds(opts_.sample_period_ms));
      }
    });
  }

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

  if (ambientWin) rep.ambient_during_run = summarizeWindow(*ambientWin);

  // 8) 规则
  auto metrics = buildMetricValues(pm, rep.idle_baseline, rep.ambient_during_run);
  auto re = RuleEngine::loadFromFile(opts_.rules_path);
  RuleEngine engine;
  if (re) engine = std::move(re.value());
  else {
    engine = RuleEngine::builtin();
    rep.warnings.push_back("rules_fallback: " + re.error().message);
  }
  rep.assessment = engine.evaluate(metrics);

  // 9) 目标信息
  rep.target.cmd = opts_.target.argv;
  rep.target.cwd = opts_.target.cwd;
  rep.target.pid = pres.pid;
  rep.target.exit_code = pres.exit_code;
  rep.target.wall_time_ms = pres.wall_ms;
  rep.target.threads_max = pm.threads_max;
  rep.target.run_fingerprint = computeRunFingerprint(opts_.target);

  rep.metrics = pm;
  return rep;
}

} // namespace tr
