#include "baseline_report.h"

#include <cstdio>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace tr {

namespace {

uint64_t fnv1a(const std::string& s) {
  uint64_t h = 1469598103934665603ULL;
  for (unsigned char c : s) {
    h ^= c;
    h *= 1099511628211ULL;
  }
  return h;
}

std::string toHex(uint64_t v) {
  std::ostringstream ss;
  ss << std::hex << std::setw(16) << std::setfill('0') << v;
  return ss.str();
}

} // namespace

std::string computeRunFingerprint(const RunSpec& spec) {
  std::ostringstream ss;
  for (const auto& a : spec.argv) ss << a << '\x1f';
  ss << "|cwd=" << spec.cwd;
  for (const auto& e : spec.env) ss << "|env=" << e;
  for (int c : spec.cpu_affinity) ss << "|cpu=" << c;
  return "fnv1a:" + toHex(fnv1a(ss.str()));
}

nlohmann::json TargetReport::toJson() const {
  if (process_identity) {
    return {{"mode", "pid"}, {"pid", pid}, {"identity", process_identity->toJson()},
            {"wall_time_ms", wall_time_ms}, {"threads_max", threads_max}};
  }
  return nlohmann::json{
      {"cmd", cmd},
      {"cwd", cwd},
      {"pid", pid},
      {"exit_code", exit_code},
      {"run_fingerprint", run_fingerprint},
      {"wall_time_ms", wall_time_ms},
      {"threads_max", threads_max},
  };
}

nlohmann::json BaselineReport::toJson() const {
  using nlohmann::json;
  return json{
      {std::string(json_keys::kSchemaVersion), std::string(kBaselineSchema)},
      {"tool", {{"name", "kernsight"}, {"version", "0.1.0"}}},
      {"scan_id", scan_id},
      {"created_at", created_at},
      {"environment", environment.toJson()},
      {"idle_baseline", idle_baseline.toJson()},
      {"ambient_during_run", ambient_during_run.toJson()},
      {"target", target.toJson()},
      {"metrics", metrics.toJson()},
      {"assessment", assessment.toJson()},
      {"warnings", warnings},
  };
}

Status BaselineReport::writeTo(const std::string& path) const {
  std::string tmp = path + ".tmp";
  {
    std::ofstream f(tmp, std::ios::out | std::ios::trunc);
    if (!f) return Fail(Error::make(ErrCode::Io, "cannot open output", path));
    f << toJson().dump(2) << "\n";
    if (f.bad()) return Fail(Error::make(ErrCode::Io, "write failed", path));
  }
  if (std::rename(tmp.c_str(), path.c_str()) != 0) {
    return Fail(Error::make(ErrCode::Io, "rename failed", path));
  }
  return Ok();
}

} // namespace tr
