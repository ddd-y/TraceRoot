#include "environment.h"

#include <dirent.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <set>
#include <sstream>
#include <utility>

#include "../common/fs.h"
#include "capabilities.h"

namespace tr {

namespace {

std::string osReleaseField(const std::string& text, const std::string& key) {
  std::istringstream ss(text);
  std::string line;
  std::string prefix = key + "=";
  while (std::getline(ss, line)) {
    if (line.rfind(prefix, 0) == 0) {
      std::string v = line.substr(prefix.size());
      if (v.size() >= 2 && v.front() == '"' && v.back() == '"') v = v.substr(1, v.size() - 2);
      return v;
    }
  }
  return {};
}

int countNodeDirs(const std::string& path) {
  DIR* d = ::opendir(path.c_str());
  if (!d) return 0;
  int n = 0;
  struct dirent* e;
  while ((e = ::readdir(d)) != nullptr) {
    if (std::string(e->d_name).rfind("node", 0) == 0) ++n;
  }
  ::closedir(d);
  return n;
}

int toIntOr(const std::string& s, int dflt) {
  if (s.empty()) return dflt;
  try { return std::stoi(s); } catch (...) { return dflt; }
}

std::string colValue(const std::string& line) {
  size_t c = line.find(':');
  if (c == std::string::npos) return {};
  std::string v = line.substr(c + 1);
  while (!v.empty() && v.front() == ' ') v.erase(v.begin());
  while (!v.empty() && (v.back() == ' ' || v.back() == '\r' || v.back() == '\t' || v.back() == '\n'))
    v.pop_back();
  return v;
}

} // namespace

Result<EnvironmentInfo> EnvironmentInfo::collect() {
  EnvironmentInfo env;

  // ---- os-release ----
  auto osr = readWholeFile("/etc/os-release");
  if (osr) {
    env.os.id = osReleaseField(osr.value(), "ID");
    env.os.version_id = osReleaseField(osr.value(), "VERSION_ID");
    env.os.pretty = osReleaseField(osr.value(), "PRETTY_NAME");
  }

  // ---- uname ----
  struct utsname u;
  if (::uname(&u) == 0) {
    env.kernel.release = u.release;
    env.kernel.arch = u.machine;
  }

  // ---- cpu ----
  auto cpuinfo = readProcFile("/proc/cpuinfo");
  std::set<std::pair<int, int>> coreIds;
  if (cpuinfo) {
    std::istringstream ss(cpuinfo.value());
    std::string line;
    int phys = -1, core = -1;
    auto flush = [&]() {
      if (phys >= 0 && core >= 0) coreIds.insert({phys, core});
      phys = core = -1;
    };
    while (std::getline(ss, line)) {
      if (line.empty()) { flush(); continue; }
      if (line.rfind("model name", 0) == 0 && env.cpu.model.empty()) {
        env.cpu.model = colValue(line);
      } else if (line.rfind("physical id", 0) == 0) {
        phys = toIntOr(colValue(line), -1);
      } else if (line.rfind("core id", 0) == 0) {
        core = toIntOr(colValue(line), -1);
      }
    }
    flush();
  }
  long nproc = ::sysconf(_SC_NPROCESSORS_ONLN);
  env.cpu.logical_cores = (int)(nproc > 0 ? nproc : 0);
  env.cpu.physical_cores = (int)coreIds.size();
  if (env.cpu.physical_cores == 0) env.cpu.physical_cores = env.cpu.logical_cores;

  auto maxfreq = readProcFile("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq");
  if (maxfreq) {
    try { env.cpu.max_mhz = std::stol(maxfreq.value()) / 1000; } catch (...) { env.cpu.max_mhz = 0; }
  }
  int nodes = countNodeDirs("/sys/devices/system/node");
  env.cpu.numa_nodes = nodes > 0 ? nodes : 1;

  // ---- memory ----
  auto meminfo = readProcFile("/proc/meminfo");
  if (meminfo) {
    std::istringstream ss(meminfo.value());
    std::string line;
    while (std::getline(ss, line)) {
      std::istringstream ls(line);
      std::string key, unit;
      uint64_t val = 0;
      ls >> key >> val >> unit;
      if (key == "MemTotal:") env.memory.total_bytes = val * 1024;
      else if (key == "MemAvailable:") env.memory.available_bytes = val * 1024;
    }
  }

  // ---- capabilities ----
  auto caps = CapabilityChecker::check();
  if (caps) env.capabilities = caps.value();
  else env.capabilities = CapabilityInfo{};   // 拿不到就留默认，不阻断

  return env;
}

nlohmann::json EnvironmentInfo::toJson() const {
  using nlohmann::json;
  return json{
      {"os", {{"id", os.id}, {"version_id", os.version_id}, {"pretty", os.pretty}}},
      {"kernel", {{"release", kernel.release}, {"arch", kernel.arch}}},
      {"cpu", {{"model", cpu.model}, {"logical_cores", cpu.logical_cores},
               {"physical_cores", cpu.physical_cores}, {"max_mhz", cpu.max_mhz},
               {"numa_nodes", cpu.numa_nodes}}},
      {"memory", {{"total_bytes", memory.total_bytes}, {"available_bytes", memory.available_bytes}}},
      {"capabilities", capabilities.toJson()},
  };
}

} // namespace tr
