#include "system_sampler.h"

#include <optional>
#include <sstream>
#include <string>

#include "../common/clock.h"
#include "../common/fs.h"

namespace tr {

namespace {

// 解析 "key value" 形式的行，返回 value 字符串；找不到返回 nullopt
std::optional<std::string> kvValue(const std::string& text, const std::string& key) {
  std::istringstream ss(text);
  std::string line;
  while (std::getline(ss, line)) {
    std::istringstream ls(line);
    std::string k;
    ls >> k;
    if (k == key) {
      std::string v;
      ls >> v;
      if (!v.empty()) return v;
    }
  }
  return std::nullopt;
}

uint64_t parseU64(const std::optional<std::string>& s) {
  if (!s) return 0;
  try {
    return std::stoull(*s);
  } catch (...) {
    return 0;
  }
}

} // namespace

Result<SystemSampler> SystemSampler::open() {
  auto ok = readProcFile("/proc/stat");
  if (!ok) return ok.error();
  auto ok2 = readProcFile("/proc/meminfo");
  if (!ok2) return ok2.error();
  return SystemSampler{};
}

Result<SystemSample> SystemSampler::sample() const {
  SystemSample s;
  s.t_mono_ms = monoNowMs();

  // ---- /proc/stat ----
  auto stat = readProcFile("/proc/stat");
  if (!stat) return stat.error();
  {
    std::istringstream ss(stat.value());
    std::string line;
    while (std::getline(ss, line)) {
      if (line.rfind("cpu ", 0) == 0) {  // 聚合行，注意是 "cpu "（带空格）
        std::istringstream ls(line);
        std::string cpu;
        ls >> cpu;
        ls >> s.cpu_user >> s.cpu_nice >> s.cpu_system >> s.cpu_idle
           >> s.cpu_iowait >> s.cpu_irq >> s.cpu_softirq >> s.cpu_steal;
      } else if (line.rfind("ctxt ", 0) == 0) {
        std::istringstream ls(line);
        std::string k;
        ls >> k >> s.ctxt;
      }
    }
  }

  // ---- /proc/meminfo ----
  auto meminfo = readProcFile("/proc/meminfo");
  if (!meminfo) return meminfo.error();
  {
    const std::string& t = meminfo.value();
    s.mem_total_bytes = parseU64(kvValue(t, "MemTotal:")) * 1024;
    s.mem_available_bytes = parseU64(kvValue(t, "MemAvailable:")) * 1024;
    s.swap_total_bytes = parseU64(kvValue(t, "SwapTotal:")) * 1024;
    s.swap_free_bytes = parseU64(kvValue(t, "SwapFree:")) * 1024;
  }

  // ---- /proc/loadavg ----
  auto loadavg = readProcFile("/proc/loadavg");
  if (loadavg) {
    std::istringstream ls(loadavg.value());
    ls >> s.load1;
  }

  // ---- /proc/vmstat ----
  auto vmstat = readProcFile("/proc/vmstat");
  if (vmstat) {
    const std::string& t = vmstat.value();
    s.pgmajfault = parseU64(kvValue(t, "pgmajfault"));
    s.pswpin = parseU64(kvValue(t, "pswpin"));
    s.pswpout = parseU64(kvValue(t, "pswpout"));
  }

  // ---- /proc/diskstats ----
  auto disk = readProcFile("/proc/diskstats");
  if (disk) {
    std::istringstream ss(disk.value());
    std::string line;
    while (std::getline(ss, line)) {
      std::istringstream ls(line);
      uint64_t major, minor;
      std::string name;
      ls >> major >> minor >> name;
      if (name.empty()) continue;
      if (name.rfind("loop", 0) == 0 || name.rfind("ram", 0) == 0 ||
          name.rfind("zram", 0) == 0 || name.rfind("dm-", 0) == 0) {
        continue;
      }
      // 数值字段从字段4开始（major/minor/name 之后），最多读 20 个
      uint64_t f[20];
      int n = 0;
      uint64_t v;
      while (ls >> v && n < 20) f[n++] = v;
      if (n < 10) continue;
      s.disk_reads_done += f[0];        // 字段4  reads completed
      s.disk_sectors_read += f[2];      // 字段6  sectors read
      s.disk_writes_done += f[4];       // 字段8  writes completed
      s.disk_sectors_written += f[6];   // 字段10 sectors written
      s.disk_io_ticks_ms += f[9];       // 字段13 time doing I/O (ms)
    }
  }

  return s;
}

} // namespace tr
