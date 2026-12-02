#include "procfs.h"

#include <cctype>
#include <dirent.h>
#include <sstream>

#include "../common/clock.h"
#include "../common/fs.h"

namespace tr {

ProcFsReader::ProcFsReader(pid_t pid) : pid_(pid) {
  long t = ::sysconf(_SC_CLK_TCK);
  clk_tck_ = (t > 0) ? t : 100;
}

Result<ProcSample> ProcFsReader::sample() const {
  ProcSample s;
  s.t_mono_ms = monoNowMs();

  // ---- /proc/<pid>/stat ----
  auto stat = readProcFile("/proc/" + std::to_string(pid_) + "/stat");
  if (!stat) return stat.error();
  {
    const std::string& line = stat.value();
    size_t lp = line.find('(');
    size_t rp = line.rfind(')');
    if (lp == std::string::npos || rp == std::string::npos || rp <= lp) {
      return Error::make(ErrCode::Parse, "unexpected /proc stat format",
                         "/proc/" + std::to_string(pid_) + "/stat");
    }
    // comm 字段可能含空格/括号，跳过它：取最后一个 ')' 之后的 token 流
    std::istringstream ss(line.substr(rp + 1));
    std::string state;
    ss >> state;  // 字段3
    long long f[64];
    int n = 0;
    long long v;
    while (ss >> v && n < 64) f[n++] = v;
    // f 下标 = 字段号 - 4
    if (n <= 20 || f[18] < 0)
      return Error::make(ErrCode::Parse, "missing required process stat fields", std::to_string(pid_));
    s.start_time_ticks  = static_cast<uint64_t>(f[18]); // 字段22
    if (n > 6)  s.minflt       = (uint64_t)f[6];    // 字段10
    if (n > 7)  s.cminflt      = (uint64_t)f[7];    // 字段11
    if (n > 8)  s.majflt       = (uint64_t)f[8];    // 字段12
    if (n > 9)  s.cmajflt      = (uint64_t)f[9];    // 字段13
    if (n > 10) s.utime_ticks  = (uint64_t)f[10];   // 字段14
    if (n > 11) s.stime_ticks  = (uint64_t)f[11];   // 字段15
    if (n > 12) s.cutime_ticks = (uint64_t)f[12];   // 字段16
    if (n > 13) s.cstime_ticks = (uint64_t)f[13];   // 字段17
    if (n > 16) s.num_threads  = (int32_t)f[16];    // 字段20
    if (n > 19) s.vsize_bytes  = (uint64_t)f[19];   // 字段23
    if (n > 20) s.rss_pages    = (uint64_t)f[20];   // 字段24
    if (n > 35) s.last_cpu     = (uint32_t)f[35];   // 字段39
  }

  // ---- /proc/<pid>/io ----
  auto io = readProcFile("/proc/" + std::to_string(pid_) + "/io");
  if (io) {
    std::istringstream ss(io.value());
    std::string line;
    while (std::getline(ss, line)) {
      std::istringstream ls(line);
      std::string key;
      uint64_t val = 0;
      if (!(ls >> key >> val)) continue;
      if (key == "read_bytes:") s.read_bytes = val;
      else if (key == "write_bytes:") s.write_bytes = val;
      else if (key == "syscr:") s.read_syscalls = val;
      else if (key == "syscw:") s.write_syscalls = val;
    }
  }

  // ---- /proc/<pid>/status ----
  auto status = readProcFile("/proc/" + std::to_string(pid_) + "/status");
  if (status) {
    std::istringstream ss(status.value());
    std::string line;
    while (std::getline(ss, line)) {
      std::istringstream ls(line);
      std::string key;
      uint64_t val = 0;
      if (!(ls >> key >> val)) continue;
      if (key == "VmRSS:") s.vm_rss_bytes = val * 1024;
      else if (key == "VmHWM:") s.vm_hwm_bytes = val * 1024;
      else if (key == "VmSwap:") s.vm_swap_bytes = val * 1024;
      else if (key == "voluntary_ctxt_switches:") s.voluntary_ctxt = val;
      else if (key == "nonvoluntary_ctxt_switches:") s.nonvoluntary_ctxt = val;
    }
  }

  return s;
}

Result<std::vector<pid_t>> ProcFsReader::threads() const {
  std::string dir = "/proc/" + std::to_string(pid_) + "/task";
  DIR* d = ::opendir(dir.c_str());
  if (!d) return Error::make(ErrCode::NotFound, "cannot open task dir", dir);
  std::vector<pid_t> out;
  struct dirent* e;
  while ((e = ::readdir(d)) != nullptr) {
    if (e->d_name[0] == '.') continue;
    bool numeric = true;
    for (const char* p = e->d_name; *p; ++p) {
      if (!std::isdigit((unsigned char)*p)) { numeric = false; break; }
    }
    if (numeric) out.push_back((pid_t)std::stol(e->d_name));
  }
  ::closedir(d);
  return out;
}

} // namespace tr
