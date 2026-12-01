#include "module_mapper.h"

#include <cstdlib>
#include <sstream>

#include "../common/fs.h"

namespace tr {

namespace {

std::string basename(const std::string& p) {
  size_t s = p.rfind('/');
  return (s == std::string::npos) ? p : p.substr(s + 1);
}

} // namespace

Result<uint64_t> moduleLoadBase(pid_t pid, const std::string& exePath) {
  auto text = readProcFile("/proc/" + std::to_string(pid) + "/maps");
  if (!text) return text.error();

  const std::string want = basename(exePath);

  std::istringstream ss(text.value());
  std::string line;
  while (std::getline(ss, line)) {
    // 每行：start-end perms offset dev inode pathname（pathname 可能带空格前缀）
    size_t pathPos = line.rfind(' ');
    if (pathPos == std::string::npos) continue;
    std::string path = line.substr(pathPos + 1);
    while (!path.empty() && path.front() == ' ') path.erase(path.begin());
    if (path.empty() || path.front() == '[') continue;  // 跳过 [vvar]/[vdso]/[stack] 等

    if (basename(path) == want) {
      size_t dash = line.find('-');
      if (dash == std::string::npos) continue;
      return (uint64_t)std::strtoull(line.c_str(), nullptr, 16);
    }
  }
  return Error::make(ErrCode::NotFound, "maps 中未找到目标可执行文件", exePath);
}

} // namespace tr
