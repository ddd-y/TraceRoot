#pragma once

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <string>
#include <unistd.h>

#include "result.h"

namespace tr {

// 读普通文件（如 config/rules.json、/etc/os-release）。
inline Result<std::string> readWholeFile(const std::string& path) {
  std::ifstream f(path, std::ios::in);
  if (!f) {
    ErrCode c = ErrCode::NotFound;
    if (errno == EACCES || errno == EPERM) c = ErrCode::PermissionDenied;
    return Error::make(c, "cannot open file", path);
  }
  std::ostringstream ss;
  ss << f.rdbuf();
  if (f.bad()) {
    return Error::make(ErrCode::Io, "read failed", path);
  }
  return ss.str();
}

// 专门读 /proc、/sys 等伪文件（procfs/sysfs）：
//   - 不 stat 定大小（伪文件 stat 长度常为 0，但内容可读）
//   - 一次 open + 循环 read 直到 EOF，不经过 iostream 缓冲
//   - EINTR 自动重试
//   - 精确映射 errno（EACCES/EPERM → PermissionDenied，其余缺失 → NotFound）
inline Result<std::string> readProcFile(const std::string& path) {
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    ErrCode c = ErrCode::NotFound;
    if (errno == EACCES || errno == EPERM) c = ErrCode::PermissionDenied;
    return Error::make(c, std::string("open: ") + std::strerror(errno), path);
  }

  std::string out;
  out.reserve(4096);
  char buf[4096];
  while (true) {
    ssize_t n = ::read(fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) continue;   // 被信号打断，重试
      int e = errno;
      ::close(fd);
      return Error::make(ErrCode::Io, std::string("read: ") + std::strerror(e), path);
    }
    if (n == 0) break;                // EOF
    out.append(buf, (size_t)n);
  }
  ::close(fd);
  return out;
}

} // namespace tr
