#pragma once

// 读 /proc/<pid>/maps，把运行时 IP 归到模块、算加载基址。
// PIE 二进制运行时 IP = 加载基址 + ELF 内偏移，addr2line 需要的是后者。

#include <cstdint>
#include <string>

#include <unistd.h>

#include "../common/result.h"

namespace tr {

// 返回 exePath（目标可执行文件）在 /proc/<pid>/maps 里的加载基址（首个映射段起始地址）。
// 非 PIE 二进制基址为 0。
Result<uint64_t> moduleLoadBase(pid_t pid, const std::string& exePath);

} // namespace tr
