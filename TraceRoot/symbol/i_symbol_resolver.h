#pragma once

// 符号解析接口：把指令地址翻译成 函数名 / 源文件 / 行号。
// 抽象成接口 + 多实现：
//   - Addr2LineResolver（MVP，封装 addr2line 二进制）
//   - LibdwResolver    （进阶，用 elfutils 的 libdw 原生解析 DWARF 行号表）
//   - PerfMapResolver  （Java 兼容，解析 perf-map 映射文件）
// 这样目标程序类型 / 可用库不同时，运行时选不同实现。

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "../common/result.h"

namespace tr {

struct SymbolLocation {
  std::string function;      // 函数名（stripped 时为 "??"）
  std::string module;        // 目标 ELF 路径
  std::string file;          // 源文件路径（无 DWARF 时为空）
  uint32_t    line{0};
  bool        has_source{false};  // 是否能定位到源码（file+line 有效）
  bool        inlined{false};
};

class ISymbolResolver {
public:
  virtual ~ISymbolResolver() = default;

  // 批量解析。addrs 是相对 module 的偏移地址（= 运行时 IP - 模块加载基址）。
  // 返回与 addrs 一一对应的结果。
  virtual Result<std::vector<SymbolLocation>> resolveBatch(
      const std::vector<uint64_t>& addrs, const std::string& module) = 0;

  virtual std::string_view backendName() const = 0;
};

} // namespace tr
