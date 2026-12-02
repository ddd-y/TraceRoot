#pragma once

// MVP 实现：批量调用 addr2line 二进制（binutils 自带，Ubuntu 默认有）。
// 每个模块批量传入地址并按行读取输出，摊薄进程启动开销。
// 结果带缓存，同一地址只解析一次。

#include <memory>
#include <string>
#include <unordered_map>

#include "i_symbol_resolver.h"

namespace tr {

class Addr2LineResolver : public ISymbolResolver {
public:
  static Result<std::shared_ptr<Addr2LineResolver>> create();

  Result<std::vector<SymbolLocation>> resolveBatch(
      const std::vector<uint64_t>& addrs, const std::string& module) override;

  std::string_view backendName() const override { return "addr2line"; }

private:
  Addr2LineResolver() = default;
  std::unordered_map<std::string, SymbolLocation> cache_;  // key = "module:addr"
};

} // namespace tr
