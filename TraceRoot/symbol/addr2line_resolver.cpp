#include "addr2line_resolver.h"

#include <cstdio>
#include <cstdlib>

namespace tr {

namespace {

std::string trim(std::string s) {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
  size_t a = s.find_first_not_of(" \t");
  if (a == std::string::npos) return "";
  return s.substr(a);
}

std::string toHex(uint64_t v) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%lx", (unsigned long)v);
  return std::string(buf);
}

// "path/to/file.cpp:42" -> (file, line)；"??:0" -> ("??", 0)
void parseLocation(const std::string& loc, std::string& file, uint32_t& line) {
  size_t c = loc.rfind(':');
  if (c == std::string::npos) { file = loc; line = 0; return; }
  file = loc.substr(0, c);
  line = (uint32_t)std::strtoul(loc.c_str() + c + 1, nullptr, 10);
}

} // namespace

Result<std::shared_ptr<Addr2LineResolver>> Addr2LineResolver::create() {
  // 简单探测 addr2line 是否存在
  FILE* f = ::popen("addr2line --version 2>/dev/null", "r");
  if (!f) return Error::make(ErrCode::NotFound, "addr2line 不可用", "Addr2LineResolver");
  ::pclose(f);
  return std::shared_ptr<Addr2LineResolver>(new Addr2LineResolver());
}

Result<std::vector<SymbolLocation>> Addr2LineResolver::resolveBatch(
    const std::vector<uint64_t>& addrs, const std::string& module) {
  std::vector<SymbolLocation> out(addrs.size());

  // 1) 缓存命中的直接取，未命中的收集起来批量解析
  std::vector<uint64_t> todo;
  std::vector<size_t>   todoIdx;
  for (size_t i = 0; i < addrs.size(); ++i) {
    std::string key = module + ":" + std::to_string(addrs[i]);
    auto it = cache_.find(key);
    if (it != cache_.end()) {
      out[i] = it->second;
    } else {
      todo.push_back(addrs[i]);
      todoIdx.push_back(i);
    }
  }
  if (todo.empty()) return out;

  // 2) 把地址作为命令行参数喂给 addr2line，用只读 popen（"r+" 双向管道在部分 glibc 上会失败）
  //    addr2line 支持：addr2line -f -C -e <file> 0xaddr1 0xaddr2 ...
  std::string cmd = "addr2line -f -C -e " + module;
  for (uint64_t a : todo) cmd += " 0x" + toHex(a);
  cmd += " 2>/dev/null";

  FILE* f = ::popen(cmd.c_str(), "r");
  if (!f) return Error::make(ErrCode::Internal, "popen addr2line 失败", module);

  // 3) 每个地址读回两行：函数名 / "file:line"
  std::vector<SymbolLocation> resolved(todo.size());
  for (size_t i = 0; i < todo.size(); ++i) {
    char funcBuf[512], locBuf[1024];
    bool ok = std::fgets(funcBuf, sizeof(funcBuf), f) != nullptr &&
              std::fgets(locBuf, sizeof(locBuf), f) != nullptr;
    SymbolLocation loc;
    loc.module = module;
    if (ok) {
      loc.function = trim(funcBuf);
      std::string locStr = trim(locBuf);
      parseLocation(locStr, loc.file, loc.line);
      loc.has_source = (loc.line > 0 && loc.function != "??");
    } else {
      loc.function = "??";
    }
    resolved[i] = loc;
  }
  ::pclose(f);

  // 4) 回填结果 + 写缓存
  for (size_t i = 0; i < todo.size(); ++i) {
    out[todoIdx[i]] = resolved[i];
    std::string key = module + ":" + std::to_string(todo[i]);
    cache_[key] = resolved[i];
  }
  return out;
}

} // namespace tr
