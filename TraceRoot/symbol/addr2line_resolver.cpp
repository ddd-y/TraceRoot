#include "addr2line_resolver.h"

#include <charconv>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <optional>

#include <fcntl.h>
#include <unistd.h>

#include "../scan/process_runner.h"

namespace tr {

namespace {

constexpr char kAddr2Line[] = "/usr/bin/addr2line";

std::string trim(std::string s) {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
  size_t a = s.find_first_not_of(" \t");
  if (a == std::string::npos) return "";
  return s.substr(a);
}

std::string toHex(uint64_t v) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "0x%" PRIx64, v);
  return std::string(buf);
}

std::optional<std::string> readLine(FILE* input) {
  char buffer[4098];
  if (!std::fgets(buffer, sizeof(buffer), input) || !std::strchr(buffer, '\n')) return std::nullopt;
  return trim(buffer);
}

// "path/to/file.cpp:42" -> (file, line)；"??:0" -> ("??", 0)
void parseLocation(const std::string& loc, std::string& file, uint32_t& line) {
  size_t c = loc.rfind(':');
  if (c == std::string::npos) return;
  const char* end = loc.data() + loc.size();
  const auto parsed = std::from_chars(loc.data() + c + 1, end, line);
  // GNU addr2line 有时在行号后附加 " (discriminator N)"。
  if (parsed.ec == std::errc{} && (parsed.ptr == end || *parsed.ptr == ' ')) file = loc.substr(0, c);
}

} // namespace

Result<std::shared_ptr<Addr2LineResolver>> Addr2LineResolver::create() {
  if (::access(kAddr2Line, X_OK) != 0)
    return Error::make(ErrCode::NotFound, "addr2line 不可用", kAddr2Line);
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

  // 与被测程序使用相同的降权路径，用参数传递模块名。
  std::unique_ptr<FILE, decltype(&std::fclose)> output(std::tmpfile(), &std::fclose);
  if (!output || ::fcntl(::fileno(output.get()), F_SETFD, FD_CLOEXEC) < 0)
    return Error::make(ErrCode::Io, "cannot capture addr2line output", module);
  RunSpec spec;
  spec.argv = {kAddr2Line, "-a", "-f", "-C", "-e", module};
  for (uint64_t a : todo) spec.argv.push_back(toHex(a));
  spec.env = {"LC_ALL=C", "DEBUGINFOD_URLS="};
  const int errors = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
  ProcessRunner runner(std::move(spec), ::fileno(output.get()), errors);
  auto started = runner.startPaused();
  if (errors >= 0) ::close(errors);
  if (!started) return started.error();
  if (auto status = runner.release(); !status) return status.error();
  auto finished = runner.wait();
  if (!finished || finished.value().exit_code != 0)
    return Error::make(ErrCode::Io, "addr2line failed", module);
  std::rewind(output.get());

  // 核对回显的地址，避免把输出错位归到其他热点。
  std::vector<SymbolLocation> resolved(todo.size());
  for (size_t i = 0; i < todo.size(); ++i) {
    auto address = readLine(output.get());
    auto function = readLine(output.get());
    auto source = readLine(output.get());
    uint64_t ip = 0;
    if (!address || !function || !source || !address->starts_with("0x"))
      return Error::make(ErrCode::Parse, "incomplete addr2line output", module);
    const char* end = address->data() + address->size();
    const auto parsed = std::from_chars(address->data() + 2, end, ip, 16);
    if (parsed.ec != std::errc{} || parsed.ptr != end || ip != todo[i])
      return Error::make(ErrCode::Parse, "unexpected addr2line address", module);
    auto& loc = resolved[i];
    loc.module = module;
    loc.function = std::move(*function);
    parseLocation(*source, loc.file, loc.line);
    loc.has_source = loc.line > 0 && !loc.file.empty() && loc.file != "??";
  }

  // 4) 回填结果 + 写缓存
  for (size_t i = 0; i < todo.size(); ++i) {
    out[todoIdx[i]] = resolved[i];
    std::string key = module + ":" + std::to_string(todo[i]);
    cache_[key] = resolved[i];
  }
  return out;
}

} // namespace tr
