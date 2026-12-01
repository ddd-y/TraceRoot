// 符号解析层测试：addr2line 自解析、源文件片段、热点聚合（用 fake resolver）。

#include "../test_harness.h"

#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <map>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "../../symbol/addr2line_resolver.h"
#include "../../symbol/hotspot_aggregator.h"
#include "../../symbol/module_mapper.h"
#include "../../symbol/source_extractor.h"

using namespace tr;

// 全局函数（extern "C" 免 C++ 修饰），addr2line 应能解析到 "symbol_probe_fn"
extern "C" __attribute__((noinline)) int symbol_probe_fn(int x) { return x + 42; }

namespace {

std::string selfExe() {
  char buf[4096];
  ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (n < 0) return "";
  buf[n] = '\0';
  return std::string(buf);
}

class FakeResolver : public ISymbolResolver {
public:
  Result<std::vector<SymbolLocation>> resolveBatch(
      const std::vector<uint64_t>& addrs, const std::string& module) override {
    std::vector<SymbolLocation> out;
    for (uint64_t a : addrs) {
      SymbolLocation loc;
      loc.module = module;
      loc.function = "fn_" + std::to_string(a);
      loc.file = "/tmp/kernsight_hotspot_src.txt";
      loc.line = 1;
      loc.has_source = true;
      out.push_back(loc);
    }
    return out;
  }
  std::string_view backendName() const override { return "fake"; }
};

} // namespace

TR_TEST(addr2line_resolve_self) {
  auto resolver = Addr2LineResolver::create();
  if (!resolver) TR_SKIP("addr2line 不可用");

  std::string exe = selfExe();
  if (exe.empty()) TR_SKIP("无法获取自身可执行文件路径");

  auto base = moduleLoadBase(::getpid(), exe);
  if (!base) TR_SKIP("无法获取加载基址: " + base.error().message);

  volatile int x = symbol_probe_fn(1);   // 触达，确保函数被编译出来
  (void)x;

  uint64_t addr = (uint64_t)(uintptr_t)&symbol_probe_fn;
  uint64_t offset = addr - base.value();

  auto locs = resolver.value()->resolveBatch({offset}, exe);
  TR_ASSERT(bool(locs));
  TR_ASSERT(locs.value()[0].function.find("symbol_probe_fn") != std::string::npos);
}

TR_TEST(source_extract) {
  std::string path = "/tmp/kernsight_src_test.txt";
  {
    std::ofstream f(path);
    for (int i = 1; i <= 20; ++i) f << "line " << i << "\n";
  }
  SourceSnippetExtractor ex;
  auto s = ex.extract(path, 10, 2);
  TR_ASSERT(bool(s));
  TR_ASSERT(s.value().ok);
  TR_ASSERT_EQ(s.value().start_line, 8);
  TR_ASSERT_EQ(s.value().lines.size(), size_t(5));
  TR_ASSERT_EQ(s.value().lines[2], std::string("line 10"));
  std::remove(path.c_str());
}

TR_TEST(hotspot_aggregator_fake) {
  std::string path = "/tmp/kernsight_hotspot_src.txt";
  { std::ofstream f(path); f << "fake line\n"; }

  FakeResolver resolver;
  SourceSnippetExtractor snippets;
  HotspotAggregator agg;

  std::map<uint64_t, uint64_t> ip_counts = {{1000, 50}, {2000, 30}, {3000, 20}};
  HotspotAggregator::Options opts;
  opts.top_n = 3;
  opts.snippet_context = 2;

  auto j = agg.build(ip_counts, "/tmp/bench", 0, resolver, snippets, opts);
  TR_ASSERT(bool(j));
  TR_ASSERT(j.value().is_array());
  TR_ASSERT_EQ(j.value().size(), size_t(3));
  TR_ASSERT_EQ(j.value()[0]["function"], std::string("fn_1000"));
  TR_ASSERT_EQ(j.value()[0]["rank"], 1);
  TR_ASSERT(j.value()[0].contains("snippet"));
  std::remove(path.c_str());
}
