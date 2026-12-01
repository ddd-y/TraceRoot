#include "hotspot_aggregator.h"

#include <algorithm>
#include <vector>

namespace tr {

Result<nlohmann::json> HotspotAggregator::build(
    const std::map<uint64_t, uint64_t>& ip_counts,
    const std::string& module,
    uint64_t load_base,
    ISymbolResolver& resolver,
    SourceSnippetExtractor& snippets,
    Options opts) {
  // 1) 按计数降序
  std::vector<std::pair<uint64_t, uint64_t>> sorted;
  uint64_t total = 0;
  for (const auto& [ip, cnt] : ip_counts) {
    sorted.emplace_back(ip, cnt);
    total += cnt;
  }
  std::sort(sorted.begin(), sorted.end(),
            [](const auto& a, const auto& b) { return a.second > b.second; });

  size_t n = std::min<size_t>(sorted.size(), (size_t)opts.top_n);

  // 2) 运行时 IP → 偏移地址，批量解析
  std::vector<uint64_t> addrs;
  addrs.reserve(n);
  for (size_t i = 0; i < n; ++i) addrs.push_back(sorted[i].first - load_base);
  auto locs = resolver.resolveBatch(addrs, module);
  if (!locs) return locs.error();

  // 3) 组装 JSON
  nlohmann::json arr = nlohmann::json::array();
  for (size_t i = 0; i < n; ++i) {
    const auto& loc = locs.value()[i];
    nlohmann::json e;
    e["rank"] = i + 1;
    e["ip"] = sorted[i].first;
    e["samples"] = sorted[i].second;
    e["self_pct"] = total ? (100.0 * (double)sorted[i].second / (double)total) : 0.0;
    e["function"] = loc.function;
    if (loc.has_source) {
      e["file"] = loc.file;
      e["line"] = loc.line;
      auto snip = snippets.extract(loc.file, loc.line, opts.snippet_context);
      if (snip) {
        e["snippet_start_line"] = snip.value().start_line;
        std::string joined;
        for (const auto& l : snip.value().lines) joined += l + "\n";
        e["snippet"] = joined;
      }
    }
    arr.push_back(std::move(e));
  }
  return arr;
}

} // namespace tr
