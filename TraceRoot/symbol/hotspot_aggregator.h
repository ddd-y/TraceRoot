#pragma once

// 把「IP -> 采样计数」聚合、排序，经符号解析 + 源码片段，转成带函数名/文件/行号的 JSON 热点排行。

#include <cstdint>
#include <map>
#include <string>

#include <nlohmann/json.hpp>

#include "../common/result.h"
#include "i_symbol_resolver.h"
#include "module_mapper.h"
#include "source_extractor.h"

namespace tr {

class HotspotAggregator {
public:
  static void addLocations(nlohmann::json& probes, const ModuleMappings& mappings, ISymbolResolver& resolver);

  struct Options {
    int top_n{20};
    int snippet_context{6};
  };

  Result<nlohmann::json> build(const std::map<uint64_t, uint64_t>& ip_counts,
                               const std::string& module,
                               uint64_t load_base,
                               ISymbolResolver& resolver,
                               SourceSnippetExtractor& snippets,
                               Options opts);
};

} // namespace tr
