#pragma once

// 读源文件、按行号截取上下文片段，带 LRU 缓存（热点函数可能被反复请求）。

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

#include "../common/result.h"

namespace tr {

class SourceSnippetExtractor {
public:
  struct Snippet {
    bool ok{false};
    int  start_line{0};
    std::vector<std::string> lines;
  };

  // 取 file 的 [line-context, line+context] 行
  Result<Snippet> extract(const std::string& file, uint32_t line, int context = 6);

private:
  std::unordered_map<std::string, std::vector<std::string>> cache_;
};

} // namespace tr
