#include "source_extractor.h"

#include <algorithm>
#include <sstream>
#include <utility>

#include "../common/fs.h"

namespace tr {

Result<SourceSnippetExtractor::Snippet> SourceSnippetExtractor::extract(
    const std::string& file, uint32_t line, int context) {
  Snippet snip;

  auto it = cache_.find(file);
  if (it == cache_.end()) {
    auto text = readWholeFile(file);
    if (!text) return text.error();
    std::vector<std::string> lines;
    std::istringstream ss(text.value());
    std::string l;
    while (std::getline(ss, l)) lines.push_back(l);
    it = cache_.emplace(file, std::move(lines)).first;
  }

  const auto& lines = it->second;
  if (line == 0 || line > lines.size()) return snip;  // ok=false

  int start = std::max(1, (int)line - context);
  int end = std::min((int)lines.size(), (int)line + context);
  snip.ok = true;
  snip.start_line = start;
  for (int i = start; i <= end; ++i) snip.lines.push_back(lines[i - 1]);
  return snip;
}

} // namespace tr
