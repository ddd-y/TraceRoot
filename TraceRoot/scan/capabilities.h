#pragma once

#include <string>
#include <vector>

#include "../common/result.h"
#include <nlohmann/json.hpp>

namespace tr {

struct CapabilityInfo {
  bool is_root{false};
  int  perf_event_paranoid{3};
  bool btf_available{false};
  bool tracefs_mounted{false};
  bool perf_events_available{false};
  std::vector<std::string> missing;

  nlohmann::json toJson() const;
};

class CapabilityChecker {
public:
  static Result<CapabilityInfo> check();
};

} // namespace tr
