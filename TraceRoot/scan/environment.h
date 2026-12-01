#pragma once

#include <cstdint>
#include <string>

#include "../common/result.h"
#include <nlohmann/json.hpp>
#include "capabilities.h"

namespace tr {

struct OsInfo     { std::string id, version_id, pretty; };
struct KernelInfo { std::string release, arch; };
struct CpuInfo    { std::string model; int logical_cores{0}, physical_cores{0}; long max_mhz{0}; int numa_nodes{1}; };
struct MemoryInfo { uint64_t total_bytes{0}, available_bytes{0}; };

struct EnvironmentInfo {
  OsInfo         os;
  KernelInfo     kernel;
  CpuInfo        cpu;
  MemoryInfo     memory;
  CapabilityInfo capabilities;

  static Result<EnvironmentInfo> collect();
  nlohmann::json toJson() const;
};

} // namespace tr
