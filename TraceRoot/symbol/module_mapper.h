#pragma once

#include <compare>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <sys/types.h>

namespace tr {

struct MappedModule {
  std::string path;
  dev_t device;
  ino_t inode;

  auto operator<=>(const MappedModule&) const = default;
  bool matchesFile() const;
  std::vector<std::optional<uint64_t>> elfAddresses(const std::vector<uint64_t>& offsets) const;
};

struct MappedAddress {
  MappedModule module;
  uint64_t fileOffset;

  bool operator==(const MappedAddress&) const = default;
};

class ModuleMappings {
public:
  void record(std::string snapshot);
  std::optional<MappedAddress> find(uint64_t ip) const;

private:
  struct Mapping {
    uint64_t start, end, offset;
    MappedModule module;

    auto operator<=>(const Mapping&) const = default;
  };

  std::string lastSnapshot_;
  std::set<Mapping> mappings_;
};

} // namespace tr
