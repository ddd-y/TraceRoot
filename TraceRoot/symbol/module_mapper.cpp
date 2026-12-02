#include "module_mapper.h"

#include <cstdio>
#include <cstring>
#include <limits>
#include <memory>
#include <sstream>
#include <utility>

#include <elf.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace tr {

namespace {

struct LoadSegment {
  uint64_t offset, size, address;
};

template <typename Header, typename Segment>
std::vector<LoadSegment> readCodeSegments(int fd, uint64_t fileSize) {
  Header header{};
  if (::pread(fd, &header, sizeof(header), 0) != static_cast<ssize_t>(sizeof(header)) ||
      header.e_phentsize != sizeof(Segment) || header.e_phnum == PN_XNUM ||
      header.e_phoff > fileSize) return {};

  const size_t bytes = static_cast<size_t>(header.e_phnum) * sizeof(Segment);
  if (bytes > fileSize - header.e_phoff) return {};
  std::vector<Segment> table(header.e_phnum);
  if (::pread(fd, table.data(), bytes, header.e_phoff) != static_cast<ssize_t>(bytes)) return {};

  std::vector<LoadSegment> code;
  for (const auto& segment : table) {
    if (segment.p_type == PT_LOAD && (segment.p_flags & PF_X)) {
      code.push_back({segment.p_offset, segment.p_filesz, segment.p_vaddr});
    }
  }
  return code;
}

bool matches(const MappedModule& module, const struct stat& file) {
  return S_ISREG(file.st_mode) && module.device == file.st_dev && module.inode == file.st_ino;
}

} // namespace

bool MappedModule::matchesFile() const {
  struct stat file{};
  return ::stat(path.c_str(), &file) == 0 && matches(*this, file);
}

std::vector<std::optional<uint64_t>> MappedModule::elfAddresses(const std::vector<uint64_t>& offsets) const {
  std::vector<std::optional<uint64_t>> addresses(offsets.size());
  const int reference = ::open(path.c_str(), O_PATH | O_CLOEXEC);
  if (reference < 0) return addresses;
  struct stat file{};
  int fd = -1;
  // 核对文件类型和 inode 后，读取同一个文件描述符指向的文件。
  if (::fstat(reference, &file) == 0 && matches(*this, file) && file.st_size > 0) {
    const auto descriptor = "/proc/self/fd/" + std::to_string(reference);
    fd = ::open(descriptor.c_str(), O_RDONLY | O_CLOEXEC);
  }
  ::close(reference);
  if (fd < 0) return addresses;
  std::unique_ptr<FILE, decltype(&std::fclose)> input(::fdopen(fd, "r"), &std::fclose);
  if (!input) {
    ::close(fd);
    return addresses;
  }
  unsigned char ident[EI_NIDENT];
  if (::pread(fd, ident, sizeof(ident), 0) != static_cast<ssize_t>(sizeof(ident)) ||
      std::memcmp(ident, ELFMAG, SELFMAG) != 0 || ident[EI_DATA] != ELFDATA2LSB) return addresses;

  std::vector<LoadSegment> code;
  if (ident[EI_CLASS] == ELFCLASS64) {
    code = readCodeSegments<Elf64_Ehdr, Elf64_Phdr>(fd, file.st_size);
  } else if (ident[EI_CLASS] == ELFCLASS32) {
    code = readCodeSegments<Elf32_Ehdr, Elf32_Phdr>(fd, file.st_size);
  }
  for (size_t i = 0; i < offsets.size(); ++i) {
    for (const auto& segment : code) {
      if (offsets[i] < segment.offset) continue;
      const auto delta = offsets[i] - segment.offset;
      if (delta >= segment.size || delta > std::numeric_limits<uint64_t>::max() - segment.address) continue;
      const auto address = segment.address + delta;
      if (addresses[i] && *addresses[i] != address) {
        addresses[i].reset();
        break;
      }
      addresses[i] = address;
    }
  }
  return addresses;
}

void ModuleMappings::record(std::string snapshot) {
  if (snapshot == lastSnapshot_) return;
  lastSnapshot_ = std::move(snapshot);
  std::istringstream maps(lastSnapshot_);
  std::string line;
  while (std::getline(maps, line)) {
    Mapping mapping{};
    char dash, colon;
    unsigned int majorId, minorId;
    std::string perms;
    std::istringstream fields(line);
    if (!(fields >> std::hex >> mapping.start >> dash >> mapping.end >> perms >> mapping.offset >>
          majorId >> colon >> minorId >> std::dec >> mapping.module.inode) ||
        dash != '-' || colon != ':' || mapping.end <= mapping.start ||
        perms.size() < 3 || perms[2] != 'x') continue;
    mapping.module.device = makedev(majorId, minorId);
    std::getline(fields >> std::ws, mapping.module.path);
    mappings_.insert(std::move(mapping));
  }
}

std::optional<MappedAddress> ModuleMappings::find(uint64_t ip) const {
  std::optional<MappedAddress> location;
  for (const auto& mapping : mappings_) {
    if (mapping.start > ip) break;
    if (ip >= mapping.end) continue;
    const auto& module = mapping.module;
    const auto delta = ip - mapping.start;
    if (module.inode == 0 || !module.path.starts_with('/') || module.path.ends_with(" (deleted)") ||
        delta > std::numeric_limits<uint64_t>::max() - mapping.offset) return std::nullopt;
    MappedAddress mapped{module, mapping.offset + delta};
    // 采样按 IP 汇总。如果地址被不同模块复用，无法区分其样本。
    if (location && *location != mapped) return std::nullopt;
    location = std::move(mapped);
  }
  return location;
}

} // namespace tr
