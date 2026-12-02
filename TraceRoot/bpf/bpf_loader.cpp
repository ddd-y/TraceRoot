#include "bpf_loader.h"
#include "target_pid.h"

#include <sys/stat.h>
#include <string>

namespace tr {

Status configureTargetPid(bpf_map* map, pid_t pid) {
  if (!map) return Fail(Error::make(ErrCode::Internal, "map 'target' not found"));
  TargetPid target{};
  if (pid > 0) {
    struct stat ns{};
    if (::stat("/proc/self/ns/pid", &ns) < 0)
      return Fail(Error::make(ErrCode::Io, "cannot identify collector PID namespace"));
    target.pid_namespace = ns.st_ino;
    target.pid = static_cast<__u32>(pid);
  }
  const __u32 key = 0;
  if (bpf_map__update_elem(map, &key, sizeof(key), &target, sizeof(target), BPF_ANY) != 0)
    return Fail(Error::make(ErrCode::Internal, "cannot configure probe target PID"));
  return Ok();
}

BpfObject& BpfObject::operator=(BpfObject&& o) noexcept {
  if (this != &o) {
    if (obj_) bpf_object__close(obj_);
    obj_ = o.obj_;
    o.obj_ = nullptr;
  }
  return *this;
}

BpfObject::~BpfObject() {
  if (obj_) bpf_object__close(obj_);
}

Result<BpfObject> BpfObject::openFile(const std::string& path) {
  BpfObject o;
  o.obj_ = bpf_object__open_file(path.c_str(), nullptr);
  if (!o.obj_) {
    return Error::make(ErrCode::Internal, "bpf_object__open_file failed", path);
  }
  return o;
}

Status BpfObject::load() {
  if (!obj_) return Fail(Error::make(ErrCode::Internal, "no bpf_object", "load"));
  int err = bpf_object__load(obj_);
  if (err) {
    char buf[256];
    libbpf_strerror(err, buf, sizeof(buf));
    return Fail(Error::make(ErrCode::Internal, std::string("bpf_object__load: ") + buf, "load"));
  }
  return Ok();
}

bpf_program* BpfObject::findProgram(const char* name) const {
  return obj_ ? bpf_object__find_program_by_name(obj_, name) : nullptr;
}

bpf_map* BpfObject::findMap(const char* name) const {
  return obj_ ? bpf_object__find_map_by_name(obj_, name) : nullptr;
}

BpfLink& BpfLink::operator=(BpfLink&& o) noexcept {
  if (this != &o) {
    if (link_) bpf_link__destroy(link_);
    link_ = o.link_;
    o.link_ = nullptr;
  }
  return *this;
}

BpfLink::~BpfLink() {
  if (link_) bpf_link__destroy(link_);
}

} // namespace tr
