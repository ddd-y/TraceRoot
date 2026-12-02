#pragma once

// libbpf 的轻量 RAII 封装：BpfObject / BpfLink + HASH map 遍历工具。

#include <bpf/libbpf.h>
#include <sys/types.h>

#include <string>

#include "../common/result.h"

namespace tr {

// 由调用者 PID 命名空间选择目标；非正 PID 选择整机。
Status configureTargetPid(bpf_map* map, pid_t pid);

// RAII over struct bpf_object（不可拷贝，可移动）
class BpfObject {
public:
  BpfObject() = default;
  BpfObject(BpfObject&& o) noexcept : obj_(o.obj_) { o.obj_ = nullptr; }
  BpfObject& operator=(BpfObject&& o) noexcept;
  BpfObject(const BpfObject&) = delete;
  BpfObject& operator=(const BpfObject&) = delete;
  ~BpfObject();

  // 打开 .bpf.o（open_file），不 load
  static Result<BpfObject> openFile(const std::string& path);

  // 加载（验证 + 创建 map + 重定位）
  Status load();

  bpf_object* get() const { return obj_; }
  bpf_program* findProgram(const char* name) const;
  bpf_map* findMap(const char* name) const;

private:
  bpf_object* obj_ = nullptr;
};

// RAII over struct bpf_link
class BpfLink {
public:
  explicit BpfLink(bpf_link* l) : link_(l) {}
  BpfLink(BpfLink&& o) noexcept : link_(o.link_) { o.link_ = nullptr; }
  BpfLink& operator=(BpfLink&& o) noexcept;
  BpfLink(const BpfLink&) = delete;
  BpfLink& operator=(const BpfLink&) = delete;
  ~BpfLink();

  bpf_link* get() const { return link_; }

private:
  bpf_link* link_ = nullptr;
};

// 遍历 HASH map 的所有 key。fn(key) 返回 false 可提前停止。
template <class Key, class Fn>
void forEachKey(bpf_map* map, Fn&& fn) {
  Key key{};
  Key next{};
  int err = bpf_map__get_next_key(map, nullptr, &key, sizeof(Key));
  while (err == 0) {
    if (!fn(key)) break;
    err = bpf_map__get_next_key(map, &key, &next, sizeof(Key));
    key = next;
  }
}

} // namespace tr
