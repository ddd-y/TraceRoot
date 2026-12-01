// SPDX-License-Identifier: GPL-2.0
// 缺页热点：挂到 tracepoint exceptions/page_fault_user，按 faulting IP 计数，
// 用 error_code 第 0 位区分 页不存在(≈major) / 保护或 COW(≈minor)。

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

// WSL2 内核的 vmlinux.h(BTF) 未收录该 tracepoint 结构，手动定义（字段与内核 exceptions.h 一致）
struct trace_event_raw_page_fault_user {
    struct trace_entry ent;
    unsigned long address;
    unsigned long ip;
    unsigned long error_code;
    char __data[0];
};

// 目标 tgid（用户态写入；0 = 不过滤）
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} target SEC(".maps");

// 每地址的缺页计数，区分 minor / major
struct fault_count {
    __u64 minor;
    __u64 major;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);            // faulting ip
    __type(value, struct fault_count);
} fault_counts SEC(".maps");

SEC("tracepoint/exceptions/page_fault_user")
int on_page_fault(struct trace_event_raw_page_fault_user *ctx)
{
    __u32 key = 0;
    __u32 *tgid = bpf_map_lookup_elem(&target, &key);
    if (tgid && *tgid != 0) {
        __u64 pid_tgid = bpf_get_current_pid_tgid();
        if ((pid_tgid >> 32) != *tgid)
            return 0;
    }

    __u64 ip = ctx->ip;
    struct fault_count *c = bpf_map_lookup_elem(&fault_counts, &ip);
    if (c) {
        if (ctx->error_code & 0x1)   // 页存在 → 保护/COW，近似 minor
            __sync_fetch_and_add(&c->minor, 1);
        else                          // 页不存在 → 近似 major
            __sync_fetch_and_add(&c->major, 1);
    } else {
        struct fault_count init = {};
        if (ctx->error_code & 0x1)
            init.minor = 1;
        else
            init.major = 1;
        bpf_map_update_elem(&fault_counts, &ip, &init, BPF_NOEXIST);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
