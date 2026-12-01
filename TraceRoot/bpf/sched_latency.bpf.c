// SPDX-License-Identifier: GPL-2.0
// 调度延迟：wakeup 时记时间戳，switch 上 CPU 时算就绪等待，做全局 log2 直方图。

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

// pid -> wakeup 时间戳
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);   // pid
    __type(value, __u64); // wakeup ns
} wakeup_ts SEC(".maps");

#define HIST_SLOTS 32
struct hist {
    __u64 slots[HIST_SLOTS];   // 桶 i 覆盖 [2^i, 2^(i+1)) ns
};

// 全局就绪队列等待直方图（单元素 ARRAY，便于用户态读）
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct hist);
} runq_hist SEC(".maps");

static __always_inline int log2_slot(__u64 v)
{
    int slot = 0;
    while (v > 1 && slot < (HIST_SLOTS - 1)) {
        v >>= 1;
        slot++;
    }
    return slot;
}

SEC("tracepoint/sched/sched_wakeup")
int on_wakeup(struct trace_event_raw_sched_wakeup_template *ctx)
{
    __u64 ts = bpf_ktime_get_ns();
    __u32 pid = ctx->pid;
    bpf_map_update_elem(&wakeup_ts, &pid, &ts, BPF_ANY);
    return 0;
}

SEC("tracepoint/sched/sched_switch")
int on_switch(struct trace_event_raw_sched_switch *ctx)
{
    __u32 next_pid = ctx->next_pid;
    __u64 *tsp = bpf_map_lookup_elem(&wakeup_ts, &next_pid);
    if (!tsp)
        return 0;

    __u64 lat = bpf_ktime_get_ns() - *tsp;
    bpf_map_delete_elem(&wakeup_ts, &next_pid);

    int slot = log2_slot(lat);
    __u32 key = 0;
    struct hist *h = bpf_map_lookup_elem(&runq_hist, &key);
    if (h)
        __sync_fetch_and_add(&h->slots[slot], 1);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
