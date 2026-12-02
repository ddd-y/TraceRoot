// SPDX-License-Identifier: GPL-2.0
// CPU 热点采样：挂到 perf_event（采样模式），按指令地址(IP)计数。
// 采样事件由用户态选择（硬件 cycles 优先，WSL2 等环境自动降级软件 cpu-clock）。

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "target_pid.h"

// 目标 tgid（用户态写入；0 = 不过滤，统计全机）
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct TargetPid);
} target SEC(".maps");

// 按指令地址计数：key = ip, value = 采样次数
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, __u64);
} ip_counts SEC(".maps");

SEC("perf_event")
int on_sample(struct bpf_perf_event_data *ctx)
{
    __u32 key = 0;
    if (!matches_target(bpf_map_lookup_elem(&target, &key)))
        return 0;

    __u64 ip = PT_REGS_IP(&ctx->regs);
    __u64 *cnt = bpf_map_lookup_elem(&ip_counts, &ip);
    if (cnt) {
        __sync_fetch_and_add(cnt, 1);
    } else {
        __u64 one = 1;
        bpf_map_update_elem(&ip_counts, &ip, &one, BPF_NOEXIST);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
