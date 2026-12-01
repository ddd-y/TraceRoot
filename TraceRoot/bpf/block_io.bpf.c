// SPDX-License-Identifier: GPL-2.0
// 块 IO 延迟：issue 时记时间戳，complete 时算延迟，按设备做 log2 延迟直方图。

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

// WSL2 内核的 vmlinux.h(BTF) 未收录 block tracepoint 结构，手动定义（字段与内核 block.h 一致）
struct trace_event_raw_block_rq_issue {
    struct trace_entry ent;
    dev_t dev;
    sector_t sector;
    unsigned int nr_sector;
    unsigned int bytes;
    char rwbs[8];
    char comm[16];
    char __data[0];
};

struct trace_event_raw_block_rq_complete {
    struct trace_entry ent;
    dev_t dev;
    sector_t sector;
    unsigned int nr_sector;
    int error;
    char rwbs[8];
    char __data[0];
};

// issue 与 complete 的关联 key（注意显式清零，避免 padding 影响 hash）
struct io_key {
    __u64 sector;
    __u32 dev;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct io_key);
    __type(value, __u64);   // issue 时间戳 (ns)
} start_ts SEC(".maps");

#define HIST_SLOTS 32
struct hist {
    __u64 slots[HIST_SLOTS];   // 桶 i 覆盖 [2^i, 2^(i+1)) ns
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);        // dev
    __type(value, struct hist);
} lat_hist SEC(".maps");

static __always_inline int log2_slot(__u64 v)
{
    int slot = 0;
    while (v > 1 && slot < (HIST_SLOTS - 1)) {
        v >>= 1;
        slot++;
    }
    return slot;
}

SEC("tracepoint/block/block_rq_issue")
int on_rq_issue(struct trace_event_raw_block_rq_issue *ctx)
{
    struct io_key key = {};
    key.sector = ctx->sector;
    key.dev = (__u32)ctx->dev;
    __u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&start_ts, &key, &ts, BPF_ANY);
    return 0;
}

SEC("tracepoint/block/block_rq_complete")
int on_rq_complete(struct trace_event_raw_block_rq_complete *ctx)
{
    struct io_key key = {};
    key.sector = ctx->sector;
    key.dev = (__u32)ctx->dev;
    __u64 *tsp = bpf_map_lookup_elem(&start_ts, &key);
    if (!tsp)
        return 0;

    __u64 lat = bpf_ktime_get_ns() - *tsp;
    bpf_map_delete_elem(&start_ts, &key);

    __u32 dev = (__u32)ctx->dev;
    int slot = log2_slot(lat);
    struct hist *h = bpf_map_lookup_elem(&lat_hist, &dev);
    if (h) {
        __sync_fetch_and_add(&h->slots[slot], 1);
    } else {
        struct hist init = {};
        init.slots[slot] = 1;
        bpf_map_update_elem(&lat_hist, &dev, &init, BPF_NOEXIST);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
