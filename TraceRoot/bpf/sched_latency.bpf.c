// SPDX-License-Identifier: GPL-2.0
// 按采集窗口记录从唤醒到上 CPU 的等待。

#include <vmlinux.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

enum { IDLE_PHASE = 1, RUN_PHASE = 2 };
enum { IDLE_HIST = 0, SYSTEM_HIST = 1, TARGET_HIST = 2, HIST_COUNT = 3 };

struct target_identity {
    __u64 device, inode;
    __u32 local_pid, kernel_tgid;
};

struct wakeup {
    __u64 time_ns;
    __u64 phase;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct wakeup);
} wakeup_ts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} capture_phase SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct target_identity);
} sched_target SEC(".maps");

#define HIST_SLOTS 32
struct hist {
    __u64 slots[HIST_SLOTS];   // 桶 i 覆盖 [2^i, 2^(i+1)) ns
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, HIST_COUNT);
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

static __always_inline __u32 active_phase(void)
{
    __u32 key = 0;
    __u32 *phase = bpf_map_lookup_elem(&capture_phase, &key);
    return phase ? *phase : 0;
}

static __always_inline void identify_current(struct target_identity *target)
{
    struct bpf_pidns_info ns = {};
    if (target && target->local_pid && !target->kernel_tgid &&
        bpf_get_ns_current_pid_tgid(target->device, target->inode, &ns, sizeof(ns)) == 0 &&
        ns.tgid == target->local_pid)
        target->kernel_tgid = bpf_get_current_pid_tgid() >> 32;
}

static __always_inline int record_wakeup(struct task_struct *task)
{
    __u32 phase = active_phase();
    if (!phase)
        return 0;
    __u32 tid = BPF_CORE_READ(task, pid);
    struct wakeup wake = { .time_ns = bpf_ktime_get_ns(), .phase = phase };
    bpf_map_update_elem(&wakeup_ts, &tid, &wake, BPF_ANY);
    return 0;
}

SEC("raw_tracepoint/sched_wakeup")
int on_wakeup(struct bpf_raw_tracepoint_args *ctx)
{
    return record_wakeup((struct task_struct *)ctx->args[0]);
}

SEC("raw_tracepoint/sched_wakeup_new")
int on_wakeup_new(struct bpf_raw_tracepoint_args *ctx)
{
    return record_wakeup((struct task_struct *)ctx->args[0]);
}

SEC("raw_tracepoint/sched_process_exec")
int on_exec(struct bpf_raw_tracepoint_args *ctx)
{
    __u32 key = 0;
    identify_current(bpf_map_lookup_elem(&sched_target, &key));
    return 0;
}

static __always_inline void add_sample(__u32 histogram, int slot)
{
    struct hist *h = bpf_map_lookup_elem(&runq_hist, &histogram);
    if (h)
        __sync_fetch_and_add(&h->slots[slot], 1);
}

SEC("raw_tracepoint/sched_switch")
int on_switch(struct bpf_raw_tracepoint_args *ctx)
{
    __u32 phase = active_phase();
    if (!phase)
        return 0;

    __u32 key = 0;
    struct target_identity *target = bpf_map_lookup_elem(&sched_target, &key);
    if (phase == RUN_PHASE)
        identify_current(target); // switch 的当前任务是即将切出的线程

    struct task_struct *next = (struct task_struct *)ctx->args[2];
    __u32 tid = BPF_CORE_READ(next, pid);
    struct wakeup *record = bpf_map_lookup_elem(&wakeup_ts, &tid);
    if (!record)
        return 0;
    struct wakeup wake = *record;
    bpf_map_delete_elem(&wakeup_ts, &tid);
    if (wake.phase != phase)
        return 0;

    int slot = log2_slot(bpf_ktime_get_ns() - wake.time_ns);
    if (phase == IDLE_PHASE) {
        add_sample(IDLE_HIST, slot);
    } else {
        add_sample(SYSTEM_HIST, slot);
        if (target && target->kernel_tgid && BPF_CORE_READ(next, tgid) == target->kernel_tgid)
            add_sample(TARGET_HIST, slot);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
