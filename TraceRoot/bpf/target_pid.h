#pragma once

struct TargetPid {
    __u64 pid_namespace;
    __u32 pid;
    __u32 padding;
};

#ifndef __cplusplus
#include <bpf/bpf_core_read.h>

static __always_inline int matches_target(const struct TargetPid *target)
{
    if (!target)
        return 0;
    if (!target->pid)
        return 1;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct pid *pid = BPF_CORE_READ(task, group_leader, thread_pid);
    if (!pid)
        return 0;
    const struct upid *numbers = __builtin_preserve_access_index(&pid->numbers[0]);
    unsigned int level = BPF_CORE_READ(pid, level);

    // Linux PID 命名空间最多嵌套 32 层。
#pragma clang loop unroll(disable)
    for (unsigned int i = 0; i <= 32 && i <= level; ++i) {
        const struct upid *entry = numbers + i;
        if (BPF_CORE_READ(entry, nr) == target->pid &&
            BPF_CORE_READ(entry, ns, ns.inum) == target->pid_namespace)
            return 1;
    }
    return 0;
}
#endif
