// SPDX-License-Identifier: GPL-2.0-only OR MIT
//
// ARM64 GKI 5.10+ observer for su attempts and app-to-root UID transitions.
//
// Why `kprobe/__arm64_sys_execve` + `kprobe/__arm64_sys_execveat` instead of
// `tracepoint/syscalls/sys_enter_execve`:
//   1. Official Android GKI 5.10–6.12 defconfigs do NOT enable CONFIG_FTRACE_SYSCALLS,
//      so `syscalls/sys_enter_execve` does not exist on stock GKI kernels.
//   2. Official Android GKI 5.10–6.12 ALL enable CONFIG_KPROBES=y (with default-y
//      CONFIG_KPROBE_EVENTS and CONFIG_BPF_EVENTS).
//   3. Kprobes do not register a `sys_enter` tracepoint and therefore do not trigger
//      KernelSU's `ksu_mark_all_process()`, avoiding per-syscall overhead across the system.
//   4. Only reads Linux UAPI `struct user_pt_regs` (ABI-frozen `u64 regs[31]` at offset 0)
//      and standard BPF helpers — zero BTF/CO-RE or per-KMI build dependency.

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef int __s32;

#define SEC(NAME) __attribute__((section(NAME), used))
#define __always_inline inline __attribute__((always_inline))

#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_ANY 0

#define AT_FDCWD (-100)
#define PER_USER_RANGE 100000U
#define FIRST_APP_UID 10000U
#define LAST_APP_UID 19999U
#define RATE_LIMIT_NS 1000000000ULL

#define SYSCALL_KIND_EXECVE 0U
#define SYSCALL_KIND_EXECVEAT 1U
#define EVENT_ROOT_TRANSITION 2U

// Minimal ARM64 pt_regs prefix matching UAPI `struct user_pt_regs` (offset 0..248).
struct arm64_pt_regs {
    __u64 regs[31];
    __u64 sp;
    __u64 pc;
    __u64 pstate;
};

struct bpf_map_def {
    __u32 type;
    __u32 key_size;
    __u32 value_size;
    __u32 max_entries;
    __u32 map_flags;
};

struct su_event {
    __u32 uid;
    __u32 pid;
    __u32 tid;
    __u32 kind;
    __u64 ktime_ns;
    char comm[16];
};

// BPF helper prototypes (stable Linux UAPI enum bpf_func_id).
static void *(*const bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*const bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static long (*const bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static __u64 (*const bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*const bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*const bpf_get_current_uid_gid)(void) = (void *)15;
static long (*const bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static long (*const bpf_probe_read_kernel)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)113;
static long (*const bpf_probe_read_user_str)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)114;
static void *(*const bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*const bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;

struct bpf_map_def SEC("maps") events = {
    .type = BPF_MAP_TYPE_RINGBUF,
    .key_size = 0,
    .value_size = 0,
    .max_entries = 256 * 1024,
    .map_flags = 0,
};

struct bpf_map_def SEC("maps") rate_limit = {
    .type = BPF_MAP_TYPE_LRU_HASH,
    .key_size = sizeof(__u32),
    .value_size = sizeof(__u64),
    .max_entries = 1024,
    .map_flags = 0,
};

// A missed kretprobe must not leak unbounded state. Key by thread, not by CPU.
struct bpf_map_def SEC("maps") old_uids = {
    .type = BPF_MAP_TYPE_LRU_HASH,
    .key_size = sizeof(__u64),
    .value_size = sizeof(__u32),
    .max_entries = 1024,
};

static __always_inline int ordinary_app(__u32 uid) {
    __u32 app_id = uid % PER_USER_RANGE;
    return app_id >= FIRST_APP_UID && app_id <= LAST_APP_UID;
}

static __always_inline __u64 arm64_untag_user_addr(__u64 addr) {
    // On ARM64 TBI, user addresses have bit 55 == 0; clear top tag byte (bits 56..63).
    if ((addr & (1ULL << 55)) == 0) {
        addr &= 0x00FFFFFFFFFFFFFFULL;
    }
    return addr;
}

static __always_inline int is_su_path(const char path[16]) {
    // Exact match for "/system/bin/su\0" (15 bytes including NUL).
    return path[0] == '/' &&
           path[1] == 's' &&
           path[2] == 'y' &&
           path[3] == 's' &&
           path[4] == 't' &&
           path[5] == 'e' &&
           path[6] == 'm' &&
           path[7] == '/' &&
           path[8] == 'b' &&
           path[9] == 'i' &&
           path[10] == 'n' &&
           path[11] == '/' &&
           path[12] == 's' &&
           path[13] == 'u' &&
           path[14] == '\0';
}

static __always_inline int emit_event(__u32 uid, __u32 kind, __u64 now) {
    struct su_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        return 0;
    }

    // Update per-UID rate limit only after ringbuf reservation succeeds.
    if (kind != EVENT_ROOT_TRANSITION) {
        bpf_map_update_elem(&rate_limit, &uid, &now, BPF_ANY);
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    ev->uid = uid;
    ev->pid = (__u32)(pid_tgid >> 32);
    ev->tid = (__u32)pid_tgid;
    ev->kind = kind;
    ev->ktime_ns = now;
    __builtin_memset(ev->comm, 0, sizeof(ev->comm));
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

static __always_inline int handle_su_attempt(__u64 raw_filename_ptr, __u32 syscall_kind) {
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    if (!ordinary_app(uid)) {
        return 0;
    }

    __u64 filename_ptr = arm64_untag_user_addr(raw_filename_ptr);
    if (!filename_ptr) {
        return 0;
    }

    char path[16];
    __builtin_memset(path, 0, sizeof(path));
    long n = bpf_probe_read_user_str(path, sizeof(path), (const void *)filename_ptr);
    // "/system/bin/su" is 14 bytes + 1 NUL = 15. Any shorter, longer (returns 16), or fault (<0) is rejected.
    if (n != 15) {
        return 0;
    }
    if (!is_su_path(path)) {
        return 0;
    }

    __u64 now = bpf_ktime_get_ns();
    __u64 *last = bpf_map_lookup_elem(&rate_limit, &uid);
    if (last && now >= *last && (now - *last) < RATE_LIMIT_NS) {
        return 0;
    }

    return emit_event(uid, syscall_kind, now);
}

SEC("kprobe/__arm64_sys_execve")
int kprobe_execve(struct arm64_pt_regs *ctx) {
    // `__arm64_sys_execve(const struct pt_regs *regs)`:
    // ctx->regs[0] is the pointer to the syscall's `struct pt_regs`.
    const void *real_regs = (const void *)ctx->regs[0];
    if (!real_regs) {
        return 0;
    }
    __u64 filename_ptr = 0;
    if (bpf_probe_read_kernel(&filename_ptr, sizeof(filename_ptr), real_regs) != 0) {
        return 0;
    }
    return handle_su_attempt(filename_ptr, SYSCALL_KIND_EXECVE);
}

SEC("kprobe/__arm64_sys_execveat")
int kprobe_execveat(struct arm64_pt_regs *ctx) {
    // `__arm64_sys_execveat(const struct pt_regs *regs)`:
    // execveat(int dirfd [regs[0]], const char *pathname [regs[1]], argv [regs[2]], envp [regs[3]], int flags [regs[4]])
    const void *real_regs = (const void *)ctx->regs[0];
    if (!real_regs) {
        return 0;
    }
    __u64 args[5];
    if (bpf_probe_read_kernel(args, sizeof(args), real_regs) != 0) {
        return 0;
    }
    // Match KernelSU sucompat.c rule: dirfd == AT_FDCWD && flags == 0.
    if ((__s32)args[0] != AT_FDCWD || (__s32)args[4] != 0) {
        return 0;
    }
    return handle_su_attempt(args[1], SYSCALL_KIND_EXECVEAT);
}

SEC("kprobe/commit_creds")
int before_commit_creds(struct arm64_pt_regs *ctx) {
    __u64 thread = bpf_get_current_pid_tgid();
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    if (ordinary_app(uid)) {
        bpf_map_update_elem(&old_uids, &thread, &uid, BPF_ANY);
    } else {
        // Clear stale entries even if a previous return was missed.
        bpf_map_delete_elem(&old_uids, &thread);
    }
    return 0;
}

SEC("kretprobe/commit_creds")
int after_commit_creds(struct arm64_pt_regs *ctx) {
    __u64 thread = bpf_get_current_pid_tgid();
    __u32 *previous = bpf_map_lookup_elem(&old_uids, &thread);
    if (!previous) {
        return 0;
    }
    __u32 uid = *previous;
    bpf_map_delete_elem(&old_uids, &thread);
    if ((__s32)ctx->regs[0] != 0 || (__u32)bpf_get_current_uid_gid() != 0) {
        return 0;
    }

    return emit_event(uid, EVENT_ROOT_TRANSITION, bpf_ktime_get_ns());
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
