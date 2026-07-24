// This is a C source file compiled to eBPF bytecode, not Go; the build tag
// below tells the Go toolchain to skip it.
//go:build ignore

#include "vmlinux.h"            // kernel struct and type definitions
#include <bpf/bpf_helpers.h>    // BPF helper functions
#include <bpf/bpf_tracing.h>    // tracing/hooking macros

/* Per-owner counter: total bytes, total packets and process name. */
struct netstat {
    __u64 bytes;
    __u64 packets;
    char  comm[16];
};

/* Socket owner: pid + process name. */
struct owner {
    __u32 pid;
    char  comm[16];
};

/* Maps a socket cookie to its owner. LRU_HASH auto-evicts the oldest entries
 * when the map is full, since there is no explicit cleanup for cookies. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);              // socket cookie
    __type(value, struct owner);
} cookie_to_owner SEC(".maps");

/* Per-process egress bytes. Key 0 is reserved for UNATTRIBUTED traffic. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);              // pid (0 = unattributed)
    __type(value, struct netstat);
} egress_by_pid SEC(".maps");

/* Per-process ingress bytes. Key 0 = UNATTRIBUTED. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct netstat);
} ingress_by_pid SEC(".maps");

/* Add a packet's bytes to the given map under the given PID. */
static __always_inline void account(void *map, __u32 pid, const char *comm, __u64 bytes) {
    struct netstat *s = bpf_map_lookup_elem(map, &pid);
    if (s) {
        __sync_fetch_and_add(&s->bytes, bytes);
        __sync_fetch_and_add(&s->packets, 1);
    } else {
        struct netstat init = {};
        init.bytes = bytes;
        init.packets = 1;
        if (comm)
            __builtin_memcpy(&init.comm, comm, sizeof(init.comm)); 
        bpf_map_update_elem(map, &pid, &init, BPF_ANY);
    }
}

/* Resolve a packet's owner via its socket cookie; NULL if unknown. */
static __always_inline struct owner *owner_from_skb(struct __sk_buff *skb) {
    __u64 cookie = bpf_get_socket_cookie(skb);
    return bpf_map_lookup_elem(&cookie_to_owner, &cookie);
}

/* Record socket ownership at creation time, where the PID context is valid. */
SEC("cgroup/sock_create")
int track_sock_create(struct bpf_sock *ctx) {
    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct owner o = {};
    o.pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&o.comm, sizeof(o.comm));
    bpf_map_update_elem(&cookie_to_owner, &cookie, &o, BPF_ANY);
    return 1;   /* allow */
}

/* Count every outgoing packet, all protocols. */
SEC("cgroup_skb/egress")
int count_egress(struct __sk_buff *skb) {
    struct owner *o = owner_from_skb(skb);
    __u32 pid       = o ? o->pid  : 0;      // 0 = unattributed
    const char *nm  = o ? o->comm : 0;
    account(&egress_by_pid, pid, nm, skb->len);
    return 1;   /* must return 1 (allow); returning 0 drops the packet */
}

/* Count every incoming packet, all protocols. */

SEC("cgroup_skb/ingress")
int count_ingress(struct __sk_buff *skb) {
    struct owner *o = owner_from_skb(skb);
    __u32 pid       = o ? o->pid  : 0;
    const char *nm  = o ? o->comm : 0;
    account(&ingress_by_pid, pid, nm, skb->len);
    return 1;   /* allow */
}

/* Remove per-PID entries when a process fully exits. */
SEC("tracepoint/sched/sched_process_exit")
int on_exit(void *ctx) {
    __u64 id  = bpf_get_current_pid_tgid();
    __u32 pid = id >> 32;
    __u32 tid = (__u32)id;
    if (pid != tid)          /* only act on whole-process exit, not thread exit */
        return 0;
    bpf_map_delete_elem(&egress_by_pid, &pid);
    bpf_map_delete_elem(&ingress_by_pid, &pid);
    return 0;
}

/* The kernel requires a GPL-compatible license declaration; many eBPF helpers
 * are unavailable without it. */
char LICENSE[] SEC("license") = "GPL";