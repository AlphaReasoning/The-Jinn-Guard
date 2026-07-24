// SPDX-License-Identifier: GPL-2.0
//
// bpf/lsm/jg_socket_connect.c — Jinn Guard LSM hook for socket_connect

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "jg_common.h"
#include "../common/maps.h"

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, struct jg_verdict_payload);
} verdicts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u8);
} ipv4_denylist SEC(".maps");

// #54: explicit IPv4 egress allowlist, consulted only when default-deny is on.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u8);
} ipv4_allowlist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct jg_ipv6_key);
    __type(value, __u8);
} ipv6_denylist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct jg_ipv6_key);
    __type(value, __u8);
} ipv6_allowlist SEC(".maps");

// #55: AF_UNIX deputy-socket denylist. Keyed by the full connect path so a
// governed agent cannot reach an orchestrator/init control socket (docker.sock,
// containerd.sock, the systemd/D-Bus private sockets, libvirt, podman, crio)
// and borrow that daemon's ungoverned root authority (confused deputy).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct jg_path_key);
    __type(value, __u8);
} unix_denylist SEC(".maps");

// #56: explicit AF_UNIX egress allowlist, consulted only when the UNIX
// default-deny bit is set. Holds the operator's allow-listed socket paths plus
// the Jinn Guard control socket (always added by the daemon for anti-lockout).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, struct jg_path_key);
    __type(value, __u8);
} unix_allowlist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} runtime_controls SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} governed_scope SEC(".maps");


SEC("lsm.s/socket_connect")
int BPF_PROG(jg_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen) {
    // Pass ungoverned tasks (e.g. the operator's desktop) straight through with
    // no decision and no telemetry. Only the configured cgroup is enforced.
    if (!jg_in_governed_scope(&governed_scope)) {
        return 0;
    }
    int audit_only = jg_audit_only_enabled(&runtime_controls);
    // `struct socket.type` is a 2-byte `short`. Reading it into a 4-byte int and
    // copying sizeof(int)=4 bytes pulls in 2 adjacent padding bytes; when those
    // are non-zero, sock_type != SOCK_STREAM/SOCK_DGRAM and the gate below would
    // fail OPEN (allow). Match the field width exactly. (JG-ADV-2026-004)
    short sock_type = 0;
    __u16 family = 0;

    bpf_core_read(&sock_type, sizeof(sock_type), &sock->type);
    bpf_core_read(&family, sizeof(family), &address->sa_family);

    if (sock_type != SOCK_STREAM && sock_type != SOCK_DGRAM) {
        return 0;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u64 cookie = pid_tgid ^ bpf_ktime_get_ns();

    // FIX (JG-GAP-025): Evaluate the policy decision against stack-local address
    // copies BEFORE reserving the ring buffer.  Previously the deny/allow logic
    // ran inside the reserved-buffer block, so a full buffer caused blanket EPERM
    // for every governed connect regardless of policy.  Telemetry is now
    // best-effort: the ring buffer is attempted after the decision is made, and
    // a failed reserve drops only the event, not the connection.

    // Read destination address into stack locals so the policy decision is
    // independent of ring-buffer availability.
    int denied = 0;
    int default_deny = jg_connect_default_deny_enabled(&runtime_controls);

    // Destination storage (for telemetry, filled below or zeroed).
    union {
        struct { __u32 addr; __u16 port; } v4;
        struct { __u8 addr[16]; __u16 port; } v6;
        char path[JG_MAX_RESOURCE_LEN];
    } dest = {};

    switch (family) {
    case AF_INET: {
        struct sockaddr_in *sa = (struct sockaddr_in *)address;
        bpf_core_read(&dest.v4.addr, sizeof(dest.v4.addr), &sa->sin_addr.s_addr);
        bpf_core_read(&dest.v4.port, sizeof(dest.v4.port), &sa->sin_port);
        __u8 *entry = bpf_map_lookup_elem(&ipv4_denylist, &dest.v4.addr);
        if (entry && *entry) {
            denied = 1;
        } else if (default_deny && !jg_ipv4_is_loopback(dest.v4.addr)) {
            // #54: deny non-loopback IPv4 egress unless explicitly allow-listed.
            __u8 *allow = bpf_map_lookup_elem(&ipv4_allowlist, &dest.v4.addr);
            if (!(allow && *allow)) {
                denied = 1;
            }
        }
        break;
    }
    case AF_INET6: {
        struct sockaddr_in6 *sa = (struct sockaddr_in6 *)address;
        bpf_core_read(&dest.v6.addr, sizeof(dest.v6.addr), &sa->sin6_addr);
        bpf_core_read(&dest.v6.port, sizeof(dest.v6.port), &sa->sin6_port);

        struct jg_ipv6_key key;
        __builtin_memcpy(key.addr, dest.v6.addr, sizeof(key.addr));
        __u8 *entry = bpf_map_lookup_elem(&ipv6_denylist, &key);
        if (entry && *entry) {
            denied = 1;
        } else if (default_deny && !jg_ipv6_is_loopback(dest.v6.addr)) {
            __u8 *allow = bpf_map_lookup_elem(&ipv6_allowlist, &key);
            if (!(allow && *allow)) {
                denied = 1;
            }
        }
        break;
    }
    case AF_UNIX: {
        struct sockaddr_un *sa = (struct sockaddr_un *)address;
        bpf_probe_read_kernel_str(dest.path, sizeof(dest.path), &sa->sun_path);
        // #55: deny connects to denylisted orchestrator/init control sockets.
        // (Pathname sockets only; an abstract socket reads as "" and is not
        // matched — documented limitation.)
        struct jg_path_key unix_key;
        jg_copy_path_key(&unix_key, dest.path);
        __u8 *unix_entry = bpf_map_lookup_elem(&unix_denylist, &unix_key);
        if (unix_entry && *unix_entry) {
            denied = 1;
        } else if (jg_unix_default_deny_enabled(&runtime_controls)) {
            // #56: under UNIX default-deny, permit only allow-listed socket
            // paths. An abstract-namespace socket reads as "" and is never
            // allow-listed, so it is denied here (documented).
            __u8 *allow = bpf_map_lookup_elem(&unix_allowlist, &unix_key);
            if (!(allow && *allow)) {
                denied = 1;
            }
        }
        break;
    }
    default:
        // Unknown address family — pass through ungoverned.
        return 0;
    }

    // Attempt to emit telemetry; silently drop on buffer-full.  The decision
    // above is never changed by telemetry availability.
    struct jg_request *req = bpf_ringbuf_reserve(&requests, sizeof(*req), 0);
    if (req) {
        __builtin_memset(req, 0, sizeof(*req));
        req->cookie = cookie;
        req->pid = pid;
        req->ppid = jg_get_ppid();
        req->type = REQ_CONNECT;
        req->source_program = JG_SRC_SOCKET_CONNECT;
        req->family = family;
        switch (family) {
        case AF_INET:
            req->dest.v4.addr = dest.v4.addr;
            req->dest.v4.port = dest.v4.port;
            break;
        case AF_INET6:
            __builtin_memcpy(req->dest.v6.addr, dest.v6.addr, sizeof(req->dest.v6.addr));
            req->dest.v6.port = dest.v6.port;
            break;
        case AF_UNIX:
            __builtin_memcpy(req->dest.path, dest.path, sizeof(req->dest.path));
            break;
        }
        bpf_ringbuf_submit(req, 0);
    }
    // else: telemetry dropped; decision is unaffected.

    // See the note above: barrier_var forces a real branch so each exit returns
    // a literal the verifier can bound, instead of a `-(cond & 1)` negation.
    int deny = !audit_only && denied;
    barrier_var(deny);
    if (deny) {
        return -JG_EPERM;
    }
    return 0;
}

char LICENSE_socket_connect[] SEC("license") = "GPL";
