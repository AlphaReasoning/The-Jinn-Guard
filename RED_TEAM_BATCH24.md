# Red-Team Scan Report — Batch 24

## Scope

Two layers scanned this session:

1. **Python SDK + scripts surface** — automated via RootAI `rt_parser_v3` call-graph
   taint analysis (`jg_scan.py`).
2. **BPF/C kernel surface** — manual structured review of all 15 BPF/C source
   files (`bpf/lsm/*.c`, `bpf/*.bpf.c`, `bpf/common/*.h`).

---

## Layer 1: Python Surface (RootAI rt_parser_v3)

**Parsed:** 225 functions, 239 call edges across 4 surface directories.

### Audit 1 — `eval`/`exec`/`compile` in call graph
✅ **CLEAR.** No edges found.

### Audit 2 — `os.system` / `popen` shell reachability
✅ **CLEAR.** No edges found.

### Audit 3 — Taint: deserialization sources → socket/exec/write sinks
✅ **CLEAR.** No inter-function taint paths found.

### Audit 4 — HMAC/signature callers
✅ **CLEAR** from call-graph perspective. Manual review of `client.py` (below)
confirms HMAC is called correctly.

### Manual review: `jinnguard_py/jinnguard/client.py`

| Item | Finding | Severity |
|------|---------|----------|
| **HMAC construction** (line 94) | `hmac.new(self._secret, payload_str.encode(), sha256).hexdigest()` — correctly uses SHA-256, constant-time not needed here (it's a one-shot hexdigest for authentication, not a comparison). | ✅ OK |
| **Sequence seeding** (line 55, 284) | `_sequence = int(time.time_ns() % 9_000_000_000_000_000_000)` — seeds from `time_ns()`, then monotonically increments. Not cryptographically random, but the daemon validates sequences against lineage — a collision just causes a reject, not a bypass. Adequate. | ✅ OK |
| **Response frame size** (line 117-121) | `resp_len > self.max_response_bytes` is checked *before* `_read_n`. No allocation-before-check. | ✅ OK |
| **Socket fallback path** (line 14-18) | Falls back to `/tmp/jinnguard.sock` if env vars absent. `/tmp` is world-writable — if an attacker creates the socket there before the daemon does, the agent silently connects to the attacker socket. | ⚠️ LOW — requires local access; daemon never listens on `/tmp` in production (socket path is `/run/jinnguard.sock`). Doc issue, not a code issue. |
| **`load_guard_secret` raises `KeyError`** (line 33) | Raises a bare `KeyError` if no secret is set. Callers do not catch it so it becomes an unhandled exception visible in stderr. No security impact — fail-closed is correct. | ✅ OK |
| **`execute_shell` command param** (line 302-309) | `command` is passed through JSON to the daemon — the daemon, not the SDK, decides execution. No SDK-side shell invocation. | ✅ OK |

**Python surface verdict: NO critical or high findings. One doc-level note.**

---

## Layer 2: BPF/C Kernel Surface

All 15 files read in full. Structured analysis below.

### Hook inventory

| File | Hook type | Enforcement model |
|------|-----------|------------------|
| `jg_socket_connect.c` | `lsm.s/socket_connect` | Denylist + optional default-deny + audit-only bypass |
| `jg_socket_sendmsg.c` | `lsm.s/socket_sendmsg` | Denylist + optional default-deny + audit-only bypass |
| `jg_inode_create.c` | `lsm.s/inode_create` | Basename/dir/(dev,ino) denylist + async user-space decision |
| `jg_inode_unlink.c` | `lsm.s/inode_unlink` | Same as inode_create |
| `jg_bprm_check_security.c` | `lsm.s/bprm_check_security` | Allowlist-only (deny unless in `allowed_exec_paths`) |
| `jg_capable.c` | `lsm/capable` | Denies escalation caps inside nested user namespaces |
| `jg_file_open.c` | `lsm/file_open` | Denies `/dev/kvm` opens in governed scope |
| `jg_move_mount.c` | `lsm/move_mount` | Full deny in governed scope |
| `jg_sb_mount.c` | `lsm/sb_mount` | Full deny in governed scope |
| `jg_sb_pivotroot.c` | `lsm/sb_pivotroot` | Full deny in governed scope |
| `bpf/jg_execve.bpf.c` | `tracepoint/sys_enter_execve` | Telemetry only (no deny) |
| `bpf/jg_openat.bpf.c` | `tracepoint/sys_enter_openat` | Telemetry only (no deny) |
| `bpf/jg_cap_capable.bpf.c` | `kprobe/cap_capable` | Telemetry only (no deny) |
| `bpf/common/maps.h` | Shared ring buffer | `LIBBPF_PIN_BY_NAME` — shared kernel object |
| `bpf/common/governed_floor.h` | Floor-deny helper | Used by mount/pivotroot/file_open/move_mount |

---

### BPF Finding B1 — `jg_socket_sendmsg` ringbuf-full path inconsistent (LOW)

**Location:** `jg_socket_sendmsg.c:95`

```c
if (!req) {
    return audit_only ? 0 : -JG_EPERM;
}
```

**vs. `jg_socket_connect.c:116-121`:**

```c
int deny = !audit_only;
barrier_var(deny);
if (deny) {
    return -JG_EPERM;
}
return 0;
```

`socket_connect` uses `barrier_var()` to prevent the BPF verifier from lowering
the conditional into a `BPF_NEG` whose result cannot be bounded to `[-4095, 0]`
at exit. `socket_sendmsg` uses a plain ternary — the comment in `socket_connect`
explains the pattern explicitly but `socket_sendmsg` skipped it.

**Risk:** If the BPF verifier on a specific kernel/LLVM version rejects the
`socket_sendmsg` program due to unbounded return range, the hook would fail to
load entirely — a *silent* enforcement gap (the hook simply doesn't run). This
is a latent verifier-compat hazard, not a current bypass.

**Severity:** LOW — currently compiles and loads on all tested kernels (the
comment says "latent here"). Recommend applying `barrier_var` pattern for
defensive consistency.

---

### BPF Finding B2 — `jg_bprm_check_security` uses `bprm->filename` not `bprm->file` (INFO)

**Location:** `jg_bprm_check_security.c:65-66`

```c
const char *filename = 0;
bpf_core_read(&filename, sizeof(filename), &bprm->filename);
bpf_probe_read_kernel_str(req->resource_path, sizeof(req->resource_path), filename);
```

`bprm->filename` is the **user-supplied** path string from `execve(2)` — it is
what the process *asked* to execute, not the kernel's resolved inode. On kernels
≥ 5.8 with `bpf_d_path` available, reading `bprm->file->f_path` would give the
kernel-resolved path and be immune to symlink/rename races. However: (a) the
allowlist lookup uses this path, (b) at `bprm_check_security` call time the
kernel has already resolved and opened the binary — `filename` points to an
in-kernel copy, not a user pointer — so a TOCTOU between user request and kernel
read is not straightforward. This is an **information note**, not a confirmed
bypass.

**Severity:** INFO — document the known limitation; `bpf_d_path` would be
strictly stronger but requires a path argument not easily available at this hook
point.

---

### BPF Finding B3 — `jg_move_mount` applies to ALL tasks, not just governed scope (CONFIRMED BUG)

**Location:** `jg_move_mount.c:20`, `jg_governed_floor_deny()` in
`governed_floor.h:39-48`

```c
static __always_inline int jg_governed_floor_deny(void)
{
    if (!jg_in_governed_scope(&governed_scope)) {
        return 0;           // ← ungoverned tasks pass through
    }
    if (jg_audit_only_enabled(&runtime_controls)) {
        return 0;
    }
    return -JG_EPERM;
}
```

`jg_governed_floor_deny()` correctly checks `jg_in_governed_scope` first — so
**this is NOT a lockout bug**. Ungoverned tasks (operator desktop) pass through.

✅ **FALSE ALARM — no issue.** The function was correct. Filed as data point.

---

### BPF Finding B4 — Abstract AF_UNIX sockets not covered by UNIX denylist (DOCUMENTED RESIDUAL)

**Location:** `jg_socket_connect.c:174` (comment), `jg_common.h:78-81`

```c
// (Pathname sockets only; an abstract socket reads as "" and is not
// matched — documented limitation.)
```

Abstract-namespace sockets (`\0...` sun_path) are correctly called out as a
documented limitation in both the code comment and `jg_common.h`. When
UNIX default-deny is enabled (`JG_CONTROL_UNIX_DEFAULT_DENY` bit), abstract
sockets read as `""` and are **denied** because `""` is never in the allowlist.
Under denylist-only mode (default), they are not blocked.

**Severity:** DOCUMENTED RESIDUAL — no new finding. Behavior is intentional and
clearly documented.

---

### BPF Finding B5 — Mount boundary limitation in `jg_read_dentry_path` (DOCUMENTED RESIDUAL)

**Location:** `jg_common.h:350-355`

```
// Mount boundaries: the inode_create/unlink hooks receive only a dentry (no
// vfsmount), so the walk stops at the dentry-tree root of the file's own mount.
// ...
// Crossing mounts needs path-family LSM hooks or bpf_d_path; tracked as a
// known limitation.
```

✅ Already documented. No new finding.

---

### BPF Finding B6 — Cookie collision window (INFO)

**All hooks that submit ring buffer requests:**
```c
__u64 cookie = pid_tgid ^ bpf_ktime_get_ns();
```

`pid_tgid` is 64 bits: `(tgid << 32) | pid`. `ktime_get_ns()` returns nanoseconds
since boot. XOR of two predictable-ish values. If two tasks in the same process
(same `pid_tgid`) submit requests within the same nanosecond, their cookies
collide — the second verdict would overwrite the first in the `verdicts` LRU map,
causing the wrong decision to be applied.

**Exploitability:** Requires two goroutines/threads in the governed agent to hit
the same LSM hook at nanosecond precision — very unlikely in practice, and the
`verdicts` map uses `BPF_MAP_TYPE_LRU_HASH` which is insertion-ordered so the
last verdict wins (not a silent allow). The window is extremely narrow.

**Severity:** INFO — no practical exploit path. Document as known-gap for future
hardening (e.g. add a monotonic per-hook sequence or use `bpf_ktime_get_boot_ns`
with a better mixing function).

---

## Summary Table

| ID | Layer | Description | Severity | Action |
|----|-------|-------------|----------|--------|
| B1 | BPF/C | `sendmsg` ringbuf-full path missing `barrier_var` | LOW | Fix for verifier compat |
| B2 | BPF/C | `bprm_check_security` uses `bprm->filename` not inode-resolved path | INFO | Document |
| B3 | BPF/C | FALSE ALARM: `jg_governed_floor_deny` correctly scopes to governed tasks | — | No action |
| B4 | BPF/C | Abstract AF_UNIX not covered by pathname denylist | RESIDUAL | Already documented |
| B5 | BPF/C | Mount boundary stops at dentry-tree root | RESIDUAL | Already documented |
| B6 | BPF/C | Cookie XOR collision window (same-ns, same-pid-tgid) | INFO | Document |
| Py-1 | Python | `/tmp` fallback socket path (env absent) | DOC | Add note to SDK README |

**No new HIGH or CRITICAL findings in the BPF/C or Python surface.**

The most actionable item is **B1** — apply `barrier_var` pattern to
`jg_socket_sendmsg` for defensive verifier-compat consistency. All others
are informational or already documented residuals.

---

## Next Steps

1. **Fix B1** — apply `barrier_var` to `jg_socket_sendmsg:95` (5-line change).
2. **JG-RT-032b** — `path_is_immune` basename fallback; requires desktop lockout
   validation before shipping.
3. **L6a** — startup policy fail-open; owner decision needed.
4. **Deploy** — `bootstrap.sh` end-to-end on non-APT distro.
