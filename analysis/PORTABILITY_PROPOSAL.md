# Portability Proposal — platform-support boundary + arm64/LTS-kernel matrix

> **Internal proposal (not yet committed).** Two deliverables:
> (a) a Platform Support section for README + a THREAT_MODEL note;
> (b) a self-hosted CI matrix expansion for arm64 + LTS kernels.
> Drafted 2026-07-05. Nothing here is public until you approve a PR.

---

## Hardware reality (Cassey's boards)

| Device | Arch | BPF-LSM host? | Role |
|---|---|---|---|
| **Libre AML-S905X-CC (Le Potato)** | **aarch64** Cortex-A53 | **Yes, if kernel has `CONFIG_BPF_LSM=y` + BTF + `bpf` in active LSMs** (needs Armbian/mainline 6.x, not vendor 4.9) | ⭐ **arm64 runner `jinn4`** — free real arm64 coverage |
| Orange Pi Zero LTS ×2 (Allwinner H3) | armv7 **32-bit** | Effectively no (armhf BPF-LSM not an enterprise target) | Skip for enforcement; generic Linux nodes at most |
| Arduino Uno (ATmega328P) | 8-bit AVR | **No OS/kernel** | Out of scope entirely |
| Waveshare ESP32-S3 ×2 (Xtensa) | MCU / FreeRTOS | **No Linux/eBPF** | Out of scope (demo "governed device" only, never a floor host) |

**Only the Le Potato is a real validation node.** Enablement check (run as root on the board):
```bash
uname -srm
( zcat /proc/config.gz 2>/dev/null || cat /boot/config-"$(uname -r)" ) \
  | grep -E 'CONFIG_BPF_LSM|CONFIG_BPF_SYSCALL|CONFIG_DEBUG_INFO_BTF='
echo "active LSMs:"; cat /sys/kernel/security/lsm      # need 'bpf' present
# If CONFIG_BPF_LSM=y but 'bpf' absent: armbianEnv.txt ->
#   extraargs=lsm=landlock,lockdown,yama,bpf   then reboot
```

---

## Deliverable (a) — Platform Support boundary

### Proposed README section (new, insert near "Requirements"/"Known Limitations")

```markdown
## Platform support

Jinn Guard's **enforcement floor is eBPF-LSM — a Linux-kernel facility.** The
un-sheddable guarantee (a decision that holds even if the daemon is dead or bypassed)
exists **only** where BPF-LSM is present. Everything else (audit ledger, SMT checks,
signed manifests) is portable user-space, but that layer is *cooperative* — it is the
part a compromised host can bypass, which is exactly what the kernel floor backstops.

| Platform | Kernel floor | User-space governance | Status |
|---|---|---|---|
| Linux **x86_64**, kernel ≥5.7 with BPF-LSM (`CONFIG_BPF_LSM=y`, BTF, `bpf` in `lsm=`) | ✅ Full | ✅ Full | **Validated** — Debian 13/6.12, Ubuntu 24.04/6.17, AlmaLinux 9/5.14 |
| Linux **aarch64 (arm64)**, same kernel reqs | ✅ Expected | ✅ Full | 🚧 Validation in progress |
| Linux **without** BPF-LSM (old/locked kernel) | ❌ None | ✅ Full (cooperative) | Degraded — **audit-only**, same as safe mode |
| **Windows / macOS** | ❌ No LSM | ⚠️ User-space layer only | **Not supported as an enforcement host** |
| 32-bit ARM / non-Linux MCUs | ❌ | ❌ | Out of scope |

> **Why not Windows/macOS?** Neither has an LSM. Running there would ship only the
> bypassable user-space governor — the security thesis removed. Windows enforcement
> would need a *separate* backend (WFP / minifilters / ETW / eBPF-for-Windows), which
> is a different engine, not a port. Not on the roadmap.
```

### Proposed THREAT_MODEL note (append to the scope/assumptions section)

```markdown
### Platform assumption (enforcement scope)

The kernel-floor guarantees in this document assume **Linux with BPF-LSM active**
(`CONFIG_BPF_LSM=y`, kernel BTF, `bpf` in the active LSM list; validated 5.14–6.17).
On a kernel **without** BPF-LSM, Jinn Guard runs **audit-only**: all user-space gates
(identity, replay, intent, quota, SMT ceiling, tamper-evident ledger, signed
manifests) still apply, but there is **no un-sheddable floor** — a governed process
that ignores the daemon is not stopped at the kernel. This is the same posture as
explicit safe mode. Non-Linux hosts have no floor and are out of enforcement scope.
```

---

## Deliverable (b) — CI matrix expansion (self-hosted, privileged)

Current `kernel-lsm-real` matrix (ci.yml ~L385) covers **x86_64** only:
Debian 13/6.12 (jinn1), Ubuntu 24.04/6.17 (jinn2), AlmaLinux 9.8/5.14 (jinn3).

### Proposed expansion

```yaml
  kernel-lsm-real:
    name: Real-kernel LSM (${{ matrix.distro }} ${{ matrix.arch }} k${{ matrix.kernel }})
    strategy:
      fail-fast: false
      matrix:
        include:
          # --- existing x86_64 (unchanged) ---
          - { distro: "Debian 13",     arch: x86_64,  kernel: "6.12", runner: jinn1 }
          - { distro: "Ubuntu 24.04",  arch: x86_64,  kernel: "6.17", runner: jinn2 }
          - { distro: "AlmaLinux 9.8", arch: x86_64,  kernel: "5.14", runner: jinn3 }
          # --- NEW: arm64 (Le Potato, or a Graviton/Ampere VM) ---
          - { distro: "Debian 12",     arch: aarch64, kernel: "6.1",  runner: jinn4-arm64 }
          # --- NEW: LTS-kernel fill on x86_64 (where real portability risk lives) ---
          - { distro: "Ubuntu 22.04",  arch: x86_64,  kernel: "5.15", runner: jinn-k515 }
          - { distro: "Debian 12",     arch: x86_64,  kernel: "6.1",  runner: jinn-k61 }
          - { distro: "Rocky 9",       arch: x86_64,  kernel: "6.6",  runner: jinn-k66 }
    runs-on: [self-hosted, "${{ matrix.runner }}"]
    steps:
      # ... identical to the existing job body (compile-as-root, cgroup-scoped run) ...
      # add an arch guard so aarch64 uses the right target triple if cross bits differ.
```

### Prerequisites (your side — root/runner provisioning; I can't do these as uid 1000)
1. Each row needs a **self-hosted runner** registered with a label matching `runner`.
2. Every runner's kernel needs **BPF-LSM enabled** (the check block above).
3. arm64 rows: register the Le Potato as `jinn4-arm64` **once its BPF-LSM check passes**;
   otherwise use a cloud Graviton/Ampere VM.
4. Keep them **dispatch-only** (like the current matrix) — never on GitHub-hosted runners.

### Priority
1. **arm64 (jinn4)** — biggest reach gain; free if the Le Potato qualifies.
2. **LTS kernels 5.15 / 6.1 / 6.6** — covers the bulk of the enterprise installed base;
   BPF-LSM varies more by kernel version than by distro.
3. RHEL/Rocky *brand* — low value (AlmaLinux already proves the RHEL 9 ABI); optional checkbox.
4. **Windows/macOS — do not.** Architectural dead-end for the floor.

---

## Not doing (deliberately)
- No Windows/macOS enforcement port (separate engine, not portability).
- No 32-bit ARM enforcement target (Orange Pi Zero) — not an enterprise surface.
- Arduino/ESP32 are not Linux hosts — excluded from all enforcement scope.
