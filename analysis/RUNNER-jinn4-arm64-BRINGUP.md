# Bring-up runbook — `jinn4-arm64` self-hosted CI runner (Libre AML-S905X-CC "Le Potato")

> **Internal prep doc.** Everything needed to turn the board into the arm64 leg of the
> `kernel-lsm-real` matrix, ready to execute the moment the board is out of storage.
> Privileged steps are paste-ready **root/normal-user blocks for Cassey to run on the
> board** — they are NOT run from this sandbox (uid 1000, no board access).
> When this passes, it folds into [`docs/ci-self-hosted-runners.md`](../docs/ci-self-hosted-runners.md).
> Drafted 2026-07-05.

## Board identity (corrected)
- **Libre Computer AML-S905X-CC = "Le Potato"** (NOT "La Frite" — that's the S805X
  AML-S805X-AC). SoC: **Amlogic S905X, 4× Cortex-A53 @ ~1.5 GHz, aarch64 (arm64)**.
- RAM: 1 GB or **2 GB DDR3** depending on SKU (v1.1-A commonly 2 GB). RAM is the main
  constraint for native Rust+Z3 builds — see Gotcha #2.
- Mainline-supported (Amlogic meson-gxl); runs Armbian or Libre's own Ubuntu/Debian
  images. Target label set: `self-hosted, bpf-lsm, jinn4-arm64`.

---

## Pre-flight checklist (gather before powering on)
- [ ] The board + a **quality 5V/3A USB-C (or micro-USB per SKU) PSU** (brownouts on
      A53 boards cause random build failures).
- [ ] **microSD ≥16 GB** (A2/UHS-I) — or eMMC module. Builds are disk-heavy; 32 GB better.
- [ ] Ethernet cable (self-hosted runners want a stable wired link; no Wi-Fi on this board).
- [ ] A way to flash (another machine + Etcher/`dd`).
- [ ] Repo admin access to mint a **runner registration token** (expires ~1 h — mint at Phase D).
- [ ] Decide: **native build on the board** (simple, slow) vs. **cross/remote build** (fast;
      see Gotcha #2 fallback). Default: native + swap.

---

## Phase A — flash + first boot
1. Download **Armbian for "Libre Computer AML-S905X-CC (Le Potato)"**, choosing a
   **mainline kernel** image (Armbian *current* = 6.6 LTS, or *edge* = 6.12+). Avoid any
   legacy 4.9 vendor kernel — it lacks modern BPF-LSM/BTF.
   - Alternative: Libre Computer's own Ubuntu 24.04 image (also mainline).
2. Flash to the SD/eMMC, boot, complete first-run (create the login user, set hostname
   e.g. `jinn4`, `apt update && apt full-upgrade`, set a static/reserved IP).
3. Record: `uname -srm` (want `aarch64`, kernel ≥6.1).

---

## Phase B — verify / enable BPF-LSM  *(the make-or-break step)*
Run on the board:
```bash
# 1) Kernel config — need BPF_LSM + BTF + BPF syscall
( zcat /proc/config.gz 2>/dev/null || cat /boot/config-"$(uname -r)" ) \
  | grep -E 'CONFIG_BPF_LSM|CONFIG_BPF_SYSCALL|CONFIG_DEBUG_INFO_BTF=|CONFIG_DEBUG_INFO_BTF_MODULES' \
  || echo "!! kernel config not exposed"
# 2) Is BTF actually present on disk? (CO-RE needs this)
ls -l /sys/kernel/btf/vmlinux 2>/dev/null || echo "!! NO /sys/kernel/btf/vmlinux — BTF missing"
# 3) Active LSM stack — need 'bpf' in the list
cat /sys/kernel/security/lsm
```
Interpretation:
- **`CONFIG_BPF_LSM=y` + `/sys/kernel/btf/vmlinux` present + `bpf` in the lsm list → GO.**
  Skip to Phase C.
- **`CONFIG_BPF_LSM=y` but `bpf` absent from the list** → enable it (Amlogic boards use
  `armbianEnv.txt`, not GRUB):
  ```bash
  # as root on the board
  cp /boot/armbianEnv.txt /boot/armbianEnv.txt.bak
  # preserve the current LSMs and append bpf; match what /sys/kernel/security/lsm shows
  echo 'extraargs=lsm=landlock,lockdown,yama,integrity,apparmor,bpf' | sudo tee -a /boot/armbianEnv.txt
  sudo reboot
  # after reboot, re-run the three checks above; 'bpf' must now appear
  ```
- **`CONFIG_DEBUG_INFO_BTF` not set / no `/sys/kernel/btf/vmlinux`** → **STOP.** This CO-RE
  path won't work on the stock kernel. Options, in order of effort:
  1. Try Armbian *edge* kernel (often has BTF) — reflash/switch and re-check.
  2. Build a custom kernel with `CONFIG_DEBUG_INFO_BTF=y` + `CONFIG_BPF_LSM=y` (heavy).
  3. **Fallback: skip the board, use a cloud arm64 VM** (AWS Graviton / Ampere) which
     ships BTF+BPF-LSM out of the box. The board becomes a nice-to-have, not a blocker.
  Record the decision in the bookmark either way.

---

## Phase C — cgroup v2 + build toolchain + swap
```bash
# cgroup v2 unified (Armbian systemd defaults to this; confirm)
stat -fc %T /sys/fs/cgroup     # want: cgroup2fs

# Build deps (arm64 Debian/Ubuntu base). bpftool optional (see Gotcha #4).
sudo apt-get update
sudo apt-get install -y clang llvm libbpf-dev libelf-dev make pkg-config \
    libz3-dev keyutils gcc git curl build-essential linux-headers-"$(uname -r)"

# Rust toolchain for the runner user (rustup, native aarch64)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"; rustc -vV     # host should be aarch64-unknown-linux-gnu

# Swap — 2 GB RAM is tight for Z3 + rustc; add zram or a swapfile to avoid OOM
sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile \
  && sudo mkswap /swapfile && sudo swapon /swapfile \
  && echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```
Note: no z3 subdir gotcha on Debian/Ubuntu arm64 (`libz3-dev` → `/usr/include/z3.h`),
unlike AlmaLinux (that gotcha is x86 `jinn3`-specific).

---

## Phase D — register the GitHub Actions runner (arm64)
```bash
# dedicated runner user with passwordless sudo (matches jinn1-3 convention)
sudo useradd -m -s /bin/bash gha
echo 'gha ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/gha
sudo -iu gha
# install rustup for gha too (or share via PATH); then:
mkdir ~/actions-runner && cd ~/actions-runner
# ARM64 runner package — grab the current linux-arm64 release URL + sha from
#   https://github.com/actions/runner/releases  (pin the version + verify sha256)
curl -o runner.tar.gz -L https://github.com/actions/runner/releases/download/v<X.Y.Z>/actions-runner-linux-arm64-<X.Y.Z>.tar.gz
echo "<PINNED_SHA256>  runner.tar.gz" | sha256sum -c
tar xzf runner.tar.gz
# mint a fresh registration token in the repo UI (Settings→Actions→Runners→New) NOW
./config.sh --url https://github.com/AlphaReasoning/The-Jinn-Guard \
    --token <FRESH_REG_TOKEN> \
    --name jinn4 --labels bpf-lsm,jinn4-arm64 --unattended
sudo ./svc.sh install gha && sudo ./svc.sh start
```
(`self-hosted` label is added automatically. Matrix keys off `jinn4-arm64`.)

---

## Phase E — validate locally BEFORE wiring CI
On the board, from a checkout of the repo, reproduce the matrix steps by hand:
```bash
# The repo's build is now arch-aware (see chore/arm64-build-portability):
#   - bpf/Makefile auto-derives ARCH from `uname -m` (x86_64->x86, aarch64->arm64)
#   - the BPF compile scripts derive -D__TARGET_ARCH_ the same way
#   - rust-toolchain.toml lists aarch64-unknown-linux-gnu
# ONE arm-specific step first: the committed bpf/vmlinux.h is x86-generated, so
# regenerate it from THIS board's BTF before building (Phase B confirmed BTF present):
make -C bpf regen-vmlinux
sudo make -C bpf install       # auto-derives ARCH=arm64; no manual override needed
cargo build -p ts_cli --features enterprise
cargo test -p ts_cli --features enterprise --test kernel_lsm --no-run
# run the armed tests as root (mirrors scripts/validate/kernel_floor_demo.sh):
TESTBIN="$(find target/debug/deps -maxdepth 1 -type f -executable -name 'kernel_lsm-*' ! -name '*.d' -printf '%T@ %p\n' | sort -rn | head -1 | cut -d' ' -f2-)"
sudo JINNGUARD_TEST_BINARY="$PWD/target/debug/ts_cli" "$TESTBIN" --nocapture
```
**Expect:** the same allow/deny enforcement passes seen on x86_64 (execve/connect/
sendmsg/inode_create/inode_unlink, default-deny egress #54, AF_UNIX deputy denylist #55),
0 fail-open. This is the actual arm64 validation result — capture the output as a
`BENCHMARKS-05.md` (arm64 run), matching the jinn1-3 evidence pattern.

---

## Phase F — wire into CI (only after Phase E is green)
1. In `.github/workflows/ci.yml`, **uncomment** the arm64 row in the `kernel-lsm-real`
   matrix (the scaffold added in PR #61):
   ```yaml
   - distro: Debian 12        # or Ubuntu 24.04 / whatever Le Potato is running
     arch: aarch64
     label: jinn4-arm64
     kernel: "6.x"            # set to the actual booted kernel
   ```
2. Add the runner to the table in `docs/ci-self-hosted-runners.md`:
   `| jinn4 | Le Potato (S905X) arm64 / 6.x | self-hosted, bpf-lsm, jinn4-arm64 |`
3. Update the README "Platform support" row: aarch64 → ✅ Validated (link BENCHMARKS-05).
4. PR it; dispatch `ci.yml` on `main`; confirm the `Real-kernel LSM (... aarch64 ...)`
   leg is green.

---

## Gotchas / risks (ranked)
1. **BTF absence (highest risk).** Amlogic mainline kernels don't always ship
   `CONFIG_DEBUG_INFO_BTF=y`. Without `/sys/kernel/btf/vmlinux`, CO-RE BPF won't load.
   Phase B step 2 catches this early. Fallback = Armbian edge, custom kernel, or cloud
   Graviton. **Verify this first — it decides whether the board is viable at all.**
2. **2 GB RAM / slow A53 build.** rustc + Z3 native compile can OOM or take a long time.
   Mitigate with the 4 GB swapfile (Phase C). If still painful, cross-compile the test
   binary on an x86 host with an `aarch64-unknown-linux-gnu` target (or build on a
   Graviton) and copy the binary over — the runner only needs to *run* it as root.
3. **SD-card wear / brownout.** Cheap PSUs and slow SD cards cause phantom build/test
   failures that look like real bugs. Use A2 SD (or eMMC) + a solid 3A supply.
4. **`bpftool` virtual package** (same as the Ubuntu jinn2 note): not needed by the
   runner; skip it if `apt` has no candidate.
5. **Kernel-version pin drift.** Set the matrix `kernel:` to whatever Le Potato actually
   boots; Armbian may bump it on `apt upgrade`. Re-dispatch after upgrades.

## Fallback summary
If the board can't do BTF+BPF-LSM cheaply, **don't sink time into it** — spin up one
cloud **arm64 VM (Graviton/Ampere)** as `jinn4-arm64` instead; identical Phases C–F,
BTF/BPF-LSM already present. The board is the zero-cost option, not the only option.
