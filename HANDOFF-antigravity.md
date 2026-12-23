# Jinn Guard — session handoff (for Google Antigravity)

**Date:** 2026-07-01 · **Branch:** `redteam-verify` (7 commits off `main` @ `eb8d8fb`) ·
**Task:** #59 capstone red-team (find + fix every vuln) + real crypto-shredding + easy deploy.
**Nothing pushed or merged.** Working tree also has untracked `FINDINGS.md`, `analysis/`
(leave them), and this file.

## State of the tree
`git log --oneline` top of `redteam-verify`:
```
66b9f8c JG-RT-032  system immunity keys only on kernel-attested exe (not argv/payload)
a5e8129 deploy     one-command curl|sh bootstrap installer
5774ffb JG-RT-031  external audit validator detects tail-truncation
47b3343 JG-RT-030  fail-closed OS CSPRNG (no clock-seeded fallback)
38d0ad1 JG-RT-027  REAL crypto-shredding (AEAD + per-subject key destruction)
ceb0fbf JG-RT-027/028/029  secure_delete, verify_chain fail-open, Z3 saturation (prior session)
```
All work is documented in `RED_TEAM_FINDINGS.md` → "Batch 23".

## Verify everything (non-privileged, runs here)
```
cargo test --workspace          # ts_cli 174+16+13, ts_checker 8/8; 17 kernel tests ignored
cargo clippy --workspace --all-targets   # clean
cd scripts/validate && python3 test_verify_audit_chain_tail_truncation.py \
                    && python3 test_verify_audit_chain_boot_marker.py
sh deploy/bootstrap.sh --dry-run          # installer plan, changes nothing
```

## What's DONE (confirmed + regression-tested)
- **JG-RT-027 real crypto-shred** — PII AEAD-sealed at rest under a per-subject key in
  `audit_pii_key`; erase destroys the key → surviving ciphertext (WAL/backup/replica)
  undecryptable. Built only from `hmac`/`sha2` (no new deps; `Cargo.lock`/`deny.toml`
  untouched). `ts_cli/src/governance.rs`.
- **JG-RT-030 fail-closed RNG** — `getrandom(2)`→`/dev/urandom`→panic; no clock-seeded
  fallback (would have made shred keys guessable). `governance.rs`, `provenance_manifest.rs`.
- **JG-RT-031 validator tail-truncation** — `scripts/validate/verify_audit_chain.py` now
  anchors the tail (`--expected-head`/`--min-entries`/signed `.manifests` sidecar) and
  warns when unanchored.
- **JG-RT-032 immunity bypass** — `system_immunity.rs`: immunity now keys ONLY on the
  kernel-attested `/proc/exe`, never on spoofable argv[0] or the client payload.
- **Deploy** — `deploy/bootstrap.sh` (POSIX sh curl|sh): detects host, installs deps
  (apt/dnf/yum/zypper/pacman), ensures Rust, fetches source, hands to `deploy/install.sh`.
  README has the one-liner.

## What's OPEN (pick up here)
1. **JG-RT-032b (residual, code-ready but risky):** `path_is_immune` still basename-matches
   `IMMUNE_PROCESS_NAMES`, so a governed agent that execs a file literally named `bash`/
   `cargo`/`systemd` (real /proc/exe basename) is still immune. Fix = drop the basename
   fallback for the exe check — but this touches anti-lockout; **must** be validated against
   real desktop lockout (Xfce/lightdm) before shipping. Do NOT reintroduce desktop lockout.
2. **LIKELY items (verified-by-reading, not yet fixed):**
   - **L3 MCP replay** — `mcp_gateway.rs:394` server-clock seq, `:646` discarded
     `validate_sequence`; the MCP path lacks the wire daemon's enforced ReplayGuard. Correct
     fix needs a *client-supplied nonce* (design change).
   - **L6a startup policy fail-open** — `main.rs:374-393` loads a permissive default on a
     missing/unreadable policy at startup (asymmetric with the fail-safe reload path). A
     production-vs-dev decision.
3. **Unscanned surfaces:** BPF/C hooks under `bpf/lsm/*.c` and `bpf/*.bpf.c` have NOT had a
   red-team pass. pysdk (`jinnguard_py/`) scanned clean.
4. **Deploy validation:** `bootstrap.sh` only dry-run-verified on Debian/apt here. Run it
   end-to-end on a real host and on the non-apt distros (Ubuntu/AlmaLinux matrix).

## Privileged / network steps (this sandbox is uid 1000, no `gh`, SSH blocked)
Hand to Cassey / run in a GitHub-connected env:
```
cargo test -p ts_cli -- --ignored --test-threads=1   # 17 kernel BPF-LSM tests (root)
cargo deny check                                      # confirm no new deps
gh pr checks 54                                       # verify #54 GREEN before any merge
git push origin redteam-verify
gh pr create --base main --head redteam-verify --title "..." --body "see RED_TEAM_FINDINGS.md Batch 23"
```

## Hard constraints (do not violate)
- **Never** commit private material to the public repo: `gtm/`, `paper/`, control-plane
  server/fleet ops, `/etc/jinnguard/fleet.key`. Source-available core split: public core vs private
  `jinn-guard-enterprise`.
- **Never reintroduce desktop lockout.** Anti-lockout is load-bearing (see JG-RT-032b).
- Fail-closed is the ethos: prefer deny/panic over a predictable/permissive default.
- Do **not** merge PRs without explicit authorization. `analysis/`, `FINDINGS.md`, this file
  stay untracked.
- Privileged steps (sudo/docker/kernel) → paste-ready root block for Cassey; never run as
  uid 1000.
- RootAI parser (`/home/alphareasoning/projects/rootai_core/rt_parser_v3/`) is available for
  red-teaming; it's Python-only (tree-sitter call graph) — use it on the pysdk/scripts `.py`
  surface, not the Rust/C core.
```
