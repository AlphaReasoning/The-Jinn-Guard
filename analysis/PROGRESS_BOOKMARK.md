# Progress Bookmark — resume point if usage/session is cut

**Convention:** this file is the single "where were we" checkpoint. Updated at each
milestone so any new session can resume in one read. Untracked (internal), like the
rest of `analysis/`.

_Last updated: 2026-07-06 ~morning (UTC 09:50)_

---

## CURRENT STATE (read first)

**Everything from this session is shipped, merged, and green.** No work in flight.
Two live/standing threads only:

1. **arm64 runner bring-up** — prepped, waiting on hardware. Cassey's Libre
   **AML-S905X-CC ("Le Potato")** is still in storage. When retrieved, work Phases
   A–F of `analysis/RUNNER-jinn4-arm64-BRINGUP.md`; **first hard gate = Phase B**
   (`/sys/kernel/btf/vmlinux` + `CONFIG_BPF_LSM=y` + `bpf` in active LSMs). If BTF is
   absent → Armbian edge / custom kernel / fall back to a cloud Graviton VM. Once it
   passes locally, uncomment the arm64 row in the `kernel-lsm-real` CI matrix (the
   scaffold already merged via #61) + PR.
2. **#48 GTM design-partner ask** — Cassey's / private-repo, business side.

Public `main` @ `4f3ba7b`. Merged branches deleted.

**2026-07-07 — two new branches pushed, PRs OPEN, NOT merged**
(do not merge without explicit Cassey ask):
1. **PR #62** `docs/positioning-kernel-vs-container` (`847a73e`) — README section
   "Why kernel enforcement, not a container per agent" answering Microsoft's
   Agent Governance Toolkit head-on (differentiator = kernel per-action enforcement
   + identity + hash-chained ledger, single-host, non-K8s; no new capability claims).
2. **PR #63** `chore/arm64-build-portability` (`daec278`) — arm64 build prep, x86 output
   unchanged (ARCH still resolves to `x86` on x86_64, verified). bpf/Makefile
   auto-derives ARCH from `uname -m` + adds `regen-vmlinux`; two validation scripts
   derive `-D__TARGET_ARCH_`; rust-toolchain adds `aarch64-unknown-linux-gnu`.
   Runbook Phase E updated (regen vendored x86 vmlinux.h from board BTF first).
   Real on-board bring-up still gated on the Le Potato board (Phase B BTF check).

**These `analysis/` docs are committed to the PRIVATE repo** —
`AlphaReasoning/jinn-guard-enterprise` (private=True, HTTPS), under `gtm/analysis/`.
Local clone: `/home/alphareasoning/projects/jinn-guard-enterprise`. Private `main`
commit history: `a85e787` (13 docs) → `093c619` (bookmark re-sync) → **`00b7f85`**
(added `analysis.zip`, the external-audit source archive; 14552 B, blob-verified).
The public-tree copies here stay untracked and are the live originals; the gtm copies
are point-in-time snapshots.

**HARD RULE (memory `never-delete-analysis-zip`):** never delete
`topology-s/analysis.zip` from the working tree; exclude it from any tidy/cleanup.
Copied (not moved) into the private repo, original retained.

Optional-when-asked: resume workflow `wf_1e6a24e5-bbe` after a session-limit reset to
3-vote-verify the remaining market-size figures; publish COMPLIANCE.md /
OPEN_CORE_BOUNDARY.md / TRADEMARK.md to the public repo; re-sync the gtm/analysis
snapshot.

---

## DONE THIS SESSION (was: Market-research deep-dive)

**Goal was:** market map + competitive landscape (named vendors/OSS) + non-biased
competitive ranking + 2026 trends/timing + 3/6/12-mo GTM path.

### Status: ✅ DELIVERED — report at `analysis/MARKET_RESEARCH.md` (internal/GTM)

- Deep-research workflow (Run ID `wf_1e6a24e5-bbe`) ran twice.
  - Search/fetch/extraction: **DONE, cached** — 220 claims from 51 sources.
  - Adversarial verify + synthesis: **partially failed** on session limits
    (first 2pm, then 10pm America/Chicago). 9 claims got 3-vote verification;
    the rest are single-sourced-but-unverified due to infra limit, NOT refutation.
- Raw data is durable in the journal:
  `.../subagents/workflows/wf_1e6a24e5-bbe/journal.jsonl`
  Extracted dump: `.../tool-results/b4ppi3b0v.txt` (220 claims + 51 sources).
- Report file being written to: `analysis/MARKET_RESEARCH.md` (internal/GTM — do NOT
  commit to public repo; belongs with private `gtm/`).

### Key findings locked in (so the thesis survives a restart)
1. Kernel-anchored eBPF-LSM agent enforcement is **NOT unique**. Direct OSS overlap:
   MCPGuard, Leash (eBPF-LSM + Cedar), ActPlane, Veto/Ona; commercial: AccuKnox on
   KubeArmor (BPF-LSM enforcement), Tetragon (enforce), Falco/Tracee/Sysdig (detect).
2. Biggest technical objection = ARMO "semantic gap": kernel eBPF can't see app
   semantics; agents' file/net destinations are dynamic model outputs, so static
   kernel policies alone are insufficient — must add L7/behavioral layers.
3. Market is real + early + crowded: 348+ vendors, ~$9.1B funding, 14 categories
   (prompt.security tracker); Jinn Guard sits in "Runtime & Guardrails" (181) +
   "Sandboxing & Secure Envs". Incumbents (Palo Alto Prisma AIRS, CrowdStrike, MSFT,
   CyberArk, Cisco/Isovalent, Zenity, HiddenLayer) out-fund + out-distribute it.
4. Timing tailwinds: EU AI Act high-risk obligations enforceable **2026-08-02**
   (Art. 12 tamper-evident logs ≥6mo, Art. 14 human oversight, Art. 15 cyber
   resilience) → maps to JG audit log + kill-switch. Gartner: by 2029 >50% of agent
   attacks exploit access control (not prompts); AI governance spend $492M(2026)→$1B(2030).
5. Best analog for GTM = Falco (open core + Sysdig Secure control plane) and
   HashiCorp/GitLab open-core; relicense trap (MongoDB/HashiCorp/Redis) → JG's
   Apache-core + private-enterprise split is the recommended structure.

### Non-biased ranking (draft conclusion — refine in report)
- On **enforcement-floor rigor/verifiability** (formal invariants, anti-lockout,
  tamper-evident audit, reproducible validation): **top-tier / leading among OSS.**
- On **product maturity / traction / distribution / completeness**: **bottom quartile**
  — single-node, pre-adoption, no independent audit yet, no L7/semantic layer.
- Overall today: **credible niche challenger, NOT a category leader.** Realistic ~4th–5th
  in the kernel-enforcement sub-segment behind AccuKnox/KubeArmor, Tetragon-based,
  and better-funded runtime platforms — but with a defensible "verifiable determinism"
  wedge nobody else is emphasizing.

### Next actions
- [x] Finish `analysis/MARKET_RESEARCH.md`.
- [x] Deliver synthesis + ranking + 3/6/12-mo plan in chat.
- [ ] (Optional) resume workflow after 10pm CDT to verify remaining market-size figures.

### 2026-07-05 (later) — external audit reconciliation (user: "c")
- Read `analysis.zip` = independent external technical review (levent.ozparlak,
  z3eval), dated 2026-06-28/29. Claim-calibration audit; composite 3.5/5.
- **Double-checked repo: gaps were ALREADY addressed** (user was right). Trail:
  PR #50 `audit-followup-calibration` (`9ff64f1`), `cdcf495` proof-wording sweep,
  `cff00da`/`70cdf0d` claim-hygiene, `94be991` Action Manifest v0 (#62).
  - Z3 "proof"→"bounded SMT, sound on inputs, not a proof" (README L302, THREAT_MODEL
    §8, ts_checker/src/lib.rs:63). ✅
  - "semantic firewall"→"heuristic-primary" (README L301). ✅
  - plane-split guarantees table w/ external-review callout (README L295-313). ✅
  - C2PA per-decision signed manifests = Action Manifest v0 (provenance_manifest.rs,
    1055 LOC, Ed25519, `--manifest-key`/`--verify-manifests`). ✅
  - Still roadmap by design: external transparency-log anchoring (#62 v2), HW-backed
    signer identity.
- **Fixed two STALE (under-claiming) README roadmap rows** → verified shipped:
  - Reproducible builds (#46): `scripts/rebuild_and_compare_release.sh` wired in
    release.yml + ci.yml job; RELEASE_INTEGRITY §Reproducible builds; now ✅ Enforced
    (Linux x86_64, pinned toolchain).
  - OTLP export (#11): `ts_cli/src/metrics.rs` `OtlpConfig` + `JINNGUARD_OTLP_ENDPOINT`;
    now ✅ Active (opt-in).
- **Calibrated `analysis/MARKET_RESEARCH.md`** to retire "formal proofs/provable"
  wording (the project already fixed this; my draft had re-introduced it). Added a
  standing "claim-calibration guardrail" box: wedge = "verifiable, bounded, fail-closed
  invariant enforcement", NEVER "proofs". Reconciled "no independent audit" → "external
  technical review done 2026-06; remaining gate = formal 3rd-party SECURITY audit."
- **PR #60 MERGED** (`0696529`) — README 2-row fix. Branch deleted.
- **Uncommitted internal (untracked):** analysis/MARKET_RESEARCH.md (calibrated),
  analysis/PORTABILITY_PROPOSAL.md, this bookmark.

### 2026-07-05 (later still) — portability question
- Verdict: enforcement floor = eBPF-LSM = Linux-only. **Windows/macOS = NOT a port**
  (no LSM; would ship only bypassable user-space layer) → do not pursue.
- **RHEL already covered**: AlmaLinux 9.8/5.14 in CI matrix = RHEL 9 ABI. Brand-only gap.
- Highest-value real portability = **arm64** + **LTS kernels (5.15/6.1/6.6)**, all
  cloud-rentable or via Cassey's Libre La Frite (aarch64) IF its kernel has BPF-LSM.
- Cassey's other boards: Orange Pi Zero (armv7 32-bit) = skip; Arduino Uno / ESP32-S3
  = not Linux, out of scope.
- Drafts written to `analysis/PORTABILITY_PROPOSAL.md`: (a) README Platform Support
  section + THREAT_MODEL note; (b) ci.yml arm64/LTS matrix expansion. NOT committed.
- **Pending on Cassey:** run the BPF-LSM check on the board (paste output) →
  decide if it becomes runner `jinn4-arm64`. Then decide whether to PR (a)+(b).

### 2026-07-05 (latest) — portability PRs shipped + board prep done
- **PR #60** (README guarantees un-stale: repro #46 + OTLP #11) — OPEN, not merged.
- **PR #61 MERGED** (`4f3ba7b`) — platform-support boundary + arch-aware kernel-LSM
  matrix arm64/LTS commented scaffold (README + THREAT_MODEL + ci.yml). Branch deleted.
  Its one Tests failure was a transient artifact-download flake (build itself passed);
  re-ran green, then merged.
- **Board correction:** AML-S905X-CC = **"Le Potato"** (S905X, aarch64, up to 2GB),
  NOT "La Frite" (that's the S805X). Fixed in PORTABILITY_PROPOSAL.md.
- **Prep done (board still in storage):** full bring-up runbook at
  `analysis/RUNNER-jinn4-arm64-BRINGUP.md` — pre-flight checklist, Armbian flash,
  BPF-LSM+BTF verify/enable (paste-ready root blocks), toolchain+swap, arm64 GH runner
  registration (labels self-hosted,bpf-lsm,jinn4-arm64), local kernel_lsm validation,
  CI wire-up (uncomment #61 scaffold row). **Top risk = BTF absence on Amlogic mainline
  kernel** (check first; fallback = Armbian edge / custom kernel / cloud Graviton).
- **Pending on Cassey (whenever board is out):** work Phases A–F of the runbook;
  first hard gate is Phase B (BTF+BPF-LSM check). Nothing else blocks.

---

## Standing project state (unchanged this session)
- main @ `fca68f4`; tree green; #47 announced on 4 surfaces; only #48 (GTM) open.
- Untracked strategy docs authored: COMPLIANCE.md, OPEN_CORE_BOUNDARY.md, TRADEMARK.md
  (publish-ready), LICENSING_AND_BRANDING_PLAN.md (INTERNAL — never public repo).
- Constraints in force: commit/push/merge only on explicit ask; no private material
  in public repo; honesty ethos (validated research prototype, not audited GA).
