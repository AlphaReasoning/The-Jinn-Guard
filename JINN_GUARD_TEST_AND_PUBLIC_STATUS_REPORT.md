# Jinn Guard Test And Public Status Report

Date: 2026-07-06
Working directory: `/home/alphareasoning/projects/topology-s`
Public repository checked: https://github.com/AlphaReasoning/The-Jinn-Guard

## Executive Summary

The project tested cleanly in the available local environment. The Rust workspace
suite passed, the live validation harness passed, and the Python client unit tests
passed through `unittest`. The only meaningful test coverage not executed locally
was the armed kernel-LSM test group, which is intentionally environment-gated and
requires root/CAP_BPF, a BPF-LSM-enabled boot configuration, and installed kernel
objects.

The public GitHub presence is coherent and usable for outreach: the repo is public,
unarchived, source-available under the PolyForm Noncommercial License 1.0.0 (free
for noncommercial use with credit; commercial licenses via
support@alphareasoning.fly), security-policy linked, and already framed around
a break-it challenge, a demo, and reproducible verification. The main public risk
is claim calibration. Outreach should say "validated research prototype" and
"bounded SMT invariant checks," not "audited enterprise product" or broad "formal
proofs."

## Local Test Results

| Command | Result | Notes |
|---|---:|---|
| `cargo test --workspace` | PASS | 238 tests passed; 0 failed. |
| `python3 scripts/validate/validate.py` | PASS | 11/11 attack checks passed; deterministic verdicts; 0 fail-opens; audit-chain verification passed; content tamper and deletion tamper were detected. |
| `python3 -m pytest -q` | NOT RUN | `pytest` is not installed in this environment. |
| `PYTHONPATH=jinnguard_py python3 -m unittest jinnguard_py.tests.test_client -v` | PASS | 2 Python client tests passed. |

### `cargo test --workspace` Breakdown

- `ts_checker`: 8 passed.
- `ts_cli` unit tests: 194 passed.
- `integration`: 16 passed.
- `swarm_attack`: 13 passed.
- `ts_wire`: 7 passed.
- Rust doc tests: 0 tests.
- `kernel_lsm`: 17 ignored, all with the same expected gating reason: requires
  root/CAP_BPF, BPF-LSM boot support, and installed Jinn Guard LSM objects.

### Validation Harness Breakdown

The validation harness drove the real daemon and reported:

- 11/11 attack cases handled as expected.
- 0 fail-opens.
- Deterministic verdicts across independent runs.
- Clean audit chain verified.
- Tamper proof demonstrated by flipping one byte in a copied audit entry and by
  deleting an entry; both were caught.
- Daemon metrics reconciled to 7 ALLOW and 8 DENY decisions for the run.

The verifier warned that a bare hash chain without a tail anchor cannot rule out
truncation of the most recent entries by itself. That is consistent with the
project's provenance direction: signed manifests and external anchoring are the
right next verification layer.

## Public GitHub Verification

Checked through the public GitHub page and repository metadata on 2026-07-06.

| Item | Public Situation |
|---|---|
| Visibility | Public. |
| Archived | No. |
| Default branch | `main`. |
| Repo framing | "Kernel-aware agent governance daemon. Tamper-evident hash-chained audit ledger, BPF-LSM enforcement, Z3-backed policy checks. Research prototype." |
| License | PolyForm Noncommercial 1.0.0: source-available, free for noncommercial use with credit; commercial licenses via support@alphareasoning.fly. Code up to tag `apache-2.0-final` remains available under Apache-2.0; `bpf/` is GPL-2.0. |
| Security policy | Present and linked. |
| Public traction indicators | 6 stars, 0 forks, 1 issue, 0 pull requests, 233 commits, 5 tags, 0 packages. |
| Language mix | Rust 82.0%, Python 9.9%, Shell 7.6%, Other 0.5%. |
| Topics | rust, z3, ebpf, formal-verification, ai-safety, ai-agents, zero-trust, llm-security, agent-security, bpf-lsm. |
| Public story assets | README, demo link, validation command, break-it challenge, benchmark docs, threat model, security architecture, residual risk register, release integrity docs. |

The local branch is behind `gh/main` by 4 commits. Those remote commits update
documentation and CI around platform support, architecture support boundaries, and
the guarantees table. I did not merge them into the working tree. Public-facing
materials should use public `main` as the source of truth.

## Source Material Incorporated

In addition to the repository itself, I inspected `analysis.zip`. It contains an
analysis plan plus an `analysis-report/` bundle with:

- Executive memo.
- Claim-evidence matrix.
- Governance maturity scorecard.
- Technical appendix.
- C2PA-style readiness and gap map.
- Validation status.

The most useful takeaway from that bundle is claim calibration: the implementation
has real engineering substance, but external language should distinguish kernel
map-backed enforcement from user-space semantic/risk assessment, and should frame
Z3 as bounded invariant and ceiling checks rather than broad proof of agent safety.

## Recommended Public Positioning

Lead with:

- A Linux kernel-backed enforcement floor for governed AI-agent processes.
- Reproducible tests and a public break-it challenge.
- Tamper-evident and now signed action-provenance direction.
- A clear source-available core boundary: public single-node enforcement core, separate
  enterprise fleet/control-plane layer.

Avoid:

- "Independently audited."
- "Enterprise GA."
- "Formal proof of AI safety."
- "Semantic decisions are kernel-enforced."
- "Works as an enforcement host on Windows/macOS."

Best short label:

> Jinn Guard is a validated source-available prototype for OS-level AI-agent governance:
> a deterministic BPF-LSM kernel floor, a signed user-space decision path, bounded
> Z3 policy checks, and a tamper-evident action ledger.
