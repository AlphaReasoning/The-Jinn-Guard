# Jinn Guard: One-Page Cold Outreach Brief

Date: 2026-07-06
Status: Public source-available repository; validated research prototype / controlled-pilot MVP
Repository: https://github.com/AlphaReasoning/The-Jinn-Guard

## Short Version

Jinn Guard is a Linux kernel-aware governance daemon for autonomous AI agents.
Its premise is simple: prompt filters and agent self-restraint are useful, but
they are not enough once an agent can execute tools, touch files, open sockets,
or ask privileged services to act for it.

The project adds a deterministic operating-system floor under agent behavior. A
governed agent submits signed action proposals over a Unix-domain socket. The
daemon checks identity, intent, replay order, quotas, risk ceilings, and bounded
Z3 SMT invariants before returning ALLOW or DENY. Separately, eBPF-LSM hooks
enforce a cgroup-scoped kernel floor for direct syscalls, so an agent that skips
the proposal path can still be contained on supported Linux hosts.

## Why Editors And Security Readers Should Care

AI agents are moving from chat windows into machines with credentials, files,
network paths, and tool APIs. The unresolved question is not only "can the model
be persuaded to do something unsafe?" It is "what stops the action after the model
has already decided to do it?"

Jinn Guard is interesting because it treats agent security as runtime
enforcement, not only model alignment. It combines:

- A kernel-enforced BPF-LSM floor for governed Linux cgroups.
- Signed local proposals with HMAC verification and SO_PEERCRED identity checks.
- Replay, lineage, quota, intent, and risk gates.
- Bounded Z3 SMT checks for risk ceilings and policy invariants.
- A hash-chained audit log and signed action manifests for offline verification.
- Public validation scripts and a public break-it challenge.

## What Was Verified Locally

On 2026-07-06, the available local checks passed:

- Rust workspace: 238 passed, 0 failed. The 17 armed kernel-LSM tests were
  intentionally ignored because this sandbox lacks root/CAP_BPF and installed
  kernel objects.
- Validation harness: 11/11 live-daemon attack cases handled correctly,
  deterministic verdicts, 0 fail-opens, audit chain verified, tamper caught.
- Python client `unittest`: 2 passed.

## Public-Facing Situation

The GitHub repository is public and unarchived on `main`. The public page presents
Jinn Guard as a "Kernel-aware agent governance daemon" with tamper-evident audit,
BPF-LSM enforcement, and Z3-backed policy checks. It shows PolyForm Noncommercial
1.0.0 licensing (source-available, free for noncommercial use with credit;
commercial licenses via support@alphareasoning.fly),
a security policy, a break-it challenge, demo/validation instructions, 6 stars,
0 forks, 5 tags, and a Rust-led language mix.

The local checkout is currently behind public `main` by 4 commits. Those newer
remote commits are documentation and CI updates, including platform-support and
guarantees-table refinements. Outreach should rely on the public README and
claim-boundary language on `main`.

## Honest Boundaries

Jinn Guard should be pitched as a validated research prototype, not enterprise GA.
It has not completed a formal third-party security audit. Its strongest claim is
not "formal proof of AI safety"; it is deterministic, test-backed enforcement
plus bounded, fail-closed invariant checks. The semantic layer is
heuristic-primary with optional external scoring. The kernel floor applies to
supported Linux hosts with BPF-LSM, not Windows or macOS.

## Suggested Story Angles

- "Beyond prompt filters: putting AI-agent governance in the Linux kernel."
- "The source-available project asking researchers to break its agent security floor."
- "Tamper-evident audit trails for autonomous agent actions."
- "A practical OS-level answer to agent tool misuse, MCP risk, and runtime AI
  governance."

## Suggested Cold Email Opener

I am reaching out because Jinn Guard tackles AI-agent security from an unusual
angle: instead of only asking the model not to misuse tools, it adds a Linux
kernel-backed enforcement floor and tamper-evident action ledger underneath
autonomous agents. The public repo includes reproducible validation scripts, a
break-it challenge, and clear claim boundaries. That makes it a useful story for
editors covering agent security, source-available infrastructure, or AI governance.
