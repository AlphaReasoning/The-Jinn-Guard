# Jinn Guard: A Kernel-Anchored Governance Floor For Autonomous AI Agents

Date: 2026-07-06
Status: White-paper / article draft for external readers
Repository: https://github.com/AlphaReasoning/The-Jinn-Guard

## Abstract

Autonomous AI agents are beginning to operate real tools: shells, filesystems,
network clients, MCP servers, APIs, container runtimes, and internal services. That
changes the security problem. A prompt filter can influence what an agent says or
plans, but it does not by itself stop a process from opening a socket, writing a
file, executing an interpreter, or asking a privileged service to act on its behalf.

Jinn Guard is a source-available research prototype that treats AI-agent governance as a
runtime enforcement problem. It combines a signed user-space proposal path with a
deterministic Linux kernel floor built on eBPF-LSM. The user-space daemon evaluates
identity, intent, replay order, quota, risk, and bounded Z3 SMT invariants before
granting an ALLOW or DENY. The kernel plane constrains direct syscalls for governed
cgroups even if the agent ignores the proposal path. Every decision is recorded in
a tamper-evident audit ledger, with signed action manifests moving the project
toward externally verifiable agent-action provenance.

The project should be understood precisely: it is not a general proof that an AI
agent is safe, and it is not yet an independently audited enterprise product. Its
contribution is more concrete and more useful: a test-backed operating-system
control plane for agent actions, designed to fail closed, expose its assumptions,
and invite external breakage attempts.

## 1. The Problem: Agent Security Does Not End At The Prompt

The first wave of AI safety tooling focused on model behavior: prompt injection,
content policy, jailbreak resistance, output filtering, and retrieval hygiene. Those
controls remain necessary, but autonomous agents introduce a different class of
risk. The dangerous event is often not the text the model emits. It is the tool
call that follows.

An agent with filesystem access can overwrite data. An agent with shell access can
run an interpreter chain. An agent with network access can exfiltrate secrets. An
agent with access to a container runtime, CI runner, MCP server, or privileged local
daemon can borrow authority it does not directly possess. The security boundary has
moved from "what did the model say?" to "what did the process do?"

This is why Jinn Guard is built below the agent framework layer. Its thesis is that
agents need a governance mechanism that remains meaningful after the model has made
a bad decision, after a tool policy is bypassed, or after the agent tries to operate
outside its cooperative API path.

## 2. The Core Thesis: Two Enforcement Planes

Jinn Guard separates governance into two planes.

The first plane is cooperative and adaptive. A governed agent, broker, or SDK sends
a signed proposal over a local Unix-domain socket. The daemon verifies the HMAC,
checks the kernel-observed peer credentials with `SO_PEERCRED`, validates the
agent identity and policy, enforces monotonic sequence ordering, applies per-agent
intent allowlists and quotas, calculates risk, runs bounded Z3 checks, and returns
a machine-readable decision.

The second plane is non-cooperative and deterministic. eBPF-LSM hooks in the Linux
kernel mediate real syscall surfaces for governed cgroups. If the agent skips the
proposal path and directly calls `execve`, opens a network connection, creates or
unlinks files, or attempts known escalation paths, the kernel floor can still deny
the operation on supported hosts. This plane is intentionally simpler than the
semantic user-space plane. It is map-backed, cgroup-scoped, and designed to be
unavailable to the agent as something it can simply choose not to use.

That split matters for claim accuracy. Jinn Guard is not saying that semantic
reasoning happens inside the kernel. The kernel floor is deterministic enforcement.
The semantic and Z3 checks happen in the user-space gate. Together they create a
defense-in-depth model: flexible policy analysis above, non-cooperative containment
below.

## 3. What Happens When An Agent Requests An Action

A typical governed action begins with a signed proposal. The proposal includes an
agent identity, an intent name, a sequence counter, declared risk/context fields,
and optionally a proposed tool action. The Python SDK and wire protocol serialize
the proposal into a framed local message and sign the payload with HMAC-SHA256.

The daemon then evaluates the proposal in a fixed gate chain:

1. Decode the bounded frame and reject malformed protocol versions.
2. Verify the HMAC in constant time.
3. Read peer PID, UID, and GID from the kernel rather than trusting client text.
4. Reject replayed or out-of-order sequence counters.
5. Reject anonymous or unknown agent identities when policy requires identity.
6. Enforce intent allowlists and sequence quotas.
7. Score semantic and operational risk using local heuristics and optional external
   scoring.
8. Apply bounded, fail-closed Z3 SMT checks for risk ceilings and invariants.
9. Let the execution broker deny hard-forbidden paths, URLs, or commands.
10. Append the decision to the audit chain.

The important property is not that every gate is sophisticated. The important
property is that every gate is explicit, testable, and fails closed. A bad signature
does not proceed. A replay does not proceed. A Z3 unknown or timeout is treated as
a denial. A policy miss is not silently converted into permission.

## 4. Why The Kernel Floor Matters

Agent frameworks can be bypassed because they run in user space beside the agent.
An agent may be manipulated into calling a lower-level tool directly. It may use an
interpreter. It may discover a socket exposed by a more privileged local service.
It may rely on the fact that its "policy" was enforced only by a library the agent
does not have to call.

Jinn Guard's kernel floor addresses that class of failure. Its BPF-LSM hooks are
scoped to a governed cgroup so that the operator's own shell and host services are
not caught in the enforcement path. Inside that scope, the kernel can deny direct
operations before they complete. This gives the system a last line of defense that
does not depend on the agent continuing to cooperate.

The anti-lockout property is central. A kernel security product that accidentally
governs the whole desktop or the operator's shell is not usable. Jinn Guard's model
is to govern only the configured agent subtree and pass through everything else.
That scoping is part of the security architecture, not a deployment footnote.

## 5. Formal Methods, But With A Clear Boundary

Jinn Guard uses Z3, an SMT solver, in the runtime path. That is a meaningful
engineering choice, but it should be described carefully.

The defensible claim is that Jinn Guard performs bounded SMT checks over policy
invariants and risk ceilings. For example, the daemon can assert that a computed
fused risk is under a configured ceiling, or that daemon-authoritative variables
such as trust score, privilege tier, decisions seen, or assessed risk satisfy a
policy invariant. If Z3 cannot establish the required satisfiability result within
the configured behavior, the system denies.

That is not the same as proving that an AI agent will never behave badly. It is not
a proof of the risk oracle, and it is not a general proof over all possible future
state transitions. This distinction strengthens the project rather than weakening
it. The modern security reader is more likely to trust a narrow, precise claim that
can be reproduced than a broad formal-methods slogan.

## 6. Audit, Provenance, And Why Verifiability Is The Wedge

One of Jinn Guard's strongest ideas is that an agent-governance system should not
only block or allow actions. It should leave behind a verifiable record of what it
decided and why.

The audit log is a SHA-256 hash chain. Each entry commits to the previous entry,
so editing, deleting, or reordering entries breaks verification. The validation
harness demonstrates this by corrupting a copied audit log and confirming that the
verifier catches both content tampering and deletion. The project also separates
personal data from the immutable chain, so erasure can be handled by deleting or
crypto-shredding the side data while preserving the integrity of the decision chain.

The next layer is authenticity. A bare hash chain can prove that a log is internally
consistent, but it cannot prove to a third party that the log came from a genuine
Jinn Guard instance rather than being regenerated wholesale. The project addresses
that with Action Manifest v0: Ed25519-signed provenance manifests tied to committed
audit entries, canonical serialization, and verifier support. The v0 claim set is
deliberately conservative. It signs real committed fields such as verdict,
denied reason, intent class, fused risk, trust score, and whether Z3 checks ran.
It does not claim per-action kernel enforcement until the audit entry carries a
daemon-authoritative flag for that property.

This is where Jinn Guard becomes interesting beyond endpoint control. It is building
toward agent-action provenance: not just "the agent was blocked," but "this action
was proposed, these gates ran, this verdict was issued, this entry is chained, and
this manifest verifies offline."

## 7. What The Tests Show

In the available local environment on 2026-07-06, the main automated checks passed:

- The Rust workspace test suite passed with 238 tests and 0 failures.
- The adversarial `swarm_attack` integration suite passed as part of that run.
- The live validation harness passed 11/11 attack checks against the real daemon,
  with deterministic verdicts, 0 fail-opens, audit-chain verification, and tamper
  detection for both content mutation and deletion.
- The Python client unit tests passed under `unittest`.

The armed kernel-LSM tests were not run in this sandbox because they require root,
CAP_BPF, BPF-LSM boot support, and installed kernel objects. That is not a test
failure; it is an environment gate. Public project documentation reports prior
armed validations on Debian, Ubuntu, and AlmaLinux kernel lines. A third-party
reviewer should rerun those armed tiers on their own supported Linux hosts before
treating kernel-enforcement claims as independently verified.

## 8. Public Repository Situation

The public GitHub repository is already organized for external evaluation. It is
public, unarchived, source-available under the PolyForm Noncommercial License 1.0.0
(free for noncommercial use with credit; commercial licenses via
support@alphareasoning.fly), and has a linked security policy. The
README presents a break-it challenge, a demo path, benchmark numbers, validation
commands, security architecture, threat model, residual risks, platform support,
and a source-available core boundary.

As of the public page checked on 2026-07-06, the repository shows modest early
traction: 6 stars, 0 forks, 1 issue, 0 pull requests, 233 commits, and 5 tags.
The language mix is primarily Rust, with Python SDK and shell tooling. The public
description is accurate for outreach: kernel-aware agent governance daemon,
tamper-evident hash-chained audit ledger, BPF-LSM enforcement, Z3-backed policy
checks, research prototype.

The local checkout used for this report is behind public `main` by 4 commits. The
remote commits are documentation and CI refinements around platform support and
guarantee boundaries. That matters because the public-facing story is actually
better calibrated on remote `main` than older local language may be.

## 9. What Jinn Guard Is Building Toward

Jinn Guard's near-term value is a single-node enforcement core: a local daemon, a
policy file, a governed cgroup, an SDK path, and a verifiable audit trail. That is
already useful as a research and controlled-pilot artifact.

The larger direction is a governance substrate for fleets of autonomous agents:

- A deterministic host floor that can run under agent frameworks rather than inside
  them.
- Signed policy distribution and rollback protection for many hosts.
- Tamper-evident, signed action manifests that auditors and incident responders can
  verify offline.
- Better controls around MCP servers, container runtimes, orchestrator sockets, and
  confused-deputy paths.
- External transparency anchoring for audit checkpoints.
- Stronger per-agent identity, eventually beyond file-backed symmetric HMAC toward
  certificate-bound or fleet-distributed identities.
- Integration with semantic/L7 guardrail systems rather than pretending the kernel
  floor can replace them.

That last point is important. Kernel enforcement is not a complete semantic policy
layer. It cannot understand every business-level intention behind an agent action.
Its role is to provide an un-bypassable floor and a verifiable record. The complete
product story is floor plus policy plus provenance, not floor alone.

## 10. Limitations And Residual Risks

The repository is transparent about its current boundaries:

- It is not independently security-audited yet.
- It is a validated research prototype / controlled-pilot MVP, not enterprise GA.
- Root-equivalent attackers are out of scope.
- The full enforcement host story is Linux with BPF-LSM; Windows and macOS do not
  provide the same kernel enforcement plane.
- Semantic risk scoring is heuristic-primary, with optional external scoring.
- DNS mediation and deputy-action attribution remain partial.
- Interpreter-chain control still depends on policy discipline.
- Broader kernel and distro validation should continue, including arm64.

These limitations should not be hidden in outreach. They are part of the credibility
of the project. The strongest public message is that Jinn Guard knows exactly what
it currently enforces, exactly what it does not, and exactly how a reviewer can try
to prove it wrong.

## 11. Editorial Angle

The story is timely because AI agents are acquiring real authority faster than most
organizations are acquiring runtime controls. Prompt-layer safety is necessary but
not enough. The next security fight is over what happens when an agent can actually
act.

Jinn Guard is a concrete source-available artifact in that fight. It is small enough to
inspect, serious enough to test, and honest enough to publish its own residual risk
register. It is not claiming to solve all agent security. It is trying to establish
a missing floor: if an AI agent can touch the operating system, the operating system
should have a say before the action completes, and the decision should leave a
verifiable trail.

That is the public-interest version of the project. The commercial version, if it
develops, is clearer still: regulated organizations deploying autonomous agents
will need enforceable action boundaries and auditor-readable evidence. Jinn Guard
is building the source-available core of that control plane.

## 12. Suggested Pull Quote

Jinn Guard is not trying to make an AI model promise to behave. It is trying to
make the operating system enforce the boundary when the promise fails.
