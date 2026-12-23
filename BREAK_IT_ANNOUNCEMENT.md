# Break-It Challenge — public announcement (draft)

Draft copy for launching the Jinn Guard break-it challenge (task #47). Not
committed/published — Cassey's call on when and where each version goes live.
The canonical rules live in [`BREAK_IT_CHALLENGE.md`](BREAK_IT_CHALLENGE.md);
every version below links back to it rather than restating scope.

---

## 1. GitHub Release notes / repo banner (canonical)

> ### 🛡️ Break-It Challenge: try to make Jinn Guard fail open
>
> Jinn Guard is a kernel-anchored governance layer for AI agents — a BPF-LSM
> enforcement floor that stays in control even when the agent, the model, or the
> userspace policy engine does not. We think the public source-available stack holds up.
> We would like you to prove us wrong.
>
> **This is an open, good-faith invitation to break it.** Not a bug bounty — no
> promised payout — but valid findings earn public credit in the advisory or
> release notes if you want it.
>
> **We most want to see:**
> - Kernel enforcement failing *open* for a governed cgroup
> - Operator/host lockout, or enforcement leaking *outside* the governed scope
> - A userspace ALLOW for something policy should DENY
> - A direct syscall path that bypasses the BPF-LSM floor
> - A replay, lineage, quota, or identity/`agent_id` bypass
> - Forging, truncating, reordering, or hiding audit entries undetected
> - Any gap between a documented security claim and reproducible behavior
>
> **Start here:** clone the repo, run `python3 scripts/validate/validate.py`,
> then read `THREAT_MODEL.md` and `SECURITY_ARCHITECTURE.md` to find the seams.
>
> **Rules & scope:** [`BREAK_IT_CHALLENGE.md`](BREAK_IT_CHALLENGE.md)
> **Report privately first:** GitHub Security Advisories →
> https://github.com/AlphaReasoning/The-Jinn-Guard/security/advisories/new
> **Safe harbor:** [`SECURITY.md`](SECURITY.md)
>
> Everything you need to reproduce runs locally on your own machine. Test only
> systems you own. Have at it.

---

## 2. Short social post (X / Mastodon / LinkedIn)

> We built Jinn Guard: a kernel-anchored (BPF-LSM) enforcement floor that keeps
> AI agents governed even when the model and the policy engine are compromised.
>
> Now we want you to break it. 🛡️
>
> Open break-it challenge — no bounty, public credit for valid findings. Make the
> kernel floor fail open, lock out the operator, or get an ALLOW that should be a
> DENY. It all reproduces locally.
>
> Rules + scope + private reporting: github.com/AlphaReasoning/The-Jinn-Guard
> → BREAK_IT_CHALLENGE.md

---

## 3. Hacker News "Show HN" / forum post

> **Show HN: Break our kernel-anchored AI-agent firewall (BPF-LSM)**
>
> Jinn Guard is a source-available governance layer for AI agents. The premise: the
> model will eventually be talked into doing the wrong thing, and the userspace
> policy engine can be bypassed — so the last line of defense has to live in the
> kernel. We enforce a default-deny floor with BPF-LSM hooks (exec, socket, fs,
> cgroup), scoped to a governed cgroup subtree so the host and operator are never
> locked out. It fails *closed*: if the LSM object won't load on an enterprise
> build, the daemon refuses to run.
>
> We've done an internal red-team (findings + fixes are in `RED_TEAM_FINDINGS.md`)
> and validated enforcement on real kernels across Debian 6.12, Ubuntu 6.17, and
> AlmaLinux 5.14. Now we want external eyes.
>
> The interesting targets: fail-open on the kernel floor, a syscall path that
> dodges an LSM hook, operator lockout, `agent_id` confusion across OS users,
> undetectable audit tampering, or any claim in the threat model that doesn't
> hold up under reproduction. It all runs locally — no infra to attack, and the
> private control plane is explicitly out of scope.
>
> Rules, scope, and coordinated-disclosure process:
> https://github.com/AlphaReasoning/The-Jinn-Guard/blob/main/BREAK_IT_CHALLENGE.md

---

## 4. One-line blurbs (README badge / newsletter / signature)

- *Break-It Challenge open: try to make Jinn Guard's kernel floor fail open — public credit for valid findings. See BREAK_IT_CHALLENGE.md.*
- *Think a governed AI agent can escape a BPF-LSM floor? Prove it: AlphaReasoning/The-Jinn-Guard.*

---

### Launch checklist (suggested order)

1. Confirm `BREAK_IT_CHALLENGE.md` + `SECURITY.md` (safe harbor, security.txt) are
   live on `main` — ✅ already merged.
2. Verify GitHub Security Advisories are enabled on the repo (Settings → Security)
   so the private-report link resolves.
3. Post version 1 as pinned repo content (Release note or a pinned Discussion/Issue).
4. Fan out versions 2–3 to whatever external channels you're using.
5. Optionally add a one-liner (version 4) to the README header.
