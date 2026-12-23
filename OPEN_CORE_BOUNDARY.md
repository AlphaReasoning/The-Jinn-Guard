# Jinn Guard — Source-Available Core Boundary

**Purpose:** one authoritative line between what is **public source-available core**
(PolyForm Noncommercial 1.0.0: source-available, free for noncommercial use with
credit; commercial licenses via support@alphareasoning.fly; trust-building) and what is **private enterprise** (commercial, the
moat). Consult this before moving any code across the line, before a design-partner
demo, and before every release.

**Status:** publishable (contributor-facing). Contains no secrets — it describes the
*shape* of the boundary, not the enterprise implementation.

**Last reviewed:** 2026-07-05.

---

## 1. The principle

> **Open the thing that builds trust and adoption. Charge for the thing that runs it
> at scale.**

For a security product, the *core enforcement mechanism must be open* — "don't trust,
verify" is the entire pitch. Protection therefore comes **not** from hiding the core,
but from three things the license cannot give away: the **private enterprise layer**,
the **trademark**, and your **credibility** (audit, red-team, validation, authorship).

Secrecy of the mechanism is **never** the moat. If a control's only value is that it's
hidden, it does not belong on the private side — it belongs in the threat model.

---

## 2. The boundary

### ✅ Public source-available core — PolyForm Noncommercial 1.0.0, in `AlphaReasoning/The-Jinn-Guard`

Everything needed to **run, verify, and trust** a single-node deployment.

| Component | What it is |
|---|---|
| `ts_cli` | The governance daemon — gate chain, policy engine, enforcement |
| `ts_checker` | The Z3/SMT invariant verifier (pure, deterministic) |
| `ts_wire` | Wire protocol, signed envelope, HMAC, replay defense |
| `bpf/lsm/` | The BPF-LSM enforcement hooks (exec/socket/fs/cgroup floors); GPL-2.0 |
| `scripts/validate/` | The reproducible "verify-it-yourself" harness |
| Single-node policy, audit log, metrics, provenance manifests | The full local control surface |
| All security docs | `THREAT_MODEL`, `SECURITY_ARCHITECTURE`, `OWASP-MAPPING`, `SECURITY.md`, `COMPLIANCE.md`, runbook |

**Why open:** adoption, independent verification, academic credibility, community
red-teaming. This is the credibility engine — openness is a feature, not a leak.

### 🔒 Private enterprise — commercial, in `jinn-guard-enterprise` (private)

Everything about **operating a fleet** and **running it as a business**.

| Component | What it is | Why private |
|---|---|---|
| Control-plane **server** | Multi-node orchestration, central policy distribution | The operational moat — the hard, valuable part |
| **Fleet** management | Enrollment, fleet-wide policy, rotation at scale | Scale value; the public repo ships only the *client* behind the `fleet` feature flag |
| **Fleet key management** (`/etc/jinnguard/fleet.key`, rotation ops) | Cross-node trust root + custody | Security-sensitive operational secret |
| Management UI / dashboards / SSO / RBAC | Enterprise operator experience | Classic paid-tier surface |
| Compliance reporting / evidence automation | Auditor-ready exports wired to the CI/metrics | Enterprise-only value |
| `gtm/`, `paper/`, `INTEGRATION.md`, `ARTICLE-*` | Go-to-market, research narrative, partner integration | Business/IP material — **never** on the public side |

**Why private:** this is where the value concentrates and where the license *does*
protect you. A forker of the public core still has to build all of this.

---

## 3. Rules for the line

1. **A capability may cross public → private, never the reverse silently.** Anything
   already published under Apache-2.0 (code up to tag `apache-2.0-final`) is forkable forever; moving it "private" only
   affects *future* code, and only if copyright is owned (see the licensing plan +
   CLA). Assume public = permanent.
2. **The public core must stay independently runnable and verifiable** without any
   private component. If a public build ever *requires* the enterprise server to
   function, the boundary has leaked — fix it.
3. **Never demo or share the private repo** with a design partner unless under a
   commercial/enterprise agreement. The design-partner on-ramp uses the **public core
   in audit-only mode** — nothing private is needed to prove value.
4. **Fleet/server code stays behind the `fleet` feature flag** in any public artifact,
   and the server itself never lands in the public repo. CI already gates the fleet
   feature separately — keep it that way.
5. **Secrets, keys, and GTM material** (`fleet.key`, control-plane creds, `gtm/`,
   `paper/`) are private-repo-only, always. This is a hard line, not a guideline.

---

## 4. What protects each side

| Side | Protected by |
|---|---|
| Public core | **PolyForm Noncommercial license** (commercial licenses via support@alphareasoning.fly), **Trademark** (fork must rename), attribution, your credibility — *not* secrecy |
| Private enterprise | **Being private** + commercial license + operational complexity |
| Both | The non-forkable moat: audit, red-team history, validation, hosted service, authorship |

---

*Maintenance: review whenever a feature is proposed for either repo, at each release,
and before any partner/investor demo. The line existing on paper is what keeps it from
eroding in practice.*
