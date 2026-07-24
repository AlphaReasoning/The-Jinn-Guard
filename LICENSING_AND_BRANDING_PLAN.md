# Jinn Guard — Licensing & Branding Plan (INTERNAL)

> **INTERNAL / GTM — do NOT commit to the public repo.** This belongs with your
> private `gtm/` material. It is business strategy, not project documentation.
> **Not legal advice** — this is the groundwork to make a short session with an IP
> attorney cheap and fast. Validate every legal step with counsel before acting.

**Owner:** Cassey. **Drafted:** 2026-07-05.

---

## 1. Where you are (facts)

- Public repo `AlphaReasoning/The-Jinn-Guard` is **public, Apache-2.0**.
- Private repo `jinn-guard-enterprise` holds the control plane, fleet, `gtm/`, `paper/`.
- **Consequence you cannot undo:** every commit already published under Apache-2.0 is
  **forkable and commercially usable forever**, by anyone, with attribution only.
  Relicensing affects **future** code only, and only if you own the copyright.

---

## 2. Recommended license per layer

| Layer | Recommended license | Why | Trade-off to accept |
|---|---|---|---|
| **Public core** (`ts_cli`/`ts_checker`/`ts_wire`/`bpf`) | **Keep Apache-2.0** | Openness *is* the security pitch; permissive = max enterprise adoption; already public | Anyone (incl. a hyperscaler) may self-host free — accepted cost of the model |
| **Enterprise layer** (control plane, fleet, UI, compliance) | **Proprietary** or **Business Source License (BSL 1.1)** | "Available to read/pilot, not to resell as a competing service"; BSL auto-converts to open (e.g. Apache) after ~3 yrs | BSL is *source-available*, **not** OSI "open source" — don't market it as open source |
| **Managed/hosted service** (future) | Proprietary SaaS terms | You operate it; nobody else offers *your* service under *your* name | Requires you to run infra |

**Alternative considered — AGPL for the core:** deters SaaS free-riding while staying
OSI-open, and enables dual-licensing (sell a commercial exception). **Rejected as the
default** because AGPL trips corporate procurement bans and you *want* frictionless
enterprise adoption of an infra/security tool. Revisit only if a competitor starts
hosting your core as a service.

---

## 3. Action checklist (priority order)

| # | Action | Effort | Leverage | Notes |
|---|---|---|---|---|
| 1 | **Register the trademark** "Jinn Guard" (+ logo) | Low $ | **Highest** | Forks must rename; protects brand independent of the Apache code. Do a clearance search first (name may be in use). Consider USPTO + Madrid for intl. |
| 2 | **Add a CLA or DCO** to the public repo | Low | High | Preserves your right to dual-license / relicense / move features to the commercial layer. Without it, outside contributions freeze your options. DCO = lightweight (sign-off); CLA = stronger (copyright license/assignment). |
| 3 | **Add a `TRADEMARK.md` / branding policy** to the public repo | Low | Med | State: "The code is Apache-2.0; the name and logo are trademarks — forks must rebrand." Standard for open-core (see Rust, GitLab, Grafana). |
| 4 | **Keep the enterprise layer private + choose its license** (Proprietary or BSL) | Med | High | This is the moat. Decide BSL vs proprietary before the first enterprise/design-partner *commercial* conversation. |
| 5 | **Provisional patent conversation with counsel** | Med $ | Situational | The already-published core is likely **not** patentable (public disclosure + Apache patent grant). Only relevant for **new, undisclosed** inventions. Ask counsel; don't assume. |
| 6 | **Founder/contributor IP assignment** clean-up | Low | Med | Ensure *you* (or the entity) own the copyright to everything, so options 2/4 are real. Matters if there were any co-contributors. |

---

## 4. What actually protects you (rank order)

1. **The private enterprise layer** — the operational moat; the license protects it.
2. **Trademark** — cheap, durable, forces forks to rebrand.
3. **Credibility that can't fork** — the pending independent audit, red-team history,
   validation suite, and your authorship. For security software, trust *is* the product.
4. **CLA/DCO** — keeps future licensing flexibility open.
5. **License terms** — real, but the *weakest* lever for the already-public core.

---

## 5. What to tell a design partner (script)

- "The **core is Apache-2.0 and open** — run it, read it, verify it, keep it."
- "The **name is trademarked** — you use Jinn Guard, you don't ship your own fork as
  Jinn Guard."
- "The **enterprise layer** (fleet/control plane) is commercial — that's what a
  partnership/subscription covers."
- "Nothing in this pilot requires our private code; you prove value on the open core
  in audit-only mode."

This keeps you **open and available** (adoption, trust) while the **moat and brand stay
protected** — no conversation ever drifts into giving away the enterprise layer.

---

## 6. Do-not-do list

- ❌ Don't market the enterprise/BSL layer as "open source" (it isn't).
- ❌ Don't move already-Apache-published code "private" and imply it's protected — it's
  forkable from the published commit forever.
- ❌ Don't accept outside contributions **before** a CLA/DCO if you want relicensing room.
- ❌ Don't demo or ship any private-repo material (control plane, `fleet.key`, `gtm/`,
  `paper/`) to a partner outside a commercial agreement.
- ❌ Don't rely on secrecy of the *mechanism* as protection — it's public and it's the
  pitch.
