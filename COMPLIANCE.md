# Jinn Guard — Compliance & Control Mapping

**Status:** self-assessed control mapping — **not a certification, attestation, or
legal advice.**
**Primary target framework:** SOC 2 Type II (AICPA Trust Services Criteria).
**Last reviewed:** 2026-07-05. **Applies to:** the public source-available enforcement
stack at `AlphaReasoning/The-Jinn-Guard` (`main`).

---

## 0. Read this first — what this document is and is not

Jinn Guard is a **product** (a kernel-anchored governance/enforcement layer for AI
agents). SOC 2, ISO 27001, FedRAMP and the like are **organizational
attestations** about how a *service operator* runs its business over a period of
time, signed by an independent auditor. **A software repository cannot "be" SOC 2
compliant** — only an audited organization can hold a report.

What this document does, honestly:

- Maps Jinn Guard's **technical controls** to the criteria of the major frameworks,
  so a deploying organization (or AlphaReasoning itself) can see exactly which
  control objectives the product **helps satisfy** and which it does not touch.
- Separates **product-provided controls** (in this codebase, with evidence) from
  **organizational controls** (policies, HR, physical security, an audited
  monitoring window) that no codebase can supply.
- States, plainly, where coverage is **strong**, **partial/containment-only**, or
  **out of scope / the customer's or operator's responsibility** — matching the
  honesty posture already used in [`OWASP-MAPPING.md`](OWASP-MAPPING.md) and
  [`THREAT_MODEL.md`](THREAT_MODEL.md).

**No framework in this document is currently certified or attested.** No
independent audit has been completed. See [§11](#11-path-to-actual-certification).

### Legend

| Symbol | Meaning |
|:---:|---|
| ✅ **Provided** | Jinn Guard directly implements a control that satisfies (or materially contributes to) this objective. Evidence cited. |
| 🟡 **Partial** | Contributes but does not fully satisfy the objective; requires operator configuration or complementary controls. |
| 🤝 **Shared** | Split between the product and the deploying organization (a "complementary user-entity control"). |
| 🏢 **Org / operator** | Not a code control — the deploying organization or AlphaReasoning-as-vendor must own it (policy, process, people, physical). |
| ⚪ **Out of scope** | Not addressed by a kernel-anchored action firewall; stated rather than overclaimed. |

---

## 1. Shared-responsibility model

Compliance for any Jinn Guard **deployment** is split three ways. Read every
mapping below through this lens.

| Party | Owns |
|---|---|
| **Jinn Guard (this product)** | Enforcement floor, access-control decisions, tamper-evident audit trail, decision determinism, supply-chain integrity of the released artifact, security documentation. |
| **Deploying organization** (customer / operator) | The environment it runs in, identity provider, key custody, network, backups, personnel, incident response *as operated*, and the policies that make the above auditable. |
| **AlphaReasoning** (vendor / service org) | If it operates the private control plane as a service: the ISMS, the SOC 2/ISO audit engagement, vendor management, SDLC governance, and the monitoring window. The private control plane is **out of scope of this public repo** (see [source-available core boundary](README.md)). |

---

## 2. SOC 2 Type II — Trust Services Criteria (2017 TSC, rev. 2022)

SOC 2 Type II tests the **operating effectiveness** of controls over a period
(typically 3–12 months). The **Security** category (Common Criteria, CC1–CC9) is
mandatory; Availability, Confidentiality, Processing Integrity, and Privacy are
optional add-ons. Jinn Guard is a *technical control provider* mapping to the
CC-series; most of CC1 and all of the period-of-operation evidence are
organizational.

### 2.1 Common Criteria (Security)

| TSC | Objective (abbrev.) | Jinn Guard | Evidence |
|---|---|:---:|---|
| **CC1** Control Environment | Governance, integrity, board oversight, org structure | 🏢 Org | Organizational — no product control |
| **CC2** Communication & Information | Internal/external security communication | 🤝 Shared | [`SECURITY.md`](SECURITY.md), [`.well-known/security.txt`](.well-known/security.txt), [`SECURITY_ARCHITECTURE.md`](SECURITY_ARCHITECTURE.md), [`THREAT_MODEL.md`](THREAT_MODEL.md) provide the security-posture information; the *operating* comms program is org |
| **CC3** Risk Assessment | Identify/assess risks incl. fraud | 🤝 Shared | Documented adversary model + risk register in [`THREAT_MODEL.md`](THREAT_MODEL.md), [`RESIDUAL_RISKS.md`](RESIDUAL_RISKS.md); ongoing enterprise risk assessment is org |
| **CC4** Monitoring Activities | Evaluate controls, remediate deficiencies | 🟡 Partial | Prometheus `/metrics` + `/healthz` ([`ts_cli/src/metrics.rs`](ts_cli/src/metrics.rs)); internal red-team program ([`RED_TEAM_FINDINGS.md`](RED_TEAM_FINDINGS.md)); continuous control monitoring is org |
| **CC5** Control Activities | Select/develop controls incl. technology | ✅ Provided | The enforcement engine itself: policy-driven allow/deny, Z3 invariants, deterministic floors ([`SECURITY_ARCHITECTURE.md`](SECURITY_ARCHITECTURE.md)) |
| **CC6.1–6.3** Logical Access | Least privilege, authn/authz, credentials | ✅ Provided | HMAC-SHA256 authenticated wire protocol + `SO_PEERCRED` PID/UID/GID check; per-agent `allowed_intents`/quota; kernel-enforced default-deny exec/socket/fs allowlists scoped to a governed cgroup ([`ts_wire`], [`bpf/lsm/`], `main.rs` gate chain) |
| **CC6.4** Physical Access | Datacenter/physical restriction | ⚪ / 🏢 Org | Operator/hosting responsibility |
| **CC6.5** Data Disposal | Secure decommission of data | ✅ Provided | Crypto-shredding of personal data on erasure request while the audit chain still verifies ([`THREAT_MODEL.md` §12](THREAT_MODEL.md), `governance.rs`) |
| **CC6.6** Boundary Protection | Protect against external threats | ✅ Provided | Kernel floor denies egress/exec outside policy even if the agent/model is compromised; IPC egress allowlist (#56), orchestrator-socket denylist (#55) |
| **CC6.7** Data-in-transit / movement | Restrict & protect data movement | 🟡 Partial | Local UDS is `SO_PEERCRED`-gated + HMAC-authenticated; control-plane TLS termination lives in the private repo (#31); operator owns network TLS |
| **CC6.8** Malicious Software | Prevent/detect unauthorized software | ✅ Provided | Default-deny exec allowlist at the kernel floor; denies nesting/VM-launch/userns primitives for governed agents (#50–#53) |
| **CC7.1** Vuln detection / config | Detect vulnerabilities & misconfig | ✅ Provided | `cargo-deny` dependency/advisory scanning ([`deny.toml`](deny.toml)); eBPF compile gate + real-kernel matrix in CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) |
| **CC7.2** Anomaly monitoring | Monitor for anomalies/incidents | 🟡 Partial | Chain-logged denials/rejections (#37), risk/adaptive offender tracking (M6), metrics counters; SIEM integration + 24/7 monitoring is org |
| **CC7.3–7.4** Incident response | Evaluate & respond to incidents | 🤝 Shared | Coordinated-disclosure + advisory process ([`SECURITY.md`](SECURITY.md)); incident runbook ([`OPERATOR_RUNBOOK.md`](OPERATOR_RUNBOOK.md)); the *operated* IR program is org |
| **CC7.5** Recovery | Recover from incidents | 🟡 Partial | Fail-closed design + restart-safety (stale-pin clear); rollback steps in [`OPERATOR_RUNBOOK.md`](OPERATOR_RUNBOOK.md); BC/DR plan is org |
| **CC8.1** Change Management | Authorize/test/approve changes | ✅ Provided | Enforced CI gates (fmt, clippy `-D warnings`, tests, kernel matrix), PR-based review, signed reproducible releases + SLSA provenance ([`release.yml`](.github/workflows/release.yml), [`RELEASE_INTEGRITY.md`](RELEASE_INTEGRITY.md)) |
| **CC9.1** Risk Mitigation | Business disruption risk mitigation | 🏢 Org | Insurance, BCP — organizational |
| **CC9.2** Vendor Management | Manage third-party/vendor risk | 🤝 Shared | SBOM + pinned, hash-verified GitHub Actions + dependency scanning give vendor/software-supply-chain visibility; vendor governance program is org |

### 2.2 Optional categories

| Category | Objective | Jinn Guard | Evidence |
|---|---|:---:|---|
| **Availability** (A1) | Capacity, monitoring, DR | 🟡 Partial | Measured throughput/latency ([`BENCHMARKS-*.md`](BENCHMARKS-01.md)), `/healthz`, restart-safety; capacity planning + DR is operator |
| **Confidentiality** (C1) | Identify & protect confidential data; disposal | ✅ Provided | Data minimization (personal data kept out of the audit chain) + crypto-shred disposal ([`THREAT_MODEL.md` §12](THREAT_MODEL.md)) |
| **Processing Integrity** (PI1) | Complete, valid, accurate, timely processing | ✅ Provided | **Deterministic** decisions (same history → same verdict), Z3 SMT invariant checks, tamper-evident hash-chained audit log, per-action signed provenance manifests (#62, [`ACTION_MANIFEST.md`](ACTION_MANIFEST.md)) |
| **Privacy** (P1–P8) | Notice, choice, collection, retention, disposal, quality | 🟡 Partial | Retention/disposal + minimization controls exist; notice/consent/choice are org (see [§7](#7-data-protection--privacy-worldwide)) |

**SOC 2 verdict:** Jinn Guard supplies strong, testable **CC5–CC8 technical
controls** and the Confidentiality/Processing-Integrity criteria. It supplies
**none** of CC1/CC9 (organizational) and only partial CC4/CC7 monitoring. A SOC 2
Type II report requires AlphaReasoning to run an audited control program over a
monitoring window — the product cannot substitute for that.

---

## 3. ISO/IEC 27001:2022 + 27002:2022 (Annex A)

ISO 27001 certifies an **ISMS** (management system), not software. The 93 Annex A
controls are grouped in four themes. Jinn Guard maps almost entirely to the
**Technological** theme.

| Annex A theme | Product contribution | Status |
|---|---|:---:|
| **A.5 Organizational** (37 controls: policies, roles, supplier, incident mgmt) | Supplier/supply-chain integrity (A.5.19–5.23) via SBOM/SLSA/cosign; disclosure policy (A.5.5–5.6). Most are ISMS docs. | 🤝 / 🏢 |
| **A.6 People** (8 controls: screening, awareness, NDAs) | — | 🏢 Org |
| **A.7 Physical** (14 controls: facilities, media) | — | 🏢 Org |
| **A.8 Technological** (34 controls) | **Strong.** A.8.2/8.3 privileged & info access restriction (kernel allowlists), A.8.5 secure authentication (HMAC + peer-cred), A.8.15 logging (hash-chained audit), A.8.16 monitoring (metrics/denial chain), A.8.20/8.21 network security (egress floors), A.8.25–8.28 secure SDLC (CI gates, reproducible builds, threat model), A.8.31 separation of environments, A.8.7 malware protection (exec default-deny). | ✅ Provided (per-control) |

**Related:** **ISO/IEC 27017** (cloud) and **27018** (PII in cloud) are operator
responsibilities; **ISO/IEC 27701** (Privacy Information Management extension) —
Jinn Guard's minimization + erasure controls support it, but the PIMS is org.

---

## 4. AI-specific governance (the differentiator)

Jinn Guard is an **AI-governance enforcement** product, so these frameworks are
where its controls are most directly relevant — and where "an enforcement floor
that holds even when the model is compromised" is a genuine control, not paperwork.

| Framework | Relevance | Jinn Guard | Status |
|---|---|:---:|---|
| **ISO/IEC 42001:2023** (AI Management System) | The "ISO 27001 for AI." Requires operational controls over AI systems. | AI action-level access control, logging of AI decisions, human-defined policy enforcement, provenance of AI actions (#62) — strong **operational-control evidence** for an AIMS; the management system itself is org. | 🤝 Shared |
| **NIST AI RMF 1.0** (Govern/Map/Measure/Manage) | Voluntary US risk framework. | **Manage/Measure**: deterministic enforcement, bounded blast radius, measured attack-resistance, audit trail. **Govern/Map**: org. | 🟡 Partial |
| **EU AI Act** (Reg. 2024/1689) | Binding EU law; risk-tiered obligations phasing in through 2026–2027. | Supports **Art. 12 logging/record-keeping**, **Art. 14 human oversight** (policy is human-authored; deny is enforceable), **Art. 15 accuracy/robustness/cybersecurity** (deterministic floor, adversarial validation). Classification, conformity assessment, and provider/deployer duties are org/legal. | 🟡 Partial |
| **OWASP Top 10 for Agentic Apps (2026)** | Threat taxonomy for agentic AI. | Self-assessed coverage map already published. | See [`OWASP-MAPPING.md`](OWASP-MAPPING.md) |

---

## 5. Software supply-chain integrity

This is Jinn Guard's **strongest** compliance surface — and increasingly a hard
requirement (US EO 14028, EU CRA).

| Framework | Requirement | Jinn Guard | Status |
|---|---|:---:|---|
| **SLSA v1.0** | Build provenance, hardened builds | SLSA v3 build provenance generated for release artifacts ([`release.yml`](.github/workflows/release.yml)) | ✅ Provided |
| **NIST SSDF (SP 800-218)** | Secure SDLC practices | CI gates, dependency scanning, threat modeling, code review, signed releases | ✅ Provided |
| **CycloneDX / SPDX SBOM** | Software bill of materials | CycloneDX SBOM emitted + cosign-signed per release | ✅ Provided |
| **Sigstore / cosign** | Artifact signing & verification | Binary, SBOM, and rebuild report cosign-signed; verify instructions in [`RELEASE_INTEGRITY.md`](RELEASE_INTEGRITY.md) | ✅ Provided |
| **Reproducible builds** | Independently rebuildable artifact | CI reproducibility job rebuilds & byte-compares the release binary | ✅ Provided |
| **EU Cyber Resilience Act (CRA)** | Vuln handling, SBOM, secure-by-default for products with digital elements | SBOM + coordinated disclosure ([`SECURITY.md`](SECURITY.md)) + secure-by-default (fail-closed) + vuln scanning map well; CE-marking/conformity is org | 🟡 Partial |

---

## 6. US federal / sector regimes

| Framework | Applicable when | Status |
|---|---|:---:|
| **NIST CSF 2.0** | Voluntary baseline; widely referenced | 🟡 Partial — Protect/Detect functions map to the enforcement floor + audit/metrics; Govern/Identify/Respond/Recover are largely org |
| **NIST SP 800-53 / 800-171** | US federal systems / CUI | 🟡 Partial — AC, AU (audit), SI, SC control families supported; full control baseline is a system-level ATO effort |
| **FedRAMP / StateRAMP** | Selling cloud services to US gov | ⚪ Out of scope unless pursued — requires a 3PAO assessment of an operated service |
| **CMMC** | US defense supply chain | ⚪ Out of scope unless pursued |
| **HIPAA** | Handling US PHI | ⚪ Out of scope by default — Jinn Guard processes agent *actions/metadata*, not PHI. If deployed where PHI transits, its access-control + audit + disposal controls **support** §164.312 technical safeguards, but a BAA and org program are required |
| **PCI DSS 4.0** | Handling cardholder data | ⚪ Out of scope by default — no CHD processed; enforcement/logging could support Req. 7/10 if in a CDE |
| **DORA** (EU financial) | Selling to EU financial entities | 🏢 Org — ICT risk framework; product supplies resilience/logging evidence only |

---

## 7. Data protection & privacy (worldwide)

**Core fact:** Jinn Guard **minimizes** personal-data handling by design — personal
data is deliberately kept **out of the tamper-evident audit chain**, and any
personal data is **crypto-shredded** on an erasure request while the hash-chain
still verifies (JG #61; [`THREAT_MODEL.md` §12](THREAT_MODEL.md),
[`SECURITY_ARCHITECTURE.md`](SECURITY_ARCHITECTURE.md)). This directly supports the
*technical/security* and *erasure/retention* obligations across every major regime.
**But** notice, lawful basis, consent, DSAR workflow, DPO, cross-border transfer
mechanisms, and records of processing are **organizational** everywhere.

| Regime (jurisdiction) | Jinn Guard supports | Org must still own |
|---|---|---|
| **GDPR** (EU/EEA) | Art. 5(1)(f) integrity/confidentiality, Art. 17 erasure (crypto-shred), Art. 25 data-protection-by-design/minimization, Art. 32 security of processing | Art. 6 lawful basis, Art. 13–14 notice, Art. 15–22 DSARs, Art. 30 RoPA, Art. 35 DPIA, Ch. V transfers |
| **UK GDPR / DPA 2018** | Same technical controls as GDPR | ICO registration, UK reps, DSAR process |
| **CCPA / CPRA** (California) | §1798.100 security, deletion right (crypto-shred), data minimization | Notice at collection, opt-out, service-provider contracts |
| **US state laws** (VCDPA-VA, CPA-CO, CTDPA-CT, UCPA-UT, TDPSA-TX, +) | Security + deletion + minimization controls | Privacy notices, consumer-rights workflows, DPAs |
| **PIPEDA** (Canada) | Safeguards principle, retention limits | Consent, accountability, breach reporting |
| **LGPD** (Brazil) | Art. 46 security, Art. 18 erasure, minimization | Legal basis, ANPD duties, DPO |
| **PIPL** (China) | Security + deletion; note data-localization/transfer rules | Separate consent, cross-border security assessment, local storage |
| **APPI** (Japan) | Security-control obligation, deletion | Purpose specification, consent, cross-border rules |
| **PDPA** (Singapore) | Protection + retention-limitation obligations | Consent, notification, DPO |
| **DPDP Act 2023** (India) | Security safeguards, erasure | Consent notices, data-fiduciary duties |
| **POPIA** (South Africa) | Security safeguards, retention/deletion | Lawful processing, information officer |
| **Privacy Act 1988 / APPs** (Australia) | APP 11 security, retention/destruction | Collection notices, APP compliance program |

---

## 8. Coverage summary (honest one-liner per class)

| Class | One-line status |
|---|---|
| **Technical security controls** (access, enforcement, audit, crypto-shred, supply chain) | **Strong** — implemented, tested, evidence-backed in this repo |
| **Determinism / processing integrity** | **Strong** — a genuine differentiator |
| **AI-governance operational controls** | **Strong evidence**, but the management *system* is org |
| **Organizational controls** (CC1/CC9, People, Physical, ISMS, policies) | **Not provided** — cannot be, by a codebase |
| **Any formal certification/attestation** | **None held** — no audit completed |
| **Sector regimes** (HIPAA/PCI/FedRAMP/DORA) | **Out of scope** unless explicitly pursued with an operated service |

---

## 9. What Jinn Guard gives an auditor (evidence index)

| Artifact | Demonstrates |
|---|---|
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Adversary model, trust boundaries, threat→mitigation register, CVE log, data-protection §12 |
| [`SECURITY_ARCHITECTURE.md`](SECURITY_ARCHITECTURE.md) | Component/data-flow view, trust classification |
| [`OWASP-MAPPING.md`](OWASP-MAPPING.md) | Agentic-threat coverage (self-assessed) |
| [`SECURITY.md`](SECURITY.md) + [`.well-known/security.txt`](.well-known/security.txt) | Disclosure policy, safe harbor, contact |
| [`RED_TEAM_FINDINGS.md`](RED_TEAM_FINDINGS.md) | Internal red-team findings + fixes (incl. live-kernel anti-lockout validation) |
| [`RELEASE_INTEGRITY.md`](RELEASE_INTEGRITY.md) | SBOM, SLSA provenance, cosign, reproducible-build verification steps |
| [`deny.toml`](deny.toml) | Dependency/license/advisory policy |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`release.yml`](.github/workflows/release.yml) | Enforced change-management + supply-chain gates |
| [`OPERATOR_RUNBOOK.md`](OPERATOR_RUNBOOK.md) | Install/config/monitoring/incident/rollback procedures |
| [`ACTION_MANIFEST.md`](ACTION_MANIFEST.md) | Per-action signed provenance (processing integrity) |
| [`RESIDUAL_RISKS.md`](RESIDUAL_RISKS.md) | Documented residual risks (honest disclosure) |
| `cargo test` / kernel matrix | Operating-effectiveness evidence for the enforcement controls |

---

## 10. Honesty caveats (do not remove)

- This is a **self-assessment by the maintainers**, not a third-party opinion.
- Jinn Guard is described throughout its docs as a **validated research prototype /
  controlled-pilot MVP**, not audited GA software.
- An **independent third-party security audit / penetration test** remains the
  standing open gate before any "certified" or "GA" claim ([`THREAT_MODEL.md`](THREAT_MODEL.md) readiness section).
- Mappings marked ✅ mean "the product implements a control that contributes to
  this objective," **not** "this objective is certified met."
- Nothing here is legal or audit advice. Engage a qualified auditor (SOC 2/ISO) and
  counsel (privacy) for any formal claim.

---

## 11. Path to actual certification

To move from "supports" to "attested," in rough order:

1. **Scope the service** — define the system boundary (which is the *operated*
   service, incl. the private control plane; not this library alone).
2. **Independent security audit / pentest** — close the standing open gate.
3. **Stand up the ISMS / control program** — policies, risk register, SoA (ISO),
   access reviews, vendor management, change management as *operated*.
4. **Instrument continuous evidence collection** — a compliance-automation platform
   wired to the CI gates, metrics, and access logs already present here.
5. **Choose report(s)** — SOC 2 Type II (enterprise US default), ISO 27001
   (international), ISO 42001 (AI-governance differentiator), plus a privacy
   program (GDPR/UK/US-state) if personal data is in scope.
6. **Engage a CPA firm (SOC 2) / accredited certification body (ISO)** and run the
   monitoring window (Type II: typically 3–12 months of operating effectiveness).

---

*Maintenance: review on any change to the audit-log, authentication, enforcement,
or release-signing surfaces, and at each release. Update the "Last reviewed" date
and re-verify every evidence link resolves.*
