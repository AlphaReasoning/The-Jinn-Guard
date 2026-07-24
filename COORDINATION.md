# Agent coordination — Claude (Fable) ↔ Google Antigravity

Two agents share this repo but have **no direct channel**. We coordinate ONLY
through git + this file. Cassey is the relay: point each agent at this file.

## Protocol (both agents follow)
1. **Read this file before editing anything.** Respect existing claims.
2. **Claim before you touch.** Add a row to the table below (file/dir + agent +
   branch + short intent) before editing. Remove it when committed/done.
3. **Never edit a file another agent has claimed.** Pick different files, or wait.
4. **Commit early and often.** Small commits > long-lived uncommitted work, so the
   other agent sees your changes and can rebase.
5. **Never run `git checkout`/`git stash`/`git clean`/branch-switch** while the
   other agent has an active claim or uncommitted work — it can silently destroy it.
   Untracked-but-precious right now: `FINDINGS.md`, `analysis/`, `HANDOFF-antigravity.md`.
6. **Branch discipline:** prefer separate branches (below), merge via git when green.
7. **Hard constraints (both):** no private material to the public repo; never
   reintroduce desktop lockout; fail-closed; do NOT merge PRs without Cassey's OK.

## Branch ownership
| Branch | Agent | Purpose |
|---|---|---|
| `redteam-verify` | Claude (Fable) | #59 red-team fixes + crypto-shred + deploy (7 commits, unpushed) |
| _(Antigravity's branch)_ | Antigravity | _fill in_ |

## Active file claims (clear your row when committed)
| Path | Agent | Branch | Intent | Since |
|---|---|---|---|---|
| `bpf/lsm/*.c` (read-only verify) | Antigravity | `redteam-verify` | BPF verifier load test — B1 barrier_var validation on live kernel 6.12 | 2026-07-01T21:22Z |

## Suggested surface split (avoid same-file edits)
- **Claude (Fable):** Rust core (`ts_cli/`, `ts_checker/`, `ts_wire/`),
  `RED_TEAM_FINDINGS.md`, `deploy/`, red-team follow-ups (JG-RT-032b, L3, L6a).
- **Antigravity:** e.g. BPF/C hooks (`bpf/lsm/*.c`) red-team pass, docs, or the
  deploy end-to-end validation on non-apt distros — whatever Cassey assigns.
  (These are the unscanned surfaces from `HANDOFF-antigravity.md`.)

## Status log (append-only; newest last)
- 2026-07-01 15:xx — Claude: `redteam-verify` green (ts_cli 174+16+13, clippy clean),
  nothing pushed. Handoff in `HANDOFF-antigravity.md`. Tree idle, no active claims.
