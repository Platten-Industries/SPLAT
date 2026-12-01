<!-- Index for docs/. If you add a document here, add its row. An unlisted document is one nobody
     will find, and an unmaintained row is worse than no row - the whole point of this file is that
     a reader can tell, without opening anything, which documents are still true. -->

# docs/ — what is in here, and which of it is still true

A filename beginning `...` is a document whose work is finished: a template that is only ever
copied, a brief whose audience was superseded, a record of decisions already taken. It is kept,
not deleted, because something still cites it — the row below says what — and the prefix sorts it
out of the way of the documents that are still moving. The prefix changes nothing else:
`DocumentationDriftTests` enumerates `*.*` and filters on extension, so a renamed file is still
scanned for unmeasured claims and broken links exactly as before. It cannot be applied to
`README.md`, `ROADMAP.md`, `RUNBOOK-human-steps.md`, `TUTORIAL.md`, `AmberTheory-Field-Guide.html` or
`AmberTheory-Field-Guide.published`, which the tests read by literal name.

Finished is not the same as removed. Five build plans were deleted outright on 2026-09-09 and are
recorded at the bottom of this file; those had nothing left citing them.

Last reconciled **2026-10-14**, when the business documents — plans, briefs, handoffs, the governance templates and the coursework — moved to the untracked `private/`; the 2026-10-14 table below says which. Before that, **2026-10-01**, three internal commercial documents moved out the same way, and **2026-09-26**: model-proposed parameter targeting landed in the ReAct loop ([ARCHITECTURE-control-plane.md](ARCHITECTURE-control-plane.md)) and the README's last-hop claim was restored against the kernel program that ships; the two governance templates and the status-gate record date from 2026-09-23, and the architecture, context and module reference from 2026-09-10.
Read [ROADMAP.md](ROADMAP.md) first: it is the status record, and the plan that ordered it moved
out of the repository on 2026-10-14. To change the code, start with [CONTEXT.md](CONTEXT.md).

---

## The live plan

| Document | What it is |
| --- | --- |
| [SCOPE-acting-agents.md](SCOPE-acting-agents.md) | **What AmberTheory is for.** Agents that act, not only read: where each part runs, why every action goes through the Linux lease, how a secret lives for one step, and the order of work. Roadmap P5 tracks it. |
| [AYA.md](AYA.md) | Whether to replace `libbpf-rs` with Aya: what it would give and cost, the 2026-10-11 decision (not now), and the loader-only trial to run when the daemon is packaged for Linux hosts. A plan, not a claim. |
| [audits/2026-10-10-desktop-substrate.md](audits/2026-10-10-desktop-substrate.md) | Local 5.0 verification, the remaining live proof and the exact external-data scope awaiting approval. |
| [ROADMAP.md](ROADMAP.md) | **The status record.** Every open item, who can do it, what "done" means, and the evidence for its current state — checked against the tree, not carried forward from older plans. |
| [RUNBOOK-human-steps.md](RUNBOOK-human-steps.md) | What only a human can do — the `sudo` steps, the SDK installs, the reboots. Nothing in it is open right now — Part 0, the .NET 10 SDK, closed 2026-09-09. |
| [GUIDE-operator.md](GUIDE-operator.md) | For the operator, after the 2026-09-20 substrate audit: what changed and why, a reading order for the Linux side, and the root steps that are theirs, with commands and expected output. |
| [audits/2026-09-23-status-gate-and-gap-analysis.md](audits/2026-09-23-status-gate-and-gap-analysis.md) | The five-layer status gate read out of the tree at `40caaa0` — sandbox, telemetry, state machine, auth broker, audit trail — with the top three critical-path fixes, the pragmatism-versus-decoupling verdict, and the minimal demonstration set for an external evaluator. |
| [audits/2026-09-20-substrate-hardening.md](audits/2026-09-20-substrate-hardening.md) | The five weaknesses of the Linux lease after the audit — deny-list not jail, UDP unpoliced, nothing survives the daemon, the shared secret, the unproven record change — with a recommendation, an order and a proof for each. Feeds P2 of the plan. |

## How the code is put together

Reference, not plan: these describe the tree as it is, and are corrected when the code moves.

| Document | What it is |
| --- | --- |
| [CONTEXT.md](CONTEXT.md) | **Start here to change the code.** What AmberTheory is for, where it stands, the rules this repository holds itself to, its vocabulary, and the traps. |
| [ARCHITECTURE.md](ARCHITECTURE.md) | The map: which layer enforces each boundary, how the two hosts differ, the life of a mission, and what is built but not wired. |
| [ARCHITECTURE-control-plane.md](ARCHITECTURE-control-plane.md) | Core, Network and Data: the 1:1:1 template, the mission pipeline, the model leg, the engines that compose missions, the ledger and memory. |
| [ARCHITECTURE-windows-substrate.md](ARCHITECTURE-windows-substrate.md) | What a Windows sensor process experiences — jail, job object, restricted token, AppContainer — and which apply when. |
| [ARCHITECTURE-linux-substrate.md](ARCHITECTURE-linux-substrate.md) | The BPF-LSM lease, the `ambertheory-agent` daemon, the bridge on Windows, who authors a lease, and the evidence behind it. |
| [ARCHITECTURE-agent-surface.md](ARCHITECTURE-agent-surface.md) | How an external agent gets in: `ambertheory-mcp`, the LangGraph adapter, the Copilot / Semantic Kernel adapter. |
| [AGENT-MANIFEST-BINDING.md](AGENT-MANIFEST-BINDING.md) | Reviewed manifest import, immutable tool/version binding and its dated MCP/kernel proof boundaries. |
| [A2A-TEMPLATE-BRIDGE.md](A2A-TEMPLATE-BRIDGE.md) | Local authenticated A2A requests mapped to approved template leases; 52-check packaged proof, caller isolation, replay and the remaining federation/cancellation limits. |
| [SCHEMA.md](SCHEMA.md) | The lease's three contracts: BPF map keys and the ring-buffer record byte for byte, the protocol 3 frames and proofs, and the C# records they map to — with what the protocol does not promise. Added 2026-09-20. |
| [RUNBOOK.md](RUNBOOK.md) | What a kernel and a guest need for the daemon to enforce, copy-paste setup for WSL2, the installed unit, and where a developer's shortcuts diverge from a hardened deployment. Added 2026-09-20. |
| [MODULE_INFO.md](MODULE_INFO.md) | Every buildable unit: target, references, packages, what it owns, its tests, and whether it ships. |

## Prospect-facing

Machine-checked: `DocumentationDriftTests` reads every non-`PLAN-` file in this directory and fails
the build if one promises latency the benchmark did not measure, or links to a path that does not
exist. Write accordingly.

| Document | Audience | Status |
| --- | --- | --- |
| [AmberTheory-Field-Guide.html](AmberTheory-Field-Guide.html) | Someone learning what AmberTheory does, from zero | **Current, and the source of truth** for [TUTORIAL.md](TUTORIAL.md) and the published artifact. Change this one first, then re-sync the other two. |
| [TUTORIAL.md](TUTORIAL.md) | Same reader, in the repo | Derived from the Field Guide. Do not edit independently. |

## The record — audits, and why they stay

These are dated findings, not plans. Every `Fnn` and `AG-Fnn` cited anywhere in this repository
resolves to one of the first two, so deleting them would orphan the identifiers that the code
comments, commit messages and the live plan all use.

| Document | What it holds |
| --- | --- |
| [audits/2026-09-04-clinical-audit.md](audits/2026-09-04-clinical-audit.md) | Findings `F01`–`F24`. The origin of the numbering. |
| [audits/2026-09-05-antigravity-deep-audit.md](audits/2026-09-05-antigravity-deep-audit.md) | Findings `AG-F01`–`AG-F08`, from a second agent auditing the same tree. |
| [audits/2026-09-04-roadmap.md](audits/2026-09-04-roadmap.md) | **Superseded as a plan.** Retained for the work-package → F-number map and the six-group evidence contract that P3's run record fills in. |
| [audits/WAVE-PLAN.md](audits/WAVE-PLAN.md) | What each remediation wave contained and which commit closed it. Waves 1–4 done; Wave 5 open behind the runtime floor. |

## Moved out of the repository 2026-10-14

The operator's business documents, to the untracked `private/docs/`, keeping their paths. They are
plans, positioning, coursework and handoffs between agents, written for us rather than for a reader
of this tree, and the operator decided they do not belong in a public one. Git history still holds
every version published before this date.

The technical record stays: the clinical, antigravity, claims, substrate and status audits, the
evidence they cite, and every reference document above. Where a document here linked to a moved
one, it now says what the claim was and that the file moved.

| Moved | What it was |
| --- | --- |
| `audits/2026-09-09-oem-subtraction-plan.md` | The plan of record: phases P0–P3, the monetization argument, the term-sheet defects. |
| `audits/2026-09-05-orchestration-plan.md` | The orchestration strategy: the verifiable run record before connector breadth. |
| `audits/2026-09-04-competition-and-scope.md` | The positioning corrections, and the contradiction table that forced the F15/F17 decision. |
| `END-GOAL.md` | The destination: AmberTheory as a kit you mount and unmount. A design, never a claim. |
| `DAEMON-PRODUCT-PLAN.md` | The 2026-10-10 daemon priorities and acceptance gates, including a licensed Linux service. |
| `BRIEF-technical-one-pager.md` | The prospect-facing one-pager. |
| `...AmberTheory-Enterprise-Executive-Brief.md` | Long-form positioning for a direct enterprise buyer. |
| `...ARCHITECTURAL-BREAKTHROUGHS.md` | The lineage brief: what AmberTheory builds on and what it adds. |
| `...EXECUTIVE_STATUS_TEMPLATE.md`, `...RFC_TEMPLATE.md` | The two governance templates. |
| `HANDOFF-caller-identity.md`, `HANDOFF-community-exposure.md`, `HANDOFF-community-feedback-survey.md`, `...HANDOFF-first-remediation.md` | Handoffs between agents. The caller-identity threat model the 2.4 handoff assumed stays in [THREAT-MODEL.md](THREAT-MODEL.md). |
| `course/` (16 files), `textbook/` (15 files) | The ten-week systems and cybersecurity course, and the textbook. |

## Moved out of the repository 2026-10-01

Four documents, to the untracked `private/` at the repository root. Not finished and not superseded
— the distinction this directory draws elsewhere does not apply. They are internal commercial
material whose cost of being read by the wrong person is higher than its value to anyone reading
this tree: a prospect who finds the price ladder learns the floor before the first call, and a
competitor who finds the segment ordering learns the plan. Everything in this directory is written
for a reader who is not us; these three were not.

The engineering reasoning that cited them stays here. Where a link pointed at one, the citing
document now says what the claim was and where the file went, so nothing silently dangles.

| Moved | Why it is not in a public tree |
| --- | --- |
| `TARGETS-cold-outreach.md` | A working prospect list with the segments ordered by speed-to-cash, where to source each, and the honest caveats to carry into a call — including which claim not to make to a regulated buyer. Headed `INTERNAL` from the day it was written. |
| `PLATTEN-INDUSTRIES-MASTER-PROPOSAL.md` | The full price ladder — per seat, per endpoint, MSP wholesale, sovereign bands, add-on packs, hourly rate — and the ROI model that, worked honestly, does not close at list price. Both are load-bearing internally and neither survives contact with a buyer. |
| `PITCH-Microsoft-CorpDev-Copilot-Safety.md` | A brief addressed to one named company's corporate development group, built around that company's own revenue lines. Marked a byproduct rather than a path since 2026-09-09; publishing it tells every other reader the author is shopping. |
| `IDEAS.md` | The idea ledger, and the reason moving the master proposal alone would have been theatre: it carries the same price ladder, the same ROI figure the competition audit refutes, and a valuation comp. Its §5 feature backlog went with it — a list of what is not built yet is its own kind of signal. |

## Removed 2026-09-09

Five build plans for work that has since shipped. Git has them —
`git log --diff-filter=D --name-only -- docs/` finds the commit.

| Removed | Why |
| --- | --- |
| `PLAN-kernel-substrate.md` | Opened with "there is no Rust, no eBPF, no vsock, no WSL code." All four now exist and are proven under root. |
| `PLAN-agent-trust-layer.md` | Eight phases productizing the substrate. Phases 0, 1, 2 and 6 shipped; 3, 4 and 7 are now P2, P3 and §7 of the live plan. Its successor already recorded that it stated falsehoods about the tree. |
| `PLAN-substrate-completion.md` | Two of four gates closed — the transport ambiguity settled by deleting `proto/`, kernel evidence machine-checked. Windows egress is not closed: 33 of 49 catalog templates run network-denied and 16 keep a network stack — see [the roadmap](ROADMAP.md). This row said "closed", then "half closed, four templates", until 2026-09-11. First-run provisioning moved to P1. |
| `PLAN-versatility-paths.md` | Both paths built: `WorkflowSynthesizerEngine` for Path A, `ambertheory-mcp` for Path B. |
| `AGENT-BUILD-BRIEF.md` | A seed prompt for a session that would build the kernel substrate. That substrate is built, and its "ground truth already established" block had gone stale in the dangerous direction. |

---

## Documents that are not in this directory

| Where | What |
| --- | --- |
| [`../native/ambertheory-agent/SUPPORTED_POLICY.md`](../native/ambertheory-agent/SUPPORTED_POLICY.md) | What a lease actually enforces, what the daemon refuses, and what is reachable and not claimed. The most load-bearing document in the repository, and the one to attach to any commercial conversation. |
| [`../README.md`](../README.md) | The repository's own front page. Test-bound: claims about kernel enforcement are checked against the hash of the BPF source that ships. |
| [`../scope.md`](../scope.md) | Early scope capture. Historical; the competition audit that reconciled it against the tree moved to the untracked `private/` on 2026-10-14. Its companion idea ledger moved to the untracked `private/` on 2026-10-01 — see the row below. |
