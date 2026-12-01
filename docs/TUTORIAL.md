<!-- DERIVED FILE - do not edit. Generated from docs/AmberTheory-Field-Guide.html,
     which is the source of truth and the page published to readers. To change this file,
     edit that one and run:  AMBERTHEORY_SYNC_TUTORIAL=1 dotnet test --filter TheTutorial_IsTheFieldGuideAsMarkdown -->

# The AmberTheory Field Guide

*Formerly SPLAT: Sandboxed Process Lease & Agent Telemetry - A plain-English guide.*

AmberTheory is a Windows app that puts AI helpers to work on your computer — inside **locked rooms the operating system enforces**, so even a misbehaving AI can't touch what you didn't hand it. This guide explains everything, no jargon required.

*Platten Industries · reflects the app as of September 2026*

---

## Part 1 — Why "just trust the AI" doesn't work

AI assistants have become good enough to actually *do* things: run diagnostics, dig through logs, fix settings, build and publish things. That's genuinely useful — and genuinely dangerous, because to do work on your computer, an AI needs the same thing any worker needs: access.

Think of it like hiring a contractor to fix your kitchen sink. Today's common approach to AI safety amounts to a sticky note on the bedroom door that says *"please don't go in here."* The contractor is polite, so it usually works. But "usually" is carrying a lot of weight — because AI agents can be tricked.

The trick has a name: **prompt injection**. If your AI helper reads a web page, an email, or a file that contains hidden instructions — like someone slipping your contractor a forged note that says *"the homeowner said to also grab the jewelry"* — the AI can be talked into doing things you never asked for. Every safety approach that relies on the AI's good behavior fails at exactly this moment, because the AI's behavior is the thing that got hijacked.

> AmberTheory's answer: stop trying to keep the AI polite. **Lock the doors.** It doesn't claim to know when an AI has gone wrong — it makes sure that whatever the AI has become, it physically cannot act outside the small, fenced job it was given.

Engineers call this *blast-radius containment*. You don't prevent every spark; you make sure a spark can't burn down more than one small, fireproof room. And crucially, the locks aren't run by the AI or even by AmberTheory's own front end — they're enforced by Windows itself, at a level the AI can't reach, let alone argue with.

## Part 2 — Agents don't get trust. They get a lease.

The core concept in AmberTheory is the **lease**. When an AI agent gets a job, it doesn't receive the keys to your computer — it receives something more like a visitor badge at a secure facility: valid for one task, for a limited time, opening exactly one workshop door, with a hard cap on how much power and material it can use. When the task ends, the badge dies.

Every job in AmberTheory follows a strict rule the project calls **1:1:1** — one task template gets exactly *one* AI model, *one* pre-approved tool it may run, and at most *one* internet address it may talk to. Not "a browser." Not "the internet." One tool, one destination, spelled out in advance. One in six tools gets no network at all; Part 7 is exact about why it is not more, because the reason matters more than the number.

Here's what one leased job looks like from the outside in:

```
┌─ Ring 5 · The ledger — every action inside is written to a tamper-evident logbook ───────────────────────────────────┐
│ ┌─ Ring 4 · The phone — one in six tools gets no network at all; on Windows, the rest are not held to one address ─┐ │
│ │ ┌─ Ring 3 · The censor — outgoing text is scrubbed of passwords & secrets first ──────┐                          │ │
│ │ │ ┌─ Ring 2 · The visitor badge — admin rights stripped before the work starts ─────┐ │                          │ │
│ │ │ │ ┌─ Ring 1 · The room — its own fenced folder, with hard caps on memory & CPU ─┐ │ │                          │ │
│ │ │ │ │ THE AGENT'S TOOL                                                            │ │ │                          │ │
│ │ │ │ │ (started frozen — the locks attach before it runs its first instruction)    │ │ │                          │ │
│ │ │ │ └─────────────────────────────────────────────────────────────────────────────┘ │ │                          │ │
│ │ │ └─────────────────────────────────────────────────────────────────────────────────┘ │                          │ │
│ │ └─────────────────────────────────────────────────────────────────────────────────────┘                          │ │
│ └──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

*Most of the rings aren't AmberTheory asking nicely — rings 1 and 2 are enforced by the Windows kernel's own object system, and so is ring 4 where a tool gets no network at all; the censor and the logbook are AmberTheory's own code. The tool is spawned *suspended* (frozen) so every ring is locked in place before it ever wakes up.*

## Part 3 — Meet your agent squad

AmberTheory ships with a squad of specialist agents — each one a bundle of a reasoning AI, one dedicated tool, and one approved destination, pre-configured for a specific kind of problem. The four you'll meet first:

- **Atlas-Net** (Network) — Chases down Wi-Fi drops, slow internet, DNS delays, and strange programs listening on your network.
- **Sentinel-SecOps** (Security) — Hunts brute-force login attacks and surges of failed sign-ins that suggest someone's trying to get in.
- **Titan-SysOps** (Storage) — Watches disk space, finds bloated caches and clutter, and points at what's safe to clean up.
- **Aegis-Endpoint** (Compliance) — Checks that Microsoft Defender is on, virus signatures are fresh, and secure connections are configured right.

Behind them sits a catalog of **61 specialists** covering networking, identity, endpoint security, system operations, and compliance — plus a newer *Autonomous Operations* wing with agents that build and deploy websites, draft multi-platform marketing campaigns, and vet grant eligibility before drafting the application paperwork — all under the same leash as everyone else. Twelve of the sixty-one use Linux: their tool runs inside the WSL2 guest under the kernel lease, the deepest lock AmberTheory has, rather than in a Windows workshop. For bigger jobs, **Project Studio** chains up to six agents in a fixed order, and even the notes they pass to each other are filtered for secrets first. No free-for-all swarms, no infinite loops — by design.

### Wait — is AmberTheory an agent builder, or a containment zone?

Both, and the order matters. AmberTheory is built so agents can act on the real world: register a webhook, configure an OAuth app, change a repository. The difference is that the hands and the keys belong to different parties. The model does its reasoning outside. Every action runs as one declared step inside a kernel lease. The lease's network is pinned to the exact hosts that step named, its secret is handed in by a root-only broker and is gone when the lease ends, and its result ends in a signed record of what changed.

> A prompt-injected model can ask for anything; it can only get what the step declared.

**What is proven and what is not:** the lease, its egress pin and the secret broker are proven under root. Handing that broker a secret from the Windows vault, and actions against outside platforms, are the next phase on the roadmap, not shipped yet. What AmberTheory won't do is drive a logged-in browser across arbitrary sites. A web page talks to more hosts than anyone can pin, so AmberTheory goes through a platform's API, where the destination is known in advance.

**How AmberTheory runs native tasks:** When a specialist runs a task (such as inspecting local event logs, diagnosing network drops, or auditing OAuth configurations), it runs a single pre-vetted tool inside an OS-enforced sandbox. Privileges are stripped, each tool works in its own fenced folder, DLP scrubs secrets, and one in six specialists runs with no network at all — the glossary entry for network denial says why it is not more, and it is not a comfortable answer. It audits, diagnoses, and drafts — it never roams the web unchecked.

**Locked rooms for external agents:** If you use external general agents (like Claude Code, Cursor, or LangGraph) that need to run commands or manipulate files, they plug into AmberTheory via `ambertheory-mcp`. The external agent provides the reasoning; AmberTheory provides the bouncer, ensuring out-of-bounds actions die before touching your system.

## Part 4 — What actually happens when you press the button

Say you open AmberTheory and type: *"My internet keeps cutting out during video calls."* Here's the whole journey, in order:

1. **The Brain reads your goal** — AmberTheory's reasoning layer — the Agent Brain — takes your plain-English sentence and breaks it into concrete, testable questions: is it Wi-Fi? DNS? Something hogging the connection?
2. **It checks its memory** — A local memory index (stored on your machine, not in the cloud) recalls similar past incidents — "this looks like the DNS problem from March" — to aim the investigation.
3. **It forms hypotheses and picks specialists** — Each suspicion becomes a hypothesis assigned to a matching specialist template — likely Atlas-Net here. Each hypothesis will be confirmed or refuted with real evidence, never vibes.
4. **The tool starts frozen** — The specialist's one allowed tool is launched *suspended* — created but not yet running — while the sandbox clamps on: memory and CPU caps, admin rights stripped, folder jail sealed. Only then is it thawed.
5. **Evidence is gathered inside the rings** — The tool runs its diagnostic and produces raw output, under hard caps on memory and CPU. One in six tools also runs with no network at all; the rest run with your ordinary, non-admin rights. Either way the tool and its command were written into the template in advance — that, rather than the count, is why an AI cannot turn a checkup into something else.
6. **The censor scrubs the output** — Before one byte leaves your machine, a data-loss-prevention filter masks passwords, keys, tokens, email addresses, card and social-security patterns — in memory, before transmission.
7. **The AI reasons over clean evidence** — The scrubbed evidence travels down the single approved line to the reasoning model (Claude or Gemini — whichever key you connected), which interprets it and streams its thinking back live.
8. **You get a verdict in plain English** — A clear status — healthy, warning, or critical — with findings that cite the actual evidence. A template can also offer fixes. Each is labeled with its risk and runs only when you click it, and only if it says how to check that it worked: the verdict is that check's answer, not the program's own say-so. A fix can carry an undo, checked the same way, though nothing yet requires a risky fix to have one. None of the templates that ship today offers a fix yet.
9. **Everything lands in the ledger** — Every step — every command, argument, and result — is sealed into a cryptographic logbook. More on why that matters below.

## Part 5 — A map of the app, screen by screen

| Screen | What you use it for |
| --- | --- |
| Quick Diagnostician | The home screen. Big friendly tiles for one-click checkups, plus a box where you type any problem in your own words and let the Brain run with it. |
| Welcome | The three-step setup wizard: meet the squad, paste one AI key, launch. Takes about two minutes. |
| Live Mission Monitor | Watch missions run in real time — the agent's reasoning streams in as it works. |
| Template Catalog | Browse all 61 specialists, see exactly what tool and destination each one is allowed, and launch them directly. |
| Project Studio | Chain up to six agents into a staged project — investigate, then verify, then summarize — with filtered hand-offs between stages. |
| Security Audit | Read the tamper-evident ledger: every action ever taken, verifiable, in one place. |
| Memory | Search past incidents by the words they share — "printer broke" finds the missions that mention printers. |
| Jail Inspector | Look inside the sandboxes themselves: see the fenced folders and locks each mission ran under. |
| Settings | Manage your AI keys (encrypted by Windows), providers, and app preferences. |

## Part 6 — A logbook built to show tampering

Every action in AmberTheory — every command an agent ran, every argument it used, every fix it applied — is written to an audit ledger. But it's not an ordinary log file, because ordinary log files can be edited after the fact.

AmberTheory's ledger works like a logbook where every page's ink is chemically bonded to the page before it. Each entry includes a cryptographic fingerprint of the previous entry, forming a chain. Change any historical record — even one character — and every fingerprint after it stops matching. There is a catch worth knowing: someone who can edit the logbook file could also redo every fingerprint after their change, and the chain alone would not notice. That is what a key is for. Give AmberTheory a key — a small secret file that you keep — and every fingerprint is made with it, so nobody without that file can redo them. Setting one up is a single command in the runbook. Keep the file where only you can reach it, because whoever holds it holds that power too.

With a key, that's the difference between "we log everything" and "we can **prove** nobody without the key rewrote history." If you ever need to answer *what exactly did the AI do to my machine?* — the answer is in the ledger. The one thing even a keyed chain can't see on its own is its newest pages being torn out, and the wax seal on every answer (Part 9) is what catches that.

There is a second kind of receipt, for one job at a time. Ask for a **run record** and AmberTheory writes a small folder about that one job: what it was allowed to do — the exact tool and command line, the fenced folder it worked in, whether it had a phone at all — what it did, and every logbook page it wrote, each with a proof that it belongs with the others. Two scripts come in the folder, and either one checks the whole thing on a machine that has never heard of AmberTheory. Make a signing key once (the runbook's step 1.6) and the folder is signed with it, so whoever you hand it to can tell your records from someone else's; without a key the folder says plainly that it is unsigned, which means it shows its own pages agree and nothing about who wrote them.

## Part 7 — What's real today, and what isn't yet

AmberTheory's documentation makes a point of never blurring the line between built and planned. This guide keeps that promise:

- **Working today** — **The Windows containment system** — frozen starts, resource clamps, stripped privileges, folder jails. **The governance layer** — the 1:1:1 rule, the secret-scrubbing censor, the one-line-out firewall, the tamper-evident ledger, local memory. **The full app**, the 61-agent catalog, and a connector that lets other AI tools (like Claude Code or Python LangGraph agents) borrow AmberTheory's locked rooms, and that sets up the Linux guard itself with one command. Backed by an automated suite that runs on every change, all passing — the README carries the current count.
- **Being built** — **The Linux-side deep containment** — a guard that lives inside the Linux kernel itself and vetoes forbidden actions before they happen. **The proof run is now on record.** On a stock Microsoft kernel, the guard let through the one thing the job was allowed to do and refused the other three outright: reading the password file, calling an unapproved address, and running an unapproved program. The refusals came from the kernel, not from AmberTheory asking nicely. The service that routes work to that guard now runs too. It runs each tool as an ordinary user with no special rights, and a file that user could otherwise read was still refused, by the kernel rather than by AmberTheory's say-so. And the road in from outside is now on record too: a command sent by another AI tool through the connector travelled into that guard and was refused there, while the one command it was allowed to run went through in the same session. Since 24 September the app's **own** Linux specialists travel that road too: four catalog agents run inside the guard from the console and the connector alike, and the guard reports back what it held over each one. And those runs proved the guard as it stood on 15 September. It has been changed four times since, and none of the changes has been through the same test yet, so until the run is repeated the proof covers the older version.
- **Planned** — **Faster host-to-sandbox plumbing** and deeper multi-step autonomy — which agents only earn in places where kernel-level enforcement is switched on.

> One consequence of that gap is worth stating plainly, because it's new. The grant-discovery agent is the first specialist whose tool reaches the internet rather than only reading your own machine. Its one approved destination is declared in the template, written into the ledger, and compiled into the Linux kernel guard. On Windows the enforcement is coarser, and it is worth being exact about how, because the honest version is neither “locked” nor “wide open”: of the 61 agents in the catalog, 8 launch their tool with no network access whatsoever. That wall is real and the operating system holds it shut, not AmberTheory's good intentions — and each of those eight has been run inside the lock and outside it to show the lock does not change what it reports. As of 15 October, 15 run inside the Linux guest under the kernel lease itself, where executable paths and IPv4 destinations are compiled into each lease. Four inspect the guest without network; eleven fetch public sources using the compiled addresses while verifying the publisher's TLS certificate. (It was twelve: two were repaired - they had been reporting nothing inside the lock or out, so the lock looked harmless, and once they reported again it turned out to blind them - and two more left the catalog with the four templates retired on 2026-10-01.) It used to be 33, and that number was wrong in a way worth explaining, because it is the whole argument of this guide turned on its owner. The lock that takes the network away is not a lock on the phone line; it is a lock on the whole workshop, and it also cuts the tool off from the parts of Windows that answer questions about your machine. Run all 33 both ways and **21 of them answered differently inside** — three returned nothing at all while reporting success, which an AI reads as “nothing found”. So those agents now keep a network connection they never use, because an agent that works and never dials is worth more than an agent that is sealed and blind. For the 38 with a connection, Windows enforces *whether* a tool may reach the network but never *where* it may go; the real protection for those is that the tool and its command line were written into the template in advance, so there is nothing for a hijacked AI to redirect. Zero of them genuinely want the internet on Windows. RARE's consumer catalog, review and offer sensors now read Apple's public pages through Linux leases, using addresses resolved at admission and verifying the publisher's TLS certificate. The grant collector, six source probes and trends brief run inside Linux leases instead. All of them make read-only public-data requests without credentials. Live acceptance evidence is tracked in roadmap 5.0. Every grant agent stops at a draft for you to review — none of them can submit an application.

## Part 8 — Your first five minutes

AmberTheory runs on Windows 11. On first launch, the Welcome wizard walks you through three steps: meet the agent squad, connect one AI key, go.

The one thing you need is an API key from Anthropic (starts with *sk-ant-*) or Google Gemini (starts with *AIza*) — that's the reasoning brain your agents will think with. Paste it once; AmberTheory verifies it live, figures out which provider it belongs to, and locks it in Windows' own encrypted vault. It never sits on disk in readable form. One wrinkle worth knowing, because the error message is not obvious: an Anthropic key made at the organisation level rather than inside a workspace is refused with “this API key is not scoped to a workspace”, and AmberTheory shows that refusal word for word rather than inventing an answer. Make the key inside a workspace and it works.

Then head to the Quick Diagnostician: tap a tile for a one-click checkup, or type what's bothering you — *"my laptop fan won't stop"*, *"is someone trying to log into my PC?"* — and watch the squad go to work. Every finding comes back in plain English, every suggested fix has a clearly labeled risk level, and nothing runs until you click it.

And if you're the type who wants to see the machinery: the Live Mission Monitor shows the reasoning as it streams, the Jail Inspector shows the locked rooms, and the Security Audit screen shows the receipts. Nothing in AmberTheory is a black box — that's rather the point.

## Part 9 — Plugging other AIs into the same cage

AmberTheory's locked rooms aren't just for AmberTheory's own agents. Any AI framework that speaks MCP — Claude Code, Microsoft Copilot, or a Python agent built with LangGraph — can send its work through the *ambertheory-mcp* connector. The outside AI keeps its own brain and its own plan; AmberTheory stays the bouncer. If a manipulated agent asks for something outside its lease, it isn't AmberTheory's *opinion* that says no — it's the same containment every native agent lives under.

### Getting it onto your machine

**It is one file.** `ambertheory-mcp.exe` ships self-contained: the machine running it needs no runtime installed, the database engine the logbook uses is packed inside the executable rather than laid beside it, and so is the Linux guard itself. `ambertheory-mcp provision --apply` puts that guard in place inside WSL — no programming tools to install, no copy of the source code — and names the two steps it will not take for you: installing WSL, and restarting it. It is published with a SHA-256 fingerprint, so you can check that the file you downloaded is the file that was built.

**Ask the machine what it can actually enforce, before you trust it with anything.** `ambertheory-mcp doctor` reports what this particular host will and will not hold: which kernel it is running, whether the in-kernel guard is loaded, whether the lease daemon answers, and whether it holds the token needed to speak to it. It serves nothing and creates nothing — it is a question, not a command — and it reports success *only* when a lease would genuinely reach the kernel. A machine that cannot contain anything says so out loud, instead of quietly serving tools that imply otherwise.

**You draw the fences, not the visiting AI.** Two options set the whole perimeter, and both belong to whoever starts the connector:

- **--workspace** (One folder) — The single directory the file tools may read or write. It has to exist already: the connector never creates it for you, because a fence you can conjure with a typo is not a fence. Left out, those tools are confined to a default directory instead — never to the whole disk.
- **--egress** (Which addresses) — The complete list of addresses the command tools may connect to, written as plain *address:port* entries. A visiting agent may ask for some of them, and is never given the rest. **Left out, those tools get no network at all** — the quiet default is the closed one.

> That last point is the argument of this whole guide in one line. The visiting AI never names the addresses it may reach. **The person starting the connector does**, before the agent has said a word — and an agent that asks for anything else is refused by the same plumbing that refuses AmberTheory's own specialists.

Two receipts make the partnership auditable, not just safe:

- **The case number** (Trace id) — An outside framework hands AmberTheory its own trace id with any request. AmberTheory writes it into the tamper-evident ledger — *after* the work ran, so the entry records the outcome too. Later, an auditor holding the outside tool's trace can find the exact kernel-side record of what really executed. Two notebooks, one case number.
- **The wax seal** (Audit anchor) — Every answer comes back stamped with the fingerprint of the ledger's newest page. Because each page is bonded to the one before it, that single stamp vouches for everything the request did. Save it with your checkpoint, and you can prove forever which history your answer was built on.

For Python folks there's a ready-made kit: the *ambertheory-langgraph* package turns AmberTheory's whole toolset — commands, diagnostics, investigations, the Brain, the crews — into LangGraph tools, forwarding the case number and catching the wax seal automatically.

## Appendix — Little glossary

- **Agent** — An AI worker with a job description: one reasoning model, one tool, one allowed destination.
- **Mission** — One agent doing one job once, inside its lease, from launch to plain-English verdict.
- **Template** — The recipe an agent is built from — which model, which tool, which destination, which questions it answers.
- **Lease** — The time-boxed, capped permission slip a mission runs under. Expires when the job ends.
- **Sandbox / jail** — The locked room: a fenced folder plus hard limits on memory, CPU, and privileges, enforced by Windows.
- **Prompt injection** — Tricking an AI by hiding instructions in something it reads. The forged note slipped to your contractor.
- **DLP (the censor)** — Data-loss prevention: the filter that masks passwords, keys, and personal numbers before anything leaves your machine.
- **Egress firewall** — The single approved phone line. Any attempt to call anywhere else is refused.
- **Network denial** — Stronger than the phone line: no phone at all. The tool runs in a Windows AppContainer with no network permission, so it cannot dial *any* number — not even by skipping the phone book and punching in an address directly. 8 of the 61 specialists get this, and each of the eight has been run both ways to show the lock does not change what it reports. It is not more than eight because this particular lock takes away more than the phone: it also cuts the tool off from the parts of Windows that answer questions about your machine. Thirty-eight specialists keep a phone they never use, because the alternative was an agent that quietly reported nothing. Zero more genuinely want the internet on Windows. RARE's three consumer sensors, the grant collector, six source probes and trends brief run inside Linux leases with pinned publisher addresses and verified TLS.
- **Run record** — The receipts for one job, in a folder you can hand to someone else: what that job was allowed to do, what it did, its logbook pages with proofs, and scripts that check them. Signed once you have made a signing key, and honest about being unsigned until then.
- **Audit ledger** — The chained, tamper-evident logbook of everything every agent ever did.
- **Remediation** — A fix a template can offer, run in its own sandbox. It runs only if it says how to check that it worked, and it can carry a rollback (undo), checked the same way, though nothing yet requires one. The shipped templates offer none yet.
- **Kernel** — The deepest layer of an operating system. When enforcement lives there, programs above it — including AIs — can't opt out.
- **MCP** — Model Context Protocol — the standard plug that lets outside AI tools request work through AmberTheory's containment instead of running loose.
- **Trace id** — A case number an outside AI framework hands over with a request, written into the ledger so both sides' records join on one value.
- **Audit anchor** — The wax seal on every answer: the ledger's newest fingerprint, vouching for the entire chain of records beneath it.

*AmberTheory · Platten Industries - Engineers wanted: the README has the full technical story*
