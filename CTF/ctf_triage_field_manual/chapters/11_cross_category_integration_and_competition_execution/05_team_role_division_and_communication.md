## Team Role Division and Communication

### Why Role Division Changes Triage Strategy

Solo triage is a single decision stream: one person, one branch at a time, full context held in one head. Team triage is fundamentally different — it's parallel search across multiple branches at once, which means the bottleneck shifts from "how fast can I decide" to "how fast can findings move between people without getting lost or duplicated." A team that just puts multiple people on the same challenge without dividing roles tends to perform worse than a well-organized solo player, because uncoordinated parallel effort produces duplicated work and conflicting partial findings rather than genuine speedup.

**Key Points**
- The unit of division should be category or challenge, not sub-steps within a single challenge — sub-step handoffs have high coordination overhead relative to their time savings
- A team's throughput is bounded by its worst communication habit, not its best solver's speed
- Role division should be loose and signal-driven, not rigid — the moment a category proves dry, reallocate rather than holding position

### Common Role Division Models

**Category specialists.** Each member owns one or two categories for the full event (e.g., one person on Crypto+Stego, one on Pwn+RE, one on Web+OSINT, one floating). This maximizes depth per person and minimizes context-switching cost, but risks stranding a specialist on a category with no unsolved challenges left while another category is oversubscribed.

**Challenge owners with a floater.** Each open challenge gets exactly one owner; a floating member (often the most broadly experienced) moves to whichever challenge is stuck longest or closest to a breakthrough. This adapts better to uneven challenge distribution than fixed specialization, but requires the floater to context-switch constantly, which has its own cost.

**Triage-then-assign.** At event start, the whole team spends a fixed window (commonly 15–30 minutes) doing first-pass triage across every open challenge — running baseline signal-gathering, not solving — then assigns owners based on what that pass revealed about difficulty and category fit. This front-loads coordination cost but produces better-informed assignments than guessing from challenge titles alone.

```mermaid
flowchart TD
    A[Event starts] --> B{Team size and challenge count}
    B -->|Few challenges, deep team| C[Category specialists]
    B -->|Many small challenges, uneven| D[Challenge owners plus floater]
    B -->|Challenge difficulty unclear at start| E[Triage-then-assign window]
    E --> F[15-30 min baseline triage, whole team]
    F --> G[Assign owners based on findings]
    C --> H[Reallocate when a category goes dry]
    D --> H
    G --> H
    H --> I[Continuous: floater or idle member moves to stuck-but-promising challenge]
```

[Inference] No single model is universally superior — the right choice depends on team size, challenge count, and how much challenge difficulty is knowable from the title/description alone, and teams often benefit from picking the model that matches this event's specific challenge set rather than defaulting to whatever worked last time.

### The Core Communication Problem: Status Without Noise

The hardest part of team CTF communication isn't transmitting findings — it's transmitting *status* cheaply enough that people update it constantly without it becoming a chore they skip under pressure. If updating status costs real effort, people stop doing it exactly when it matters most (mid-challenge, under time pressure), which is the opposite of when the team needs it least.

**Gotchas**
- A status update that requires switching context out of your terminal/browser to write a paragraph will get skipped during the exact moments status matters most
- "I'll update when I solve it" is a common but costly implicit policy — it means teammates get zero signal on partial progress and may duplicate work for the entire duration of a stuck challenge
- Voice-only coordination (no written trail) loses information the moment someone steps away or a new member needs to catch up mid-event

### A Low-Friction Status Protocol

A workable pattern is a single shared channel (text chat, shared doc, or dedicated bot) with a rigid, minimal-effort status line format that takes seconds to post — the format itself does the organizing work so no one has to compose prose.

```
[STATUS] <challenge> | <owner> | <state> | <one-line note>
```

Where `<state>` is one of a small fixed vocabulary:

```
CLAIMED    - starting triage, not yet confirmed category
TRIAGED    - category confirmed, branch identified
WORKING    - actively executing a specific approach
STUCK      - branch exhausted or blocked, needs input
SOLVED     - flag captured
ABANDONED  - deprioritized, open for reclaim
```

Example live feed:
```
[STATUS] pwn-200 | alice | CLAIMED | grabbing binary, running checksec
[STATUS] crypto-100 | bob | TRIAGED | RSA, small e, looks like Wiener's attack
[STATUS] web-150 | carol | WORKING | confirmed SQLi in login, extracting via UNION
[STATUS] pwn-200 | alice | STUCK | canary + NX + PIE all on, need ROP help
[STATUS] crypto-100 | bob | SOLVED | flag captured, writeup pending
[STATUS] pwn-200 | dave | CLAIMED | picking up alice's STUCK pwn-200
```

**Key Points**
- The fixed state vocabulary is what keeps this fast — no one has to decide how to phrase progress, only which of six words applies right now
- `STUCK` is the single most valuable state to post promptly and honestly — it's the trigger for the floater or a teammate to reallocate, and delaying it wastes team-wide time, not just the stuck person's
- `ABANDONED` matters as much as `SOLVED` — an unmarked abandoned challenge looks identical to a silently-in-progress one, and someone else may avoid picking it up assuming it's covered

### Handoff Protocol for STUCK Challenges

A `STUCK` status without a structured handoff tends to produce a rescuer who has to redo the stuck person's triage from scratch, because the only artifact of the first attempt was scattered chat messages. A brief structured handoff note — modeled directly on the scratch-capture template from personal cheat sheet maintenance — solves this at near-zero extra cost, since the stuck person was likely tracking most of this already.

```
[HANDOFF] <challenge>
signal: <what pointed you to this category/branch>
tried: <approaches attempted, in order, with outcome>
current-blocker: <the specific thing stopping progress>
artifacts: <files, scripts, partial output already produced — with paths/links>
```

Example:
```
[HANDOFF] pwn-200
signal: ELF, checksec shows canary+NX+PIE all enabled
tried:
  - basic stack overflow at read() in main -> confirmed offset is 72 bytes
  - tried naive ret2libc -> PIE breaks static offsets, no leak yet
current-blocker: need an info leak to defeat PIE before ROP chain is viable
artifacts: /shared/pwn-200/chal (binary), /shared/pwn-200/offset_confirm.py
```

This format lets the next person start from "here's the confirmed offset and the specific gap" instead of from zero, converting what would otherwise be a full re-triage into a continuation.

### Avoiding Duplicate Work

Duplicate work is the single most common team inefficiency, and it happens almost entirely because of missing or stale status, not because of bad luck. Two concrete mechanisms reduce it:

**Claim before you dig.** Post `CLAIMED` the moment you open a challenge, before you've done any real work — the cost of a wrong or wasted claim (a few seconds of chat noise) is far lower than the cost of two people independently triaging the same challenge for twenty minutes each.

**A visible challenge board.** A shared, at-a-glance view (spreadsheet, kanban board, or bot-maintained summary) showing every open challenge's current state and owner, updated automatically from the status feed where possible, so no one has to scroll chat history to answer "is anyone on this?"

```mermaid
flowchart LR
    A[Member opens a challenge] --> B{Check board: claimed?}
    B -->|Yes, active owner| C[Do not duplicate - offer help via chat instead]
    B -->|No, or ABANDONED| D[Post CLAIMED]
    D --> E[Work challenge]
    E --> F{Outcome}
    F -->|Solved| G[Post SOLVED, update board]
    F -->|Stuck| H[Post STUCK + HANDOFF note]
    F -->|Deprioritizing| I[Post ABANDONED, update board]
    H --> J[Floater or available member picks up via HANDOFF note]
```

### Sharing Artifacts, Not Just Status

Status text alone doesn't transmit the actual working state — scripts, partial decodes, and intermediate files need a shared location with a predictable structure, or they end up scattered across individual laptops and lost the moment someone has to hand off.

```
/shared/<challenge-slug>/
  chal                  # original artifact(s), untouched
  notes.md              # running notes, HANDOFF-format
  scripts/
    solve.py            # working exploit/solve script, even if partial
    exp_output.txt       # captured output from latest run
```

**Gotchas**
- Committing half-working exploit scripts without a note on what's confirmed-vs-guessed wastes a rescuer's time re-verifying assumptions that were already ruled out
- A shared folder with no naming convention becomes unsearchable within an hour under multiple people dropping files — enforce the `<challenge-slug>/` structure from the first claim, not after it's already messy
- Never overwrite another member's `solve.py` in place — copy to `solve_v2.py` or use version control, since a STUCK handoff followed by a silent overwrite can erase the exact detail (a confirmed offset, a working leak) that made the handoff valuable

### Communication Cadence: Sync vs. Async

**Key Points**
- Async (status feed, shared board) should carry the default load — it scales with team size and doesn't interrupt anyone's focus
- Sync (voice, huddle) should be reserved for genuine blockers that need real-time back-and-forth — a `STUCK` status that's sat unclaimed for a while, a scoring-relevant strategic call (which challenge to prioritize with limited time left), or onboarding a new solve angle that's hard to explain in text
- A recurring short sync (e.g., every 60–90 minutes) to review the board as a group catches problems — stale claims, duplicate effort, an oversubscribed category — that the async feed alone won't surface, since no one is obligated to proactively flag "hey, has anyone noticed X hasn't moved in an hour"

[Inference] The right sync cadence depends heavily on event duration and team size — a short sprint-format event may not have room for any scheduled sync at all, while a 48-hour event likely benefits from several, though the specific interval is a judgment call rather than a fixed rule.

### Getting Unstuck as a Team

**Getting Unstuck Checklist**
- If a challenge has been `STUCK` for a while with no reclaim, that's a signal for the floater (or a voluntary sync) to intervene — don't let `STUCK` silently age into `ABANDONED` without anyone noticing
- If the team is fully allocated but one category is clearly oversubscribed relative to open challenges in it, reallocate rather than leaving members idle on a saturated category "because that's their specialty"
- If handoffs keep failing because notes are too sparse to be useful, tighten the `[HANDOFF]` template requirement rather than abandoning structured handoffs altogether — the fix is usually enforcement, not format redesign
- If status updates are being skipped under pressure, the format is probably still too heavy — cut it down further before assuming the team just needs more discipline
- If two members converge on the same challenge independently despite the board, treat it as a board-visibility problem (is it actually being checked before claiming?) rather than a discipline problem alone

### Post-Event: Converting Team Findings Back Into Personal and Shared Libraries

Team communication artifacts — status feeds, handoff notes, shared solve scripts — are a rich source for the cheat sheet library maintenance discussed earlier, but only if someone deliberately harvests them; they don't self-organize into reusable entries. The `[HANDOFF]` format in particular maps almost directly onto the personal library's scratch-capture template, since both were designed to answer "what did we already try and what's the actual blocker."

$$\text{Team Throughput} \approx \sum_{i=1}^{n} S_i - D - C$$

Where $S_i$ is member $i$'s individual solving speed, $D$ is time lost to duplicated work, and $C$ is coordination overhead (status-writing, handoffs, syncs). [Speculation] This framing is a simplification more useful for intuition than for precise measurement, but it captures the core operational point of this topic: role division and communication protocol exist entirely to drive $D$ toward zero while keeping $C$ small enough that it doesn't eat the parallelism gain the team was assembled to capture in the first place.

### Sample Team Coordination Diagram

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 360">
  <text x="360" y="28" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">Team Status Flow (svg_diagram)</text>

  <rect x="20" y="60" width="150" height="55" rx="8" fill="#e8f0fe" stroke="#4285f4" stroke-width="2" />
  <text x="95" y="92" text-anchor="middle" font-size="12" fill="#1a1a1a">Member claims</text>

  <rect x="20" y="150" width="150" height="55" rx="8" fill="#e6f4ea" stroke="#34a853" stroke-width="2" />
  <text x="95" y="182" text-anchor="middle" font-size="12" fill="#1a1a1a">Works, posts state</text>

  <rect x="20" y="240" width="150" height="55" rx="8" fill="#fef7e0" stroke="#fbbc04" stroke-width="2" />
  <text x="95" y="272" text-anchor="middle" font-size="12" fill="#1a1a1a">SOLVED or STUCK</text>

  <rect x="290" y="60" width="150" height="255" rx="8" fill="#f1f3f4" stroke="#5f6368" stroke-width="2" />
  <text x="365" y="90" text-anchor="middle" font-size="13" fill="#1a1a1a">Shared Board</text>
  <text x="365" y="112" text-anchor="middle" font-size="10" fill="#555">/shared/challenge/</text>
  <text x="365" y="130" text-anchor="middle" font-size="10" fill="#555">status feed</text>
  <text x="365" y="148" text-anchor="middle" font-size="10" fill="#555">HANDOFF notes</text>
  <text x="365" y="180" text-anchor="middle" font-size="10" fill="#555">visible to all</text>
  <text x="365" y="198" text-anchor="middle" font-size="10" fill="#555">members at</text>
  <text x="365" y="216" text-anchor="middle" font-size="10" fill="#555">a glance</text>

  <rect x="550" y="60" width="150" height="55" rx="8" fill="#fce8e6" stroke="#ea4335" stroke-width="2" />
  <text x="625" y="92" text-anchor="middle" font-size="12" fill="#1a1a1a">Floater checks board</text>

  <rect x="550" y="150" width="150" height="55" rx="8" fill="#e8f0fe" stroke="#4285f4" stroke-width="2" />
  <text x="625" y="182" text-anchor="middle" font-size="12" fill="#1a1a1a">Picks up HANDOFF</text>

  <rect x="550" y="240" width="150" height="55" rx="8" fill="#e6f4ea" stroke="#34a853" stroke-width="2" />
  <text x="625" y="272" text-anchor="middle" font-size="12" fill="#1a1a1a">Post-event: harvest to library</text>

  <line x1="170" y1="87" x2="290" y2="87" stroke="#333" stroke-width="2" marker-end="url(#arrow3)" />
  <line x1="95" y1="115" x2="95" y2="150" stroke="#333" stroke-width="2" marker-end="url(#arrow3)" />
  <line x1="170" y1="177" x2="290" y2="140" stroke="#333" stroke-width="2" marker-end="url(#arrow3)" />
  <line x1="95" y1="205" x2="95" y2="240" stroke="#333" stroke-width="2" marker-end="url(#arrow3)" />
  <line x1="170" y1="267" x2="290" y2="200" stroke="#333" stroke-width="2" marker-end="url(#arrow3)" />
  <line x1="440" y1="87" x2="550" y2="87" stroke="#333" stroke-width="2" marker-end="url(#arrow3)" />
  <line x1="625" y1="115" x2="625" y2="150" stroke="#333" stroke-width="2" marker-end="url(#arrow3)" />
  <line x1="625" y1="205" x2="625" y2="240" stroke="#333" stroke-width="2" marker-end="url(#arrow3)" />
  <line x1="550" y1="267" x2="440" y2="200" stroke="#333" stroke-width="2" marker-end="url(#arrow3)" />

  </svg>

### Related Topics

- Post-Mortem Writeups: Converting a Solved Challenge into a Reusable Entry
- Time-Boxing and the Abandon Threshold for Stuck Branches
- Scoring Strategy: Prioritizing Challenges by Points-per-Expected-Minute Under Time Pressure
- Onboarding New Team Members Into Shared Cheat Sheet and Handoff Conventions
- Designing a Bot-Maintained Status Board for Real-Time Team Visibility