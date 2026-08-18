## Post Competition Review and Skill Gap Analysis

### Why Post-Competition Review Is a Separate Step From Post-Mortem Writeups

A per-challenge post-mortem writeup captures what happened on one specific challenge — signal, branches tried, the winning move. Post-competition review operates one level up: it looks across the *entire event* to find patterns a single writeup can't reveal on its own — which categories consistently cost more time than they should, which tools kept coming up as gaps, whether team coordination broke down in a repeatable way. Skipping this step means every event's lessons stay trapped in isolated challenge notes instead of accumulating into a trajectory of actual improvement.

**Key Points**
- Individual writeups answer "what happened on this challenge"; review answers "what does this event, taken as a whole, tell me about my trajectory"
- Review should happen once per event, ideally within a few days while memory and the status/handoff logs are still fresh, not batched across multiple events
- The output of review is a small set of concrete, prioritized action items — not a long reflective narrative that never gets acted on

### The Review Inputs

Review draws on artifacts that should already exist if earlier practices were followed, which is why review works best as the capstone of the whole workflow rather than a standalone habit.

```mermaid
flowchart TD
    A[Scratch notes per challenge] --> E[Post-competition review]
    B[STATUS feed history] --> E
    C[HANDOFF notes] --> E
    D[Final scoreboard: solved/unsolved/points/time] --> E
    E --> F[Category performance analysis]
    E --> G[Time-sink pattern analysis]
    E --> H[Tool/automation gap analysis]
    E --> I[Team coordination analysis]
    F --> J[Prioritized action items]
    G --> J
    H --> J
    I --> J
    J --> K[Feed into cheat sheet library, bootstrap.sh, team protocol]
```

If any of these inputs is missing — no scratch notes were kept, the status feed wasn't used consistently — that gap is itself a finding: it means the in-competition habits from earlier topics weren't actually followed, and that's worth flagging before the substantive review even starts.

### Category Performance Analysis

The most direct signal available is the final scoreboard breakdown: which categories you solved quickly, which you solved slowly, which you didn't touch or didn't finish. This is quantitative and hard to argue with, unlike memory of how a challenge "felt."

A simple table works better here than prose, since the goal is scanning for outliers:

| Category | Solved | Attempted, unsolved | Avg. time-to-solve | Notes |
|---|---|---|---|---|
| Crypto | 3 | 0 | 25 min | Fast — cheat sheet entries fired reliably |
| Web | 2 | 1 | 55 min | SSRF challenge stalled, no entry existed |
| Pwn | 1 | 2 | 90 min | Heap challenges both stalled |
| Forensics | 4 | 0 | 15 min | Consistently fast, well-covered |
| OSINT | 1 | 1 | 40 min | Reverse image search dead-ended |

**Key Points**
- A category with consistently low time-to-solve across multiple events is evidence the cheat sheet coverage and instinct for that category are solid — that's confirmation to leave it mostly alone, not a call to over-invest further
- A category with a wide spread (some challenges fast, some very slow) points to a *specific subtype gap* within the category rather than a category-wide weakness — the fix is narrower than "study more Pwn," it's "study heap exploitation specifically"
- A category that's consistently attempted-but-unsolved across multiple events, not just one, is the strongest signal in this whole analysis — one bad event is noise, a repeated pattern is a real gap

### Distinguishing Knowledge Gaps From Execution Gaps

Not every stall has the same root cause, and the fix differs sharply depending on which kind it is. This is the most important distinction the whole review makes, because misdiagnosing a gap leads to the wrong kind of practice afterward.

**Knowledge gap**: you didn't know the technique existed, or didn't recognize the signal that pointed to it. Evidence: scratch notes show you never identified the right branch at all, or identified it very late after trying unrelated approaches first.

**Execution gap**: you correctly identified the right approach quickly but were slow or made errors implementing it — wrong tool flags, script bugs, syntax fumbling. Evidence: scratch notes show early correct triage but a long gap between "identified approach" and "approach working."

**Coverage gap**: you knew the technique and executed correctly, but had no cheat sheet entry for it, so you spent time reconstructing commands from memory or documentation you'd normally have pre-verified. Evidence: the solve worked using the right approach, but took noticeably longer than similar past solves in that subtype.

```mermaid
flowchart TD
    A[Challenge took longer than expected] --> B{When was the right branch identified?}
    B -->|Late or never| C[Knowledge gap]
    B -->|Early| D{Was the implementation slow/buggy?}
    D -->|Yes| E[Execution gap]
    D -->|No, just no reference material| F[Coverage gap]
    C --> G[Study/practice that subtype specifically]
    E --> H[Drill the specific tool/script until fluent]
    F --> I[Add a cheat sheet entry now, verified]
```

**Gotchas**
- Knowledge gaps and execution gaps get confused easily in hindsight, because both produce the same symptom (a slow solve) — the scratch notes' timestamped sequence of "tried X, tried Y, worked Z" is what actually disambiguates them, which is another reason live scratch capture during competition matters more than it seems to in the moment
- Treating an execution gap as a knowledge gap wastes study time relearning theory you already had; treating a knowledge gap as an execution gap means drilling tool fluency for an approach you wouldn't have thought to reach for anyway
- A coverage gap is the cheapest to fix and the easiest to miss, because the challenge still got solved — it's tempting to only review unsolved challenges, but slow solves on solved challenges often hide the most actionable coverage gaps

### Tool and Automation Gap Analysis

Cross-reference every point in the event where a tool was missing, misbehaved, or a script from the automation layer didn't cover a needed check, against the bootstrap and triage script topics covered earlier.

```
[GAP LOG - post-event]
- ropper not installed on competition VM; had to install live, cost ~8 min -> add to bootstrap.sh TOOLS array
- web_triage.sh didn't check for GraphQL endpoints; SSRF challenge used one, missed on first pass -> add /graphql to common-paths probe list
- zsteg version on venue machine defaulted to different bit-order than home setup, cost ~15 min of confusion -> pin version in stego cheat sheet entry, verify at next bootstrap run
- no existing script for JWT inspection; hand-decoded 3 times this event -> candidate for new category script
```

Every line in a gap log like this should map to a specific, concrete edit — a line added to `bootstrap.sh`, a probe added to `web_triage.sh`, a version pin added to a cheat sheet entry — not a vague intention to "be more careful next time." A gap log that doesn't produce edits to real files didn't actually close the loop.

### Team Coordination Retrospective

If the event was team-based, review the status feed and handoff history specifically for coordination failures, using the role division and communication practices from earlier as the baseline to measure against.

**Key Points**
- Count instances of duplicated work (two members independently working the same challenge) — each instance is a concrete, countable coordination failure, not a vague impression
- Review `STUCK` statuses that sat unclaimed for a long stretch — this points to either insufficient floater capacity or a floater who wasn't checking the board actively enough
- Check whether `HANDOFF` notes were actually being written, or whether `STUCK` statuses were posted without them — a pattern of missing handoffs means the team is skipping the discipline under pressure exactly when it matters most, and the fix is enforcement or format-simplification, not just a reminder
- A short team retrospective conversation, informed by this data rather than general impressions, produces sharper action items than an open-ended "how did we do" discussion

### Turning Findings Into Prioritized Action Items

**Key Points**
- Rank action items by expected time-saved-per-event, not by how interesting or difficult they'd be to fix — a small, boring fix (pin a tool version) that recurs every event outranks a large, exciting fix (master a whole new exploitation technique) that may only matter occasionally
- Cap the list — a handful of concrete, high-confidence items that will actually get implemented before the next event beats a long list that overwhelms and gets ignored
- Assign every action item a destination: cheat sheet entry, bootstrap script, automation script, or team protocol — an item with no destination tends to stay a floating intention indefinitely

Example prioritized output from a single event's review:

```
1. [bootstrap.sh]     Add ropper, pin zsteg version — recurring tool gaps, cheap fix
2. [cheat sheet]       Add SSRF + GraphQL entry to web/ssrf.md — coverage gap, will recur
3. [team protocol]     Enforce HANDOFF note requirement before STUCK status accepted
4. [study]             Heap exploitation — knowledge gap, confirmed across 2 events now
5. [automation]        New jwt_inspect.sh script — 3 manual decodes this event alone
```

### Measuring Improvement Across Events

Review only compounds if findings from one event measurably affect the next. Tracking a small set of consistent metrics across events, rather than re-deriving fresh metrics each time, is what makes trend visible instead of anecdotal.

$$\Delta = \frac{P_{current} - P_{previous}}{P_{previous}}$$

Where $P$ is a chosen performance proxy for a specific category (e.g., average time-to-solve for Crypto challenges, or solve rate for Pwn). [Inference] Tracking this delta per category across consecutive events is a reasonable way to confirm that action items from a prior review actually translated into improvement, though a single event's result is noisy — a category showing improvement after one event's targeted study is more convincingly attributed to that study once the pattern holds across two or three events rather than one.

### A Minimal Review Template

```
## POST-EVENT REVIEW - <event name> - <date>

### Scoreboard summary
solved: __ / attempted: __ / total points: __ / final rank: __

### Category performance
(table: category | solved | unsolved | avg time | notes)

### Gap classification
(per notable slow/unsolved challenge: knowledge / execution / coverage)

### Tool/automation gap log
(concrete gaps found, each mapped to a specific script/entry to fix)

### Team coordination notes (if applicable)
(duplicated work count, unclaimed STUCK count, missing HANDOFF count)

### Prioritized action items
1.
2.
3.
(capped at ~5, each with a destination file/system)

### Metrics tracked
(per-category delta vs. previous event, where available)
```

**Gotchas**
- A review that's done but never re-read before the next event is functionally equivalent to no review at all — the pre-event checklist (from the environment topic) should explicitly include "re-read last review's action items" as a step
- Reviewing immediately after a very long or exhausting event tends to produce shallow, fatigue-driven notes — a short delay (a day or two, not weeks) generally produces a more useful review than doing it the same night, as long as the delay doesn't stretch long enough for details to fade
- A review focused only on failures misses the equally valuable signal of what worked reliably — categories and habits that performed well are worth explicitly noting as "keep doing this," so they don't get accidentally deprioritized in favor of whatever felt most dramatic during the event

### Sample Review Cycle Diagram

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 340">
  <text x="360" y="28" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">Post-Competition Review Cycle (svg_diagram)</text>

  <circle cx="150" cy="180" r="70" fill="#e8f0fe" stroke="#4285f4" stroke-width="2" />
  <text x="150" y="176" text-anchor="middle" font-size="12" fill="#1a1a1a">Compete</text>
  <text x="150" y="194" text-anchor="middle" font-size="10" fill="#555">generate raw data</text>

  <circle cx="360" cy="90" r="70" fill="#e6f4ea" stroke="#34a853" stroke-width="2" />
  <text x="360" y="86" text-anchor="middle" font-size="12" fill="#1a1a1a">Review</text>
  <text x="360" y="104" text-anchor="middle" font-size="10" fill="#555">classify gaps</text>

  <circle cx="570" cy="180" r="70" fill="#fef7e0" stroke="#fbbc04" stroke-width="2" />
  <text x="570" y="176" text-anchor="middle" font-size="12" fill="#1a1a1a">Action Items</text>
  <text x="570" y="194" text-anchor="middle" font-size="10" fill="#555">prioritized, capped</text>

  <circle cx="360" cy="270" r="70" fill="#fce8e6" stroke="#ea4335" stroke-width="2" />
  <text x="360" y="266" text-anchor="middle" font-size="12" fill="#1a1a1a">Implement</text>
  <text x="360" y="284" text-anchor="middle" font-size="10" fill="#555">edit real files</text>

  <path d="M 210 150 Q 280 100 300 100" fill="none" stroke="#333" stroke-width="2" marker-end="url(#arrow5)" />
  <path d="M 425 105 Q 500 130 515 145" fill="none" stroke="#333" stroke-width="2" marker-end="url(#arrow5)" />
  <path d="M 530 230 Q 460 265 425 265" fill="none" stroke="#333" stroke-width="2" marker-end="url(#arrow5)" />
  <path d="M 300 260 Q 220 225 195 215" fill="none" stroke="#333" stroke-width="2" marker-end="url(#arrow5)" />

  </svg>

### Related Topics

- Post-Mortem Writeups: Converting a Solved Challenge into a Reusable Entry
- Designing a bootstrap.sh for Rapid Environment Parity Across Competition Infrastructure
- Time-Boxing and the Abandon Threshold for Stuck Branches
- Structuring a Personal Study Plan Around Confirmed Multi-Event Knowledge Gaps
- Onboarding New Team Members Into Shared Cheat Sheet and Handoff Conventions