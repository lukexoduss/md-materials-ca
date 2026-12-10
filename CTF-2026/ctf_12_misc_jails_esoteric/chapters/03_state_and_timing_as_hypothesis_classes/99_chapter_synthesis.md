## Chapter 3 Synthesis: State and Timing as Hypothesis Classes

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Behavior looks inconsistent across attempts"] --> B{"Sequential replay: same input, repeated, no overlap, no reset"}

    B -->|"Runs already differ from each other"| C["Non-determinism / Randomness"]
    B -->|"Runs identical and unremarkable"| L["Baseline confirmed reproducible"]

    L --> D{"Content byte-identical — does timing vary with partial correctness?"}
    D -->|"Signal persists vs known-wrong baseline, across repeats"| E["Timing Side-Channel"]
    D -->|"Candidates cluster within jitter, no outlier"| I["Stop-and-re-triage: widen trials or abandon timing"]

    L --> F{"Apply state-reset test: wipe or withhold suspected storage"}
    F -->|"Behavior changes or reverts after reset"| G["Persistent Hidden State"]
    F -->|"Reset changes nothing"| H["Re-triage: deterministic function of input alone"]

    L --> J{"Re-run same operation but overlapped / concurrent"}
    J -->|"Differs from sequential AND varies trial to trial"| K["Race Condition: check-then-act gap"]
    J -->|"Overlap adds nothing, operations atomic"| H

    G -.->|"a counter/threshold can itself be read-then-written non-atomically"| K
    C -.->|"don't mistake for"| K
```

### Side-by-Side Discrimination Table

| Concept | Core Test | Confirming Signal | Easily Confused With | Failure Mode to Avoid |
| --- | --- | --- | --- | --- |
| **Persistent Hidden State** | State-reset test: wipe/withhold the suspected storage, repeat the *same* input | Sequential replay alone already reproduces the oddity identically; output changes or reverts only once the storage is actually cleared | Randomness (a monotonically incrementing counter "looks" random) | Assuming "it changes every call" means random, instead of checking whether it changes by a fixed, state-dependent rule |
| **Non-determinism / Randomness** | Sequential replay of the identical input, multiple times, **no overlap, no reset** | Runs differ from each other even with nothing concurrent and nothing reset | Race condition (both show run-to-run variance) | Calling any inconsistency a "race" before confirming sequential runs are even consistent in the first place |
| **Timing Side-Channel** | Clustered repeated trials per candidate, compared against a known-wrong baseline — judge timing, not content | Byte-identical replies, but a timing delta that survives repetition and re-baselining as the known prefix grows | A single slow response (anecdote, not evidence); also wrongly assumed crypto-only | Treating keyspace size as the only cost metric, or accepting one slow sample as confirmation |
| **Race Condition** | Reset + run sequentially first (must be unremarkable) → then force overlap of the same operation | Overlap produces an outcome that differs from the sequential run **and** varies between trials; sequential alone never reproduces it | Hidden state (if sequential alone reproduces the oddity, overlap is irrelevant); also wrongly assumed binary-exploitation-only | Skipping the sequential baseline and jumping straight to "it's a race" the first time two trials disagree |

### Interleaved Practice Set

> [!question] 1. A login endpoint locks the account after exactly 3 failed attempts, every time you test it one request at a time. Deleting the session's attempt-counter file resets the count to 0. But when you fire 6 failed attempts in parallel, the lockout sometimes doesn't trigger until attempt 5 or 6, and the overshoot amount varies between runs. What's actually going on, and what two things did you just confirm?
>
> [!check]- Answer & Why  
> You confirmed **two separate facts that combine**: (1) the attempt count is **persistent hidden state** — the reset test (deleting the counter file) proves it, and sequential replay alone reproduces the lockout identically every time; (2) the lockout logic itself has a **race condition** — "read count → compare to 3 → increment and save" is a check-then-act gap, so overlapping requests can all read the same pre-increment value before any of them writes back, letting more than 3 through. This is exactly the dotted relationship in the mental model: a counter being persistent state doesn't make its *update* atomic. Don't stop at "it's state" just because a reset test succeeded — the overshoot only appears under overlap, which is the race signature, not the state signature.

> [!question] 2. A password-check oracle returns a byte-identical "wrong password" message for every incorrect guess. You notice response time creeping upward over the course of your session — attempt #50 is consistently slower than attempt #5, regardless of what you guess. Is this your timing side-channel?
>
> [!check]- Answer & Why  
> Not yet — this is a **confound, not a signal**, and it's a trap that straddles two units. A real timing side-channel's delay should correlate with *how correct the guessed prefix is*, re-baselined as that prefix grows. Here the delay correlates with *attempt count regardless of guess content* — that smells like **persistent hidden state** (e.g., every attempt is appended to a growing log file that's rescanned or rewritten each time, so I/O cost scales with history length). Before trusting any timing measurement, run the state-reset test: clear whatever might be accumulating (cookie, session, log) and see if attempt #5-after-reset is fast again even though you're "further into" your overall guessing. If timing resets with state, you were measuring state-driven latency, not a character-level side-channel — go re-baseline against *candidate correctness*, not *attempt number*, before concluding anything.

> [!question] 3. A coupon code returns "redeemed" on first use and "already used" on every subsequent sequential attempt — completely consistent across dozens of manual retries. When you fire the same code from two separate sessions at the exact same instant, both occasionally report success, and the double-success rate varies between trials. Race condition, hidden state bug, or randomness?
>
> [!check]- Answer & Why  
> **Race condition**, not a state bug and not randomness. Run it through the decision tree: sequential replay is identical and unremarkable (rules out randomness, and rules out "the state check is simply broken" — state does correctly block round 2 when there's no overlap). The anomaly appears *only* under overlap and *varies* between overlapped trials — that's the textbook race signature: check ("is this code used?") and act ("mark it used") are separated by a gap two concurrent requests can both land in. This is the same shape as CVE-2018-15664's check-then-use gap, just in a web coupon instead of a container tool — confirming that races aren't a binary-exploitation-only phenomenon.

> [!question] 4. You suspect a timing side-channel on a 4-character PIN prompt. You've run 40 trials per candidate digit at position 1, and the timings all land within a tight band with no digit standing out as an outlier. What do you do next?
>
> [!check]- Answer & Why  
> This is the **stop-and-re-triage signal**, not a reason to keep squinting at the same 40 trials. Candidates clustering inside your jitter floor with no clear outlier after a reasonable trial count means either (a) the experiment needs to be widened — more trials, better baseline isolation, controlling for network/system jitter — or (b) the timing hypothesis should be abandoned in favor of another hypothesis class from this chapter (hidden state affecting latency, as in problem 2, or plain non-determinism in server load). The discipline from this unit is explicit: one measurement is an anecdote, and so, eventually, is a stalled cluster of measurements — don't mistake persistence for progress.

### Novel Transfer Challenge

> [!question] A Misc challenge exposes a leaderboard: `POST /submit {score}` appends your score to a stored list and returns your rank. Testing alone, sequential submissions are completely consistent — same score always yields the same rank, and clearing your session cookie resets your rank history to empty. You also notice rank-calculation time grows noticeably the more scores you've personally submitted in a session. Out of curiosity you script 10 teammates submitting simultaneously at the same instant: occasionally two submissions land at the *same* rank number, and which two collide changes from run to run. You initially suspect this must be a timing side-channel because response times are clearly not constant. Walk through what's actually happening and why your first instinct is wrong.
>
> [!check]- Answer & Why  
> This scenario bundles all three units, including the same timing-confound trap from practice problem 2. Step through the tree:
>
> 1. **Rule out pure randomness first:** sequential submissions alone are perfectly consistent — same input, same rank, every time. That kills "it's just random."
> 2. **Confirm hidden state, correctly scoped:** clearing the cookie resets history, so your score list is **persistent hidden state** — confirmed properly via the state-reset test, not assumed from "numbers keep changing."
> 3. **Diagnose the timing observation as a confound, not a side-channel:** the growing response time correlates with *how many scores you've personally submitted* (list length), not with *how close a guessed value is to anything secret*. There's no "correctness" being guessed here at all — a side-channel requires timing to leak information about an unknown you're trying to recover. This is just an $O(n)$ or $O(n\log n)$ operation (inserting into / re-sorting a growing list) getting slower as the persistent state grows. Treating "timing is not constant" as sufficient evidence for a side-channel is the same error as problem 2 and the chapter's explicit error trap about re-baselining — here the right move is to recognize there's no baseline-vs-candidate structure at all, so the side-channel hypothesis doesn't even apply.
> 4. **Diagnose the collision as a race, using the sequential-first rule:** sequential submissions never collide in rank — only concurrent submissions do, and the specific colliding pair varies between runs. That is the race signature from Unit 3: "read current rank list → compute my rank → append" is a check-then-act gap, and ten simultaneous writers can read the same pre-append list before any of them commits, producing duplicate ranks that differ run to run.
>
> **Net diagnosis:** persistent hidden state (the score list, correctly confirmed) + a race condition in its unsynchronized read-compute-append sequence (correctly confirmed via sequential-vs-overlap) + an irrelevant timing observation that is a state-driven confound, not a side-channel (correctly rejected because it has no correctness-correlated signal to test against a baseline). The challenge is "novel" only in dressing — the underlying diagnostic moves are exactly the reset test, the sequential-vs-overlap test, and the discipline of asking "does this timing variation correlate with something secret, or just with state size?" from the three units above.
