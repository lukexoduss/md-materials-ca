## Chapter 7 Synthesis: Autopsy and the Reusable Solve-Log

This chapter connects three things: the autopsy, which turns one attempt into a scored decision; the calibration table, which turns many autopsies into one dial move or a justified hold; and the solve-log template, which makes both cheap enough to do every time. The labels below follow the retention anchors. Where a number is a rule of thumb rather than a derived value, it is marked [Inference].

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    PLAN["Plan line written BEFORE attempt<br/>(PRE: p, T_est, timebox, checkpoint)"]
    ATTEMPT["Attempt ends<br/>(solved or abandoned)"]
    CARD["Autopsy card within 10 min<br/>copy plan line unedited"]
    DELTAS["Deltas: plan vs actual<br/>time error, p miss, class fit"]
    CLASS{"Miss type?"}
    CAT["Category or fit miss<br/>(wrong class, hardware-looking files)"]
    DISC["Discipline miss<br/>(clock, effort-language, skipped checkpoint)"]
    CLOCK["Clock-stopped / scattered<br/>(no single category)"]
    FAILPATH["Failed-path record:<br/>wrong hypothesis + killing observation"]
    NEWP["Scored decision:<br/>new p (one grid step max), T_est,<br/>timebox, checkpoint, rate"]
    LOG["Solve-log row<br/>13 fields: 2 keys, 7 PRE, 4 POST"]
    BUCKET["Calibration table<br/>3+ attempts per bucket"]
    HOLD["Hold with a reason<br/>(under 3 attempts, or gap under 2)"]
    DIAL["Move ONE dial, ONE step<br/>(T_est or a multiplier)"]
    RESORT["Re-score rates,<br/>re-sort start order"]
    NEXT["Next event's triage"]

    PLAN --> ATTEMPT --> CARD --> DELTAS --> CLASS
    CLASS --> CAT
    CLASS --> DISC
    CLASS --> CLOCK
    CAT --> FAILPATH
    DISC --> FAILPATH
    CLOCK --> FAILPATH
    FAILPATH --> NEWP
    NEWP --> LOG
    LOG -->|"review after each event"| BUCKET
    BUCKET -->|"fewer than 3, or gap under 2"| HOLD
    BUCKET -->|"median at least 2x or at most half of T_est,<br/>cause ruled in by autopsy"| DIAL
    DIAL --> RESORT
    HOLD --> NEXT
    RESORT --> NEXT
    NEXT -->|"next plan line"| PLAN
    LOG -.->|"POST fields are observations;<br/>PRE written after outcome = contaminated"| DELTAS
```

**Reading the map.**

- **Plan line to deltas.** The plan line is copied unedited, so every delta is only as honest as that copy. This is the chapter's root dependency.
- **Autopsy to scored decision.** Every card ends in a new p (one grid step at most), T_est, timebox, checkpoint, and rate. A card without these is a story, not an autopsy.
- **Log to calibration.** The 13-field row is what makes bucket statistics possible. Calibration can only read fields that were recorded in the same shape each time.
- **Calibration to start order.** An update that never reaches the start order is wasted effort. The loop only closes when re-scored rates re-sort the next event's queue.
- **Dashed edge.** A PRE field written after the outcome is contaminated by hindsight, so calibration would measure memory rather than judgment.

### Side-by-Side Discrimination Table

|  | **Autopsy card** (unit 1) | **Calibration review** (unit 2) | **Solve-log template** (unit 3) |
| --- | --- | --- | --- |
| **Unit of analysis** | One attempt | A bucket of attempts (3+) | One row per attempt, the storage format for both |
| **Core question** | What did the plan get wrong, and what is the new plan? | Is the gap systematic enough to move a dial? | Is this field read by a decision? |
| **Trigger** | Attempt ended, so write within 10 minutes, solved or not | After each event, before the next | Every attempt; the 5-minute rule applies per row |
| **Output** | Scored decision: new p, T_est, timebox, checkpoint, rate | One dial moved one step with a reason, or "hold" with a reason | A row with 2 keys, 7 PRE, 4 POST fields |
| **Typical failure mode** | Treating autopsies as failure-only; blaming effort instead of fit | Reacting to 1 or 2 vivid misses; moving T_est and a multiplier together; cutting a multiplier on 1 or 2 attempts | Writing PRE fields after the outcome; keeping fields no decision reads |
| **Guard rail** | Copy the plan line unedited; one outcome moves p by one grid step only | One dial, one step, per bucket per review; only after category and discipline misses are ruled out | Numeric kill criterion in advance; remove the unread field rather than typing faster |
| **What "done" looks like** | The failed-path record names the wrong hypothesis and the killing observation | "Dial moved with a reason" or "hold with a reason" | Row takes about 5 minutes or less |

**Confusable pairs inside the chapter**

| Confusable pair | Use A when... | Use B when... | Failure if swapped |
| --- | --- | --- | --- |
| **Category miss vs discipline miss** | A: the problem was the wrong class, or hardware-looking files had a free equivalent. The fix is changing the label or multiplier. | B: the plan was fine but the clock, checkpoint, or kill criterion was ignored. The fix is changing the rule. | Cutting a multiplier for what was really a timing lapse, or adding a rule for what was really a misread class. |
| **Move T_est vs hold** | A: median minutes are at least 2× or at most half of T_est, and the times are real. | B: misses all hit the clock, the gap is scattered, or the bucket has fewer than 3 attempts. | Moving on clock-stopped data: that median is a lower bound, so the estimate shifts the wrong way. |
| **Move T_est vs move a multiplier** | A: the gap is spread across the bucket and the autopsy ruled out a category cause. | B: one category with 3 or more attempts carries the gap. | Doing both in one review, so you cannot tell which change helped. |
| **PRE field vs POST field** | A (PRE): a prediction, written before the attempt. | B (POST): an observation, written after. | A PRE field filled in late records memory, not calibration. |
| **"Effort" vs "fit"** | A: the draft names effort ("I should have tried harder"), so stop and re-triage the draft. | B: the draft names a class, a hypothesis, or an observation, which is a usable cause. | Hours do not change fit, so effort-language produces no decision. |
| **Hold vs "everything is fine"** | A: "hold, because fewer than 3 attempts in the bucket." This is a valid review. | B: "everything is fine" with no reason. This is not. | Review becomes a ritual with no information content. |

### Interleaved Practice Set

> [!question] Problem 1: The clean solve  
> You solved a web challenge in 22 minutes. Your plan line said T_est = 7 minutes and p = 0.8. You are tempted to skip the card because it "went well." A teammate says autopsies are for failures. Decide whether to write the card, and say what the card will most likely reveal and how the p update is limited.

> [!check]- Answer & Why  
> **Write the card within 10 minutes.** The trigger is that the attempt ended, not that it failed.
>
> - **What it reveals.** Here the time ratio is 22 / 7 ≈ 3.1×. That is the same kind of finding as Card A's 3.2× time error: a solve that hid a large miss in T_est.
> - **p update.** A single outcome moves p by at most one grid step. One solve, even a surprising one, cannot justify a large jump.
> - **Next step.** The card should still end in a scored decision: new p, T_est, timebox, checkpoint, and rate. One row is not enough for a calibration move. Hold until the bucket has 3 or more attempts.
>
> This blends the autopsy (unit 1) with the calibration hold rule (unit 2).

> [!question] Problem 2: Two classes tie  
> While triaging, a challenge is plausibly class "crypto" or class "forensics", and the two give the same rate. You also notice the attached files look like a hardware dump (a firmware image and a pinout photo). A teammate wants to label it class D (hardware) and push it to the bottom of the queue. What do you do, in order?

> [!check]- Answer & Why
>
> 1. **Check for a free equivalent first.** The trigger is: hardware-looking files, so check for a free (software-only) equivalent before labelling it D. A firmware image can often be analysed with ordinary file tools.
> 2. **Then break the tie with the one-fix test.** The trigger is: two classes tie, so apply the one-fix test. Pick the class where a single fix, if it works, resolves the challenge.
> 3. **Record the choice in the PRE fields.** Write the class, p, T_est, timebox, and checkpoint before starting, so the later autopsy has an honest plan line to copy.
>
> The common error is labelling D on appearance alone. A wrong D label feeds a wrong bucket in the log and distorts the calibration table later, so the cost is delayed rather than immediate.

> [!question] Problem 3: Reading a review  
> Over one season you have ten attempts. Six ended in failure, and you conclude the triage method is broken. The table shows: bucket "hard" has 4 attempts, all misses (built to fail); bucket "medium" has 4 attempts with expected 3 solves and actual 2; bucket "easy" has 2 attempts, both solved. Two of the medium misses were vivid, late-night near-misses. What does the review conclude?

> [!check]- Answer & Why
>
> - **Overall reading.** Six failures out of ten is not evidence of a broken method, because four of them were in the bucket built to fail.
> - **Hard bucket.** The misses are expected, so no flag.
> - **Medium bucket.** The gap between expected and actual solves is 1, which is under 2, so it is not flagged. Do not react to the two vivid misses.
> - **Easy bucket.** It has only 2 attempts, which is under 3, so hold and do not update.
> - **Valid review result.** "Hold in all three, with reasons" is a legitimate outcome. The review ends in a reasoned hold, not "everything is fine."
>
> This ties the calibration error traps to the idea that a review ends in a reasoned decision either way.

> [!question] Problem 4: A log row that takes too long  
> After a few weeks, your solve-log row takes about 9 minutes to fill in. You are considering a keyboard macro to type faster. One field, "confidence note," is something you fill in every time but no review step reads. Another field, "kill criterion," feels tedious, and you want to drop it too. What should you do?

> [!check]- Answer & Why
>
> - **Rule.** If a row takes over 5 minutes, remove the field no decision reads. Do not speed up typing.
> - **Confidence note.** No downstream decision reads it, so remove it.
> - **Kill criterion.** Keep it. A numeric kill criterion written in advance removes the sunk-cost judgment from the tired moment, and the timebox and checkpoint decisions read it.
> - **After pruning.** Re-time a few rows. If it is still over 5 minutes, look again for fields with no reader.
>
> The macro would make the slow row faster without making it more useful. A field with no downstream decision is waste whether it is typed fast or slow.

### Novel Transfer Challenge

> [!question] Scenario: A team handoff  
> Your CTF team of three is preparing for the next event. Each member has been keeping informal notes in different formats. One teammate writes, after a miss, "I just didn't push hard enough on the pwn challenge." Another has logged six attempts in the "pwn" bucket and wants to immediately halve T_est for pwn, because the median time was a quarter of T_est. A third fills in the "predicted p" column after seeing the outcome, "to keep the sheet tidy."
>
> You are asked to set up the team's shared solve-log and review process in one page. Using this chapter's ideas, say (a) what the shared row looks like, (b) how you respond to each of the three teammates' habits, and (c) what the first review would be allowed to conclude.

> [!check]- Answer & Why  
> **(a) Shared row.** Use the 13-field row: 2 keys, 7 PRE fields (predictions written before the attempt, including p, T_est, timebox, checkpoint, and a numeric kill criterion), and 4 POST fields (observations written after). Every field must have a downstream decision that reads it, and the row should take about 5 minutes or less. Review cadence is after each event and before the next.
>
> **(b) The three habits.**
>
> 1. **"Didn't push hard enough."** The draft names effort, so stop and re-triage the draft. Effort is not an estimate and hours do not change fit. The card should instead name the wrong hypothesis and the killing observation, then end in a scored decision.
> 2. **Halving T_est for pwn.** Two conditions apply before any move:
>    - First, ask whether the six times are real or clock-stopped. A median built from clock-stopped attempts is a lower bound on true time, not the true time.
>    - Second, check that the autopsy ruled out category and discipline misses. If the median really is at most half of T_est and the times are real, the dial may move one step (not a halving), with a reason. If the gap is scattered across categories, hold and look for one category with 3 or more attempts. A halving also breaks the "one dial, one step" invariant.
> 3. **Filling p after the outcome.** A PRE field written after the outcome is contaminated by hindsight, so calibration would measure memory. Lock PRE fields before the attempt starts, and copy the plan line unedited into the card.
>
> **(c) What the first review may conclude.** Probably very little. Buckets with fewer than 3 attempts are held. A bucket needs roughly 10 attempts before a coarse-step update is justified [Inference]. The valid outputs are "one dial moved one step with a reason" or "hold with a reason." A moved dial must be re-scored into rates and re-sorted into the start order, otherwise the update never reaches the next event.
>
> This combines the autopsy rules (unit 1), the calibration review rules (unit 2), and the template's field-design rules (unit 3) in a setting none of them covered directly.
