## Capstone: 20-Minute Unaided Triage

### Advance Organizer

**Goal.** Run the whole triage loop once, alone, against a clock. You get an unseen retired board of 25 challenge statements. You classify each one, put it in an expected-value bucket, write a starting order for four people, and write one kill criterion for every order line. All of this takes under 20 minutes. Then you check the result against what real teams solved.

**What you already have (one line each):**

- **ch03.it04:** a fast pass puts every statement in a bucket, then you adjust only the outliers.
- **ch04.it03:** an order line is person, challenge, bucket, timebox. It always ends in a decision with a time estimate.
- **ch05.it01:** timebox = k × T_est, and the stop condition is written before you start, because time already spent is not a reason to keep going.
- **ch06.it01:** the plan is a hypothesis. The loop is observe, classify, bucket, order, act, and it re-runs when the board changes.

**When this applies.** It applies in the first minutes of any jeopardy event, and again whenever a re-triage replaces the plan. It does not apply to attack-defence events. Those have no per-challenge statements to bucket.

**The real board.** Hack.lu CTF 2026 (FluxFingers) is public in archive mode at `archive.fluxfingers.net/2026/`. Its Open bracket lists 560 ranked teams. I counted 278 rows with a nonzero score on the page dated 2026-12-04, and I use 278 as the denominator for "solve fraction".

**Capstone sheet constants.** These are fixed for this unit so every run is comparable.

| Item | Value |
| --- | --- |
| Probability grid | 0.05, 0.1, 0.25, 0.5, 0.75 |
| Starting p for an unseen item | 0.25 |
| Cue steps | +1 step for a free-information signal (hint label, source given, one-stage wording). −1 step for chain wording, no hint, black-box, or unfamiliar stack. |
| T_est steps (minutes) | 15, 30, 60, 120, 240 |
| Fit multiplier | pwn 0.75, everything else 1.0 |
| Points | Flat 100 stand-in (see below) |
| Rate | $\text{rate} = \dfrac{100 \times p \times \text{fit}}{T_{est}}$ |
| Buckets | A: rate ≥ 1.5. B: 0.75 to 1.5. C: 0.25 to 0.75. D: below 0.25. |
| Timebox | k × T_est, with k = 1.5 for A and k = 2 for B and C |

**Why a flat 100 instead of the real points?** On this archive the shown points are final, decayed values. VeryMildHidden shows 62 points and 244 solves. Widgetboard shows 286 points and 12 solves. The points already encode the solve counts you will check against, so using them would make your self-check circular.

**Realistic novice timebox.** Your first attempt will probably overrun. That is expected, so note where you were at minute 14 and at minute 20 and do not extend. The scored attempt is a 20-minute run with the clock visible.

**Stop and re-triage if:** minute 14 arrives without a complete order. Finalize with the buckets you have and mark every unfinished item C.

### The budget at a glance

```mermaid
flowchart LR
  R["Read 0:00-4:00"] --> C["Classify 4:00-8:00"]
  C --> B["Bucket and order 8:00-14:00"]
  B --> G{"Order complete at 14:00?"}
  G -- yes --> K["Kill criteria 14:00-18:00"]
  G -- no --> F["Finalize now, mark unfinished items C"]
  F --> K
  K --> S["Spare 18:00-20:00, tidy only"]
```

The gate sits before the kill criteria because an order without stop conditions is still usable, but kill criteria without an order are not.

> [!question] Entry Prediction  
> You have 25 statements and 20 minutes. Predict how a first attempt without a budget goes wrong. Name the specific failure and the minute it shows up.

> [!check]- Answer & Why  
> The usual failure is spending the first 6 to 8 minutes on the first five statements, because they feel important. The cause is first-impression anchoring: the first items you read set your sense of how hard the board is. By minute 14 only about a third of the board is bucketed, and no order exists.
>
> The budget works out to roughly 48 seconds per challenge across all phases, so a statement that needs more than a glance gets a "guess" tag and you move on. Each extra minute on item 1 is taken from item 25.

### Conceptual Why + Worked Example

**Why a hard 20 minutes.** Triage costs team-hours, and team-hours are the scarce resource. If all four people wait for the plan, 20 minutes is 4 × 20 = 80 person-minutes. In an 8-hour event with no sleep the team has 4 × 8 = 32 team-hours, or 1,920 person-minutes. The triage costs 80 ÷ 1,920 ≈ 4.2% of that.

A longer triage does not buy a better plan, for two reasons:

- The plan is a hypothesis that the loop will revise at checkpoints. It only needs to be good enough to start.
- Most extra reading does not change a bucket. The worked example below shows this with numbers.

**Worked example.** These three challenges are real Hack.lu CTF 2026 entries. They are not in your capstone set. Each card shows the cue, the alternatives rejected, and the decision.

**Card 1: VeryMildHidden (page ID 25).**

- **Read (about 10 s).** One attachment named `chall` with no extension. No instance. Label `beginner-friendly`. The statement says the author found a plaintext flag "too obvious" and hid it "a little bit".
- **Classify.** Primary reversing: an executable-style file, no remote service, a question about what it hides. Secondary: none. Confidence: likely.
- **Alternatives rejected.** Forensics is rejected because no pcap, disk or image is mentioned. Pwn is rejected because there is no host or port.
- **p.** Start at 0.25. Step up one for the beginner label (0.5). Step up one for a single-stage, no-service statement (0.75).
- **T_est.** 15 minutes, because the statement describes hiding a string rather than a program that checks input.

**Card 2: Widgetboard (ID 5).**

- **Read.** A `.zip` and an instance, so the delivery mode is both. The statement is "Pin the pages you live in." plus "Solve the challenge locally, then request an instance." No label.
- **Classify.** Primary web: a service with source, and the page cue is that you reproduce locally first. Secondary: none. Confidence: likely.
- **p.** Start at 0.25. Step up one because source is given (0.5). Step down two: the statement is a cryptic one-liner with no hint, and you must reproduce locally and then attack the instance. Net one step down, giving 0.1.
- **T_est.** 120 minutes.

**Card 3: UNRㅌㅌL (repair) (ID 36).**

- **Read.** A `.zip` and an instance. Four labels: crypto, pwn, rev, web. The statement calls it the "annual monstrosity (v2 FINAL)".
- **Classify.** Primary misc, secondary pwn. Confidence: guess. The four labels are chain wording.
- **p.** Start at 0.25. Step down one for chain wording (0.1), and one more for "monstrosity" (0.05).
- **T_est.** 240 minutes, the top step.

**Failed path: the wrong hypothesis.** "It is filed under misc, so it is a light puzzle I can probe cheaply." Three facts kill this.

- There is an attachment plus an instance. The misc-and-OSINT cue is *no artifact*, so this one does not match.
- Four category labels mean a chain.
- The title says "repair", which suggests an earlier version was replaced [Inference]. The page does not say so directly.

**Misconception corrected.** The tempting move is to open the zip "to be sure". It cannot help. Even if p were 0.5, the rate would be 100 × 0.5 ÷ 240 ≈ 0.21, which is still D. Extra reading here has zero decision value, so a longer triage does not give a better plan.

**Run the numbers.** Base image: Ubuntu 24.04.5 container (not Debian or Kali). Python 3.12.3, standard library only, no packages. Because it is stdlib-only I expect Debian 12 or Kali with Python 3.11 or later to print the same thing [Inference, not run there]. Reading level: you only need to follow it.

```python
# triage_rate.py
FIT = {"web": 1.0, "rev": 1.0, "crypto": 1.0, "misc": 1.0, "pwn": 0.75}

def rate(c):
    return 100 * c["p"] * FIT[c["cat"]] / c["t"]

def bucket(r):
    if r >= 1.5: return "A"
    if r >= 0.75: return "B"
    if r >= 0.25: return "C"
    return "D"

board = [
    {"id": 25, "name": "VeryMildHidden", "cat": "rev",  "p": 0.75, "t": 15},
    {"id": 5,  "name": "Widgetboard",    "cat": "web",  "p": 0.10, "t": 120},
    {"id": 36, "name": "UNR (repair)",   "cat": "misc", "p": 0.05, "t": 240},
]
for c in sorted(board, key=rate, reverse=True):
    r = rate(c)
    print(f'{c["id"]:>3} {c["name"]:<16} rate={r:5.2f} bucket={bucket(r)}')
```

Observed output:

```text
 25 VeryMildHidden   rate= 5.00 bucket=A
  5 Widgetboard      rate= 0.08 bucket=D
 36 UNR (repair)     rate= 0.02 bucket=D
```

**Order line and kill criterion for the one non-D item.**

| Person | Challenge | Bucket | Timebox | Decision |
| --- | --- | --- | --- | --- |
| P1 | VeryMildHidden | A | 1.5 × 15 ≈ 23 min | Start now |

Kill criterion, written before starting: stop at 23 minutes, or sooner if the two cheap probes (`file chall`, then `strings chall | head`) show nothing flag-shaped and I cannot say what kind of file it is. Then **hand off** to fresh eyes, with a note listing the probes run and the kill evidence. Rabbit-hole signature: re-running the same probe or switching tools without a new fact.

**Self-check against the real board.**

| Challenge | Solves | Fraction (÷ 278) | Bucket given | Contradiction? |
| --- | --- | --- | --- | --- |
| VeryMildHidden | 244 | 0.878 | A | no |
| Widgetboard | 12 | 0.043 | D | no |
| UNRㅌㅌL (repair) | 17 | 0.061 | D | no |

### Faded Example

Same procedure, three more real entries outside your capstone set. The first is mostly done and the last two are yours.

**Turbo-malloc (ID 9).** Zip plus instance. Label `beginner-friendly`. The statement says they dropped libc and wrote their own memory allocator for a notes app.

- Given: primary pwn, secondary rev, confidence likely, fit 0.75.
- Missing: p, T_est, rate, bucket.

**Vaulty (ID 20).** A `.zip` and no instance. The statement says "decrypt the password safe and reveal the credentials". The page's only label is `crypto`, which is a category tag, not a hint.

- Missing: classification, p, T_est, rate, bucket.

**What a great week to host a ctf (ID 24).** A `.zip` and an instance. The whole statement is "Need I say more?" No label.

- Missing: everything.

> [!question]
>
> 1. Fill in turbo-malloc's p, T_est, rate and bucket.
> 2. Classify Vaulty, then give p, T_est, rate and bucket. Which category you pick as primary matters later. Say why.
> 3. Do ID 24 completely, including the confidence tag.
> 4. Using the VeryMildHidden card from above plus these three, write order lines for P1 to P3 (one person per category cluster at start). Then write the kill criterion for P2's line.

> [!check]- Answer & Why  
> **1. Turbo-malloc.** p = 0.5: start 0.25, step up one for the free-information label. The statement gives no source guarantee and the topic is heap handling, so a novice team needs T_est = 120. Rate = 100 × 0.5 × 0.75 ÷ 120 ≈ 0.31, which is **C**. Even at T_est = 60 the rate is 0.625, still C. B would need p = 0.75, and nothing in the statement earns that second step.
>
> **2. Vaulty.** The cue is crypto-flavoured recover-plaintext wording ("decrypt", "cryptography") plus an artifact with no service. I file it primary crypto, secondary rev. Confidence: likely. No cue moves p, so p = 0.25. T_est = 60. Rate = 100 × 0.25 × 1.0 ÷ 60 ≈ 0.42, which is **C**.
>
> The primary label does not change the bucket, because fit is 1.0 for both. It does change who can start. With VeryMildHidden (rev) already assigned, a rev-primary Vaulty would double up the rev cluster. Filed as crypto, it can go to a different person at the start.
>
> **3. ID 24.** The statement has no category cue at all, and the title is no help. Category: web, tagged **guess** (an instance suggests a service, nothing else). p = 0.05: start 0.25, step down one for no hint, one for zero information. T_est = 120. Rate = 100 × 0.05 ÷ 120 ≈ 0.04, which is **D**.
>
> **4. Order and kill criterion.**
>
| Person | Challenge | Bucket | Timebox |
| --- | --- | --- | --- |
| P1 | VeryMildHidden | A | 23 min |
| P2 | Vaulty (crypto cluster) | C | 2 × 60 = 120 min |
| P3 | turbo-malloc (pwn cluster) | C | 2 × 120 = 240 min |
>
> P2's kill criterion: at 60 minutes, if I cannot state in one sentence where the program gets the key that locks the password safe, stop. Park it with the trigger "a teammate reports the scheme" or hand it off. The hard stop is 120 minutes.
>
> **Self-check.** Real fractions (÷ 278): turbo-malloc 149 solves (0.536), Vaulty 151 (0.543), ID 24 21 (0.076). Neither C is a D, so there is no contradiction. A team with weaker pwn skills still sees "high" for turbo-malloc as a nudge. ID 24's D agrees with its low band.

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| Board has real static points | The flat-100 stand-in hides real value differences | Use the shown points: EV = p × points. Points are the author's unreliable difficulty estimate, so p still comes from cues. |
| Statement gives no cues (like ID 24) | Classification is a coin flip | Tag it guess, bucket on low p, move on. Do not read longer. |
| Unfamiliar stack (for example the Kubernetes label on some misc entries) | Fit and T_est are unknowable | Step p down and move toward C. |
| Hardware or firmware challenge | May need a physical device | Flag the free equivalent (an emulator or the dump on its own) and keep p low. |
| Ties on rate | Sort order is arbitrary | Shorter T_est goes first. |
| Chain challenges | One bucket hides several stages | Count stages, raise T_est, lower p. |
| You open attachments during triage | Eats the budget | Triage uses names, extensions and statements only. |
| You glance at the index page or writeups | Leaks the answers | Open each challenge by ID only. |

**A single pass does not store the skill.** A clean pass proves you could do it once, under no new conditions. Speed under a clock fades without practice. See the retention anchors for the re-run schedule.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted problem (the capstone).** Start a visible 20-minute clock. Triage these 25 Hack.lu CTF 2026 challenges. Open each as `https://archive.fluxfingers.net/2026/challenges/<ID>`.
>
> **IDs:** 1, 2, 3, 4, 6, 7, 8, 10, 11, 14, 15, 17, 18, 19, 21, 23, 26, 27, 28, 29, 30, 31, 32, 33, 34.
>
> **Rules.**
>
> - Do not open the index page. Do not read Points or Solves lines on the pages you do open.
> - Write your own category first, then glance at the page's Category line. Keep yours for bucketing and mark a `?` where they differ.
> - Use the sheet constants above.
> - Produce: a table of 25 rows (category, confidence, p, T_est, rate, bucket), four order lines for P1 to P4, and one written kill criterion per order line.
>
> **Scoring (10 points).**
>
> - **Timing, 2.** Order complete by minute 14 (1). Everything complete by minute 20 (1).
> - **Completeness, 2.** All 25 rows filled (1). A kill criterion on each of the four order lines (1).
> - **Starts, 2.** All four starts have a real solve fraction in the mid or high band (2). Three of four (1).
> - **Contradictions, 4.** A contradiction is a D whose band is high, or an A or B whose band is low. Count them: 0 or 1 gives 4, 2 gives 3, 3 gives 2, 4 gives 1, 5 or more gives 0.
>
> **Pass:** 8 or more points *and* both timing points.
>
> Now do it. Then open the answer.

> [!check]- Answer & Why  
> **How to check.** Uncover the solves only now. Bands use the unrounded fraction: high is 0.40 or above, mid is 0.15 to 0.40, low is below 0.15. Base image: Ubuntu 24.04.5 container, Python 3.12.3, standard library only (same Debian/Kali expectation as above).
>
> 
>
```python
# check_board.py
TEAMS = 278
SOLVES = {1:50, 2:156, 3:67, 4:40, 6:72, 7:134, 8:64, 10:137, 11:128, 14:135,
          15:15, 17:149, 18:62, 19:114, 21:40, 23:34, 26:34, 27:26, 28:124,
          29:91, 30:144, 31:229, 32:110, 33:41, 34:36}

def fraction(solves):
    return solves / TEAMS

def band(f):
    if f >= 0.40: return "high"
    if f >= 0.15: return "mid"
    return "low"

for cid, s in sorted(SOLVES.items(), key=lambda kv: kv[1], reverse=True):
    f = fraction(s)
    print(f"{cid:>3} solves={s:>3} fraction={f:.2f} band={band(f)}")
```
>
> Observed output (rounded to two places, so IDs 32 and 33 sit just on the other side of their cutoffs: 110 ÷ 278 = 0.396 is mid, and 41 ÷ 278 = 0.147 is low):
>
| ID | Solves | Fraction | Band |
| --- | --- | --- | --- |
| 31 | 229 | 0.82 | high |
| 2 | 156 | 0.56 | high |
| 17 | 149 | 0.54 | high |
| 30 | 144 | 0.52 | high |
| 10 | 137 | 0.49 | high |
| 14 | 135 | 0.49 | high |
| 7 | 134 | 0.48 | high |
| 11 | 128 | 0.46 | high |
| 28 | 124 | 0.45 | high |
| 19 | 114 | 0.41 | high |
| 32 | 110 | 0.40 | mid |
| 29 | 91 | 0.33 | mid |
| 6 | 72 | 0.26 | mid |
| 3 | 67 | 0.24 | mid |
| 8 | 64 | 0.23 | mid |
| 18 | 62 | 0.22 | mid |
| 1 | 50 | 0.18 | mid |
| 33 | 41 | 0.15 | low |
| 4 | 40 | 0.14 | low |
| 21 | 40 | 0.14 | low |
| 34 | 36 | 0.13 | low |
| 23 | 34 | 0.12 | low |
| 26 | 34 | 0.12 | low |
| 27 | 26 | 0.09 | low |
| 15 | 15 | 0.05 | low |
>
> **What to do with it.** Mark each of your 25 rows as consistent or contradictory using the rule above. Circle the contradictions. Do not try to explain them yet and do not adjust your numbers. Why a row went wrong is the next chapter's job. Here you only need to see which rows to look at first.
>
> **Why this check is fair.** You triaged without seeing solves, so no number you wrote could have been copied from them. The band rule is coarse on purpose: an all-rounder team solves less than the whole field, so only an outright inversion counts against you, such as skipping a challenge half the field solved or starting one almost nobody did.

> [!question]  
> **Transfer.** The same board, but your team is two people, not four. You still get the same 20 minutes and the same 25 statements. (a) What changes in your output? (b) Someone says the two spare minutes in the kill-criteria phase should go to re-reading the hardest statements. Do you take that advice?

> [!check]- Answer & Why  
> **(a)** You write two order lines instead of four, and so two kill criteria. One person per category cluster still applies at the start, so each person takes a different cluster and nobody pairs yet. The bucketing and classification work does not shrink. It still covers all 25 rows, because the board is the same size.
>
> **(b)** No. The budget is a hard cap, and the example above showed that extra reading rarely moves a bucket. The right use of spare minutes is tidying the sheet, not re-analysing. If you do want more information, the loop will deliver it: a solve-count jump or a released hint is a re-triage trigger, and it carries real new facts instead of re-reading old ones.

### Retention Anchors

**Decision triggers**

- Minute 14 and no complete order: finalize with current buckets, mark unfinished items C.
- Statement needs a second read: tag guess and move on.
- Two items tie on rate: shorter T_est first.
- Every order line ends with a person, a bucket, a timebox, and a decision.

**Invariants**

- The budget is fixed: read 4, classify 4, bucket and order 6, kill criteria 4, spare 2.
- Rate is p × fit × points ÷ T_est. Points are a weak difficulty signal and in a dynamic-scoring archive they leak the answer.
- A kill criterion is written *before* starting and names one observable and one exit: kill, park with a trigger, or hand off.
- The board is a hypothesis. Plan to re-triage on a trigger, not to defend the first plan.

**Error traps**

- Anchoring on the first five statements.
- Opening attachments during triage.
- Reading more to "be sure" when no plausible p would change the bucket.
- Treating one clean pass as mastery. Re-run the whole 20 minutes on a *different* retired board two to three days later, then again about a week after that. [Established learning-science finding: spacing retrieval over days outperforms one massed pass.]

Next: ch07.it01 starts the autopsy of a solve or an abandon. The items you circled today are its raw material.
