## Emit the Reusable Solve-Log Template

### Advance Organizer

**Where you are.** This is the last unit of Chapter 7 and of the course. Everything before it produced decisions: a category, a bucket, an order, a timebox, a kill criterion. This unit makes those decisions *durable*. You write one file format, the **solve-log**, and reuse it after every event.

**Prerequisites, one line each.**

- `ch00.it03`: your triage calculator turns scoreboard rows into a bucket and an order.
- `ch07.it01`: the autopsy asks what you tried, what was wrong, and what ended it.
- `ch07.it02`: the calibration table compares your predicted $p$ and $T_{est}$ with what actually happened.

**Problem solved.** Without a fixed schema (a fixed list of named fields), each autopsy is free text, and free text can't be counted. With one, you can compute your own hit rate.

**Procedure budget for a novice.** About 25 minutes: 10 to write the template, 5 per filled row, 5 to run the check. **Stop and re-triage if filling one row takes over 5 minutes.** Remove the fields that no decision uses.

> [!question] Entry Prediction  
> You solved a challenge last month and want to log it today. Your log has these fields: `category`, `p`, `t_est_min`, `timebox_min`, `kill_criterion`, `outcome`, `actual_min`. Which of these could you fill in *accurately* a month later, and which could you not? Commit to a split before reading on.

> [!check]- Answer & Why  
> You can reconstruct `outcome` and, roughly, `actual_min`, because they are observations. You cannot honestly reconstruct `p`, `t_est_min`, `timebox_min` or `kill_criterion`, because they are *predictions made before you knew the result*. Memory rewrites them in light of what happened. A solved challenge starts to feel like "I always thought it was easy". The calibration table then measures your hindsight, not your judgment. `category` is in between: you can re-read the statement, but you can't recover how sure you were.

### Concrete-to-Abstract Model

**Concrete case.** Two retired picoCTF 2019 challenges, both archived in picoGym. Facts below come from memory, so check them on the archive page: [Unverified].

- *Glory of the Garden*: a single image file, `garden.jpg`. It is a container/stego cue (a file hidden inside another file).
- *Guessing Game 1*: a Binary Exploitation challenge with a remote host and port plus an ELF binary. This is the Pwn cue.

Your own row for each challenge has two halves. One half is written **before** you start. The other is written **after** you stop.

```mermaid
flowchart LR
  A[Read statement + scoreboard] --> B[PRE fields: category, confidence, bucket, p, t_est, timebox, kill criterion]
  B --> C[Attempt, clock running]
  C --> D{Exit}
  D -->|solved| E[POST fields]
  D -->|killed / parked / handoff| E
  E[POST fields: outcome, actual, wrong hypothesis, killing evidence] --> F[Calibration table ch07.it02]
  F --> G[Adjust fit multiplier / T_est / p in coarse steps]
  G --> A
```

**Invariant.** Every field is either a *prediction* (written before) or an *observation* (written after), and every field is read by at least one later decision.

| # | Field | Written | Produced by | Read by (the decision) |
| --- | --- | --- | --- | --- |
| 1–2 | `event`, `challenge` | before | you | join key to the archive's solve counts |
| 3 | `category` | before | cue-reading unit | fit multiplier; who gets it |
| 4 | `confidence` (sure/likely/guess) | before | cue-reading unit | whether to re-read before committing |
| 5 | `bucket` (A–D) | before | `ch00.it03` | start order |
| 6 | `p` (grid) | before | `ch00.it03` | EV; calibration |
| 7 | `t_est_min` | before | `ch00.it03` | rate; timebox |
| 8 | `timebox_min` | before | $k \times T_{est}$, $k\approx1.5$–$2$ | when to stop |
| 9 | `kill_criterion` | before | kill-criteria unit | the exit |
| 10 | `outcome` | after | `ch07.it01` | bucket hit rate |
| 11 | `actual_min` | after | `ch07.it01` | time delta |
| 12 | `wrong_hypothesis` | after | `ch07.it01` | failed-path record |
| 13 | `killing_evidence` | after | `ch07.it01` | failed-path record |

The schema has 13 fields: 2 keys, 7 pre, 4 post. It sits on the minimum that feeds every decision in the loop.

### Worked → Faded Practice + Misconception Repair

**Worked example: build, fill, validate.**

> **Environment.** Ubuntu 24.04.5 LTS container (Debian family). Kali was not tested, so Kali compatibility is an [Inference]. Package: `python3` 3.12.3, standard library only. Nothing else to install.
>
> **Demo values.** The `p`, `t_est_min`, kill criteria, times and hypotheses in the two rows are typed by this manual to exercise the template. They are not archive data, and they are not anyone's measured times. Replace them with your own.

**Step 1: the template and two rows (`solvelog.csv`).** Fields contain no commas, so plain CSV parsing works.

```csv
event,challenge,category,confidence,bucket,p,t_est_min,timebox_min,kill_criterion,outcome,actual_min,wrong_hypothesis,killing_evidence
picoCTF-2019,Glory of the Garden,forensics,likely,A,0.75,10,20,stop at 20 min or if strings and file show nothing readable by 10 min,solved,8,pixel-level LSB stego,strings tail showed readable text after the image data
picoCTF-2019,Guessing Game 1,pwn,guess,C,0.1,60,90,stop at 90 min; park unless a hint is released,killed,90,binary prints the flag for the right input (reversing),flag is read from a file that only exists on the remote service
```

*Why these choices.* Row 1 is bucket A with a short timebox ($k=2$): a quick win that is not paying off by twice its estimate is no longer a quick win. Row 2 is bucket C with $k=1.5$ and a pre-committed 90-minute stop, because the long-shot bucket is where sunk cost bites hardest. Row 2's killing evidence is an [Inference] from how remote-flag Pwn challenges are normally built. Confirm it against the archived statement.

**Step 2: the checker (`check_log.py`).** It validates the schema and runs the `ch07.it02` calibration.

```python
import csv, statistics, sys
FIELDS = ["event","challenge","category","confidence","bucket","p","t_est_min",
          "timebox_min","kill_criterion","outcome","actual_min",
          "wrong_hypothesis","killing_evidence"]
GRID = {0.05, 0.1, 0.25, 0.5, 0.75}
OUTCOMES = {"solved","killed","parked","handoff"}

def validate(rows):
    errs = []
    for i, r in enumerate(rows, 1):
        for f in FIELDS:
            if not (r.get(f) or "").strip():
                errs.append(f"row {i}: empty {f}")
        if float(r["p"]) not in GRID: errs.append(f"row {i}: p off grid")
        if r["bucket"] not in "ABCD": errs.append(f"row {i}: bad bucket")
        if r["confidence"] not in {"sure","likely","guess"}: errs.append(f"row {i}: bad confidence")
        if r["outcome"] not in OUTCOMES: errs.append(f"row {i}: bad outcome")
        k = float(r["timebox_min"]) / float(r["t_est_min"])
        if not 1.5 <= k <= 2.0: errs.append(f"row {i}: k={k:.2f} outside 1.5-2")
        if not any(c.isdigit() for c in r["kill_criterion"]):
            errs.append(f"row {i}: kill criterion has no number")
    return errs

def calibrate(rows):
    print("bucket attempts solves median_min mean_actual/t_est")
    for b in "ABCD":
        rs = [r for r in rows if r["bucket"] == b]
        if not rs: continue
        solves = sum(r["outcome"] == "solved" for r in rs)
        med = statistics.median(float(r["actual_min"]) for r in rs)
        ratio = statistics.mean(float(r["actual_min"]) / float(r["t_est_min"]) for r in rs)
        print(f"{b:6} {len(rs):8} {solves:6} {med:10.0f} {ratio:20.2f}")
    mean_p = statistics.mean(float(r["p"]) for r in rows)
    rate = sum(r["outcome"] == "solved" for r in rows) / len(rows)
    print(f"mean p = {mean_p:.3f}, solve rate = {rate:.3f}, delta = {rate-mean_p:+.3f}, n = {len(rows)}")

rows = list(csv.DictReader(open(sys.argv[1])))
assert list(rows[0].keys()) == FIELDS, "header mismatch"
errs = validate(rows)
print("VALID" if not errs else "\n".join(errs))
if not errs: calibrate(rows)
```

**Step 3: run it.** Command: `python3 check_log.py solvelog.csv`. Observed output:

```text
VALID
bucket attempts solves median_min mean_actual/t_est
A             1      1          8                 0.80
C             1      0         90                 1.50
mean p = 0.425, solve rate = 0.500, delta = +0.075, n = 2
```

**Step 4: the scored decision (about 5 minutes).** Your solve rate (0.500) is 0.075 above your mean $p$ (0.425). That is well inside what two rows can produce by chance. **Decision: change nothing.** Leave every fit multiplier and $T_{est}$ unchanged, and re-run after the next event. Re-queue *Guessing Game 1* only if a hint is released or its solve count jumps. I'm assuming it takes about 10 rows per bucket before a coarse-step update is justified [Inference], so don't act on two.

**Alternatives rejected.**

- *A spreadsheet with free-text notes.* It can't be validated or counted.
- *A tool-by-tool journal.* Nothing downstream reads it.

> [!question] Faded Step A: derive a pre-attempt field  
> A teammate gives you bucket C, $T_{est}=60$ min, and your rule $k=1.5$ for bucket C. Compute `timebox_min`, then write one `kill_criterion` for it that a validator would accept.

> [!check]- Answer & Why  
> $\text{timebox} = k \times T_{est} = 1.5 \times 60 = 90$ min, matching Row 2. A valid criterion carries a number and an observable, for example "stop at 90 min; park unless a hint is released". The number is what makes it checkable. The checker rejects any criterion with no digits, because "stop if it's not working" is judged by the same tired person who is already invested.

> [!question] Faded Step B: read a failure  
> Someone edits Row 1's `timebox_min` from 20 to 40 and re-runs. The checker prints `row 1: k=4.00 outside 1.5-2`. What went wrong, and what are the two legitimate fixes?

> [!check]- Answer & Why  
> $40 \div 10 = 4.0$, which is far past the $1.5$–$2$ band, so the timebox no longer bounds the loss. Fix one: restore the timebox to 20. Fix two: if you truly expect 20 minutes of work, change `t_est_min` to 20 and re-bucket the row *before the attempt*, not after. Raising the timebox mid-attempt is the sunk-cost move the log exists to expose.

**Failed path (this unit's wrong hypothesis).** *"I'll fill the log in properly after the event, from memory."* The evidence that kills it is the Entry Prediction split. Pre-attempt fields can't be recovered, and a $p$ written after a win drifts toward 0.75. A $p$ written after a kill drifts toward 0.05. Every bucket then looks well calibrated, and the table measures your memory instead of your judgment.

**Misconception repair.**

- **"More fields make a better log."** Each candidate field must name the decision that reads it. `tools_used` feeds no decision. `writeup_url` is not a prediction or an observation. `mood` can't be validated. Reject all three. The 5-minute rule is the enforcement: a row that is slow to fill has a field nobody uses.
- **"The log can be filled from memory after the event."** Write the 7 pre-attempt fields *before* you touch the challenge, then add the 4 post-attempt fields at the exit. Never edit a pre-attempt field after the attempt starts.

### Exit Check (Production & Transfer)

> [!question] Production  
> Close this page. Write the 13-field header from memory, mark each field PRE or POST, and name the earlier unit that produces the PRE `bucket` and the unit that produces the POST `wrong_hypothesis`.

> [!check]- Answer & Why  
> `event,challenge,category,confidence,bucket,p,t_est_min,timebox_min,kill_criterion,outcome,actual_min,wrong_hypothesis,killing_evidence`. PRE: `category` through `kill_criterion` (7 fields, the keys aside). POST: `outcome`, `actual_min`, `wrong_hypothesis`, `killing_evidence`. `bucket` comes from the triage calculator (`ch00.it03`). `wrong_hypothesis` comes from the autopsy (`ch07.it01`). Mapping each field to its producer is what proves it earns its column.

> [!question] Transfer  
> After your next event you have 12 rows. Six are bucket B, with mean $p = 0.75$ and 3 solves. Compute the B solve rate and the gap against $p$, then say what you do next and what you would check *before* changing anything.

> [!check]- Answer & Why  
> The solve rate is $3 \div 6 = 0.5$, a gap of $0.5 - 0.75 = -0.25$, meaning you are over-optimistic on B. Before editing numbers, classify the misses with the `ch07.it01` categories (category, difficulty, fit, discipline): a fit miss should lower the fit multiplier, while a difficulty miss should lower $p$ one grid step (0.75 → 0.5). Six rows is thin [Inference], so also compare your buckets with the retired event's published solve counts. If both agree, make one coarse-step change and re-run next event. That is the scored decision. Cost: about 10 minutes.

### Retention Anchors

**Core primitives**

- One row per attempt, 13 fields: 2 keys, 7 PRE, 4 POST.
- PRE fields are predictions. POST fields are observations.
- Review cadence: after each event, and before the next.

**Causal edges**

- A PRE field written after the outcome is contaminated by hindsight, so calibration measures memory.
- A numeric kill criterion written in advance removes the sunk-cost judgment from the tired moment.
- Each field with a downstream decision makes the 5-minute rule enforceable: slow rows mean unused fields.

**Boundary conditions**

- Two rows can't justify a coarse-step update. Wait for roughly 10 per bucket [Inference].
- If a row takes over 5 minutes, remove the field no decision reads. Don't speed up your typing.
- Every procedure ends in a scored decision with a time estimate, here: change nothing, re-run next event, about 5 minutes.
