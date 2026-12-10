## The Loop and Its Triggers

### Advance Organizer

**Where this fits.** Chapters 4 and 5 gave you a board that holds still. In ch04.it03 you wrote an order line for each person: person, challenge, bucket, timebox. In ch05.it03 you learned the three exits from a stuck challenge: kill, park with a trigger, or hand off. Chapter 6 asks what happens when the board changes while you work.

**Three terms, defined once:**

- **Delta:** what is different between the board now and the board when you last wrote your order.
- **Checkpoint:** a clock time you wrote into the order for looking at the board again.
- **Trigger:** a reason to run the triage loop now.

**Why the board changes.** Take picoCTF 2019, which ran from 27 September to 11 October 2019 and used mini-games that could unlock super-hints for a handful of challenges. Its challenges also sat inside a game where completing particular challenges unlocked other parts of the game world. A board that grows and hints that appear are the normal case. [pwn](https://pwn.college/ctf-archive/picoctf2019/)[cmu](https://cylab.cmu.edu/news/2019/10/30-picoctf.html)

> [!question] Entry Prediction  
> At minute 0 you triaged 25 challenges and wrote the order. At minute 90 a 26th challenge appears. **How many of the 25 old rows need a fresh read?** Pick a number and commit to it before reading on.

> [!check]- Answer & Why  
> **One**, and it is the new row. Each old row's inputs (points, solve fraction, artifact cues, your time estimate) are exactly what they were at minute 0, so each old row's rate is unchanged. The new row only has to find its place among them. If you said 25, that is the misconception this unit refutes.

### Intuition to Formalism (Concreteness Fading)

**Concrete: a real board.** Your four-person team is playing picoCTF 2019. The table shows four rows you have already triaged and one that just appeared. Points and solve counts come from an archive walkthrough listing Lets Warm Up at 50 points with 35,830 solves, 2Warm at 50 with 24,377, plumbing at 200 with 9,774, whats-the-difference at 200 with 5,122, and flag_shop at 300 with 3,715. The walkthrough does not say when those counts were taken, so treat them as final-ish [Unverified timing]. The solve fraction divides by roughly 40,000, the "nearly 40,000" competitors CMU reported. picoCTF counted competitors, not strictly teams, so treat the fraction as order-of-magnitude [Inference]. [google](https://docs.google.com/document/d/1x-absbSQoCqpGqaQK7x2nEYX5uc8XYd_xmNE8hBqZY8/export?format=pdf)[cmu](https://cylab.cmu.edu/news/2019/10/30-picoctf.html)

| Challenge | Points | Solves ÷ ~40,000 | Grid p | T_est (min) |
| --- | --- | --- | --- | --- |
| Lets Warm Up | 50 | 0.90 | 0.75 | 5 |
| 2Warm | 50 | 0.61 | 0.5 | 10 |
| plumbing | 200 | 0.24 | 0.25 | 25 |
| whats-the-difference | 200 | 0.13 | 0.1 | 40 |
| **flag_shop (new)** | 300 | none yet | guess | 90 |

p is snapped to the nearest value on the grid (0.05, 0.1, 0.25, 0.5, 0.75). T_est is a team estimate, not archive data. The fit multiplier is set to 1.0 so the arithmetic stays visible. The bucket thresholds are **example** values: A ≥ 4 points/min, B ≥ 1, C ≥ 0.25, D below that. Use your own team's table.

**Representational: the loop, and where each trigger enters it.**

```mermaid
flowchart LR
    O["1 Observe<br/>list what changed"] --> C["2 Classify<br/>category + confidence"]
    C --> B["3 Bucket<br/>p, T_est, rate, then A/B/C/D"]
    B --> R["4 Order<br/>person, bucket, timebox, stop"]
    R --> A["5 Act<br/>work inside the timebox"]
    A -->|"exit or solve"| O
    K(["Clock checkpoint"]) -->|"starts at"| O
    N(["New challenge"]) -->|"re-enters at"| C
    H(["Hint"]) -->|"re-enters at"| B
    J(["Solve-count jump"]) -->|"re-enters at"| B
```

| Trigger | Type | First stage redone | Rows recomputed | Novice pass time |
| --- | --- | --- | --- | --- |
| Clock checkpoint | time-based | Observe | 0 until a delta is listed | 2 min if nothing changed |
| New challenge | event-based | Classify | 1 | 3–4 min |
| Hint | event-based | Bucket (Classify only if the hint names a different category) | 1 | 2 min |
| Solve-count jump | event-based | Bucket, as a "look again" flag | 1 | 3 min |

**Abstract: the invariant.** A pass starts at the earliest stage whose input changed, and it recomputes only the rows that changed. Unchanged rows keep their rate and rank. A **time-based** trigger fires whether or not anything happened. An **event-based** trigger fires only when the scoreboard or your own work changes. You need both: events can go unnoticed, and the clock caps how stale your order can get.

### Worked Example: a delta pass on a real board

**Procedure:** delta pass. **Triggering artifact:** a new row on the board. **Novice timebox:** 4 minutes per delta. **Stop and re-triage if** the pass passes 10 minutes. At that point you are no longer processing a delta, you are re-ranking the board. Stop, write down which rows are finished and which are still on the delta list, and resume with only those.

**Delta 1: flag_shop appears.** It is a challenge about a flag shop where you must buy a flag, reachable over `nc` with source code provided. [gitbook](https://ymiir.gitbook.io/nota/2025-stuff/ctf-writeup/picoctf-2019)

1. **Observe (30 s).** Compare the board to your written snapshot. The delta list reads: *NEW flag_shop, 300 pts, remote service plus source, 0 solves.*
2. **Classify (1 min).** The cues are a host and port (remote service) and source given (strong signal). I label it primary Misc/General, secondary Pwn-style, confidence *likely*. **Alternative rejected: Web.** The word "shop" is not a Web cue, because a Web cue needs a URL plus HTTP-visible state, and the statement has neither.
3. **Bucket (1 min).** Nothing has solved it yet, so there is no solve fraction. I use cues instead: p = 0.1 (confidence *guess*; 300 points sits above its neighbours, and the source is in C while the team reads Python). T_est = 90. EV = 0.1 × 300 = 30, and rate = 30 ÷ 90 ≈ 0.33 points/min. That is **bucket C**.
4. **Order (30 s).** Insert it below whats-the-difference (0.5). C means no person is assigned.

**Decision:** put it on the delta list for the next checkpoint. **Pass time: about 3 minutes.**

**Delta 2: its hint appears.** The hint warns that two's-complement arithmetic behaves strangely with very large numbers. [github](https://johantannh.github.io/picoctf2019-writeup/general-skills)

*Timing disclaimer: the writeups show the hint on the challenge page. They do not say when it appeared. I am staging it as late-arriving only to exercise the loop. The p step below is a team's coarse step, not a prediction of the archive's number.*

1. **Observe (30 s).** The delta list reads: *HINT flag_shop.*
2. **Classify (skip).** The hint names a weakness but not a new category.
3. **Bucket (1 min).** A hint is a free-information signal, so I make one coarse step up. p goes from 0.1 to 0.25, and T_est goes from 90 to 60. EV = 75, and rate = 1.25. That is **bucket B**.
4. **Order (30 s).** It slots between plumbing (2.0) and whats-the-difference (0.5).

**Decision:** B means the next free person takes it. Timebox = k × T_est, and with k = 1.5 that is 90 minutes. The written stop condition is: if at minute 30 nobody can say in one sentence where the source computes the price, hand off with a note. **Pass time: about 2 minutes.**

**Runnable version.** This file does the same two passes.

- **Environment:** Ubuntu 24.04.5 LTS container, Python 3.12.3, standard library only, so there is nothing to install.
- **What I did not run:** the course base images (Debian/Kali). The file uses nothing newer than basic f-strings, so Debian's `python3` should run it identically [Inference].

```python
# delta_pass.py - insert ONE changed row into an already-sorted order (stdlib only)
def bucket(rate):
    if rate >= 4.0:
        return "A"
    elif rate >= 1.0:
        return "B"
    elif rate >= 0.25:
        return "C"
    else:
        return "D"

def score(row):
    ev = row["p"] * row["points"]
    rate = ev / row["t_est"]
    row["ev"] = ev
    row["rate"] = round(rate, 2)
    row["bucket"] = bucket(rate)
    return row

def show(order, label):
    print(label)
    for r in order:
        print(f"  {r['name']:<18} {r['bucket']}  p={r['p']:<5} T={r['t_est']:<3} EV={r['ev']:<5} rate={r['rate']}")

# Existing board (real picoCTF 2019 names/points; p and T_est are team estimates)
board = [
    {"name": "Lets Warm Up",        "points": 50,  "p": 0.75, "t_est": 5},
    {"name": "2Warm",               "points": 50,  "p": 0.5,  "t_est": 10},
    {"name": "plumbing",            "points": 200, "p": 0.25, "t_est": 25},
    {"name": "whats-the-difference","points": 200, "p": 0.1,  "t_est": 40},
]
order = sorted([score(r) for r in board], key=lambda r: r["rate"], reverse=True)
show(order, "BOARD BEFORE")

# Delta 1: new challenge appears. Score ONE row, insert, re-sort.
new = score({"name": "flag_shop", "points": 300, "p": 0.1, "t_est": 90})
order = sorted(order + [new], key=lambda r: r["rate"], reverse=True)
show(order, "AFTER DELTA 1 (new challenge, rows scored: 1)")

# Delta 2: hint on that row. Re-score ONE row, re-sort.
for r in order:
    if r["name"] == "flag_shop":
        r["p"] = 0.25
        r["t_est"] = 60
        score(r)
order = sorted(order, key=lambda r: r["rate"], reverse=True)
show(order, "AFTER DELTA 2 (hint, rows re-scored: 1)")
```

Observed output (the long name misaligns its column; this is verbatim):

```plaintext
BOARD BEFORE
  Lets Warm Up       A  p=0.75  T=5   EV=37.5  rate=7.5
  2Warm              B  p=0.5   T=10  EV=25.0  rate=2.5
  plumbing           B  p=0.25  T=25  EV=50.0  rate=2.0
  whats-the-difference C  p=0.1   T=40  EV=20.0  rate=0.5
AFTER DELTA 1 (new challenge, rows scored: 1)
  Lets Warm Up       A  p=0.75  T=5   EV=37.5  rate=7.5
  2Warm              B  p=0.5   T=10  EV=25.0  rate=2.5
  plumbing           B  p=0.25  T=25  EV=50.0  rate=2.0
  whats-the-difference C  p=0.1   T=40  EV=20.0  rate=0.5
  flag_shop          C  p=0.1   T=90  EV=30.0  rate=0.33
AFTER DELTA 2 (hint, rows re-scored: 1)
  Lets Warm Up       A  p=0.75  T=5   EV=37.5  rate=7.5
  2Warm              B  p=0.5   T=10  EV=25.0  rate=2.5
  plumbing           B  p=0.25  T=25  EV=50.0  rate=2.0
  flag_shop          B  p=0.25  T=60  EV=75.0  rate=1.25
  whats-the-difference C  p=0.1   T=40  EV=20.0  rate=0.5
```

Read the output for what did *not* change. The four old rows print identical numbers in every block. Only `flag_shop` is scored, and the sort slides it into place.

**Alternatives rejected:**

- **Redo the whole board.** It costs about as much as the 20-minute opening pass, and it changes no old row's number.
- **Wait for the next checkpoint every time.** A quick win would sit unclaimed while people work lower-rate lines.
- **Slot it by gut feel without writing the row.** This invites first-impression anchoring, and the order line never gets a timebox or stop condition.

### Faded Example: a solve-count jump

*[Constructed scenario: the archives I found give final counts, not timelines, so this is the only non-archive case in the unit.]* At a checkpoint, whats-the-difference (bucket C, 200 points) shows a much higher solve count than your snapshot. A **jump** means the count rose sharply since your last written snapshot.

> [!question] Fill in the pass  
> (a) Which stage does the work start at? (b) How many rows are touched? (c) What cheap action do you take with the artifact? (d) What does this unit *not* ask you to do with the jump?

> [!check]- Answer & Why  
> (a) **Bucket**, as a "look again" flag. Nothing about the row's category changed, but its inputs may now be stale. (b) **One row.** (c) Spend at most 3 minutes re-reading the artifact with the cheap probes you already have (`file`, `strings`, `xxd | head`), looking for a cue you missed the first time. Many teams solving something you rated hard is evidence you misread it. (d) Do not convert the jump into a new p. That update rule is next unit's topic. Here the jump only re-queues the row for a fresh, cue-based look, and the decision is "re-read now if a person is free, else at the next checkpoint."

### First-Principles Mechanism & Misconceptions

**Why the loop is five stages.** Each stage's output is the next stage's input:

- Observe produces a list of changed rows.
- Classify produces a category and a confidence tag.
- Bucket produces p, T_est, a rate and a letter.
- Order produces a line with a person, a timebox and a stop condition.
- Act produces time passing, which ends in an exit or a solve.

A change can only invalidate the stages downstream of the input it touched. A new row has no classification, so it starts at Classify. A hint touches p and T_est, so it starts at Bucket. Rows whose inputs are untouched keep their outputs.

**Boundary conditions:**

- If a hint reveals a different category (it turns out to be crypto), the row goes back to Classify.
- If many deltas arrive at once, process them one row at a time and stop at the 10-minute mark. Leave the rest on the delta list with a note.
- Early passes run slower than the table says. That is fine, but the 10-minute stop still applies.

**Misconception 1: "Triage is a one-time opening move."**

> [!question] Predict  
> A team triages once at minute 0 of picoCTF 2019 and never again. What can go wrong?

> [!check]- Refute & Repair  
> **Refute:** the board at minute 0 is a subset of the eventual board, because solving challenges opened further parts of the game and mini-games unlocked super-hints (sources cited above). A one-time order cannot include rows that do not exist yet. **Repair:** the order is a hypothesis. It gets revisited at checkpoints and whenever a delta fires.

**Misconception 2: "Re-triage means redoing the whole board."**

> [!question] Predict  
> Hypothesis H: "A new challenge invalidates my ordering, so I must re-rank all rows." What single observation kills H?

> [!check]- Refute & Repair  
> **Refute (this unit's failed path):** the killing observation is that the old rows' inputs are unchanged, so their rates are unchanged, so their relative order is unchanged. Inserting one row into a sorted list never reorders the others, and the code output above shows exactly that. **Repair:** process the delta only, with the 10-minute stop as your tripwire.

### Contrasting Cases

| Case | Fires a pass? | Re-enters at | Rows | Decision and time |
| --- | --- | --- | --- | --- |
| **New challenge** (flag_shop) | Yes, event | Classify | 1 | Bucket C goes to the delta list; about 3 min |
| **Hint** on that row | Yes, event | Bucket | 1 | Bucket B goes to the next free person; about 2 min |
| **Checkpoint, board identical** | Yes, time | Observe | 0 | Confirm the order and return to Act; about 2 min |
| **Teammate's flag accepted** (non-example) | **No re-triage** | Order, then Act | 0 | Pop the next order line for the freed person; about 1 min |

The non-example matters. Your own solve frees a person, so the loop continues at Order. It is only a *trigger* if it reveals a related row. The real case is JS Kiddie 1 and 2: one writeup reports that the same code solves both, at 400 and 450 points. There, a solve in one row cuts the T_est of another, and that is a one-row delta. [medium](https://medium.com/@radekk/picoctf-2019-writeup-for-js-kiddie-7af4f0a20838)

**Now or at the checkpoint?** Do a 60-second fast read of the changed row, then use this rule:

- **A:** start now. Park the lowest-rate current line with a trigger, per ch05.it03.
- **B:** the next free person takes it.
- **C or D:** the delta list, handled at the checkpoint.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Name the five loop stages in order. For each of these, name the stage where recomputation begins: new challenge, hint, solve-count jump, clock checkpoint.

> [!check]- Answer & Why  
> Observe, Classify, Bucket, Order, Act. New challenge starts at **Classify**. A hint starts at **Bucket**, or at Classify if the category changed. A jump starts at **Bucket** as a look-again flag. A checkpoint starts at **Observe**, with nothing to recompute until a delta is listed. The rule is "earliest stage whose input changed."

> [!question] 2. Discrimination  
> At one checkpoint you see: (a) a teammate's flag accepted for plumbing, (b) hint text appeared on a parked challenge, (c) a new challenge listed. Which start a re-triage pass, and for each one that does, what is the stage and the row count?

> [!check]- Answer & Why  
> (a) **Does not.** It frees a person, so go to Order and pop the next line. (b) **Yes:** it starts at Bucket, with 1 row. (c) **Yes:** it starts at Classify, with 1 row. Only (b) and (c) are triggers because only they change a row's inputs. The pass is about 5 minutes total for the two deltas, well under the 10-minute stop.

> [!question] 3. Novel transfer  
> At the 2-hour checkpoint, a teammate has just submitted the flag for JS Kiddie 1 (400 points). JS Kiddie 2 (450 points) is now listed, and the teammate says the same script should work. Write the delta pass: stage, rows, p, T_est, rate, bucket, order line, and pass time. Use the example thresholds above.

> [!check]- Answer & Why  
> Re-entry is **Classify**, but the shared artifact makes it a 30-second confirmation inherited from JS Kiddie 1. One row is touched. A reasonable estimate is p = 0.5 and T_est = 30, giving EV = 225 and rate = 7.5, which is **bucket A**. Order line: *the teammate who just solved JS Kiddie 1, JS Kiddie 2, A, timebox 1.5 × 30 = 45 min.* The solver already holds the script, so you pull nobody off another line. Stop condition: if the script gives no usable output within 20 minutes, hand off with a note. Pass time is about 3 minutes. Other p and T_est picks on the coarse grid are acceptable if the stage, the one-row scope, the decision and the time estimate are present.

> [!question] 4. Spiral link  
> In question 3 suppose the solver was *not* free and you decided to start the row anyway. What two written lines do you produce, naming the exit you use?

> [!check]- Answer & Why  
> First, a **park** line for the person you pull off their lowest-rate current line (ch05.it03). It names the challenge, the exit ("park"), and a re-queue trigger such as "when a person frees up". Second, a new **order line** in ch04.it03 format: person, challenge, bucket, timebox. Parking with a trigger, not killing, keeps the sunk time recoverable if that row gets re-queued.

### Retention Anchors

- **Loop:** Observe → Classify → Bucket → Order → Act, then back to Observe.
- **Rule:** a pass starts at the earliest stage whose input changed and recomputes only the changed rows.
- **Triggers:** the clock fires always. Events (new challenge, hint, solve-count jump) fire only when something changes. New challenge re-enters at Classify, hint at Bucket, jump at Bucket as a look-again flag.
- **Not a trigger:** your own solve only frees a person, so the loop continues at Order.
- **Stop condition:** if a pass runs past 10 minutes, you are re-ranking. Stop and process only the delta list.
- **Refuted:** "triage is a one-time move" and "re-triage means redoing the board."
- **Ends in a decision:** now (an A row, or a free person) or at the checkpoint, with a time estimate for the pass.