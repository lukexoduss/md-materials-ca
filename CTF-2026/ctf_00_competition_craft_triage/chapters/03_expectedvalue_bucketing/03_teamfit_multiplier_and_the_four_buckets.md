## Team-Fit Multiplier and the Four Buckets

### Advance Organizer

**Goal.** For each challenge on a board, produce a **bucket (A, B, C or D)** and a **T_est** (your time estimate in minutes). You do it with one multiplication, one snap to the probability grid, one division and one threshold lookup.

**Refreshers (one line each):**

- **EV and rate (ch00.it01):** EV is $p \times$ points, and rate is EV ÷ minutes.
- **Base rate (ch00.it02):** $b$ = solves ÷ teams.
- **Scoreboard signals (ch03.it01):** solve count, solve fraction and solve velocity are signals, and points are the author's unreliable difficulty guess.
- **Statement and artifact cues (ch03.it02):** these tell you the category and how much work is hiding in the challenge.

**When to use it.** Use it when you hold a board and no one has started work. **Time budget (my estimate, not measured):**

- Building the skill matrix takes about 10 minutes, once, before the event.
- Triage should take about 1 minute per challenge once the fit table is on paper. Plan 2 minutes on your first board.

**Stop and re-triage if** more than half the board lands in D. That does not mean "change the numbers until it clears." It means re-check every fit multiplier against the matrix evidence (worked through below).

> [!question] Entry Prediction  
> On the same board, *GPOCS* (crypto) and *Spaghetti VM* (reversing) each have **8 solves out of 81 teams**. Your team's best crypto person has solved a real challenge unaided. Your best reverser has only done guided labs. Do the two challenges get the same bucket? Commit to an answer before reading on.

> [!check]- Answer & Why  
> No. The solve fraction (8 ÷ 81 ≈ 0.099) describes the *field*, not your team. You are about as good as the field's average at crypto and much weaker at reversing, so the same base rate converts to different success chances for you. The worked example gives GPOCS bucket C and Spaghetti VM bucket D.

---

### Conceptual Why + Worked Example

**Why a multiplier.** $b$ is the success rate of the average team in that event. Your team is not average in every category. The **fit multiplier** $f$ rescales $b$ to your team's honest skill in that category. An all-rounder team is *not* uniform: four novices who each dabbled in everything are still stronger in some categories than others.

**Step 1: build the skill matrix (once).** Each person gets a level per category:

| Level | Meaning | Fit $f$ |
| --- | --- | --- |
| 0 | never touched it | 0.25 |
| 1 | guided lab or walkthrough only | 0.5 |
| 2 | solved a real retired challenge unaided | 1.0 |
| 3 | solves mid-difficulty challenges regularly | 1.5 |

Take the **best person's** level, not the average, because one person can own a challenge. The levels below are an example team's numbers. Replace them with your own.

| Person | Web | Crypto | Misc | Rev | Pwn |
| --- | --- | --- | --- | --- | --- |
| A | 2 | 1 | 1 | 1 | 0 |
| B | 1 | 2 | 1 | 0 | 0 |
| C | 1 | 1 | 2 | 1 | 0 |
| D | 1 | 0 | 1 | 1 | 0 |
| **Best level** | 2 | 2 | 2 | 1 | 0 |
| **Fit $f$** | 1.0 | 1.0 | 1.0 | 0.5 | 0.25 |

Notice that the binary categories (Rev, Pwn) come out low, as expected for novices.

**Step 2: the pipeline.**

```mermaid
flowchart LR
  S[Scoreboard row: category, solves, teams] --> B[base rate b = solves / teams]
  M[Skill matrix: best level per category] --> F[fit f]
  B --> R[b x f]
  F --> R
  R --> G[snap to grid 0.05 0.1 0.25 0.5 0.75 = p]
  G --> E[EV = points x p]
  T[T_est: 15 / 30 / 60 / 120 min] --> Q[rate = EV / T_est]
  E --> Q
  Q --> K{rate threshold}
  K -->|>= 1.0| A[A quick win]
  K -->|>= 0.5| Bk[B core]
  K -->|>= 0.15| C[C long shot]
  K -->|< 0.15| D[D not now]
```

$$
p = \text{snap}(b \times f), \qquad \text{rate} = \frac{\text{points} \times p}{T_{est}}
$$

**Snap** means "move to the nearest grid value, and on a tie take the lower one." The grid has a floor of 0.05, so anything below ≈0.075 becomes 0.05.

**Step 3: bucket definitions.** The rate is in points per minute, written for a board whose typical challenge is worth about 100 points. Scale the thresholds linearly if your board's typical challenge is worth more or less.

| Bucket | Rate threshold | In person-hours (100-pt board) | Meaning |
| --- | --- | --- | --- |
| **A** quick win | ≥ 1.0 | ≥ 60 expected pts/hr | Start here. |
| **B** core | ≥ 0.5 | ≥ 30 pts/hr (about one solve per 3 hrs) | The main body of work. |
| **C** long shot | ≥ 0.15 | ≥ 9 pts/hr (about one solve per 11 hrs) | Only when A and B have nothing open, or a cue changes. |
| **D** skip | < 0.15 | below that | **Not now.** It does not mean unsolvable. |

I chose these thresholds as a judgment about what a team-hour is worth. State your own values out loud when you choose them; they are not laws of nature.

**Step 4: coarse T_est.** T_est is the number of person-minutes you expect to spend. Pick from **15, 30, 60, 120**.

- With **no cue**, use **60**.
- Step **down** one notch for given source code or a released hint.
- Step **up** one notch for chain wording ("multi-stage", "two-part") or a stripped binary.

---

### The Worked Example (a real retired board)

**Artifact.** TeamItaly CTF 2022, a jeopardy event run 7–8 Sept 2022 (CTFtime event 1730, **81 teams**). Challenge names, categories and solve counts come from the first 15 rows of the table in the public repo `TeamItaly/TeamItalyCTF-2022`. The README may list more rows. I did not check that the README counts equal the final CTFtime counts [Unverified].

**Three stated simplifications:**

1. The README lists no point values, so I hold **points = 100 for every row**. Real boards differ, and the boundary section shows what that changes.
2. I could not read the challenge statements, so T_est takes the no-cue default of **60 minutes** everywhere.
3. These are final end-of-event solve counts, used here as a stand-in for a mid-event scoreboard read. A live board shows smaller numbers.

**One row by hand: *Spaghetti VM*** (category Rev, 8 solves):

1. **Base rate:** 8 ÷ 81 = 0.0988.
2. **Fit:** the best reverser is level 1, so $f$ = 0.5. *Rejected: averaging the four people.* One strong person is enough to own a challenge, and averaging would hide that. *Also rejected: $f$ = 1.0.* That would treat guided-lab experience as field-average skill.
3. **Raw p:** 0.0988 × 0.5 = 0.0494, which snaps to **0.05**.
4. **EV and rate:** EV = 100 × 0.05 = 5 points. Rate = 5 ÷ 60 = **0.083** points/min, which is **D**.

*GPOCS* (Crypto, same 8 solves): $f$ = 1.0, so p = 0.0988, which snaps to 0.1. EV is 10 points and the rate is 0.167, which is **C**.

**Runnable script.** Environment where I ran it: Ubuntu 24.04.5 LTS, Python 3.12.3, standard library only, no packages to install. I did not run it on Debian or Kali. It uses only built-ins, so it should behave the same on their `python3` [Inference].

```python
GRID = [0.05, 0.1, 0.25, 0.5, 0.75]
FIT = {"web": 1.0, "crypto": 1.0, "misc": 1.0, "rev": 0.5, "pwn": 0.25}
TEAMS = 81

def snap(x):
    return sorted(GRID, key=lambda g: (abs(g - x), g))[0]

def bucket(rate):
    if rate >= 1.0:
        return "A"
    if rate >= 0.5:
        return "B"
    if rate >= 0.15:
        return "C"
    return "D"

def triage(ch, fit, points=100, t_est=60):
    base = ch["solves"] / TEAMS
    p = snap(base * fit[ch["cat"]])
    rate = points * p / t_est
    return base, p, rate, bucket(rate)

BOARD = [
    {"name": "Family business", "cat": "misc", "solves": 1},
    {"name": "ImageStore", "cat": "misc", "solves": 10},
    {"name": "ImageStore2", "cat": "misc", "solves": 2},
    {"name": "Schei Checker", "cat": "web", "solves": 6},
    {"name": "Flag proxy", "cat": "web", "solves": 41},
    {"name": "Red Saffron", "cat": "web", "solves": 1},
    {"name": "Lazy platform", "cat": "crypto", "solves": 70},
    {"name": "The missing half", "cat": "crypto", "solves": 17},
    {"name": "GPOCS", "cat": "crypto", "solves": 8},
    {"name": "Elliptic Pizza", "cat": "crypto", "solves": 2},
    {"name": "Alice's Adventures in Goland", "cat": "rev", "solves": 2},
    {"name": "Speaking with hands", "cat": "rev", "solves": 7},
    {"name": "Spaghetti VM", "cat": "rev", "solves": 8},
    {"name": "Ik1VM - CrackmeEVA", "cat": "rev", "solves": 1},
    {"name": "kreap", "cat": "pwn", "solves": 0},
]
UNIFORM = {c: 1.0 for c in FIT}

print(f"{'challenge':30} {'cat':6} {'sol':>3} {'base':>6} {'p':>5} {'rate':>6} bkt | uniform-fit bkt")
for ch in BOARD:
    base, p, rate, b = triage(ch, FIT)
    _, _, _, bu = triage(ch, UNIFORM)
    print(f"{ch['name']:30} {ch['cat']:6} {ch['solves']:>3} {base:6.4f} {p:5.2f} {rate:6.3f}  {b}  | {bu}")
d = sum(1 for ch in BOARD if triage(ch, FIT)[3] == "D")
print("D count:", d, "of", len(BOARD))
```

**Observed output:**

```text
challenge                      cat    sol   base     p   rate bkt | uniform-fit bkt
Family business                misc     1 0.0123  0.05  0.083  D  | D
ImageStore                     misc    10 0.1235  0.10  0.167  C  | C
ImageStore2                    misc     2 0.0247  0.05  0.083  D  | D
Schei Checker                  web      6 0.0741  0.05  0.083  D  | D
Flag proxy                     web     41 0.5062  0.50  0.833  B  | B
Red Saffron                    web      1 0.0123  0.05  0.083  D  | D
Lazy platform                  crypto  70 0.8642  0.75  1.250  A  | A
The missing half               crypto  17 0.2099  0.25  0.417  C  | C
GPOCS                          crypto   8 0.0988  0.10  0.167  C  | C
Elliptic Pizza                 crypto   2 0.0247  0.05  0.083  D  | D
Alice's Adventures in Goland   rev      2 0.0247  0.05  0.083  D  | D
Speaking with hands            rev      7 0.0864  0.05  0.083  D  | C
Spaghetti VM                   rev      8 0.0988  0.05  0.083  D  | C
Ik1VM - CrackmeEVA             rev      1 0.0123  0.05  0.083  D  | D
kreap                          pwn      0 0.0000  0.05  0.083  D  | D
D count: 10 of 15
```

---

### The Failed Path

**Wrong hypothesis:** "We're all-rounders, so use $f$ = 1.0 everywhere and skip the matrix."

**Evidence that kills it:** the rightmost column. With uniform fit, *Speaking with hands* and *Spaghetti VM* come out **C**, so you would spend long-shot hours on reversing. Your own matrix says your best reverser has only done guided labs, so the honest answer for both is **D**.

**Misconception corrected:** an all-rounder team does *not* have uniform fit. Each category needs its own number.

---

### Stop and Re-triage: It Fires Here

D count is 10 of 15, which is more than half. Follow the procedure by re-checking each multiplier against the matrix evidence:

| Category | Best level | Evidence | Verdict |
| --- | --- | --- | --- |
| Web, Crypto, Misc | 2 | Someone solved a real challenge unaided | Keep 1.0 |
| Rev | 1 | Guided labs only | Keep 0.5 |
| Pwn | 0 | Nobody has touched it | Keep 0.25 |

Every multiplier matches its evidence, so none are too pessimistic. The honest conclusion is that this board is hard for this team. Spend the first hours on the A and B rows and the C rows that open. The D rows wait.

**D means "not now," not "unsolvable."** kreap has 0 solves and is D today. It gets re-read when a cue changes: a solve count climbs, a hint appears, or a teammate levels up in the matrix.

---

### Faded Example

> [!question]  
> Fill in the blanks for *Schei Checker* (Web, 6 solves, 81 teams, 100 points, T_est = 60):
>
> 1. $b = 6 \div 81 =$ ?
> 2. $f =$ ? (best Web level is 2)
> 3. raw $p =$ ?, snapped $p =$ ?
> 4. EV = ?, rate = ?, bucket = ?
>
> Then: if the solve count were 7 instead of 6, what changes?

> [!check]- Answer & Why
>
> 1. $b$ = 0.0741.
> 2. $f$ = 1.0, because level 2 means a real challenge solved unaided.
> 3. Raw $p$ = 0.0741. The distance to 0.05 is 0.0241 and to 0.1 is 0.0259, so it snaps to **0.05**.
> 4. EV = 5 points and the rate is 0.083, which is **D**.
>
> With 7 solves, $b$ = 0.0864, which snaps to 0.1, so the rate is 0.167 and the bucket is **C**. One extra solve flipped the bucket. That shows the cliff in a coarse grid, and it is why solve velocity matters: a D that near the line is a candidate for re-reading when the counts move.

---

### Boundary Conditions & Failure Modes

- **Real points differ.** I used a flat 100 here. *Hypothetically*, a $p$ = 0.05 challenge worth 300 points at T_est = 60 has rate 300 × 0.05 ÷ 60 = 0.25, which is **C**, not D. Points are the author's unreliable estimate, so use them, but do not trust them blindly. Rescale the thresholds if the board's typical value is far from 100.
- **The grid floor hides differences.** A 0-solve challenge and a 1-solve challenge both snap to 0.05. The grid cannot tell them apart, and that is fine for D.
- **Early-event counts are noisy.** With few solves, $b$ jumps in large steps. Combine it with the statement and hint cues from ch03.it01 and ch03.it02.
- **Stale matrix.** If people practiced since you built it, update the levels, not the multipliers.
- **Chains and hardware.** Chain wording steps T_est up. A challenge that needs a physical device gets the free equivalent flagged, and its fit is judged on the free equivalent.
- **This unit gives buckets and T_est only.** The ordering and assignment of work come in later units.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> A different team's best levels are Web 1, Crypto 1, Misc 2, Rev 2, Pwn 1. On the same 81-team board (100 points, T_est = 60 for all), bucket these five rows and state the thresholds you used:  
> *Flag proxy* (Web, 41), *Lazy platform* (Crypto, 70), *Spaghetti VM* (Rev, 8), *kreap* (Pwn, 0), *ImageStore* (Misc, 10). Does the stop-and-re-triage condition fire on these five?

> [!check]- Answer & Why  
> Fits: Web 0.5, Crypto 0.5, Misc 1.0, Rev 1.0, Pwn 0.5. Thresholds: A ≥ 1.0, B ≥ 0.5, C ≥ 0.15, D below.
>
| Row | $b \times f$ | snapped $p$ | rate | bucket |
| --- | --- | --- | --- | --- |
| Flag proxy | 0.5062 × 0.5 = 0.253 | 0.25 | 0.417 | C |
| Lazy platform | 0.8642 × 0.5 = 0.432 | 0.5 | 0.833 | B |
| Spaghetti VM | 0.0988 × 1.0 = 0.099 | 0.1 | 0.167 | C |
| kreap | 0 × 0.5 = 0 | 0.05 | 0.083 | D |
| ImageStore | 0.1235 × 1.0 = 0.124 | 0.1 | 0.167 | C |
>
> One of five rows is D (20%), so the stop condition does **not** fire. Compare Spaghetti VM: D for the first team, C for this one, from identical solve counts. The only thing that changed was fit.

> [!question] Transfer  
> Back on the first team and the 15-row board: person D completes a real Rev challenge unaided, so the best Rev level becomes 2 and Rev $f$ becomes 1.0. Re-bucket the four Rev rows, recount D, and decide whether the stop condition clears. Should you adjust anything else to make it clear?

> [!check]- Answer & Why  
> With $f$ = 1.0, *Speaking with hands* (b = 0.0864) and *Spaghetti VM* (b = 0.0988) snap to 0.1, so both become **C**. *Alice's Adventures in Goland* (0.0247) and *Ik1VM* (0.0123) stay **D**. D drops from 10 to 8 of 15, which is 53%, still more than half, so the condition fires again.
>
> You should **not** nudge other multipliers to push it under 50%. The condition is a prompt to check inputs against evidence, and the evidence (the matrix) did not change anywhere else. A board that is mostly D for your team is a true finding, and the response is to start with the rows that are open and re-read the D rows as cues change.

---

### Retention Anchors

**Decision triggers**

- New board: build or refresh the matrix, then compute $b$, multiply by $f$, snap to the grid, then rate, then bucket and T_est.
- No cue for T_est: use 60. Source or hint given: step down. Chain or stripped binary: step up.
- More than half in D: check each multiplier against the matrix. Do not tune numbers to clear the trigger.

**Invariants**

- Rate = points × $p$ ÷ T_est, and the bucket comes only from the rate threshold.
- Fit is per category, taken from the best person's honest level.
- D means "not now." Every D gets re-read when a cue changes.
- Always state your threshold values (here: 1.0, 0.5, 0.15 points/min on a roughly 100-point board).

**Error traps**

- Using $f$ = 1.0 for all categories because "we're all-rounders."
- Averaging people instead of taking the best level.
- Forgetting the grid cliff, so one extra solve silently flips a bucket.
- Reading D as "impossible."
- Tuning multipliers to escape the "more than half D" trigger.