## Writing the Starting Order

[Inference] Labeling note: the challenge names, point values and tags below come from the CTFtime task list at `ctftime.org/event/1908/tasks/`, which I retrieved. I could not retrieve the event's name or end date, so [Unverified] whether it is retired; check its end date on CTFtime before relying on it. That task list shows no solve counts, and I have not read any challenge statement. Every $p$, $T_{est}$ and "cue" below is therefore a teaching estimate I chose, so [Speculation] about what the real statements say. The only observed output is from the script run, which I executed.

### Advance Organizer

**Goal.** From a bucketed table, write a finished order sheet for four people in about 4 minutes, with a first checkpoint time on it.

**Prerequisites, one line each.**

- **ch03.it04:** You turned 25 statements into a table with category, $p$ (chance of solving), $T_{est}$ (minutes you expect it to take) and a bucket A–D.
- **ch04.it01:** Rate is $\text{EV} \div \text{minutes}$, where $\text{EV} = p \times \text{points}$. Sorting by rate is the greedy order, and indivisible tasks bend it.
- **ch04.it02:** One person per category cluster at the start, and one visible claim per challenge.

**Three new ideas.**

1. **Order line format:** person, challenge, bucket, timebox, checkpoint.
2. **The order is a hypothesis.** It is a bet, written down so the team can test it at a checkpoint.
3. **Every line ends in a decision with a time estimate.**

**Timebox, for this unit only.** Timebox means the minutes you expect the line to take, so timebox $= T_{est}$ from the coarse steps (15, 30, 60, 120, 240). How much slack to allow beyond that is the next chapter's question.

**Use this when** the table is done and the clock is running. **Do not use it** before the table exists.

> [!question] Entry Prediction  
> Ben's table has `holy-hECCk` (999 points, tagged hard crypto) and `jack-and-jill` (50 points, tagged easy crypto). A teammate proposes the sheet line "Ben: holy-hECCk". Predict two things. Is this a good first line? And what is missing from that line even if the challenge were a good pick?
>
> > [!check]- Answer & Why  
> > It is a poor first line, and it is not a complete line either. 999 points is the author's difficulty guess, not your payoff. Once $p$ and $T_{est}$ are applied, the payoff per minute collapses. The worked example computes it as 0.26 versus 3.12 for `jack-and-jill`.  
> > The line also has no timebox and no checkpoint. Nobody could tell at T+0:30 whether it is going well or badly, because "going well" was never defined in minutes. A name alone is a wish, not a plan.

### Conceptual Why + Worked Example

**Why the format.** $p$ and $T_{est}$ are guesses. A guess you cannot check teaches you nothing. Putting a timebox and a checkpoint on each line turns the guess into a testable claim: "I expect this done by T+0:15." At that clock time the claim is either true or false, and you edit the table when it is false.

```mermaid
flowchart TD
    A["Bucketed table: p, T_est, fit"] --> B["rate = p x points x fit / T_est"]
    B --> C["Group by owner (one person per cluster)"]
    C --> D["Sort each person's lines by rate, take slots 1-2"]
    D --> E["Write line: timebox = T_est, checkpoint = start + timebox"]
    E --> F["Write the decision plus minutes"]
    F --> G["Checkpoint reached: new facts"]
    G -->|"edit p or T_est"| B
```

The arrow from the checkpoint back to the rate step is the hypothesis idea. A fact you learn at a checkpoint changes an input, and you recompute rather than defend the sheet.

> [!question] Retrieval prompt  
> Look at the last arrow in the diagram, from "Checkpoint reached: new facts" back to the rate step. Predict what a team does at a checkpoint if it skips that arrow and keeps the sheet as written. What is lost?
>
> > [!check]- Answer & Why  
> > The team defends the sheet instead of testing it. The checkpoint produced a new fact, but with no path back to $p$ or $T_{est}$ the rate stays stale, and the order keeps reflecting the old guess.  
> > What is lost is the learning: the timebox and checkpoint only make the guess testable if a failed test changes an input. The arrow is what turns a plan into a hypothesis.

**Inputs.** The team is hypothetical: Ana (web), Ben (crypto), Cy (forensics), Dee (bin). Fit is 1.25 for the owner's specialty and 1.0 otherwise, and $\text{adjusted EV} = p \times \text{points} \times \text{fit}$. Bucket thresholds are the ones this script uses; if your ch03 sheet differs, use yours, because the sheet format does not change.

| Challenge | Tag (CTFtime) | Points | $p$ | $T_{est}$ | Owner |
| --- | --- | --- | --- | --- | --- |
| put-the-cookie-down | web easy | 50 | 0.75 | 15 | Ana |
| timeless | web easy | 438 | 0.25 | 60 | Ana |
| jack-and-jill | easy crypto | 50 | 0.75 | 15 | Ben |
| birthdays | easy crypto | 458 | 0.25 | 60 | Ben |
| supply-stash | medium crypto | 670 | 0.10 | 120 | Ben |
| holy-hECCk | hard crypto | 999 | 0.05 | 240 | Ben |
| firefox-history | easy forensics | 50 | 0.75 | 15 | Cy |
| recover-the-cure | medium forensics | 677 | 0.10 | 120 | Cy |
| tracer | easy bin | 267 | 0.50 | 60 | Dee |
| crack-keepass | misc easy | 97 | 0.50 | 30 | Dee (fit 1.0) |

**Runnable step.** Base image: Ubuntu 24.04.5 LTS container. Python 3.12.3, standard library only, so no package install. [Unverified] on Debian or Kali: I did not run it there. It uses only f-strings and `sorted`, so I expect the same result, but that is untested. No hardware or licensed tool is needed.

```python
# order_sheet.py -- p and t_est are TEACHING ESTIMATES, not measured values.
board = [
    {"name": "put-the-cookie-down", "cat": "web",       "points": 50,  "p": 0.75, "t_est": 15,  "fit": 1.25, "owner": "Ana"},
    {"name": "timeless",            "cat": "web",       "points": 438, "p": 0.25, "t_est": 60,  "fit": 1.25, "owner": "Ana"},
    {"name": "jack-and-jill",       "cat": "crypto",    "points": 50,  "p": 0.75, "t_est": 15,  "fit": 1.25, "owner": "Ben"},
    {"name": "birthdays",           "cat": "crypto",    "points": 458, "p": 0.25, "t_est": 60,  "fit": 1.25, "owner": "Ben"},
    {"name": "supply-stash",        "cat": "crypto",    "points": 670, "p": 0.10, "t_est": 120, "fit": 1.25, "owner": "Ben"},
    {"name": "holy-hECCk",          "cat": "crypto",    "points": 999, "p": 0.05, "t_est": 240, "fit": 1.25, "owner": "Ben"},
    {"name": "firefox-history",     "cat": "forensics", "points": 50,  "p": 0.75, "t_est": 15,  "fit": 1.25, "owner": "Cy"},
    {"name": "recover-the-cure",    "cat": "forensics", "points": 677, "p": 0.10, "t_est": 120, "fit": 1.25, "owner": "Cy"},
    {"name": "tracer",              "cat": "bin",       "points": 267, "p": 0.50, "t_est": 60,  "fit": 1.25, "owner": "Dee"},
    {"name": "crack-keepass",       "cat": "misc",      "points": 97,  "p": 0.50, "t_est": 30,  "fit": 1.00, "owner": "Dee"},
]

def rate(ch):                       # points per minute: p x points x fit / minutes
    return ch["p"] * ch["points"] * ch["fit"] / ch["t_est"]

def bucket(ch):
    r = rate(ch)
    if r >= 3.0 and ch["t_est"] <= 30: return "A"
    if r >= 1.5: return "B"
    if r >= 0.5: return "C"
    return "D"

def clock(m):                       # minutes -> T+h:mm
    return f"T+{m // 60}:{m % 60:02d}"

for ch in board:
    ch["rate"] = rate(ch)
    ch["bucket"] = bucket(ch)

print("name                 bucket  rate")
for ch in sorted(board, key=lambda c: c["rate"], reverse=True):
    print(f'{ch["name"]:<20} {ch["bucket"]:^6}  {ch["rate"]:.2f}')

print("\nORDER SHEET (first two slots per person)")
for person in ["Ana", "Ben", "Cy", "Dee"]:
    mine = [c for c in board if c["owner"] == person and c["bucket"] != "D"]
    mine = sorted(mine, key=lambda c: c["rate"], reverse=True)[:2]
    t = 0
    for c in mine:
        print(f'{person:<4}| {clock(t)} | {c["name"]:<19}| {c["bucket"]} | {c["t_est"]:>3} min | checkpoint {clock(t + c["t_est"])}')
        t += c["t_est"]

print("\nNO LINE (D):", [c["name"] for c in board if c["bucket"] == "D"])
print("QUEUED BEHIND SLOT 2:", [c["name"] for c in board if c["bucket"] == "C" and c["name"] == "supply-stash"])
```

```bash
python3 order_sheet.py
```

Observed output:

```text
name                 bucket  rate
put-the-cookie-down    A     3.12
jack-and-jill          A     3.12
firefox-history        A     3.12
tracer                 B     2.78
birthdays              B     2.39
timeless               B     2.28
crack-keepass          B     1.62
recover-the-cure       C     0.71
supply-stash           C     0.70
holy-hECCk             D     0.26

ORDER SHEET (first two slots per person)
Ana | T+0:00 | put-the-cookie-down| A |  15 min | checkpoint T+0:15
Ana | T+0:15 | timeless           | B |  60 min | checkpoint T+1:15
Ben | T+0:00 | jack-and-jill      | A |  15 min | checkpoint T+0:15
Ben | T+0:15 | birthdays          | B |  60 min | checkpoint T+1:15
Cy  | T+0:00 | firefox-history    | A |  15 min | checkpoint T+0:15
Cy  | T+0:15 | recover-the-cure   | C | 120 min | checkpoint T+2:15
Dee | T+0:00 | tracer             | B |  60 min | checkpoint T+1:00
Dee | T+1:00 | crack-keepass      | B |  30 min | checkpoint T+1:30

NO LINE (D): ['holy-hECCk']
QUEUED BEHIND SLOT 2: ['supply-stash']
```

**Why each step.** The script does four jobs, each for a reason:

- **Grouping by owner** is the "one person per category cluster" rule. Nobody on this sheet competes for the same challenge.
- **Sorting by rate inside each person's list** is the greedy order from ch04.it01.
- **Checkpoint $=$ start $+$ timebox** is arithmetic you do by hand in the real run. The script only does it for you.
- **The D bucket gets no line.** A line needs a person's hours, and `holy-hECCk` costs 240 of them for a rate of 0.26.

**The failed path.** The wrong hypothesis was "highest points goes first." The evidence against it is `holy-hECCk` at $0.05 \times 999 \times 1.25 \div 240 \approx 0.26$ points per minute, against 3.12 for `jack-and-jill`. This corrects the misconception that the order is the list sorted by points.

**Alternatives rejected.**

- **Giving Ben `supply-stash` first** (rate 0.70): it is a long shot, and `jack-and-jill` returns about 4.5 times as many points per minute.
- **Sorting the whole table once and handing out lines in turn:** it ignores who can do what, so it breaks the cluster rule.

Now the hand-written fields the script cannot produce.

| Person | Start | Challenge | Bucket | Timebox | Checkpoint | At the checkpoint (decision, with minutes) |
| --- | --- | --- | --- | --- | --- | --- |
| Ana | T+0:00 | put-the-cookie-down | A | 15 | T+0:15 | Solved → `timeless` (60). Not → write minutes-left, then +15 or switch. |
| Ana | T+0:15 | timeless | B | 60 | T+1:15 | Solved → re-sort the board, write the next $T_{est}$. Not → minutes-left, then +30 or switch. |
| Ben | T+0:00 | jack-and-jill | A | 15 | T+0:15 | Solved → `birthdays` (60). Not → minutes-left, then +15 or switch. |
| Ben | T+0:15 | birthdays | B | 60 | T+1:15 | Solved → `supply-stash` (C, 120). Not → minutes-left, then +30 or switch. |
| Cy | T+0:00 | firefox-history | A | 15 | T+0:15 | Solved → `recover-the-cure` (120). Not → minutes-left, then +15 or switch. |
| Cy | T+0:15 | recover-the-cure | C | 120 | T+2:15 | Solved → re-sort. Not → minutes-left, then +30 or switch. |
| Dee | T+0:00 | tracer | B | 60 | T+1:00 | Solved → `crack-keepass` (30). Not → minutes-left, then +30 or switch. |
| Dee | T+1:00 | crack-keepass | B | 30 | T+1:30 | Solved → re-sort. Not → minutes-left, then +15 or switch. |

**First team checkpoint: T+0:15**, the earliest checkpoint on the sheet.

Each line's decision ends in minutes. "Write minutes-left" means a new number goes on paper before anyone chooses, so the guess is always visible and can be compared with what happened.

**What evidence would change each line.** These are conditionals, because I have not read the statements.

| Line | Fact that would change it | Effect |
| --- | --- | --- |
| holy-hECCk (no line) | A hint or provided source appears (a free-information signal) | $p$ rises from 0.05 to 0.10, the rate becomes about 0.52, and it moves from D to C (just over the line) |
| tracer | Statement gives a host and port with a stripped binary and no source | $p$ falls to 0.25, the rate becomes 1.39, and it moves from B to C |
| recover-the-cure | `unzip -l` shows nested layers (step-count wording) | $T_{est}$ rises from 120 to 240 |
| birthdays | Scheme source is provided | $p$ rises from 0.25 to 0.50 |

### Faded Example

> [!question] Fill in the missing steps  
> This is a hypothetical observation, not a real artifact. Before starting, Dee opens `tracer` and sees a stripped ELF with a host and port and no source. Redo Dee's two lines. Your answer needs: (1) the new rate and bucket for `tracer` with $p = 0.25$; (2) which challenge is now slot 1; (3) both lines with start, timebox and checkpoint; (4) the sheet line that records why the order changed.
>
> > [!check]- Answer & Why
> >
> > 1. $0.25 \times 267 \times 1.25 \div 60 = 83.44 \div 60 \approx 1.39$, which is bucket C (below the 1.5 line).
> > 2. `crack-keepass` is now slot 1. Its rate of 1.62 beats 1.39.
> > 3. Dee | T+0:00 | crack-keepass | B | 30 min | checkpoint T+0:30. Then Dee | T+0:30 | tracer | C | 60 min | checkpoint T+1:30.
> > 4. Write something like "p 0.50 → 0.25: stripped ELF, no source." That record is what makes the order a hypothesis. The input changed, the rate was recomputed, and the sheet followed. Nothing was defended.

### Boundary Conditions & Failure Modes

| Condition | What breaks | What to do |
| --- | --- | --- |
| A line has no timebox or checkpoint | Nobody can test the guess | Stop and re-triage: fill both before anyone starts |
| Two rates tie | The sort is arbitrary | Prefer the shorter $T_{est}$ |
| Staged challenges or shared artifacts | Sorting ignores dependencies | Put the prerequisite stage first, even at a lower rate |
| One person has only C lines | Their first checkpoint is 2 hours away | Write it anyway, and check whether a pair on a better line is worth more (ch04.it02) |
| Fewer challenges than people | Someone has no line | Pair them on the highest-rate line (pair-versus-solo threshold) |
| Inputs are rough guesses | The rate looks more precise than it is | Use the coarse grid and treat rates within about 10% as ties |
| The sheet takes over 4 minutes | You are over-engineering | Write only slots 1–2 and refine at the checkpoint |

**Stop and re-triage if** any line lacks a timebox or checkpoint, two people hold the same challenge, or the sheet is not done after about 4 minutes. [Inference] A novice's first pass will probably take 8–10 minutes. The 4-minute target is a goal to build toward, not a starting expectation.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> Same team, new board (names, points and tags from the same CTFtime task list). Write slot 1 and slot 2 for all four people with start, timebox, checkpoint and the decision-with-minutes field. Rates are yours to compute.
>
| Challenge | Tag | Points | $p$ | $T_{est}$ | Owner (fit) |
| --- | --- | --- | --- | --- | --- |
| plain | easy bin | 50 | 0.75 | 15 | Dee (1.25) |
| my-favorite-game | bin easy | 288 | 0.50 | 60 | Dee (1.25) |
| space-dust | easy crypto | 50 | 0.75 | 15 | Ben (1.25) |
| missing-employee-1 | easy crypto | 50 | 0.50 | 30 | Ben (1.25) |
| unknown-origin | easy forensics | 50 | 0.75 | 15 | Cy (1.25) |
| png-in-a-jpg-stack | misc medium | 726 | 0.10 | 120 | Cy (1.0) |
| i-got-the-keys | medium web | 222 | 0.25 | 60 | Ana (1.25) |
| ninja-jackers | medium web | 564 | 0.10 | 120 | Ana (1.25) |
>
> > [!check]- Answer & Why  
> > Rates: `plain` 3.125 (A), `space-dust` 3.125 (A), `unknown-origin` 3.125 (A), `my-favorite-game` 3.000 (B), `i-got-the-keys` 1.156 (C), `missing-employee-1` 1.042 (C), `png-in-a-jpg-stack` 0.605 (C), `ninja-jackers` 0.588 (C).
> >
> > - Ana | T+0:00 | i-got-the-keys | C | 60 | T+1:00. Then Ana | T+1:00 | ninja-jackers | C | 120 | T+3:00.
> > - Ben | T+0:00 | space-dust | A | 15 | T+0:15. Then Ben | T+0:15 | missing-employee-1 | C | 30 | T+0:45.
> > - Cy | T+0:00 | unknown-origin | A | 15 | T+0:15. Then Cy | T+0:15 | png-in-a-jpg-stack | C | 120 | T+2:15.
> > - Dee | T+0:00 | plain | A | 15 | T+0:15. Then Dee | T+0:15 | my-favorite-game | B | 60 | T+1:15.
> >
> > Each decision field must end in minutes, for example "solved → next line (est.); not → minutes-left, then +15 or switch." The first team checkpoint is T+0:15. Ana's board is all C, which is a normal outcome. It is not a mistake in the sort.

> [!question] Transfer  
> At T+0:00 Ana reads `i-got-the-keys` and finds two-part wording (step-count wording). Cut $p$ to 0.10 and raise $T_{est}$ to 120. Rewrite Ana's sheet and say what evidence would change it back.
>
> > [!check]- Answer & Why  
> > New rate: $0.10 \times 222 \times 1.25 \div 120 \approx 0.23$, which is bucket D. So `ninja-jackers` (0.59, C) becomes Ana's slot 1: Ana | T+0:00 | ninja-jackers | C | 120 | T+2:00. `i-got-the-keys` gets no line for now.  
> > Evidence that would reverse it: a hint, or provided source that makes the first part trivial (a free-information signal). That would pull $T_{est}$ back down and the line would be recomputed. Written this way, the sheet records what Ana learned and the change is traceable.

### Retention Anchors

- **Decision triggers.**
  - A table is bucketed and the clock is running → write the order sheet.
  - A fact arrives that changes $p$ or $T_{est}$ → edit the input, recompute the rate, then re-sort.
- **Invariants.**
  - Every line has a person, challenge, bucket, timebox and checkpoint.
  - Every line ends in a decision with minutes.
  - Timebox $= T_{est}$ in this unit.
  - The first team checkpoint is the earliest checkpoint on the sheet.
- **Error traps.**
  - Sorting by points instead of by rate.
  - Treating the sheet as a promise to defend, rather than a bet to check.
  - Writing a plan for comfort rather than one that can be wrong: a line you cannot be wrong about is a line you cannot learn from.
  - A decision field that says "keep going" with no minutes attached.
- **Next unit.** ch05.it01 turns the "+15 or switch" choice into a written stop rule and explains why time already spent should not drive it.