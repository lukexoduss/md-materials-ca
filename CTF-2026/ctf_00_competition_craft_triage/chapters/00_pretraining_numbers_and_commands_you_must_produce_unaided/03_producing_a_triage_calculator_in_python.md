## Producing a Triage Calculator in Python

### Advance Organizer

**Goal.** From a blank file, write a short Python program that takes a list of challenges and prints them ranked by expected points per minute. Then check it against your own paper ranking.

**What you already have (one line each).**

- *ch00.it01:* expected value is $\text{EV} = p \times \text{points}$, and the rate is $\text{EV} \div \text{minutes}$.
- *ch00.it02:* $p$ starts from a base rate (solves ÷ teams) and gets nudged on the coarse grid 0.05, 0.1, 0.25, 0.5, 0.75.
- *Python:* you can follow code. This unit makes you write it.

**New words, explained once.**

- A **function** is a named recipe: you hand it inputs (**arguments**) and it hands back an answer (the **return value**).
- A **dict** (dictionary) is one labelled record, like `{"name": "Log4J", "points": 119}`. You look values up by label.
- A **list of dicts** is many such records in a row. That is your scoreboard.
- A **key function** is a function you give `sorted()` so it knows what number to sort each record by.

**Where the data comes from.** The challenge names and point values below are real, copied from the archived task list for Google CTF 2022 Quals (CTFtime event 1641, retired). Values on an archived page may differ from what a team saw live. **The `p` and `minutes` columns are my practice assumptions, not measurements.** In a real event they come from your it02 base-rate work.

| Name | Points (archived) | p (assumed) | Minutes (assumed) |
| --- | --- | --- | --- |
| Treebox | 50 | 0.5 | 60 |
| Log4J | 119 | 0.5 | 45 |
| MLSteal | 118 | 0.25 | 90 |
| Cycling | 201 | 0.25 | 120 |
| FixedASLR | 240 | 0.1 | 180 |
| ILIKETRAINS | 314 | 0.05 | 240 |

**Environment.** The target is a Debian `python3` image with no extra packages; the script uses only built-in Python. I ran everything below on **Ubuntu 24.04.5 LTS, `/usr/bin/python3`, Python 3.12.3**. I did not run it on Debian. The code uses nothing version-specific, so I expect identical output, but run `python3 --version` and note yours.

**Timebox: 25 minutes.** *Stop and re-triage if* you are still fighting syntax at minute 25. Switch to a paper or spreadsheet table. The scoring logic matters; the language does not.

> [!question] Entry Prediction  
> Cover the next section. Using the table above:
>
> 1. By hand, which challenge has the highest rate, and where does ILIKETRAINS (314 points, the biggest) land?
> 2. Someone runs `sorted(board, key=rate)` with nothing else. Which challenge prints first?
>
> > [!check]- Answer & Why
> >
> > 1. **Log4J** is first at about 1.32 points/min ($0.5 \times 119 \div 45$). ILIKETRAINS is **last** at about 0.065 ($0.05 \times 314 \div 240$). Big points with a low $p$ and a long time cost lose to modest points that are likely and quick.
> > 2. **ILIKETRAINS** prints first. `sorted()` goes smallest to largest unless told otherwise, so the *worst* row leads. This is the misconception "sorted() sorts descending by default", and the run below shows it.

### Conceptual Why + Worked Example

**Why the program has this shape.** Your it01 hand calculation was three steps: compute EV, divide by minutes, sort. Each step becomes one small piece of code. `ev` and `rate` are separate functions so each can be tested alone. `sorted()` calls your key function once per record, gets a number back, and orders the records by that number.

```mermaid
flowchart LR
  A["board: list of dicts"] --> B["sorted(board, key=rate)"]
  B --> C["calls rate(c) once per dict"]
  C --> D["rate(c) calls ev(c), divides by minutes"]
  D --> E["one number per dict"]
  E --> F["new list, ordered by those numbers"]
  A -. "unchanged" .-> A
```

The dotted arrow is the point: `sorted()` builds a **new** list and leaves `board` alone.

**Step 1: the file.** Create `triage.py` in your editor (nano or vim, as in the terminal unit). Write the two small functions first:

```python
def ev(c):
    return c["p"] * c["points"]

def rate(c):
    return ev(c) / c["minutes"]
```

*Rationale.* `c` is one dict. `c["p"]` looks up its `p`. `return` is what makes the answer come back out; without it the function hands back nothing. `rate` reuses `ev`, so the EV formula lives in exactly one place.

**Step 2: the ranking function.**

```python
def show_ranking(challenges):
    ranked = sorted(challenges, key=rate, reverse=True)
    for c in ranked:
        print(c["name"], round(ev(c), 1), round(rate(c), 3))
    return ranked
```

*Rationale.* `key=rate` passes the function itself, with no parentheses, so `sorted` can call it later. `reverse=True` flips the order to largest first. `round(x, 1)` keeps one decimal so the output is readable. `return ranked` lets later code reuse the sorted list.

**Step 3: the data and the call.** Write the six rows from the table as a list of dicts named `board`, then end the file with `show_ranking(board)`. The `board` list follows this pattern, one dict per row:

```python
{"name": "Log4J", "points": 119, "p": 0.5, "minutes": 45},
```

**Step 4: run it.**

```
# Ubuntu 24.04.5 LTS, python3 (apt package) 3.12.3, no pip packages
$ python3 triage.py
Log4J 59.5 1.322
Cycling 50.2 0.419
Treebox 25.0 0.417
MLSteal 29.5 0.328
FixedASLR 24.0 0.133
ILIKETRAINS 15.7 0.065
```

Cycling's true EV is 50.25. Python's `round` shows 50.2 because 50.25 is a floating-point edge case. Ignore the last digit.

**Compare with your hand ranking.** The order should match your paper table row for row. If it doesn't, either the paper or the code has an arithmetic slip. Find which by computing one row by hand.

### The scored decision

For a four-person team, the top four rows by rate are the starting order, one person each: **Log4J, Cycling, Treebox, MLSteal.** Leave FixedASLR and ILIKETRAINS for later.

- **Expected return:** $59.5 + 50.25 + 25 + 29.5 = 164.25$ points.
- **Person-minutes:** $45 + 60 + 90 + 120 = 315$, so about $0.52$ points per person-minute.
- **First checkpoints:** Log4J at minute 45, Treebox at 60, MLSteal at 90, Cycling at 120.

**Alternatives rejected.**

- *Sort by points:* puts ILIKETRAINS first and Treebox last, the opposite of the rate order.
- *Sort by EV alone:* ignores time, so it still ranks 120-minute Cycling above 45-minute Log4J's rate.

**Kill criterion (a working convention, not a law).** At 2× your minutes estimate with no flag, step $p$ down one grid notch, set minutes to your honest remaining estimate, and re-run. That re-run is the re-triage. Example: Treebox at minute 120 drops to $p=0.25$ with 60 minutes left, so $50 \times 0.25 \div 60 \approx 0.21$ (hand arithmetic). That is half its original rate but still above the best idle row, FixedASLR at 0.133, so you stay.

> [!question] Retrieval: apply the kill criterion  
> Cover the example above. Treebox (50 points, started at $p=0.5$ with a 60-minute estimate) reaches minute 120 with no flag. Assume 60 minutes remain.
>
> 1. What does the kill criterion change, and what is the new rate?
> 2. Do you keep Treebox or move its person to FixedASLR (rate 0.133)?
>
> > [!check]- Answer & Why
> >
> > 1. $p$ steps down one grid notch, from 0.5 to 0.25, and minutes becomes the honest remaining 60. New rate: $50 \times 0.25 \div 60 \approx 0.21$.
> > 2. **Keep Treebox.** 0.21 is still above FixedASLR's 0.133.
> >
> > *Why:* the criterion re-runs triage with updated inputs. It does not ask how much time you have already spent. The comparison that matters is the row's new rate against the best alternative's rate, not against its own original rate. Treebox lost half its rate and still wins that comparison.

### Faded Example

Same structure, two rows, with the key steps blanked. Fill in `____1` through `____3`:

```python
def ev(c):
    return c["p"] * c["points"]

def rate(c):
    return ev(c) / c["minutes"]

def show_ranking(challenges):
    ranked = sorted(challenges, key=____1, reverse=____2)
    for c in ranked:
        print(c["name"], round(rate(c), 3))
    ____3 ranked

small = [
    {"name": "A", "points": 100, "p": 0.5,  "minutes": 100},
    {"name": "B", "points": 80,  "p": 0.25, "minutes": 20},
]
result = show_ranking(small)
print(result[0]["name"])
```

What do the last three lines print?

> [!question] Fill the blanks and predict the output
>
> > [!check]- Answer & Why  
> > `____1` is `rate`, `____2` is `True`, `____3` is `return`.
> >
> > Observed output (Ubuntu 24.04.5, Python 3.12.3):
> >
> > 
> >
> > ```
> > B 1.0
> > A 0.5
> > B
> > ```
> >
> > - `key=rate` has no parentheses, because `sorted` must receive the function and call it per row.
> > - `reverse=True` is needed so the highest rate comes first.
> > - `return` is needed so `result` holds the list. `result[0]` is the first dict, so `["name"]` gives `B`.
> > - Hand check: A is $50 \div 100 = 0.5$ and B is $20 \div 20 = 1.0$.

### Boundary Conditions & Failure Modes

**The wrong hypothesis, killed by evidence.** The hypothesis: *"`sorted(board)` rearranges my list and puts big first."* Both halves are false. Observed on a plain list `[30, 10, 20]`:

```
sorted(nums)                    # result thrown away
print(nums)                  -> [30, 10, 20]    original unchanged
print(sorted(nums))          -> [10, 20, 30]    smallest first
print(sorted(nums, reverse=True)) -> [30, 20, 10]
```

The original is unchanged, and the default is ascending. Real run of `sorted(board, key=rate)` with no `reverse`:

```
ILIKETRAINS 0.065
FixedASLR 0.133
MLSteal 0.328
Treebox 0.417
Cycling 0.419
Log4J 1.322
```

This corrects the misconception "if I can follow this code, I can write it". Reading these results feels easy. Producing `reverse=True` and keeping the returned list is exactly where memory fails, which is why the production check is unaided.

**Real error messages you will meet** (Python 3.12.3):

| Mistake | Observed message |
| --- | --- |
| `sorted(board)` with no key | `TypeError: '<' not supported between instances of 'dict' and 'dict'` |
| `key=rate()` with parentheses | `TypeError: rate() missing 1 required positional argument: 'c'` |
| Forgot `return` in `rate` | prints `None` instead of a number |
| A row with `"minutes": 0` | `ZeroDivisionError: float division by zero` |

> [!question] Retrieval: predict the failure  
> Cover the table above.
>
> 1. You write `sorted(board, key=rate())` with parentheses. What kind of error appears, and why does it happen before `sorted` sorts anything?
> 2. One challenge row has `"minutes": 0`. Which line fails, and with what error?
>
> > [!check]- Answer & Why
> >
> > 1. A `TypeError`: `rate() missing 1 required positional argument: 'c'`. With parentheses, Python calls `rate` immediately, while it is still building the arguments for `sorted`, and no record `c` has been handed over. `sorted` needs the function itself (no parentheses) so it can supply one record per call.
> > 2. A `ZeroDivisionError: float division by zero`, raised on `return ev(c) / c["minutes"]` inside `rate`. Dividing by 0 is undefined, and the whole ranking stops at that row rather than skipping it.

**Where the method itself breaks.**

- **Near ties.** Cycling (0.419) and Treebox (0.417) differ by half a percent, far inside the noise of your $p$ and minutes guesses. Treat them as tied.
- **Garbage in, garbage out.** The calculator ranks your guesses, not reality. A $p$ off by one grid step can reorder the board.
- **Python versions differ** across Debian releases. Avoid fancy syntax (quotes inside f-strings, for example) in a 25-minute build.

### Exit Check (Unassisted Problem & Transfer)

**Rules.** Open a blank file. Do not look at the code above. Timebox 25 minutes. Reading the reference does not count. If you are still stuck on syntax at minute 25, do the paper table and move on.

> [!question] Unassisted problem  
> Write a function `rank_names(challenges, key)` that returns a **list of names**, best first, sorted by whatever key function it is given. Use these four rows (real names and points from the same archived task list; $p$ and minutes assumed). Call it with the EV-per-minute key and print the result.

| Name | Points | p | Minutes |
| --- | --- | --- | --- |
| Appnote | 50 | 0.75 | 30 |
| LEGIT | 201 | 0.25 | 60 |
| Engraver | 199 | 0.1 | 120 |
| segfault labyrinth | 189 | 0.25 | 150 |

> **Transfer.** Now rank by **raw points per minute, ignoring $p$**. What new code do you write, and which row changes position most?
>
> > [!check]- Answer & Why
> >
> > 
> >
> > ```python
> > def ev(c):
> >     return c["p"] * c["points"]
> >
> > def rate(c):
> >     return ev(c) / c["minutes"]
> >
> > def raw_rate(c):
> >     return c["points"] / c["minutes"]
> >
> > def rank_names(challenges, key):
> >     ranked = sorted(challenges, key=key, reverse=True)
> >     names = []
> >     for c in ranked:
> >         names.append(c["name"])
> >     return names
> > ```
> >
> > Observed (Ubuntu 24.04.5, Python 3.12.3):
> >
> > 
> >
> > ```
> > ['Appnote', 'LEGIT', 'segfault labyrinth', 'Engraver']   # key=rate
> > ['LEGIT', 'Appnote', 'Engraver', 'segfault labyrinth']   # key=raw_rate
> > ```
> >
> > - **Transfer answer:** write one new key function, `raw_rate`, and pass it. Nothing else changes. That is the payoff of passing a function into `sorted`.
> > - **Biggest mover:** Engraver rises from last to third. Ignoring $p$ treats a 10% shot like a sure thing. The $p$ column is doing real work.
> > - **Decision:** by EV rate (1.25, 0.84, 0.32, 0.17 points/min), start Appnote then LEGIT. Appnote's 30 minutes is the first checkpoint, and 150 + 120 person-minutes for the last two rows is the cost of ignoring them.

### Retention Anchors

**Decision triggers.**

- Need a ranking by a new quantity? Write a new key function. Don't edit `sorted`.
- Output looks backwards? Check `reverse=True`.
- Code won't run at minute 25? Paper table. Logic over language.

**Invariants.**

- `sorted()` returns a **new** list and leaves the original untouched.
- The key function is passed **without parentheses**.
- A function that computes a value must `return` it.

**Error traps.**

- Reading code is not writing code. Only an unaided run counts.
- Treat near-equal rates as ties; the guesses behind them are coarse.
- Log each row's estimated rate, actual minutes, and solved-or-not as you play. Chapter 7's autopsy template reuses exactly that record.