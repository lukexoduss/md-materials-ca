## Ratio Ordering as Fractional Knapsack

> **[Unverified] (whole unit).** CTFtime lists 542 teams for BYUCTF 2023. A third-party writeup index lists the points and final solve counts for the rows used below. I have not cross-checked either against the official archive. The `T_est` minutes are my assumptions, not measurements. All script output was observed by running the script below on **Ubuntu 24.04.5, Python 3.12.3, standard library only**. [Inference] The same script should run unchanged on Debian or Kali, since it uses only the standard library. No hardware or licensed tool is needed. [ctftime](https://www.ctftime.org/event/1935)[github](https://www.github.com/danieltaylor/ctf-writeups)

### Advance Organizer

**Where you are:** Chapter 4, Starting Order. Chapter 3 gave you buckets (A quick win, B core, C long shot, D skip). A bucket says what is worth doing. It does not say what to do *first* when minutes are limited.

**Refreshers (one sentence each):**

- ch00.it03: your calculator is a list of dicts, one per challenge, with EV $= p \times \text{points}$ and rate $= EV \div T_{est}$ (minutes).
- ch03.it03: the fit multiplier and the A–D buckets come from rates. Here every fit multiplier is set to 1.0 so the ordering logic shows up cleanly.
- Greedy vs DP: *greedy* takes the locally best item at each step. *DP* tries combinations to find the true best.

**New terms:**

- **Budget:** the minutes you can spend in this slot.
- **Knapsack:** a bag with a weight limit. Minutes are the weight and EV is the value.
- **Divisible:** a task you could stop partway and still bank a share of its EV. Challenges are *not* divisible: no flag, no points.
- **Unlock:** a challenge that cannot be started until another is solved.

**Problem solved:** turn a bucketed board into an ordered list with a time total.

> [!question] Entry Prediction  
> A board has 8 challenges and a 270-minute budget. Order A is highest points first. Order B is highest EV-per-minute first. Predict (1) roughly how much more EV B earns than A, and (2) whether B is guaranteed to be the best possible plan. Commit before opening the answer.

> [!check]- Answer & Why  
> B earns about 2.2–2.5× A's EV here (149.7 or 167.4 vs 67.8, depending on how carefully B handles unlocks). B is *not* guaranteed best: the true optimum is 170.7. Points are the author's difficulty guess, not your return per minute. The 500-point challenges cost the most minutes. Ratio ordering is exactly optimal only when tasks are divisible. Challenges are all-or-nothing, so the end of the budget can strand minutes.

### Concrete-to-Abstract Model

**Concrete case.** You fill a bag with a fixed capacity.

- **Sand** (divisible): take the densest sand first. Any minute spent on thinner sand could be swapped for denser sand and gain value. So density order is optimal. This is the *fractional knapsack*.
- **Boxes** (indivisible): density order still works well, but the last box may not fit and leaves empty space.

**Mapping:** density → EV/min, bag → budget, sand or box → challenge (a box).

```mermaid
flowchart TD
  A["Bucketed board: EV and T_est per item"] --> B["rate = EV / T_est"]
  B --> C["Rank by rate, highest first"]
  C --> D{"Top two within 20% of each other?"}
  D -- yes --> E["Prefer faster first signal: cheap probe, 5 min max"]
  D -- no --> F
  E --> F{"Is the best item locked behind a prerequisite?"}
  F -- yes --> G["Schedule prerequisite first, then re-rank the rest"]
  F -- no --> H
  G --> H{"Does it fit the remaining minutes?"}
  H -- yes --> I["Add to order, subtract T_est"]
  I --> C
  H -- no --> J["Take best-rate item that fits, or stop"]
  J --> K["Output: ordered list + cumulative minutes"]
```

**Three invariants:**

1. Divisible tasks: sorting by rate is optimal.
2. Indivisible tasks: the greedy plan falls short of the divisible bound by at most the EV of the first item that did not fit. Proof sketch: the divisible optimum is the greedy prefix plus a *fraction* of that item, and a fraction is worth at most the whole item.
3. Locks: a sort done once can place an unlock before its prerequisite. Re-rank after every pick.

### Worked → Faded Practice + Misconception Repair

**The artifact.** BYUCTF 2023 is retired, and its challenges are in the public archive at `pwn.college/ctf-archive/byuctf2023/`. The rows are Hexadecalingo (stego, 428 pts, 65 solves), MI6configuration parts 1–3 (pwn, 418/425/436 pts, 69/66/61 solves), the crypto challenge titled `𐐗𐐡𐐆𐐑𐐓𐐄?` (403 pts, 75 solves, called `Crypto-glyph` below), Criterion (OSINT, 496 pts, 17 solves), Paleontology (forensics/stego, 500 pts, 4 solves) and Q10 (forensics/stego, 500 pts, 5 solves).

**Two honest caveats:**

- Final solve counts are *hindsight*. Live, you would have only category base rates and cues. They are used here to test the ordering logic, not to model what you would know at minute 0.
- [Unverified] I do not know whether the three MI6configuration parts are gated. I treat them as a chain (part 2 needs part 1, part 3 needs part 2) to teach the constraint. On a real board, look for lock text.

**Run it** (save as `order.py`; the budget `B` is on its own line so the faded step can change it):

```python
from itertools import combinations

TEAMS = 542  # CTFtime event 1935, "542 teams total"

# name, category, points, solves, T_est (minutes, ASSUMED), requires (None or name)
BOARD = [
    ("Hexadecalingo",   "stego",    428, 65,  30, None),
    ("MI6config-1",     "pwn",      418, 69,  60, None),
    ("MI6config-2",     "pwn",      425, 66,  60, "MI6config-1"),
    ("MI6config-3",     "pwn",      436, 61, 120, "MI6config-2"),
    ("Crypto-glyph",  "crypto",   403, 75,  60, None),
    ("Criterion",       "osint",    496, 17, 120, None),
    ("Paleontology",    "forensic", 500,  4, 240, None),
    ("Q10",             "forensic", 500,  5, 240, None),
]
GRID = [0.05, 0.1, 0.25, 0.5, 0.75]

def snap(x):
    return min(GRID, key=lambda g: abs(g - x))

def build(board):
    rows = []
    for name, cat, pts, solves, t, req in board:
        frac = solves / TEAMS
        p = snap(frac)
        ev = p * pts
        rows.append(dict(name=name, cat=cat, pts=pts, frac=frac, p=p,
                         ev=ev, t=t, rate=ev / t, req=req))
    return rows

def fill(order, budget, rows_by_name):
    done, used, ev = [], 0, 0.0
    for name in order:
        r = rows_by_name[name]
        if r["req"] and r["req"] not in done:
            continue                      # locked: prerequisite not done
        if used + r["t"] <= budget:       # skip-and-continue if it does not fit
            done.append(name); used += r["t"]; ev += r["ev"]
    return done, used, ev

def greedy_rescan(rows_by_name, budget):
    """Repeatedly take the best-rate item that is unlocked AND fits."""
    done, used, ev = [], 0, 0.0
    while True:
        avail = [r for r in rows_by_name.values()
                 if r["name"] not in done
                 and (r["req"] is None or r["req"] in done)
                 and used + r["t"] <= budget]
        if not avail:
            return done, used, ev
        r = max(avail, key=lambda r: r["rate"])
        done.append(r["name"]); used += r["t"]; ev += r["ev"]

rows = build(BOARD)
by = {r["name"]: r for r in rows}

print("name            solves/542  p     EV   T   EV/min")
for r in sorted(rows, key=lambda r: r["rate"], reverse=True):
    print(f'{r["name"]:<15} {r["frac"]:.4f}     {r["p"]:<5} {r["ev"]:5.1f} {r["t"]:>3} {r["rate"]:.3f}')

B = 270
by_rate = [r["name"] for r in sorted(rows, key=lambda r: r["rate"], reverse=True)]
by_pts  = [r["name"] for r in sorted(rows, key=lambda r: r["pts"],  reverse=True)]

print("\nBudget", B, "min")
for label, order in (("one-pass sort", by_rate), ("points order", by_pts)):
    d, u, e = fill(order, B, by)
    print(f"{label:<13} used={u:>3} EV={e:6.1f} picks={d}")

d, u, e = greedy_rescan(by, B)
print(f"{'re-scan':<13} used={u:>3} EV={e:6.1f} picks={d}")

# exact optimum by brute force (2**8 subsets), respecting prerequisites
best = (0, None, 0)
for k in range(len(rows) + 1):
    for combo in combinations(rows, k):
        names = {r["name"] for r in combo}
        if any(r["req"] and r["req"] not in names for r in combo):
            continue
        t = sum(r["t"] for r in combo)
        if t <= B:
            e = sum(r["ev"] for r in combo)
            if e > best[0]:
                best = (e, sorted(names), t)
print(f"exact optimum used={best[2]:>3} EV={best[0]:6.1f} picks={best[1]}")

# fractional bound: ratio order, last item may be cut
used, ev = 0, 0.0
for name in by_rate:
    r = by[name]
    take = min(r["t"], B - used)
    ev += r["rate"] * take
    used += take
    if used >= B: break
print(f"fractional bound  EV={ev:6.1f}")
```

**Command:** `python3 order.py`. **Observed output:**

```text
name            solves/542  p     EV   T   EV/min
Hexadecalingo   0.1199     0.1    42.8  30 1.427
MI6config-2     0.1218     0.1    42.5  60 0.708
MI6config-1     0.1273     0.1    41.8  60 0.697
Crypto-glyph    0.1384     0.1    40.3  60 0.672
MI6config-3     0.1125     0.1    43.6 120 0.363
Criterion       0.0314     0.05   24.8 120 0.207
Paleontology    0.0074     0.05   25.0 240 0.104
Q10             0.0092     0.05   25.0 240 0.104

Budget 270 min
one-pass sort used=270 EV= 149.7 picks=['Hexadecalingo', 'MI6config-1', 'Crypto-glyph', 'Criterion']
points order  used=270 EV=  67.8 picks=['Paleontology', 'Hexadecalingo']
re-scan       used=210 EV= 167.4 picks=['Hexadecalingo', 'MI6config-1', 'MI6config-2', 'Crypto-glyph']
exact optimum used=270 EV= 170.7 picks=['Hexadecalingo', 'MI6config-1', 'MI6config-2', 'MI6config-3']
fractional bound  EV= 189.2
```

**Worked reading, with the decision at each step:**

1. **Probability:** snap `solves ÷ 542` to the grid. 0.1199 → 0.1, and 0.0314 → 0.05. Note that 0.0074 also snaps to 0.05, because the grid floor inflates the long shots.
2. **EV and rate:** $EV = p \times \text{pts}$, rate $= EV / T_{est}$. The EVs are nearly flat (about 40–44 for the top five), so the *minutes* decide the ranking. Hexadecalingo wins because 30 minutes is cheap, not because it scores more.
3. **Tie rule:** MI6config-2 (0.708), MI6config-1 (0.697) and Crypto-glyph (0.672) are within 20% of one another (ratios 1.054 and 1.037). Rule: prefer the one with the faster first signal. The board cannot tell you which that is. You would run a 5-minute cheap probe on each. I have not opened these challenges, so I cannot report what the probes show [Unverified].
4. **Lock:** the one-pass sort reached MI6config-2 before MI6config-1, skipped it as locked, and never came back. It filled the gap with Criterion and scored 149.7. Re-ranking after every pick scores 167.4. Those 17.7 EV are the cost of ignoring unlocks.
5. **Last slack:** after 210 minutes, 60 remain. MI6config-3 needs 120 and nothing else fits, so 60 minutes sit idle. The optimum drops Crypto-glyph for MI6config-3 and fills all 270 minutes for 170.7, which is +3.3 EV (about 2%).
6. **Bound:** if MI6config-3 were divisible, the 60 idle minutes would earn $60 \times 0.363 = 21.8$ more, giving 189.2. The gap from greedy (21.8) is under the stranded item's full EV (43.6), as invariant 2 predicts.

**Alternatives rejected:**

| Alternative | Result | Why rejected |
| --- | --- | --- |
| Points first | 67.8 | Points are an unreliable difficulty guess; it burns 240 min on a 4-solve challenge |
| One-pass sort | 149.7 | Ignores unlocks |
| Exact search | 170.7 | +2% is smaller than the error in a coarse $p$ grid; at 25 items the search has about 33.5 million subsets |

**Failed path.** The wrong hypothesis is "start with the highest-point challenge". Evidence that kills it: Paleontology is worth 500 points, but only 4 of 542 teams solved it, and at 240 assumed minutes its rate is 0.104, about 14× below Hexadecalingo's 1.427. Points order scored 67.8 against 167.4. [Inference] Because the 0.05 grid floor overstates its true $p$ (0.0074), the real gap is larger.

**Faded step.** Same board, budget changed with `sed 's/^B = 270/B = 150/' order.py | python3`.

> [!question] Faded Step  
> With $B = 150$, fill in the blanks. The best-rate item is ____ (30 min). After it, the best *unlocked* item is ____. Then ____ unlocks. Total minutes ____, EV ____. Is ratio greedy optimal here, and why or why not?

> [!check]- Answer & Why  
> Observed: re-scan picks Hexadecalingo, MI6config-1, MI6config-2, using 150 min for EV 127.1. Exact optimum is also 127.1, and the fractional bound is also 127.1. After Hexadecalingo, MI6config-2 is locked, so MI6config-1 goes next. Then MI6config-2 (0.708) beats Crypto-glyph (0.672). The one-pass sort scored 124.9, again losing to the lock. Greedy matches the optimum because the three items fill the budget exactly. With no stranded minutes, indivisibility costs nothing.

**Misconception repair:**

- *"Start with the hardest or highest-point challenge."* Points are the author's guess at difficulty. Your return is EV per minute. Here the 500-point rows earn the least.
- *"Greedy by ratio is optimal when tasks cannot be split."* It is optimal only when they *can* be split. Here, indivisible tasks left 60 minutes idle and cost 3.3 EV against the optimum. Greedy is near-optimal when items are small relative to the budget. It fails when a big item lands at the end, when locks exist, or when rates tie.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **(a)** Explain in two sentences why sorting by EV/min is optimal for divisible tasks but only near-optimal for challenges. **(b)** Same board, budget 180 minutes. Write the ordered list with cumulative minutes and total EV. **(c)** Your plan leaves idle minutes. State one thing you could do with them that keeps your decisions honest.

> [!check]- Answer & Why  
> **(a)** For divisible tasks, any minute spent on a lower-rate item can be swapped for a minute of a higher-rate item and gain EV, so rate order cannot be improved. Challenges are all-or-nothing, so an item that does not fit strands minutes that the divisible case would have used.
>
> **(b)** Observed with $B = 180$: Hexadecalingo (30 min, cumulative 30), MI6config-1 (60, cumulative 90), MI6config-2 (60, cumulative 150). Total EV 127.1, which equals the exact optimum. The one-pass sort scored 124.9 and the points order 67.6. The fractional bound is 147.3.
>
> **(c)** 30 idle minutes remain, and the shortest remaining item is assumed at 60. Use them for the 5-minute cheap probes that break the 20% tie, or to re-estimate `T_est` for Crypto-glyph. If a probe shows it is really a 30-minute task, its rate doubles and the plan changes.

### Retention Anchors

**Core primitives:** rate $= EV / T_{est}$. The rate order is the plan. A budget is a limit in minutes. A lock forces a prerequisite earlier.

**Causal edges:**

- Flat EVs mean `T_est` decides the order.
- Divisible tasks make rate order optimal; indivisible tasks strand minutes at the end of the budget.
- Locks break one-pass sorting, so re-rank after each pick.
- Greedy's shortfall is at most the EV of the first item that did not fit.

**Boundary conditions:**

- Stop and re-triage if two items tie within 20% of rate: prefer the faster first signal, found with a cheap probe of at most 5 minutes.
- Stop and re-triage if the last item does not fit: take the best-rate item that does, or re-estimate `T_est`.
- Realistic timebox for a novice: [Speculation, not measured] about 5 minutes to order a bucketed 25-item board once the calculator exists.

**Scored decision for this procedure:** an ordered list plus cumulative minutes, such as Hexadecalingo → MI6config-1 → MI6config-2, 150 minutes, EV 127.1 at a 180-minute budget.

**Next:** ch04.it02 (Four-Person Allocation and Claim Protocol).