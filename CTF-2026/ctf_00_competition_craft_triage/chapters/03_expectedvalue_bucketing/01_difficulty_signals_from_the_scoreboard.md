## Difficulty Signals from the Scoreboard

### Advance Organizer

**Where you are.** Chapter 3 turns a jeopardy scoreboard (a board of independent challenges, each worth points) into a ranked plan. This unit is the first step: what does the board alone tell you, before you open a single challenge statement?

**What you already have.**

- From ch00.it02: a base rate is $\text{solves} \div \text{teams}$, snapped to the grid 0.05, 0.1, 0.25, 0.5, 0.75.
- From ch01.it02: static points never change, dynamic points fall as solves rise, and ties are broken by the time of a team's last scoring solve.

**The problem this unit solves.** Points feel like difficulty and a solve count feels like proof. Both are weaker than they look. You will turn a board into a per-challenge $p$ (your team's chance of solving it) using the solve count, learn where points mislead, and add the time axis (solve velocity).

**Terms used below.**

- **Scoring team:** a team with at least one point. This is the usual denominator $N$.
- **Solve fraction:** $\text{solves} \div N$.
- **Solve velocity:** solves per hour since the first solve.
- **Proxy:** a stand-in number used when the real one is hidden.

**Cost.** Every minute spent reading the board is a team-minute not spent solving. The whole pass below has a budget of 3 minutes.

> [!question] Entry Prediction  
> DiceCTF 2023 had a challenge called `welcome` (1 point) that 969 teams solved. It also had `survey` (also 1 point). Predict how many teams solved `survey`: about 960, about 190, or about 10? Then say what that count tells you about how hard `survey` is.

> [!check]- Answer & Why  
> **About 190 (the archive says 191).** The count is low but the challenge is not hard. The archived `challenge.yaml` says the flag comes from completing a feedback survey, and it carries `value: 1` and `tiebreakEligible: false`. It was optional and paid nothing, so most teams never attempted it. A solve count measures **attempts that succeeded**, not difficulty. That is the core of the unit.

### Concrete-to-Abstract Model

**Concrete: a real board.** These are rows from DiceCTF 2023's published challenge table (retired event, 48-hour window, Fri 3 Feb 2023 21:00 UTC to Sun 5 Feb 21:00 UTC).

| Category | Challenge | Points | Solves |
| --- | --- | --- | --- |
| misc | welcome | 1 | 969 |
| misc | survey | 1 | 191 |
| crypto | Provably Secure | 111 | 237 |
| web | recursive-csp | 115 | 178 |
| pwn | bop | 117 | 159 |
| web | unfinished | 290 | 14 |
| web | jwtjail | 458 | 3 |
| web | impossible-xss | 500 | 0 |

Sources: [table](https://github.com/dicegang/dicectf-2023-challenges), [event window](https://ctftime.org/event/1838).

**Representational: the pipeline.**

```mermaid
flowchart TD
  A["Board row: category, points, solves, first-solve time"] --> B{"Team count N visible?"}
  B -- yes --> C["frac = solves / N"]
  B -- no --> D["N proxy = solves of the welcome-style flag"]
  D --> C
  C --> E["Snap frac to grid: 0, 0.05, 0.1, 0.25, 0.5, 0.75"]
  E --> F{"First solve recent compared with event length?"}
  F -- yes --> G["Count is young: nudge p up one grid step and mark it young"]
  F -- no --> H["EV = p x points"]
  G --> H
  H --> I["Decision line: EV, minutes, rate, confidence"]
```

**Abstract: the invariant.** Points carry the **author's prior** (a guess made before anyone played). Solves carry the **field's evidence** (what actually happened). Only evidence from the same event, divided by that event's team count, gives a $p$ you can multiply by points:

$$
p = \text{snap}\!\left(\frac{\text{solves}}{N}\right), \qquad EV = p \times \text{points}, \qquad \text{rate} = \frac{EV}{\text{minutes}}
$$

**Why points are unreliable here.** In DiceCTF 2023 only `welcome` and `survey` carry a hand-set `value: 1`. The two dynamic challenges I opened (`recursive-csp`, `unfinished`) have no `value` line. [Inference] They use the platform's decaying default. If that is right, the displayed points are mostly the solve count in disguise, which is one measurement, not two. The first command block below tests this.

### Worked -> Faded Practice + Misconception Repair

#### Worked example: base rate and expected value from the archive

Base image: Ubuntu 24.04.5 LTS container (my run). Packages: `python3` 3.12.3 (stdlib only), `curl` (version not recorded). No hardware or licensed tools are needed. On Debian or Kali: `sudo apt-get install -y python3 curl` ([Unverified]: I did not run it there).

```bash
$ curl -sS -o dice_main.md https://raw.githubusercontent.com/dicegang/dicectf-2023-challenges/main/README.md && wc -lc dice_main.md
  46 3407 dice_main.md
$ curl -sS https://raw.githubusercontent.com/dicegang/dicectf-2023-challenges/main/misc/survey/challenge.yaml | grep -E '^(value|tiebreakEligible)'
value: 1
tiebreakEligible: false
$ for c in recursive-csp unfinished; do printf ''\%s: '' $c; curl -sS https://raw.githubusercontent.com/dicegang/dicectf-2023-challenges/main/web/$c/challenge.yml | grep -c -E '^value'; done
recursive-csp: 0
unfinished: 0
```

```python
# triage.py  (read it; you only need to run it)
import re
GRID = [0.0, 0.05, 0.1, 0.25, 0.5, 0.75]   # 0.0 = "below grid"

def load(path):
    rows = []
    for line in open(path, encoding="utf-8"):
        m = re.match(r"\|\s*(\w+)\s*\|\s*\[([^\]]+)\]\([^)]*\)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|", line)
        if m:
            rows.append({"category": m[1], "name": m[2], "points": int(m[3]), "solves": int(m[4])})
    return rows

def base_rate(solves, teams):
    frac = solves / teams
    return frac, min(GRID, key=lambda g: abs(g - frac))   # nearest grid value

rows = load("dice_main.md")
teams = max(r["solves"] for r in rows)        # proxy: welcome's solve count
print("rows:", len(rows), "| teams proxy:", teams)
for n in ["recursive-csp", "bop", "Provably Secure", "unfinished", "jwtjail"]:
    r = next(x for x in rows if x["name"] == n)
    f, p = base_rate(r["solves"], teams)
    ev = p * r["points"]
    print(f"{n:<16} pts={r['points']:<3} solves={r['solves']:<3} frac={f:.3f} p={p:<4} EV={ev:5.2f} rate@30min={ev/30:.2f}")
```

```text
$ python3 triage.py
rows: 38 | teams proxy: 969
recursive-csp    pts=115 solves=178 frac=0.184 p=0.25 EV=28.75 rate@30min=0.96
bop              pts=117 solves=159 frac=0.164 p=0.1  EV=11.70 rate@30min=0.39
Provably Secure  pts=111 solves=237 frac=0.245 p=0.25 EV=27.75 rate@30min=0.93
unfinished       pts=290 solves=14  frac=0.014 p=0.0  EV= 0.00 rate@30min=0.00
jwtjail          pts=458 solves=3   frac=0.003 p=0.0  EV= 0.00 rate@30min=0.00
```

A second check tests the "points are solves in disguise" claim on the 36 rows worth more than 1 point:

```python
# check.py
import re
rows = [(int(m[1]), int(m[2])) for m in
        (re.match(r"\|[^|]*\|[^|]*\|\s*(\d+)\s*\|\s*(\d+)\s*\|", l) for l in open("dice_main.md")) if m]
dyn = sorted((s, p) for p, s in rows if p > 1)        # drop the two 1-point rows
print(len(dyn), "dynamic rows; points never rise as solves rise:",
      all(a[1] >= b[1] for a, b in zip(dyn, dyn[1:])))
print("most-solved dynamic row:", dyn[-1], " | fewest:", dyn[0])
```

```text
$ python3 check.py
36 dynamic rows; points never rise as solves rise: True
most-solved dynamic row: (237, 111)  | fewest: (0, 500)
```

All 36 dynamic rows are ordered the same way by points and by solves. Points added no second opinion. The hand-set rows (`value: 1`) are the only place the author's own judgment shows. Rows with 0 or 1 solves all sit at 500, and I read that as a cap ([Inference]).

**Annotated decision: `recursive-csp`.**

1. **Denominator.** I assume the board hides the team count. `welcome` is a join-the-Discord flag that nearly every active team solves, so I use its 969 solves as $N$. This is [Inference] and likely a slight undercount.
2. **Fraction.** $178 / 969 = 0.184$.
3. **Snap.** The distances to the neighbouring grid values are $|0.184 - 0.25| = 0.066$ and $|0.184 - 0.10| = 0.084$, so $p = 0.25$.
4. **Value.** $EV = 0.25 \times 115 = 28.75$.
5. **Time.** I have not read the statement, so I use a flat 30-minute placeholder for every row. Real estimates come in ch03.it02. The rate is $28.75 / 30 = 0.96$ points per minute.

**Decision record.**

- **Trigger:** a board showing solves per challenge.
- **Rejected:** ranking by points (115 vs 117 does not separate `recursive-csp` from `bop`), and copying $p$ from a previous event (see the failed path below).
- **Why:** the solve fraction is evidence from this field at this event.

Decision line to log: `recursive-csp | N=969 (proxy) | solves=178 | p=0.25 | pts=115 | EV=28.75 | min=30 (placeholder) | rate=0.96 | conf=likely (borderline vs bop)`. Chapter 7's autopsy template reuses these lines to check $p$ against what happened, so keep the format.

**Below-grid rows.** The old grid floor of 0.05 would give `impossible-xss` (0 solves, 500 points) $EV = 0.05 \times 500 = 25.0$, which beats `bop`'s 11.7. That is nonsense, so this unit adds a "below grid" value of 0. A fraction under 0.025 snaps to 0, and the row gets EV 0 and no further time.

**Hand shortcut (no division).** The snap boundaries are the midpoints between grid values: 0.025, 0.075, 0.175, 0.375, 0.625. Multiply them once by $N$. For $N = 969$ the cut counts are 24, 73, 170, 363 and 606:

| Solves | $p$ |
| --- | --- |
| under 24 | 0 |
| 24 to 72 | 0.05 |
| 73 to 169 | 0.1 |
| 170 to 363 | 0.25 |
| 364 to 605 | 0.5 |
| 606 or more | 0.75 |

Every later row is a lookup.

**Timebox and stop conditions.** The whole 25-row fraction pass gets **3 minutes**. By hand with the cut counts, I expect 3 to 8 minutes on a first attempt ([Unverified]: I have not timed novices). Stop and re-triage if:

- the board hides solve counts. Use statement signals only (ch03.it02).
- $N$ is neither shown nor inferable.
- you hit 3 minutes. Keep the rows you have and move on.

> [!question]  
> **Faded step.** Using the cut counts for $N = 969$, take `Provably Secure 2` (crypto, 117 points, 155 solves). Find $p$, $EV$ and the rate at the 30-minute placeholder. Does it differ from `bop` (159 solves)?

> [!check]- Answer & Why  
> 155 falls in the 73 to 169 row, so $p = 0.1$. Then $EV = 0.1 \times 117 = 11.70$ and the rate is $11.70 / 30 = 0.39$. It does not differ from `bop` (159 solves, same row): both are 11.70. The fractions are $155 / 969 = 0.160$ and $159 / 969 = 0.164$. Both sit just below the 0.175 boundary. `recursive-csp` sits just above it. If you read the grid cells literally, `recursive-csp` looks 2.5 times better than `bop` (0.25 against 0.1), even though its solve fraction is only about 12% higher. **When two fractions straddle a boundary within about 0.02, treat them as roughly tied.** This is my working rule, not a published standard.

**Solve velocity: the missing time axis.** A solve count is a snapshot. Velocity is $\text{solves} \div \text{hours since the first solve}$. A live board gives you the first-solve time, so you can compute it directly. An archive does not, but it does give a floor. The first solve happened inside the 48-hour window, so true velocity is at least $\text{solves} \div 48$:

- `recursive-csp`: $178 / 48 = 3.7$ per hour, about one solve every 16 minutes.
- `unfinished`: $14 / 48 = 0.29$ per hour.
- `jwtjail`: $3 / 48 = 0.06$ per hour, about one solve every 16 hours.

On a live board, a count of 3 an hour after the first solve means something different from a count of 3 thirty hours after it. In the first case the challenge is **young**. In the second it is stuck. My working rule: if the first solve is under about a tenth of the event length old, nudge $p$ up one grid step and write `young` beside it ([Inference]; tune it after your first event).

**Failed path.**

- **Wrong hypothesis:** "A challenge worth about 110 points is a freebie, because last time it was."
- **Setup:** at LA CTF 2023, `CATS!` was worth 107 points with 683 solves. One participant rated its difficulty 1 star of 10 ([writeup](https://ctftime.org/writeup/36169)). The same participant reports ranking 397 of 980 teams ([page](https://siunam321.github.io/ctf/LA-CTF-2023)). So $683 / 980 = 0.70$, which snaps to $p = 0.75$ ([Unverified] denominator).
- **Applying it to DiceCTF:** a 111-point DiceCTF challenge would be treated the same way. That gives $EV = 0.75 \times 111 = 83.25$.
- **Killing evidence:** `Provably Secure` had 111 points and 237 solves out of 969, so $p = 0.25$ and $EV = 27.75$. The wrong hypothesis overstates the value 3 times over.
- **Cause:** points live on an event-specific scale set by that event's formula and field. I am not claiming `Provably Secure` is harder in absolute terms ([Inference]).

**Misconception 1: "Points directly equal difficulty."** Refuted three ways: the same points mean different solve fractions across events (0.70 against 0.245), points are a function of solves within a dynamic event (the `check.py` result), and in a static event they are only the author's pre-play guess.

**Misconception 2: "Few solves means hard."** Refuted by `survey`: 191 solves, 1 point, and a name and `value: 1` that explain why. A low count can mean unattractive (low reward), **young** (little time), or hard. Only the first two are visible on the board. Category popularity may also thin counts: fewer specialist teams means fewer attempts. I did not find a retired table that isolates that effect, so treat it as [Speculation] by analogy with `survey`.

### Exit Check (Production & Transfer)

> [!question]  
> **Part 1 (causal).** In two or three sentences, explain why a count of 191 on a 1-point challenge does not mean it is hard, and name the two archive fields that show it.
>
> **Part 2 (transfer).** Google CTF 2023 Quals had 675 scoring teams ([CTFtime](https://ctftime.org/event/1929)). `web/biohazard` had 14 solves and 333 points ([source](https://gist.github.com/arkark/340ffadc009a4dd07be6696e0dec4553)). `misc/papapapa` had 128 solves ([source](https://blogs-b4j.pages.dev/2023/06/26/google-ctf-2023-writeup)); I did not retrieve its points. Compute $p$ for both. For `biohazard`, write the decision line with the 30-minute placeholder. For `papapapa`, say whether you can compute $EV$ and what you would do.

> [!check]- Answer & Why  
> **Part 1.** The count measures successful attempts, and `survey` was an optional feedback form worth almost nothing, so most teams never tried it. The fields are `value: 1` (a hand-set reward that was tiny) and `tiebreakEligible: false` ([Inference] that this excludes it from the tie-break clock; I did not read the platform source).
>
> **Part 2.** `biohazard`: $14 / 675 = 0.021$. That is closer to 0 (distance 0.021) than to 0.05 (distance 0.029), so $p = 0$ and $EV = 0$. Decision line: `biohazard | N=675 | solves=14 | p=0 | pts=333 | EV=0 | min=0 beyond the read | rate=0.00 | conf=likely`. Do not read the statement. A raw 333 points does not rescue a fraction below the grid.
>
> `papapapa`: $128 / 675 = 0.190$, nearest to 0.25 (distance 0.060 against 0.090 for 0.1), so $p = 0.25$. But it sits within 0.02 of the 0.175 boundary, so call it borderline. Without its points you cannot compute $EV$. Read the points off the live board, then multiply, and tag it `likely` rather than `sure`.

### Retention Anchors

**Core primitives.**

- Solve fraction $= \text{solves} \div N$.
- $p$ is the fraction snapped to $\{0, 0.05, 0.1, 0.25, 0.5, 0.75\}$.
- $EV = p \times \text{points}$.
- Rate $= EV \div \text{minutes}$.
- Velocity $= \text{solves} \div \text{hours since first solve}$.

**Causal edges.**

- In dynamic scoring, points fall as solves rise, so points and solves are one signal.
- A hand-set value (`value: 1`) is the author's judgment and breaks that link.
- Points are scaled by the event's formula and field, so $p$ must come from same-event solves divided by that event's $N$.
- A coarse grid turns small fraction differences near a boundary into large $EV$ differences.
- A low count is evidence only when you know it is neither unattractive nor young.

**Boundary conditions.**

- Counts hidden: stop and use statement signals (ch03.it02).
- $N$ not shown: use the sanity-check flag as a proxy and tag $p$ `likely` or `guess`.
- Fraction under 0.025: $p = 0$, spend no more time.
- Straddling a grid boundary: treat the two as tied.
- First solve under about a tenth of event length old: nudge $p$ up one step and mark `young`.
- Static-scoring event: points are only the author's prior, so solves are your only evidence.
- Pass budget: 3 minutes. Stop and re-triage when it is spent.