## Four-Person Allocation and Claim Protocol

### Advance Organizer

**Goal.** You have an ordered list and four people about to start. By the end you will produce a seat table with timeboxes (a timebox is the longest minutes a person works a seat before stopping to re-check). You will also write one claim line per challenge and say what duplicated work costs.

**Prerequisites (one-line refreshers).**

- *ch01.it03:* team-hours (4 people × event length − sleep) are the scarce resource, so every seat has an opportunity cost.
- *ch04.it01:* sort by rate = EV ÷ minutes, where EV = p × points. Whole tasks can't be split, so pure greedy ordering can mislead.

**Three new tools.**

1. One person per category cluster at the start.
2. A pair-versus-solo threshold.
3. A claim protocol: one visible claim per challenge, with a known duplication cost.

**Real data.** The board slice is NahamCon CTF 2022 (28–30 April 2022, retired). Points and solve counts are published final values, so you are checking your estimates against a retired event.

- The Keeber 1–8 OSINT chain comes from the author's writeup ([CTFtime writeup 33474](https://ctftime.org/writeup/33474)).
- Web solve counts come from a third-party video description at bugbountyexplained.com [Unverified against the organizer's scoreboard].
- Final web points come from the [CTFtime task list](https://ctftime.org/event/1630/tasks/).
- I could not verify the event's total team count. The CTFtime scoreboard shows at least 1,779 teams, so raw solves ÷ teams is at most about 0.70 even for the easiest items.
- The team's p values below are coarse-grid judgments one or two steps above those base rates, because a competent four-person team beats the average scorer. They are inputs, not data.
- The team roster and skill matrix are **constructed** for teaching. The challenges are real.

**Novice timebox:** 10 minutes to produce the table; 5 once practiced. **Stop and re-triage if** the table isn't posted by minute 15 of the event. Seat the three people with obvious top-rate items now and finish the fourth seat afterward.

> [!question] Entry Prediction  
> The biggest number on this slice is Keeber 8 (482 points); next is Keeber 7 (474). Your instinct says everyone should attack the highest-value challenge together. Predict two things: can the team even start Keeber 8 at minute 0, and roughly how many expected points per person-minute does a four-on-one plan earn compared with spreading out?

> [!check]- Answer & Why  
> No. Keeber 8's own text says to pivot off the previous challenge, and the published writeup gets its starting input (a username) from Keeber 7's result. The biggest *open* number is Keeber 7: 74 solves, 90 minutes solo. Even if four people raise p to 0.25 and cut time to 60 minutes, the yield is about 0.49 expected points per person-minute. The spread-out table below earns 2.50, about five times better. The biggest number is only the biggest prize if you can reach it and a team can actually speed it up.

### Conceptual Why + Worked Example

#### Why each step works

**Clusters.** Challenges in one category often share context: the same site, repo, company, or toolchain. One lead per cluster builds that context once, instead of four people building it four times. Fit multipliers (from the skill matrix) *nudge* who leads. They never forbid anyone from working outside their specialty.

**Pairs.** A pair costs two person-minutes per minute, so it only pays if the pair is much better than one person plus a second solo seat. Define $m$ and the pair rate:

$$
m=\frac{p_{pair}}{p_{solo}}\cdot\frac{T_{solo}}{T_{pair}}\cdot\frac{1}{2}\qquad r_{pair}=m\cdot r_{solo}
$$

Pair only if $r_{pair}>r_{next}$, where $r_{next}$ is the rate of the best solo seat the partner gives up. The $\tfrac12$ means you need a probability lift, a large time cut, or both. "Two heads" is not enough.

**Claims.** Four people can't see each other's screens. A claim line posted *before* starting makes the work visible. The cost of skipping it is:

$$
\text{duplicate cost}=\text{minutes duplicated}\times r_{next}
$$

#### Step 1 — Inputs and dependencies

| Challenge | Cluster | Pts | Solves | p | T (min) | Needs |
| --- | --- | --- | --- | --- | --- | --- |
| Keeber 1 | OSINT | 50 | 1,246 | 0.75 | 10 | — |
| Keeber 2 | OSINT | 50 | 890 | 0.75 | 15 | — |
| Keeber 3 | OSINT | 50 | 377 | 0.5 | 20 | K2 |
| Keeber 4 | OSINT (+cracking) | 318 | 192 | 0.25 | 60 | K2 |
| Keeber 5 | OSINT | 50 | 573 | 0.5 | 20 | K2 |
| Keeber 6 | OSINT | 368 | 164 | 0.1 | 90 | K5 |
| Keeber 7 | OSINT | 474 | 74 | 0.1 | 90 | — |
| Keeber 8 | OSINT | 482 | 62 | 0.75* | 20* | K7 |
| Jurassic Park | web | 50 | 1,667 | 0.75 | 15 | — |
| EXtravagant | web | 50 | 1,056 | 0.75 | 20 | — |
| Personnel | web | 50 | 684 | 0.5 | 25 | — |
| Flaskmetal Alchemist | web | 168 | 260 | 0.25 | 60 | — |

*Conditional on Keeber 7 being solved. 62 of its 74 solvers finished it (84%). Treat that as optimistic, since those teams were already strong.

```mermaid
flowchart LR
  K1["Keeber 1<br/>50 pts"]
  K2["Keeber 2<br/>50 pts"] -->|"text: the ex-employee you found"| K3["Keeber 3<br/>50 pts"]
  K2 -.-> K4["Keeber 4<br/>318 pts"]
  K2 -.-> K5["Keeber 5<br/>50 pts"]
  K5 -->|"hint: pivot off the email"| K6["Keeber 6<br/>368 pts"]
  K7["Keeber 7<br/>474 pts"] -->|"text: pivot off the previous"| K8["Keeber 8<br/>482 pts"]
```

Solid edges are stated in the challenge text. Dashed edges are [Inference] from "the ex-employee" wording and the writeup's flow. I did not check whether the platform enforced locks. The plan only needs to know which answers come first.

#### Step 2 — Compute rates (runnable)

*Observed on:* Ubuntu 24.04.5 LTS container (Debian family), Python 3.12.3, standard library only, no packages. I did not run it on Kali [Unverified there; nothing in it is distro-specific].

```python
# alloc.py
board = [
 {"name":"Keeber 1","cl":"osint","pts":50, "solves":1246,"p":0.75,"t":10, "needs":[]},
 {"name":"Keeber 2","cl":"osint","pts":50, "solves":890, "p":0.75,"t":15, "needs":[]},
 {"name":"Keeber 3","cl":"osint","pts":50, "solves":377, "p":0.5, "t":20, "needs":["Keeber 2"]},
 {"name":"Keeber 4","cl":"osint","pts":318,"solves":192, "p":0.25,"t":60, "needs":["Keeber 2"]},
 {"name":"Keeber 5","cl":"osint","pts":50, "solves":573, "p":0.5, "t":20, "needs":["Keeber 2"]},
 {"name":"Keeber 6","cl":"osint","pts":368,"solves":164, "p":0.1, "t":90, "needs":["Keeber 5"]},
 {"name":"Keeber 7","cl":"osint","pts":474,"solves":74,  "p":0.1, "t":90, "needs":[]},
 {"name":"Keeber 8","cl":"osint","pts":482,"solves":62,  "p":0.75,"t":20, "needs":["Keeber 7"]},
 {"name":"Jurassic Park","cl":"web","pts":50, "solves":1667,"p":0.75,"t":15,"needs":[]},
 {"name":"EXtravagant","cl":"web","pts":50, "solves":1056,"p":0.75,"t":20,"needs":[]},
 {"name":"Personnel","cl":"web","pts":50, "solves":684, "p":0.5, "t":25,"needs":[]},
 {"name":"Flaskmetal Alchemist","cl":"web","pts":168,"solves":260,"p":0.25,"t":60,"needs":[]},
]
def group_rate(p, pts, t, people):          # expected points per person-minute
    return p * pts / (t * people)
def rate(ch):
    return group_rate(ch["p"], ch["pts"], ch["t"], 1)
def open_items(board, solved):              # items whose prerequisites are all solved
    return [c for c in board if all(n in solved for n in c["needs"])]
def pair_multiplier(p_solo, t_solo, p_pair, t_pair):
    return (p_pair / p_solo) * (t_solo / t_pair) / 2
def dup_cost(minutes, next_rate):
    return minutes * next_rate
```

(The remaining lines of the script just call these functions and print.) Observed output:

```text
== open at minute 0, best rate first ==
Keeber 1              osint EV=  37.5  rate=3.750
Keeber 2              osint EV=  37.5  rate=2.500
Jurassic Park         web   EV=  37.5  rate=2.500
EXtravagant           web   EV=  37.5  rate=1.875
Personnel             web   EV=  25.0  rate=1.000
Flaskmetal Alchemist  web   EV=  42.0  rate=0.700
Keeber 7              osint EV=  47.4  rate=0.527

== chain completion (solves of next step / solves of this step) ==
Keeber 2 -> Keeber 3: 377/890 = 0.42
Keeber 5 -> Keeber 6: 164/573 = 0.29
Keeber 7 -> Keeber 8: 62/74 = 0.84
```

#### Step 3 — Seat the table

Constructed skill matrix (fit multipliers, 1.0 = baseline all-rounder):

| Person | Web | OSINT/misc | Crypto/forensics | Pwn/rev |
| --- | --- | --- | --- | --- |
| Ana | 1.25 | 1.0 | 1.0 | 0.75 |
| Bo | 1.0 | 0.75 | 1.0 | 1.25 |
| Cy | 0.75 | 1.0 | 1.25 | 1.0 |
| Di | 1.0 | 1.25 | 0.75 | 1.0 |

This slice has only two clusters (web, OSINT), and Bo's and Cy's specialties have no items here. So rule 1 seats one lead per cluster that is present: Ana for web, Di for OSINT. The two remaining seats go to the best open, unclaimed slots.

**Gate-first tie-break.** Pure greedy would put Di on Keeber 1 (3.75 × 1.25). But Keeber 2 gates Keeber 3, 4, 5 and 6, which total 786 points (50 + 318 + 50 + 368). So Di takes the gate and Cy takes Keeber 1 at the same moment. Order matters little when everyone starts at once.

| Seat | Person | Challenge | Why this one | T_est | Timebox |
| --- | --- | --- | --- | --- | --- |
| 1 | Ana | Jurassic Park | web lead; best web rate (2.5) | 15 | 25 |
| 2 | Di | Keeber 2 | OSINT lead; gates 786 downstream points | 15 | 25 |
| 3 | Cy | Keeber 1 | best open rate (3.75); independent lookup | 10 | 20 |
| 4 | Bo | EXtravagant | best remaining open rate (1.875); web item distinct from Ana's | 20 | 30 |

Timeboxes are handed to you in this unit. ch04.it03 teaches how to set them.

**Alternatives rejected:** (a) all four on Keeber 7, the biggest open number, ruled out by the entry check (0.49 vs 2.50). (b) A seat per category label regardless of what's worth taking. This slice's binary and crypto seats don't exist, so Bo and Cy would sit idle.

**Failed path (wrong hypothesis).** "Keeber 8 is the best first target for the whole team."

- *Evidence:* it is locked behind Keeber 7 (62 solves, conditional on 74).
- *Misconception corrected:* highest value ≠ highest reachable rate.
- *Second misconception:* "Cy is crypto-lean, so Cy shouldn't touch OSINT." Fit is a nudge: Cy's 1.0 on Keeber 1's 3.75 rate beats any seat Cy could fill in-category here.

#### Step 4 — Score the decision

The first-wave EV is 150.0 for 60 person-minutes, about 2.50 per person-minute, finishing in about 20 minutes of wall-clock. The all-in alternative earns about 0.49. Because p and T are coarse, trust the ratio of roughly 5×, not the decimals.

**Decision: seat table A. Score: EV 150, ≈20 min wall-clock, decided in ≤10 min.**

#### Step 5 — Second wave: the pair test

By about minute 15, Keeber 2 is done and Keeber 3, 4 and 5 open. Keeber 4 (318 points) comes with a hint (John the Ripper may support `.kdbx`). The writeup shows two independent halves:

- Half one is the cracking toolchain: `keepass2john`, then hashcat.
- Half two is the wordlist. The first 30,000+ word list contained the answer but would not have finished in time. A 72-word list of invented words from the repo's text found it in 4 minutes 35 seconds.

Team judgment for a Di+Cy pair: $p$ rises 0.25 → 0.5 and $T$ falls 60 → 40. Cy is the crypto lean (1.25), so Cy pairs with Di.

|  | $r_{solo}$ | $m$ | $r_{pair}$ | $r_{next}$ | Pair? |
| --- | --- | --- | --- | --- | --- |
| Keeber 4 | 1.325 | 1.50 | 1.987 | 1.25 (Keeber 3/5) | **Yes** |
| Keeber 6 (sequential steps, no lift: $p$ 0.1, $T$ 90 → 80) | 0.409 | 0.562 | 0.230 | 1.25 | **No** |

Observed output of those two lines: `K4 solo=1.325 m=1.50 pair rate=1.987` and `K6 solo=0.409 m=0.562 pair rate=0.230`.

#### Step 6 — Claim protocol (runnable)

The claim file is a plain text file. Check first; claim only if nobody has. `||` runs the right side only if the left side found nothing. *Observed on:* Ubuntu 24.04.5, GNU bash 5.2.21, GNU grep 3.11.

```bash
grep -i "keeber 4" claims.txt || echo "00:15 · Di+Cy · Keeber 4 · OSINT/crypto · 40" >> claims.txt   # Di claims
grep -i "keeber 4" claims.txt || echo "00:17 · Bo · Keeber 4 · OSINT · 60" >> claims.txt             # Bo tries 2 min later
cat claims.txt
```

```text
00:15 · Di+Cy · Keeber 4 · OSINT/crypto · 40
```

Bo's `grep` printed Di's existing line and appended nothing, so Bo reads the line and takes the next slot. If your team uses chat instead of a shared file, search the channel for the challenge name before posting. The line format is `time · name(s) · challenge · category · T_est`. A pair is two names on one line.

#### Step 7 — What a collision costs

*Constructed counterfactual over real challenge data.* Without claims, Di announces "K2 done" and both Di and Cy start Keeber 4 at 00:15. They discover each other at 00:35, so 20 minutes are duplicated. Cy's next slot is Keeber 3 at 1.25 points per minute:

$$
20\times1.25=25.0\text{ expected points}
$$

That is exactly one Keeber 3, so one quick win lost. The check-and-claim line costs about 30 seconds.

### Faded Example

Setup (about minute 15): Di+Cy hold Keeber 4. Ana and Bo are free, and fit is treated as 1.0 for these shallow items. Open and unclaimed items with rates: Keeber 3 (1.25), Keeber 5 (1.25), Personnel (1.00), Flaskmetal Alchemist (0.70), Keeber 7 (0.527). Keeber 6 is locked behind Keeber 5; Keeber 8 is locked behind Keeber 7.

> [!question] Fill in and check your four steps
>
> 1. Should Ana+Bo pair on Keeber 5? Use $p_{pair}=0.5$ (no lift), $T_{pair}=15$ (solo 20). Compute $m$ and $r_{pair}$, and identify $r_{next}$.
> 2. If only Ana were free, which of Keeber 3 and Keeber 5 would she take, and why?
> 3. Seat both. Write the two claim lines (timebox 30 each).
> 4. Give the wave's EV, person-minutes and rate.

> [!check]- Answer & Why
>
> 1. $m=\frac{0.5}{0.5}\cdot\frac{20}{15}\cdot\frac12=0.667$ and $r_{pair}=0.667\times1.25=0.83$. Bo's best leftover solo is Keeber 3 at 1.25, so $r_{next}=1.25$. $0.83<1.25$, so **no pair**. Shaving 5 minutes off a 20-minute single-step item doesn't justify a second person.
> 2. **Keeber 5.** The rates tie, but Keeber 5 gates Keeber 6 (368 points) and Keeber 3 gates nothing here. With two seats free, the tie-break only decides who goes first.
> 3. `00:16 · Ana · Keeber 5 · OSINT · 20` and `00:16 · Bo · Keeber 3 · OSINT · 20`. They are distinct claims, so no collision. Keeber 3, 4 and 5 share one GitHub repo (per the writeup), so clone it once. The claim unit is still the challenge.
> 4. EV = 25 + 25 = 50; person-minutes = 40; rate 1.25; about 20 minutes of wall-clock.

### Boundary Conditions & Failure Modes

| Situation | What breaks | Do this instead |
| --- | --- | --- |
| Fewer open items than free people | Idle people "help" and duplicate | Take the best open unclaimed item; claim it |
| Full boards have 6+ clusters | One seat per cluster can't fit four people | Lead seats go to the four clusters with the best top-of-list rates |
| You can't name two independent halves | Pair multiplier is a wish ($m\le0.5$) | Solo |
| Two claim lines for one challenge | Arguing about who started first | Earlier *line* wins; the later line yields. Start times aren't visible |
| Claim older than its timebox | The claim becomes a lock nobody works | Ask the claimer; don't silently duplicate |
| Shared artifact (one repo, one site) | Triple setup | Fetch once and announce it; keep claims per challenge |

Limits of the data: this slice has only two clusters. Points are final published values; at hour 0 a dynamic challenge shows a higher starting value. Re-planning later in the event is not covered here.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem — hour 6  
> The easy tier is cleared and Keeber 5 is done. Ana, Bo, Cy and Di are free, with the same fit matrix as above. Open and unclaimed (final points from the CTFtime task list, solves from the third-party count above):
>
| Challenge | Pts | Solves | p | T (min) |
| --- | --- | --- | --- | --- |
| Hacker Ts (web) | 422 | 127 | 0.1 | 90 |
| Two For One (web) | 473 | 76 | 0.1 | 90 |
| Deafcon (web) | 491 | 45 | 0.05 | 120 |
| Poller (web, 500 is the board's biggest) | 500 | 36 | 0.05 | 120 |
| Keeber 6 | 368 | 164 | 0.1 | 90 |
| Keeber 7 | 474 | 74 | 0.1 | 90 |
>
> (1) Rank by rate. (2) Test Ana+Bo pairing on Two For One ($p$ unchanged, $T_{pair}=75$). (3) Seat all four with fit and give every seat a 120-minute timebox. (4) State EV, person-minutes, and your re-triage condition.

> [!check]- Answer & Why  
> (1) Rates: Keeber 7 0.527, Two For One 0.526, Hacker Ts 0.469, Keeber 6 0.409, Poller 0.208, Deafcon 0.205. (2) $m=1\cdot\frac{90}{75}\cdot\frac12=0.6$, so $r_{pair}=0.6\times0.526=0.315$. The partner would otherwise take the fourth-best solo (Keeber 6, 0.409), and $0.315<0.409$ means **no pair**. (3) Ana → Two For One (web 1.25), Bo → Hacker Ts, Di → Keeber 7 (OSINT 1.25), Cy → Keeber 6. Each seat gets a 120-minute timebox. Poller, the biggest number, ranks fifth. (4) EV ≈ 47.3 + 42.2 + 47.4 + 36.8 = 173.7; person-minutes = 360; ≈0.48 per person-minute. Re-triage if any two people find they're on the same challenge: the later claim yields and takes the next open slot (Poller). Bo (pwn/rev lean) on web and Cy (crypto lean) on OSINT is the specialist-only misconception refuted again.

> [!question] Transfer — a collision with a twist  
> The claim file reads:
>
> 
>
```text
01:00 · Ana · Two For One · web · 90
01:00 · Bo · Hacker Ts · web · 90
01:00 · Di · Keeber 7 · OSINT · 90
01:05 · Cy · Two For One · web · 90
```
>
> Cy actually started Two For One at 00:50 and posted late. Who yields? Estimate the duplicate cost using Keeber 6 (0.409) as the next slot. What one habit prevents it?

> [!check]- Answer & Why  
> Cy yields: the later *claim line* (01:05) loses, even though Cy started first. Cy duplicated 15 minutes (00:50–01:05), so the cost is $15\times0.409\approx6.1$ expected points. Had Ana yielded instead, she'd have lost only about 5 minutes. The rule costs about 4 extra points but needs no discussion, because start times aren't visible. The habit is to run the check-and-claim line *before* touching the challenge, so any collision shows up in the first 30 seconds.

> [!warning] Editor flags: accuracy issues left unchanged, resolve before release
>
> - **Base rates:** Jurassic Park's 1,667 solves ÷ 1,779 teams is about 0.94, not at most 0.70. The claim that p sits above base rates also fails for this item.
> - **Pair rule:** $r_{pair}>r_{next}$ is not sufficient in general. Comparing against both seats gives $r_{pair}>(r_{solo}+r_{next})/2$. The pair verdicts worked above stay the same under this test.
> - **Claim output:** the commands shown would also print Bo's `grep` match, so Di's line should appear twice. Rerun them and replace the output block.

### Retention Anchors

**Decision triggers**

- Ordered list in hand → find clusters and gates first, then seat.
- Considering a pair → name the two independent halves, then compute $m$ and compare $r_{pair}$ with $r_{next}$.
- Starting any challenge → check-and-claim line first.

**Invariants**

- One visible line per challenge; earlier line wins.
- $r_{pair}=m\cdot r_{solo}$; the $\tfrac12$ means pairs rarely win without a lift.
- Duplicate cost = minutes × next rate.
- Every table ends with EV, person-minutes and a time estimate.

**Error traps**

- Chasing the biggest number (locked, or p too low).
- Treating fit as permission to stay in your lane.
- Treating a hoped-for "two heads" gain as a measured $m$.
- Posting the claim after starting.

Keep `claims.txt` and table A: Chapter 7's autopsy template will reuse them.