## The Team-Hour Budget and the Objective

### Advance Organizer

**Where this fits.** Earlier units gave you two tools. Unit ch00.it01 ranks challenges by expected value, $p \times \text{points}$, and by rate, which is expected value divided by minutes. Unit ch01.it02 showed that a challenge's points are either fixed or fall as more teams solve it, and that ties go to the team whose last scoring solve came first.

**The problem.** A rate tells you which challenge to open *next*. It does not tell you how many "nexts" you can afford, or what you are trying to win. Those two answers become the first two lines of every plan: a **budget line** and an **objective line**. Every later triage decision spends the budget and serves the objective.

**Terms, defined before use:**

- **Team-hour:** one person working one hour. Four people working in parallel for one hour spend 4 team-hours.
- **Timebox:** a fixed time limit you set before starting, after which you stop and re-decide.
- **Attempt:** one person, one challenge, one timebox. A **sustained** attempt gets its whole timebox without interruption.
- **Objective:** the thing the event rewards that you have decided to chase: score, rank, or rating.
- **Marginal value:** what the *next* hour is worth, not the average of the hours already spent.

**What comes next.** Chapter 2 starts reading the surface of challenge statements. This unit sets the budget those readings spend. Chapter 7's autopsy template will compare the header you write here with what actually happened, so write it as if someone will check it later.

> [!question] Entry Prediction  
> A four-person team enters an event whose rules page says it runs for 48 hours. Nobody skips sleep. Commit to a number: roughly how many hours of person-effort will the team really have for solving, and how did you get it?

> [!check]- Answer & Why  
> About **136 team-hours**, not 192. The naive $4 \times 48 = 192$ counts hours in which people are asleep. A sleeping person cannot be reassigned, so those hours do not exist as a resource. With 7 hours of sleep per night over two nights, each person has $48 - 14 = 34$ hours. Then $4 \times 34 = 136$. Any answer from about 120 to 140 shows the right reasoning. If you answered 192, you made the exact error this unit repairs.

### Intuition to Formalism (Concreteness Fading)

**Concrete: one real, retired event.** CSAW CTF Qualification Round 2025 is a public, archived round. Its published rules describe a 48-hour online qualifying round with about 20 challenges worth between 1 and 500 points. The rules page is a live document, and I read it on 2026-12-04. Rather than trust the headline, derive the length from the start and end timestamps. Those timestamps are the artifact that triggers this whole procedure.

> **Environment for both command blocks below.** Base image: Ubuntu 24.04.5 LTS (the sandbox I ran in, not Debian or Kali). Packages: GNU coreutils 9.4 and Python 3.13.18 standard library, with nothing to install. [Inference] Both tools should behave identically on Debian or Kali, but I did not run them there. macOS ships BSD `date`, which rejects `-d`, so use a Linux shell.

```bash
date --version | head -1
hours() { s=$(date -u -d ''$1" +%s); e=$(date -u -d ''$2" +%s); echo "$3: $(( (e - s) / 3600 )) h"; }
hours "2025-09-12 16:00" "2025-09-14 16:00" "CSAW Quals 2025"
hours "2025-11-06 17:00" "2025-11-08 05:00" "CSAW Finals 2025"
hours "2023-11-17 18:00" "2023-11-18 18:00" "Square CTF 2023"
hours "2023-11-18 04:00" "2023-11-18 08:00" "MUST CTF Qualifier 2023"
hours "2023-12-08 13:00" "2023-12-10 21:00" "HTB University CTF 2023"
```

Observed output:

```text
date (GNU coreutils) 9.4
CSAW Quals 2025: 48 h
CSAW Finals 2025: 36 h
Square CTF 2023: 24 h
MUST CTF Qualifier 2023: 4 h
HTB University CTF 2023: 56 h
```

The inputs are real. CSAW's rules give the qualifier as 12 September 2025 16:00 UTC to 14 September 16:00 UTC, and the final round as 6 November 17:00 UTC to 8 November 05:00 UTC. CTFtime's 2023 listing gives the other three windows: Square CTF 17 to 18 November, MUST CTF Qualifier 18 November 04:00 to 08:00 UTC, and HTB University CTF 8 to 10 December. UTC is the world clock these pages use, so convert the start to your local time before planning sleep.

**Decision and rejected alternatives:**

| Rejected shortcut | Why it fails here |
| --- | --- |
| Assume "a weekend event" | The windows above run from 4 h to 56 h, so the length must be read from the page. |
| Trust the headline length alone | Start and end timestamps catch rescheduled or odd windows. |

### Worked Example: The CSAW Quals Budget, Step by Step

1. **Length.** $L = 48$ h, from the timestamps.
2. **People.** $N = 4$.
3. **Raw ceiling.** $4 \times 48 = 192$ team-hours. This pretends every person is at the keyboard all the time.
4. **Hours away.** Sleep plan: 7 h per night, and I assume the window contains two nights. This depends on your time zone, so adjust it. $S = 14$. Add any absence you already know about (class, meals, travel) to $S$.
5. **Per person.** $48 - 14 = 34$ h.
6. **Team.** $4 \times 34 = 136$ team-hours.
7. **Timebox.** $T = 60$ min, a default for novices. Attempts: $136 \times 60 / 60 = 136$, which is 34 per person.
8. **Gate.** $34 \ge 3$, so it passes by a wide margin.
9. **Read the result.** With about 20 challenges, 136 attempts is roughly 6.8 per challenge. The clock will not be the binding limit. Hours spent on challenges that never convert will be. That is why marginal value comes next.

The same arithmetic as code. You only need to *read* it:

```python
def budget(people, event_hours, sleep_each, timebox_min):
    awake_each = event_hours - sleep_each
    team_hours = people * awake_each
    attempts = team_hours * 60 / timebox_min
    per_person = attempts / people
    return {"team_hours": team_hours, "attempts": attempts,
            "per_person": per_person, "ok": per_person >= 3}
```

`budget` is a function: it takes four arguments and returns one dictionary. The last line of the function applies the gate you will meet in a moment. Observed output (`python3 -I`, Python 3.13.18):

```text
CSAW Quals 2025            team_hours= 136  attempts= 136.0  per_person= 34.0  ok=True
Square CTF 2023            team_hours=  68  attempts=  68.0  per_person= 17.0  ok=True
MUST CTF Qualifier 2023    team_hours=  16  attempts=  16.0  per_person=  4.0  ok=True
MUST @ 90-min timebox      team_hours=  16  attempts= 10.67  per_person= 2.67  ok=False
```

The sleep values were my assumptions: 14 h for the 48-hour round, 7 h for the 24-hour round, and none for the 4-hour round. Only the windows are data.

**Procedure card.** Timebox: 5 minutes for a novice. Output: the two header lines below. **Stop and re-triage if** you cannot state the objective in one sentence after 3 minutes (read the event's rules page first), or if the gate fails.

**Abstract invariant.**

$$
H = N\,(L - S) \qquad A = \frac{60\,H}{T} \qquad a = \frac{A}{N} \qquad \text{gate: } a \ge 3
$$

Here $H$ is team-hours, $A$ is total attempts, and $a$ is attempts per person. Gate passed or failed is the scored decision.

```text
OBJECTIVE: <score | rank | rating | learning> — one sentence with the number or place that counts
BUDGET:    H = N x (L - S) team-hours; A attempts at T min; a per person; gate PASS/FAIL; set up in <minutes>
```

Filled in for the CSAW qualifier. The rules invite the top 15 eligible European teams by qualifying points to the finals, so a European team could write:

```text
OBJECTIVE: rank — finish inside the top 15 eligible European teams, the cut the rules use for the Finals invitation
BUDGET:    136 = 4 x (48 - 14) team-hours; 136 attempts at 60 min; 34 per person; gate PASS; set up in 5 min
```

```mermaid
flowchart TD
    L["Event length L, from start and end times"] --> H["Team-hours H = N x (L - S)"]
    N["People N"] --> H
    S["Hours away S per person: sleep plus known absences"] --> H
    H --> A["Attempts A = 60 x H / T"]
    T["Timebox T minutes, fixed"] --> A
    A --> P["Per person a = A / N"]
    P --> G{"a at least 3?"}
    G -- yes --> W["Write header: objective line plus budget line"]
    G -- no --> R["Re-triage: shrink scope, keep T"]
    O["Objective: score, rank, rating or learning"] --> W
    O --> M["Marginal value of next hour = best remaining rate toward the objective"]
```

### First-Principles Mechanism & Misconceptions

**Why the budget exists.** Every hour spent on one challenge is an hour not spent on another; economists call this opportunity cost. The budget is the total pool of those hours. If you overstate it, you commit to more work than the pool can pay for. Then you quietly stretch timeboxes to cover the gap, and the stop rule you set at the start never fires.

**Why the timebox stays fixed and scope shrinks.** The success probability $p$ you estimated belonged to a stated timebox. Cut $T$ to squeeze in more attempts and $p$ falls, because an attempt too short to finish is close to a guaranteed failure. You gain attempts and lose what they were for. When the gate fails, shrink *scope*: fewer challenges opened and a lower target on the objective line.

**Why the gate is 3.** One attempt leaves no recovery from a wrong pick. Two allow one recovery but leave nothing to finish with. Three allow a wrong pick, a recovery, and one completed try. This is a course rule of thumb, not an industry standard.

**The objective changes what the next hour is worth.**

| Objective | What counts | Value of the next hour | Real example |
| --- | --- | --- | --- |
| Score gate | Reaching a fixed number of points | Full value until the number is banked, near zero for that goal afterwards | Mexican teams in the CSAW final round must earn at least 300 points to be considered for the award ceremony. |
| Rank | Placing above specific other teams | Points matter only relative to others; ties go to the earlier last scoring solve | CSAW's judging says the team with the most points at the end of each round advances. |
| Rating | Placement, scaled by the event's weight | Behaves like rank inside one event | CTFtime's 2023 listing shows a numeric figure beside each event, from 0.00 to 83.00 among those displayed. I did not retrieve the exact rating formula. |
| Learning | A skill you named in advance | Value is the skill gained, not the points | You choose it, but you must write it down. |

**Marginal value, concretely.** The ladder below uses *illustrative parameters*: placeholder challenges W to Z, with $p$ taken from the coarse grid. It is not an archived scoreboard, and it shows only the arithmetic. Observed output from the same script:

```text
W: EV= 75.0  rate= 75.0 points/hour
X: EV= 62.5  rate= 62.5 points/hour
Y: EV= 50.0  rate= 50.0 points/hour
Z: EV= 25.0  rate= 25.0 points/hour
```

The marginal value of the next hour is the top rate, 75 points per hour on W. Suppose W fails its first timebox with no progress. Drop $p$ one grid step, from 0.75 to 0.5, and W's rate becomes 50. That is below X's 62.5, so the next hour moves to X. Under a rank objective you follow the ladder. Under a learning objective you might open Z anyway, because Z teaches something you named. Either choice is legitimate if the objective line says so.

#### Misconception 1: "The goal is to solve as many challenges as possible."

> [!question] Predict  
> Does the team with the most solves win?

> [!check]- Answer & Why  
> **No.** The rules above say points decide advancement, and challenges in one round range from 1 to 500 points. In the illustrative ladder, solving W and X gives 350 points from two solves, while Y alone gives 500 from one. Solve count is not what any objective in the table counts. Under a 300-point gate, solves beyond the gate add nothing toward it.  
> **Repair:** the goal is progress on the stated objective, per team-hour.

#### Misconception 2: "All event hours are equally valuable."

> [!question] Predict  
> Are hour 3 and hour 45 worth the same?

> [!check]- Answer & Why  
> **No.** There are four independent reasons. Sleeping hours yield nothing. The best-rate challenge gets used first, so later hours buy lower rates (75, then 62.5, then 50 in the ladder). On a decaying challenge, the same solve later earns fewer points. After a score gate is met, extra hours are worth almost nothing toward it.  
> **Repair:** price an hour by the best remaining use of it.

#### The failed path

**Wrong hypothesis:** "48 hours × 4 people = 192 hours, so we can afford about 20 challenges at nearly 10 hours each."  
**Killing evidence:** the budget script returns 136, not 192, so the hypothesis overstates the pool by 41%. Even 136 is a ceiling, since meals and fatigue take hours that nobody listed in $S$. A plan built on 192 hits the gate late, after timeboxes have already stretched.  
**Misconception corrected:** all hours are equal.

### Contrasting Cases

|  | Case A: CSAW Quals 2025 | Case B: CSAW Finals 2025 | Case C: MUST CTF Qualifier 2023 |
| --- | --- | --- | --- |
| Length (from timestamps) | 48 h | 36 h | 4 h |
| Sleep assumed per person | 14 h (two nights) | 7 h (one night; depends on your time zone) | 0 h |
| Team-hours | 136 | 116 (hand arithmetic: $4 \times 29$) | 16 |
| Attempts at 60 min | 136 (34 each) | 116 (29 each) | 16 (4 each) |
| Gate at 60 min | PASS | PASS | PASS, narrowly |
| Objective that fits | Rank: top 15 eligible European teams | Score gate: 300 points (the Mexico rule above) | Learning or small score target; rank needs a scoreboard I could not retrieve |
| What changes behaviour | Budget is ample, so the ladder decides each hour | After 300 banked, the next hour moves to learning, unless rank also matters | At a 90-minute timebox, $a = 2.67$: gate FAILS, so cut scope |

**Non-example (the plan header you must not write):**

```text
OBJECTIVE: win
BUDGET:    4 x 48 = 192 hours, so try everything
```

It fails three ways. "Win" names no number or place. 192 counts sleeping hours. "Try everything" is the solve-count misconception wearing a plan's clothes.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Write the three budget formulas and the gate from memory. Then explain why $S$ must include more than sleep, and why a failed gate shrinks scope instead of the timebox.

> [!check]- Answer & Why  
> $H = N(L - S)$, $A = 60H/T$, $a = A/N$, with the gate $a \ge 3$. $S$ counts every hour a person cannot be at the keyboard, so known absences like class or travel belong in it. Leaving them out overstates $H$ for the same reason ignoring sleep does. Cutting $T$ lowers $p$ for each attempt, so you gain attempts that mostly fail. Cutting scope keeps each attempt winnable.

> [!question] Discrimination  
> A teammate's header reads: "OBJECTIVE: solve everything we can. BUDGET: 4 people x 36 h = 144 team-hours." Name every defect and say what to fix first.

> [!check]- Answer & Why  
> Defect 1: the objective is the solve-count misconception and names no number or place, so fix it first. It decides what the next hour is worth. Defect 2: 144 ignores $S$, so no sleep is subtracted. Defect 3: there is no timebox, attempt count, or gate. Repair the objective first because every other choice depends on it.

> [!question] Novel transfer (gate passes)  
> CTFtime lists ASIS CTF Finals 2023 as 29 December 14:30 UTC to 30 December 14:30 UTC. Four people, 7 h of sleep each, 90-minute timebox. Compute $H$, $A$, $a$ and the gate result.

> [!check]- Answer & Why  
> $L = 24$. Each person has $24 - 7 = 17$ h. $H = 4 \times 17 = 68$. $A = 68 \times 60 / 90 \approx 45.3$. $a \approx 11.3$. The gate passes. Read the length from the timestamps, subtract $S$, then convert hours to attempts at the *stated* timebox.

> [!question] Novel transfer (gate fails)  
> CTFtime lists Code X Sport Jung'23 as a three-hour on-site event, 05:30 to 08:30 UTC on 23 December. Four people, no sleep, 90-minute timebox. Compute the gate result and say what to do. Then say why dropping to 45 minutes is the wrong fix.

> [!check]- Answer & Why  
> $H = 4 \times 3 = 12$. $A = 12 \times 60 / 90 = 8$. $a = 2$, so the gate **fails**. At 60 minutes it would give $a = 3$, passing exactly. Keep $T = 90$ and shrink scope: open fewer challenges and lower the target on the objective line. Dropping to 45 minutes gives $a = 4$ on paper. But the $p$ you estimated for a 90-minute attempt no longer applies, and the extra attempts are mostly failures.

> [!question] Marginal value  
> In the ladder, W fails its first timebox with no progress. By the coarse-grid rule, where does the next hour go, and what are the two rates being compared?

> [!check]- Answer & Why  
> W's $p$ drops from 0.75 to 0.5, so its rate becomes $0.5 \times 100 = 50$ points per hour. X's rate is 62.5, so the next hour goes to X. Marginal value is the best *remaining* rate, and a failed attempt lowers a challenge's rate.

> [!question] Spiral link and misconception check  
> (a) Your team has banked exactly 300 points, and the only objective on your header is the 300-point gate. What is the next hour worth toward that objective? (b) On a decaying challenge from ch01.it02, why is the same solve worth less later, and what does that say about "all hours are equal"?

> [!check]- Answer & Why  
> (a) Close to zero toward the gate. Spend it on a stated learning goal, or add a rank objective to the header on purpose. (b) Decay means value falls as more teams solve the challenge, so a solve made later earns fewer points. The same effort pays differently depending on when it lands, so hours are not equal.

### Retention Anchors

**Primitives**

- Team-hour = one person for one hour; $H = N(L - S)$.
- Attempts $A = 60H/T$; per person $a = A/N$.
- Gate: $a \ge 3$ or re-triage.
- Objective: score gate, rank, rating, or learning, stated in one sentence with a number or place.
- Marginal value = the best remaining rate toward the stated objective.
- Header (objective line plus budget line) = the scored decision, set up in about 5 minutes.

**Causal edges**

- Sleeping hours cannot be reassigned → they cannot be in $H$.
- Overstated $H$ → over-commitment → stretched timeboxes → the stop rule never fires.
- Shorter $T$ → lower $p$ → more attempts but fewer solves.
- Objective changes the value of the next hour: a gate drops to zero once met, rank is relative, learning is a named skill.
- A failed attempt lowers $p$ one grid step → the rate falls → the next hour moves.

**Refuted misconceptions**

- "Solve as many as possible" is wrong. Points toward the stated objective per team-hour is the measure.
- "All hours are equal" is wrong. An hour is priced by the best remaining use of it.
- "192 hours" is wrong. Subtract $S$ and expect 136.