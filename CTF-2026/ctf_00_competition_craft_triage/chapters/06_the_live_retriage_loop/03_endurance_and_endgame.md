## Endurance and Endgame

### Advance Organizer

**Where this fits.** Earlier units gave you the loop: observe, classify, bucket, order, act. They also gave you the team-hour budget: $4 \times \text{event length} - \text{sleep}$. This unit covers the two ends of a long event. In the middle, sleep decides how many good hours you have. In the last two hours, the clock decides which work is still worth doing.

**The problem it solves.** Teams that treat the event as one flat block of hours make two predictable mistakes. They run everyone until they break, and they spend the final hours opening new hard challenges. You will leave with two written artifacts, each with times: a four-person **sleep rotation** (a schedule saying who sleeps when) and an **endgame line** (a pre-committed rule for the last two hours).

**Terms used here.**

- **Checkpoint:** a scheduled moment when someone looks at the scoreboard. This unit assumes one per hour, matching the time-based triggers from ch06.it01.
- **Partial:** a challenge where real progress exists but no flag has been submitted.
- **Usable minutes:** minutes left in the event minus a 10-minute submission buffer.

---

> [!question] Entry Prediction  
> It is hour 46 of a 48-hour event. A teammate says: "Two hours left, nobody has solved the 300-point challenge, let's all go at it." Another says: "Let's skip sleep entirely and stay awake the whole event, more hours means more points." Before reading on, decide: is each plan good, bad, or "it depends"? Write one sentence on what number you would want to see first.

> [!check]- Answer & Why  
> Both plans are usually bad, for related reasons. The 300-point idea fails a rate-and-fit test: a long shot has low probability and a long time estimate, so its EV per minute is tiny. It may not even fit in the minutes left. The no-sleep idea confuses raw hours with useful hours. The numbers to want are $p$ and the time estimate for the first plan, and your team's output per awake hour late in the event for the second. This unit gives you the formulas.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: two teams, 24 hours, same four people

Team Steady plans sleep in four-hour blocks, one person at a time. Team Marathon stays awake for all 24 hours.

By raw count, Marathon has $4 \times 24 = 96$ team-hours. Steady has $96 - 16 = 80$. Marathon is ahead by 16 hours, or 20%.

Marathon is ahead only if each of its hours produces as much as one of Steady's. Let $r$ be the average output per awake hour for Marathon, relative to Steady's output per hour. Marathon wins only if:

$$
96\,r > 80 \quad\Longrightarrow\quad r > \frac{80}{96} \approx 0.83
$$

So if tiredness costs Marathon more than about 17% of its output on average, Marathon loses. Fatigue is not spread evenly. It piles up in the late hours, which are also the endgame hours where a wrong submission is least recoverable.

**Error rate rising with hours awake.** This unit treats it qualitatively: the longer someone has been awake, the more often they mistype a flag, skip a check, or repeat the same step. No fixed numbers here, because your team's own data comes later in the arc. The cost is concrete, though. Many events enforce a wrong-attempt policy or rate limit on flag submissions (from ch01.it03), so careless late attempts can cost you submission time.

#### Representational: the 48-hour rotation as a table

Hours are counted from event start. Shift them so sleep lands in your team's real local night. This is the rotation the script below checks. "S" means asleep.

| Event hours | A | B | C | D | Awake |
| --- | --- | --- | --- | --- | --- |
| 0–6 |  |  |  |  | 4 |
| 6–10 | S |  |  |  | 3 |
| 10–14 |  | S |  |  | 3 |
| 14–18 |  |  | S |  | 3 |
| 18–22 |  |  |  | S | 3 |
| 22–30 |  |  |  |  | 4 |
| 30–34 | S |  |  |  | 3 |
| 34–38 |  | S |  |  | 3 |
| 38–42 |  |  | S |  | 3 |
| 42–46 |  |  |  | S | 3 |
| 46–48 |  |  |  |  | 4 |

Three design choices are visible in the table:

- Nobody sleeps in the first six hours, when the first triage and claims happen.
- Sleepers are staggered, so at least three people are awake at all times.
- D, the last sleeper, wakes at hour 46, exactly when the endgame starts, with the freshest eyes on the team.

#### Abstract: the invariants

> **Rotation rule.** For event length $L$ hours with 4 people, a rotation is valid if (1) at least 2 people are awake every hour, (2) nobody is asleep in the endgame window, and (3) the last sleeper wakes no later than the start of the endgame.
>
> **Endgame rule.** In the last 120 minutes: flush all found flags first; allow no new starts unless the challenge is bucket A; spend the remaining time on partials ranked by EV per minute, and only partials that pass the fit test below; at 10 minutes left, submissions only.
>
> **Fit test.** A task fits if $k \times T_{\text{remaining}} \le \text{usable minutes}$, with $k \approx 1.5$ to $2$ as in your timebox rule.

---

### Runnable: check a rotation in code

This is a checker you can read and edit. It uses only the Python standard library. The decision it supports is yes or no: adopt this rotation or fix it.

**Environment:** I ran this in Ubuntu 24.04.5 LTS (Debian-family), Python 3.12.3. Debian or Kali with `python3` should behave the same since no packages are used, but I did not run it on Debian or Kali itself [Unverified].

```python
# rotation_check.py - stdlib only. Checks a sleep rotation hour by hour.
EVENT_HOURS = 48          # change to 24 for a 24-hour event
MIN_AWAKE = 2             # hard floor: never fewer than this awake
ENDGAME_START = EVENT_HOURS - 2

# Each entry: who sleeps, from hour (inclusive) to hour (exclusive).
sleep_blocks = [
    {"who": "A", "start": 6,  "end": 10},
    {"who": "B", "start": 10, "end": 14},
    {"who": "C", "start": 14, "end": 18},
    {"who": "D", "start": 18, "end": 22},
    {"who": "A", "start": 30, "end": 34},
    {"who": "B", "start": 34, "end": 38},
    {"who": "C", "start": 38, "end": 42},
    {"who": "D", "start": 42, "end": 46},
]
PEOPLE = ["A", "B", "C", "D"]

def awake_count(hour, blocks):
    asleep = {b["who"] for b in blocks if b["start"] <= hour < b["end"]}
    return len(PEOPLE) - len(asleep)

def check(blocks):
    problems = []
    for hour in range(EVENT_HOURS):
        n = awake_count(hour, blocks)
        if n < MIN_AWAKE:
            problems.append(f"hour {hour}: only {n} awake")
        if hour >= ENDGAME_START and n < len(PEOPLE):
            problems.append(f"hour {hour}: endgame but {len(PEOPLE) - n} asleep")
    return problems

sleep_hours = sum(b["end"] - b["start"] for b in sleep_blocks)
total = len(PEOPLE) * EVENT_HOURS
print("team-hours total:", total)
print("sleep team-hours:", sleep_hours)
print("awake team-hours:", total - sleep_hours)
print("min awake at any hour:", min(awake_count(h, sleep_blocks) for h in range(EVENT_HOURS)))
print("problems:", check(sleep_blocks) or "none")
```

**Observed output** (48-hour rotation above):

```
team-hours total: 192
sleep team-hours: 32
awake team-hours: 160
min awake at any hour: 3
problems: none
```

**Observed output** after I deliberately made A, B and C all sleep during hours 10–14:

```
team-hours total: 192
sleep team-hours: 40
awake team-hours: 152
min awake at any hour: 1
problems: ['hour 10: only 1 awake', 'hour 11: only 1 awake', 'hour 12: only 1 awake', 'hour 13: only 1 awake']
```

**Observed output** for the 24-hour variant (`EVENT_HOURS = 24`, sleep blocks A 4–8, B 8–12, C 12–16, D 16–20):

```
team-hours total: 96
sleep team-hours: 16
awake team-hours: 80
min awake at any hour: 3
problems: none
```

**Decision and time estimate.** Adopt the 48-hour rotation: 160 of 192 team-hours awake (83%), at least 3 awake at every hour, nobody asleep in the endgame. Writing and checking a rotation should take a novice about 15 minutes.

**Stop and re-triage if:** the checker flags any hour, because one flagged hour already means the board goes unwatched for a checkpoint. Also stop if you have spent more than 30 minutes tuning the schedule. The first valid rotation is good enough, since the order is a hypothesis you revisit anyway.

---

### First-Principles Mechanism & Misconceptions

#### Why sleep exists in the plan at all

Sleep is not rest taken out of the plan. It protects the *quality* of the hours that remain. A tired person's hour can look productive while quietly producing mistakes: a flag typed with a wrong character, a probe repeated because they forgot they ran it, a hypothesis not killed when the evidence was already in. These are the rabbit-hole signatures from earlier units, and fatigue makes them more frequent.

**Boundary condition.** The rotation rule is a floor, not a promise of safety. A valid rotation can still leave someone at 20 hours awake. [Inference] In a 24-hour event the break-even against skipping sleep is close, because the 17% raw cost is real. The two things you should not skip even then are the minimum-awake rule and the endgame freeze.

#### Misconception 1: "All-nighters maximise points"

> [!question] Predict  
> Marathon has 96 raw team-hours against Steady's 80. What single sentence would you use to argue Marathon scores more? What would have to be true for that argument to hold?

> [!check]- Answer & Why  
> The argument is "more hours means more points." It holds only if Marathon's output per hour stays above about 83% of Steady's across the whole event ($r > 0.83$ from the break-even above). Because fatigue effects are largest late, and a wrong or missed submission costs more late, that condition is hardest to meet exactly when it matters.

**Refute.** Raw hours are an input. Points come from correct submissions, and error rate rises with hours awake. Over 48 hours the raw lead of a no-sleep plan is also unrealistic in practice, since people will sleep anyway, but unplanned. Unplanned sleep is how three people end up asleep at once, which the "bad rotation" run above shows leaves 1 person awake.

**Repair.** Replace "more hours" with "more *correct* hours." Plan the sleep so the team chooses when it is short-handed, rather than discovering it.

#### Misconception 2: "The endgame is the time to try long shots"

> [!question] Predict  
> With 110 usable minutes left, you can start a fresh C-bucket challenge or finish a partial. Which has the higher EV per minute, and which is more likely to still be unsolved at the final buzzer?

> [!check]- Answer & Why  
> The partial usually wins on EV per minute, because progress is a new fact that raises $p$ and shrinks the remaining time. A long shot has low $p$ and a large time estimate, and may not fit the usable minutes at all, so it can score zero no matter how well you work. The worked example below puts numbers on this.

**Refute.** A long shot with a 120-minute estimate and 110 usable minutes fails the fit test before anyone types a command. Starting it also pulls people off partials that could actually finish.

**Repair.** The last two hours are for converting partial progress into points, and for making sure everything already found is submitted.

---

### Worked Example: Finish the Partial (real artifact)

**Artifact.** *Matryoshka doll*, picoCTF 2021, Forensics, 30 points. It is a forensics challenge about files hidden inside files. Retired and publicly archived. This is the same pattern as the **container cue** from earlier units: a file hidden inside another file. [github](https://www.github.com/kevin820606/PicoCTF2021-Writeup/blob/main/Forensics/Matryoshka%20doll/Matryoshka%20doll.md)

**What published writeups report** (I did not re-run this myself, because the challenge file lives in picoCTF's archive, outside this unit's sandbox):

- `file` on the download reports a PNG image of 594 by 1104 pixels, despite the `.jpg` name. This is the magic-bytes check you already know. [ithome](https://ithelp.ithome.com.tw/articles/10416086)
- Binwalk's recursive extraction mode (`binwalk -e -M`) peels the layers repeatedly, producing nested directories. [ctftime](https://ctftime.org/writeup/28590)
- One writeup describes the loop as repeating extraction on each layer until a directory appears with a flag file and no further nested image directory. [github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Matryoshka-doll)

**Tool note.** `binwalk` is a free package on Debian and Kali. I could not verify the version used in these writeups, and its command-line options changed between major versions [Unverified]. Check `binwalk --help` on your install before relying on `-M`. If a step in an unfamiliar tool needs more than a few minutes, `unzip -l` on the extracted archive is the cheap free fallback to see what is inside before extracting.

**The decision.** Suppose it is event hour 46:00 of 48:00 (endgame begins). A teammate has peeled 2 of the 4 layers. The inputs below are assumptions for planning, not event data:

| Quantity | Value | Reason |
| --- | --- | --- |
| Usable minutes | 110 | 120 left, minus 10-minute buffer |
| $T_{\text{remaining}}$ | 10 min | 2 layers left, same repeated step |
| $p_{\text{finish}}$ | 0.75 | Two identical successes narrow the hypotheses, one coarse step above the earlier 0.5 |
| EV | $0.75 \times 30 = 22.5$ | $p \times$ points |
| Rate | $22.5 \div 10 = 2.25$ pts/min | EV ÷ minutes |
| Fit test | $1.5 \times 10 = 15 \le 110$ | Passes easily |

**Alternative rejected: a fresh long shot** (template numbers, *not* a real challenge): 300 points, $p = 0.1$, $T_{\text{est}} = 120$. Rate $= 0.1 \times 300 \div 120 = 0.25$ pts/min, nine times lower. Fit: $1.5 \times 120 = 180 > 110$, fails.

**Decision:** finish the partial, timebox 15 minutes ($1.5 \times 10$).

**Stop and re-triage if:** 15 minutes pass, or a layer fails to produce the same output shape as the previous ones.

**Time estimate for the decision itself:** about 3 minutes to compute and announce.

#### The failed path

**Wrong hypothesis:** "Layer 3 is stuck, so this partial now needs a different technique. We are in a rabbit hole; drop it and start something fresh."

**Killing evidence:** the writeup reports that extracting the second layer produced a directory with similar contents to the first layer. The recipe repeated. Nothing in the evidence indicated a new technique was needed, so the rabbit-hole reading was wrong. Dropping the partial would have thrown away two completed layers (sunk cost in reverse: abandoning real progress because it feels slow). [github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/Matryoshka-doll)

**Misconception corrected:** "a new start is always better than a half-finished one." Progress is a new fact. It raises $p$ and cuts the remaining time, so a partial is usually the best use of endgame minutes.

---

### Endgame Decision Flow

```mermaid
flowchart TD
  A[Clock hits T minus 120 min] --> B[Flush: submit every flag already found]
  B --> C[List partials and candidate new starts]
  C --> D{Candidate is a new start?}
  D -- bucket A --> E[Allowed if k x T_est fits usable minutes]
  D -- bucket B, C or D --> F[Not allowed]
  C --> G{Partial: k x T_remaining fits usable minutes?}
  G -- yes --> H[Rank by EV per minute and finish the top partial]
  G -- no --> I[Hand off to fresh eyes or stop and write handoff note]
  H --> J[Hard stop at T minus 10 min: final submissions only]
  E --> J
  I --> J
```

---

### Faded Example: Half-Solved B at the Buzzer

> [!question] Your turn  
> It is hour 47:15 of 48:00. You have a half-solved bucket B challenge: 150 points, $p_{\text{finish}} = 0.5$ after progress, and an honest $T_{\text{remaining}}$ of 40 minutes. Assume a 10-minute submission buffer and $k = 1.5$. (1) Compute usable minutes. (2) Compute EV per minute. (3) Run the fit test. (4) What do you do? Think about a second person and about what else is worth doing with the last minutes.

> [!check]- Answer & Why  
> (1) 45 minutes left minus 10 buffer = **35 usable**. (2) EV $= 0.5 \times 150 = 75$; rate $= 75 \div 40 = 1.875$ pts/min, which looks attractive. (3) Fit: $1.5 \times 40 = 60 > 35$, so it **does not fit**. The rate alone misleads you because it ignores whether the work can finish at all. (4) Do not simply continue solo. Ask for fresh eyes: write a handoff note (killed hypotheses, artifacts, next probe) and ask the second person for an honest $T_{\text{remaining}}$ *as a pair*. Pairing rarely halves the time because of coordination cost, so only continue if the pair's own estimate passes the same fit test. Otherwise stop, and use the remaining minutes to recheck that every found flag has been submitted correctly. A flag found but not submitted is the cheapest points on the board.

---

### Contrasting Cases

|  | Case 1: 24-hour rotation | Case 2: 48-hour rotation | Non-example: "sleep when tired" |
| --- | --- | --- | --- |
| Sleep plan | One 4-h block each, staggered, hours 4–20 | Two 4-h blocks each, staggered, hours 6–22 and 30–46 | No schedule |
| Awake team-hours (observed) | 80 of 96 | 160 of 192 | Unknown in advance |
| Minimum awake | 3 | 3 | Can fall to 1 (run above showed 1) |
| Last sleeper wakes | Hour 20 | Hour 46 | Unpredictable |
| Endgame staffing | Everyone awake from hour 20 | Everyone awake from hour 46 | Not guaranteed |
| Why it works or fails | Cheap, single night | Two nights, fresh eyes at the endgame | Breaks the minimum-awake rule |
| Triggering artifact | Announced event length of 24 h | Announced event length of 48 h | None |

**Why not the alternatives?** A two-shift plan, where two people sleep together while two work, meets the "at least 2 awake" floor but with zero margin: one person leaving the room or falling ill leaves 1. All-awake plans fail the break-even above in a 48-hour event. Unplanned sleep is the non-example.

**Endgame contrast** (candidates for the final 110 usable minutes):

| Candidate | Points | $p$ | Minutes | Rate | Fits? | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| Matryoshka-style partial (pattern real, inputs assumed) | 30 | 0.75 | 10 | 2.25 | yes | Finish |
| Fresh long shot (template numbers) | 300 | 0.1 | 120 | 0.25 | no | Not allowed |
| Fresh bucket A quick win (template numbers) | 50 | 0.75 | 15 | 2.5 | yes | Allowed only because it is bucket A |

---

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> State the three conditions a rotation must satisfy, and explain in one sentence why the last sleeper should wake at or before the start of the endgame.

> [!check]- Answer & Why  
> (1) At least 2 people awake every hour; (2) nobody asleep in the endgame window; (3) the last sleeper wakes no later than the endgame start. The last sleeper wakes into the endgame with the lowest accumulated fatigue, so the team's freshest eyes are on the final submissions, where mistakes cost the most.

> [!question] 2. Discrimination  
> At 47:30 you hold (a) a half-solved 100-point challenge with $T_{\text{remaining}} = 15$ min, $p = 0.5$, (b) a fresh bucket B at 200 points with $T_{\text{est}} = 60$ min, $p = 0.25$. Usable minutes: 20, $k = 1.5$. Which do you work on, and why?

> [!check]- Answer & Why  
> Work on (a). Its rate is $0.5 \times 100 \div 15 \approx 3.3$ pts/min and the fit test passes ($1.5 \times 15 = 22.5$ is slightly over 20, so cut scope: the timebox is the full 20 usable minutes, and you stop at the buffer). Option (b) is a new start in bucket B, which the endgame rule forbids, and $1.5 \times 60 = 90 > 20$ fails the fit test. The edge case in (a): when $k \times T$ barely misses, trim the timebox to the usable minutes rather than switching to a task that fails by a wide margin.

> [!question] 3. Novel transfer  
> Your event is 36 hours, with 4 people. Write a sleep rotation as a list of blocks (who, start hour, end hour), using 4-hour blocks, a no-sleep first 4 hours, staggered sleepers, and everyone awake for the final 2 hours. State the awake team-hours and the endgame line with times.

> [!check]- Answer & Why  
> One valid answer: A 4–8, B 8–12, C 12–16, D 16–20 for the single night, plus one more staggered block each at A 24–28, B 28–32 (C and D skip the second sleep). Total sleep is 24 team-hours if all four sleep twice, or 16 + 8 = 24 with this version; check yours. Then awake team-hours $= 144 - \text{sleep}$. Endgame line: "From hour 34:00, no new starts unless bucket A; flush all flags at 34:00; hard stop at 35:50, final submissions only." Any rotation passes if at least 2 are awake every hour and everyone is awake from hour 34. Run it through `rotation_check.py` with `EVENT_HOURS = 36` to confirm.

> [!question] 4. Spiral link (ch01.it03 and ch06.it01)  
> Using the team-hour budget formula from ch01.it03, compute the budget for a 48-hour event with the rotation in this unit. Then name the type of re-triage trigger the endgame clock is (time-based or event-based) and say what the loop's "act" stage becomes in the last 10 minutes.

> [!check]- Answer & Why  
> Budget $= 4 \times 48 - 32 = 160$ team-hours. The endgame clock is a **time-based** trigger: it fires at a fixed time regardless of what the scoreboard does, unlike a solve-count jump or hint release. In the last 10 minutes the "act" stage narrows to submissions only: no probing, no new starts, just verifying format and sending found flags.

---

### Retention Anchors

**Primitives**

- Rotation: staggered 4-hour sleep blocks, minimum 2 awake (aim for 3), nobody asleep in the final 2 hours.
- Break-even versus no sleep: $r > \text{awake hours} \div \text{raw hours}$, which is $80 \div 96 \approx 0.83$ in 24 hours.
- Endgame rule: flush flags, no new starts unless bucket A, rank partials by EV per minute, hard stop at 10 minutes left.
- Fit test: $k \times T_{\text{remaining}} \le \text{usable minutes}$.

**Causal edges**

- More hours awake → higher error rate → wrong submissions and repeated steps → output per hour falls.
- Progress on a partial → new fact → $p$ rises and $T_{\text{remaining}}$ falls → partial beats a fresh start.
- Last sleeper wakes at endgame start → freshest eyes on final submissions.
- Low rate or failed fit test → not allowed as a new start in the endgame.

**Refuted misconceptions**

- "All-nighters maximise points": raw hours are an input; correct submissions are the output.
- "The endgame is for long shots": a long shot fails the rate and fit tests and abandons partials that could finish.

**Failed path to remember:** "this partial needs a new technique" was killed by the observation that the recipe repeated identically across layers.

**Your deliverable.** Write two lines and keep them: your rotation (who, start, end for each block) and your endgame line (the start time, the no-new-starts rule, and the hard-stop time). A later unit asks you to compare your plan with what really happened.

**Next:** ch06.it04, the capstone: a 20-minute unaided triage.