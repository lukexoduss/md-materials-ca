## Autopsy of a Solve or an Abandon

### Advance Organizer

**Goal.** When an attempt ends (solved, killed, parked, or skipped), write a one-page **autopsy card** in under 10 minutes that does four things:

1. Puts a number on how far your plan was off.
2. Names the *largest* estimate error and which of four classes it belongs to.
3. Records the wrong hypothesis and the observation that killed it.
4. Ends in one corrective decision with a time estimate.

**Refreshers.** *Kill, Park, or Hand Off* (ch05.it03) gave you three exits when a stop condition fires, plus a handoff note. *20-Minute Unaided Triage* (ch06.it04) had you produce an order line (person, challenge, bucket, timebox). That order line is the plan this unit audits.

**Use it** within minutes of an attempt ending, while chat timestamps are fresh. **Retired events only.** Never run it on a live challenge.

**Pre-trained terms.**

- **Delta**: actual minus planned.
- **Estimate error**: a gap between a number you wrote in the plan and what happened.
- **Hindsight bias**: after you know the outcome, the past looks more predictable than it was. The card fights it by copying the plan line *unedited*.

> [!note] Observed versus illustrative  
> **Observed** in this unit: the commands, their output, file contents, and the public listing data. I ran them on an Ubuntu 24.04.5 LTS container (Debian family; Kali ships the same tools, and version strings may differ).  
> **Illustrative**: the example team's p, T_est, and minute marks. They are a worked scenario, not measurements of any real team.

> [!question] Entry Prediction  
> Your plan line for Google CTF 2020's `beginner` (reversing, 50 points) says p = 0.5, T_est = 30 min, timebox 45 min. A teammate solves it at minute 95 and says, "We got the flag, no autopsy needed. We just needed to focus more."  
> Predict: (a) Is the autopsy skippable? (b) What does the first sentence of a useful autopsy contain that "focus more" does not?

> [!check]- Answer & Why  
> **(a) No.** A solve hides plan errors because the result feels like success. Here the plan was off by 65 minutes, about 3.2×. You planned 50 ÷ 30... no: EV is $0.5 \times 50 = 25$ and rate is $25 \div 30 \approx 0.83$ points/min, but you realised $50 \div 95 \approx 0.53$ points/min. Any order line you build on "30 minutes for this kind of challenge" will be wrong in the same direction.  
> **(b)** It names a specific estimate and a number: "T_est was 30, actual 95, because of a step I did not price in." "Focus" names effort, and effort cannot go into the next plan line. An estimate can.

---

### Conceptual Why + Worked Example

#### The three new ideas

**1. Estimate-versus-actual deltas.** Compare each number you wrote with what happened.

| Quantity | Delta |
| --- | --- |
| Time | actual minutes − T_est (also the ratio actual ÷ T_est) |
| p | what p you would assign using *only evidence you had at your first checkpoint*, minus the p you wrote, counted in grid steps (0.05, 0.1, 0.25, 0.5, 0.75) |
| Bucket | planned bucket versus the bucket your corrected numbers give |

One outcome does not measure p. A solve at p = 0.1 does not prove 0.1 was wrong. So the p delta uses checkpoint evidence, never the final result.

**2. Four error classes.** Name the class so each class points to a different fix.

| Class | Meaning | What changes next time |
| --- | --- | --- |
| Category miss | The primary category label was wrong | Re-read the cue; add a secondary label |
| Difficulty miss | Harder or easier for *everyone* than points and cues suggested (hidden step, chain) | Move T_est or p by the cue you missed |
| Fit miss | Moderate for a typical team, wrong for *your* team's skills | Re-check the fit multiplier, reassign, or find a free equivalent |
| Discipline miss | Estimates were fine; the stop rule was not obeyed | Rewrite the kill criterion as an observable condition with a checkpoint |

**3. Failed-path record.** Write down the wrong hypothesis and the single observation that killed it. It stops your team from re-testing a dead idea, and it is the core of a handoff note.

```mermaid
flowchart TD
  A["Largest delta found"] --> B{"Was the primary category label wrong?"}
  B -- yes --> C["Category miss"]
  B -- no --> D{"Was the estimate wrong for any team? Hidden step, chain, points misleading"}
  D -- yes --> E["Difficulty miss"]
  D -- no --> F{"Wrong for our skills only? Others solved it, we lacked the skill"}
  F -- yes --> G["Fit miss"]
  F -- no --> H["Discipline miss: estimate fine, stop rule ignored"]
  C --> I{"One-fix test: which single fix would have saved the most minutes?"}
  E --> I
  G --> I
  H --> I
  I --> J["Largest error = the winner of the one-fix test"]
```

#### The procedure (about 10 minutes)

1. **Copy the plan line unedited.** Editing it later is hindsight bias.
2. **Write actuals**: minutes spent, outcome, and the minute marks of each checkpoint.
3. **Compute the three deltas.**
4. **Name the largest error** with the diagram, then confirm with the one-fix test: fix each candidate alone and ask how many minutes it saves.
5. **Write the failed-path record**: hypothesis, killing observation, and minutes spent *after* that observation.
6. **Make one corrective decision**: new p, T_est, timebox, a checkpoint minute, and recomputed EV and rate.

**Stop and re-triage if** your draft says "needed more effort", "should have tried harder", or "bad luck" instead of naming an estimate and a number. Also stop if 10 minutes pass and no estimate is named. In both cases restart at step 3.

---

#### Worked example A: a solve with a large time delta

**Artifact.** `reversing-beginner` from the Google CTF 2020 Quals archive (retired). CTFtime lists it at 50 points with reversing and easy tags, and 12 writeups. Players received only `attachments/a.out`. The author's source is published after the event, which is why we can explain the delay. [ctftime](https://ctftime.org/event/1041/tasks/)

```bash
# Base: Ubuntu 24.04.5 LTS container. Run downloaded binaries only in a throwaway container.
# Packages: git 2.43.0, file 5.45, binutils 2.42 (provides strings)
git clone --depth 1 --filter=blob:none --sparse https://github.com/google/google-ctf.git
cd google-ctf
git sparse-checkout set 2020/quals/reversing-beginner 2020/quals/crypto-chunk-norris
cd 2020/quals/reversing-beginner/attachments     # play from attachments/ only
file a.out
strings -n 4 a.out | grep -n 'CTF\|Flag\|SUCCESS\|FAILURE'
echo -n 'hello' | ./a.out; echo " exit=$?"
```

Observed output:

```text
a.out: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=e3a5d8dc3eee0e960c602b9b2207150c91dc9dff, for GNU/Linux 3.2.0, not stripped
16:Flag: 
18:SUCCESS
19:FAILURE
20:CTF{
Flag: FAILURE
 exit=1
```

**Why `strings` came first:** it is a cheap probe. **The wrong hypothesis it killed:** "the flag is readable text inside the binary." The only flag-like string is the 4-character prefix `CTF{`, which the program checks, so no 16-character body exists to find. This corrects the misconception that a 50-point "beginner" must be greppable.

**What the plan did not price in** (visible in the author's `main.c`):

- The program accepts input only if the input equals a shuffled, added, and XORed copy of itself.
- Three constant tables had to be recovered from a binary before any solving could start.

> [!note] Verification  
> I verified the solving route, not just the story. On Ubuntu 24.04.5 with Python 3.12.3 and z3-solver 5.4.2.0, a 16-byte constraint model built from the constants in `main.c` returned `sat` in about 0.08 s. The resulting input made `a.out` print `SUCCESS`. I do not reproduce the script or the flag, because this unit is about the card, not the solve.

**The card for A:**

```text
AUTOPSY CARD: Google CTF 2020 Quals · reversing-beginner
PLAN (copied unedited): reversing, black-box · confidence likely · p 0.5 · T_est 30
  · bucket B · timebox 45 · EV 25 · rate 0.83/min
ACTUAL: solved at minute 95 · realised rate 50 ÷ 95 = 0.53/min
DELTAS: time +65 min (3.2× plan) · p: evidence at minute 12 supports keeping 0.5
  · bucket B → B
LARGEST ERROR: time. CLASS: difficulty miss (hidden steps).
FAILED PATH: "flag is readable text in the binary", killed at minute 12 by strings
  showing only the prefix CTF{
CORRECTIVE DECISION: next black-box reversing at ~50 points: T_est 60 (next coarse
  step), timebox 90, checkpoint minute 45 = constant tables written down, else hand off.
  New EV 25, rate 0.42/min.
```

**Alternatives rejected, and why:**

- **Category miss.** The reversing label was right: a binary, no remote service, asking what input it accepts.
- **Fit miss.** The team solved it, so the skills existed.
- **Discipline miss** (the timebox passed at minute 45 with no written decision). This is real but second, by the one-fix test. With T_est 60 and timebox 90, minute 95 is only 5 minutes over. Fixing discipline alone means killing at minute 45 and losing all 50 points.

---

### Faded Example

**Artifact.** `crypto-chunk-norris`, same archive. CTFtime lists it at 98 points with 8 writeups, so other teams solved it. Open only `challenge.py` and `output.txt`; `flag.txt` and `solve.py` in that folder are spoilers. [ctftime](https://ctftime.org/event/1041/tasks/)

```bash
# Same container. Packages: Python 3.12.3 (standard library only)
cd ../../crypto-chunk-norris        # from reversing-beginner/attachments
python3 - <<'EOF'
import re
t = open('output.txt').read()
n = int(re.search(r'n\s*=\s*(0x[0-9a-fA-F]+)', t).group(1), 16)
e = int(re.search(r'e\s*=\s*(0x[0-9a-fA-F]+)', t).group(1), 16)
print(n.bit_length(), e)
EOF
grep -n "getrandbits\|bits // chunk_size\|<< chunk_size\|% 2\*\*chunk_size\|gen_prime(1024)" challenge.py
```

Observed output:

```text
2048 65537
24:  s = random.getrandbits(chunk_size)
29:    for _ in range(bits // chunk_size):
30:      p = (p << chunk_size) + s
31:      s = a * s % 2**chunk_size
35:n = gen_prime(1024) * gen_prime(1024)
```

**Illustrative log.**

- **Plan:** crypto (source given) · p 0.25 · T_est 45 · bucket C · timebox 90 · EV 24.5 · rate 0.54/min.
- **Hypothesis 1:** "plain RSA with a weak public parameter, such as a tiny e or a small n."
- **Minute 15:** the output above kills hypothesis 1. A 2048-bit n and e = 65537 leave no small-e or brute-force shortcut. The code shows each prime is built by chaining 64-bit pieces with a multiply-and-truncate step.
- **Minutes 15 to 55:** the team read lists of RSA attacks and tried more tools, with no new discriminating test.
- **Minute 55:** abandoned, no handoff note. Nobody on the team has number-theory background.

Complete steps 3 to 6:

1. Time after the killing evidence = ___ min.
2. p delta in grid steps, using minute-15 evidence = ___. Bucket delta = ___.
3. Largest error and class, by the one-fix test = ___.
4. Corrective decision: new p = 0.1 unless a teammate names the attack within 5 minutes; T_est 60. Recompute EV and rate = ___.

> [!question] Fill in the four blanks  
> Work them before opening the key.

> [!check]- Answer & Why
>
> 1. **40 min** (55 − 15). Those minutes are the **widening scope** rabbit-hole signature.
> 2. **Two steps down** (0.25 → 0.05). With the evidence in hand, the bucket moves **C → D**.
> 3. **Fit miss.** Difficulty is ruled out because 8 writeups and a mid-range 98 points show it is solvable and moderate in general. One public writeup treats the two 64-bit seeds as unknowns for a solver. The team lacked the skill. One-fix test: applying the skill matrix up front means skipping it, saving all 55 minutes, while fixing only the stop rule saves 40.
> 4. Using p = 0.1: EV = $0.1 \times 98 = 9.8$, rate = $9.8 \div 60 \approx 0.16$ points/min. That is well below the 0.42/min from card A, so it is a D unless a teammate names the attack. The kill criterion: if both listed hypotheses die before minute 15, park with the trigger "hint released or solve-count jump" and write the handoff note. [philipzucker](https://philipzucker.com/google-ctf-2020-write-up)

---

### Boundary Conditions & Failure Modes

- **Reconstructed plan.** If you did not write a plan line, rebuild it from chat timestamps and mark it `reconstructed`. The deltas are then weak evidence.
- **One outcome moves p by at most one grid step.** A single attempt is an anecdote. The next unit stacks cards so patterns can show.
- **Ties between classes.** Use the one-fix test. Still tied: pick the class that wasted more minutes.
- **Effort language.** "Try harder" is not a class. It fires the re-triage rule above.
- **Calendar drift.** Write the card at the end of the attempt, not the next day.
- **Dynamic decay.** CTFtime's final points are consistent with decay from many solves [Inference]. Do not use them to judge what a challenge was worth *at the time you triaged*.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem (10 minutes)  
> **Artifact.** `basics` from Google CTF 2020. CTFtime lists it at 50 points tagged easy, hardware, and Verilog. The player files are `check.sv` and `main.cpp`. The README calls it a beginners-level challenge. `main.cpp` includes `obj_dir/Vcheck.h` and calls `Verilated::commandArgs`, which is a **Verilator** harness. Verilator is free and open source, so the free equivalent is simulation, not a physical board.  
> **Illustrative log:** category hardware · p 0.05 · T_est 120 · bucket D · skipped, never started. Later you learn teams in the same event solved it.  
> Write the card: deltas, class, one-fix test, and a corrective decision with new p, T_est, timebox, EV, and rate. [ctftime](https://ctftime.org/event/1041/tasks/)

> [!check]- Answer & Why  
> **Class: category miss.** "Hardware" was read as "needs a device." Both files are text. The hardware cue rule says to flag the free equivalent, and it was not flagged. The correct label is source-given reversing or misc, with hardware as a secondary label.  
> **Deltas:** p 0.05 → 0.5 (two grid steps up); bucket D → B or C.  
> **One-fix test:** fixing discipline changes nothing (it was never started). Fixing the category recovers all 50 points.  
> **Decision (accept p ≥ 0.25 and T_est 30 to 60 if the rate is consistent):** p 0.5, T_est 45, timebox $1.5 \times 45 \approx 70$ min, checkpoint at minute 25. EV = 25, rate $25 \div 45 \approx 0.56$ points/min. That outranks `chunk norris` at 0.16, so it moves up the order.

> [!question] Transfer  
> A teammate writes: "We abandoned chunk norris because we did not try hard enough. We should have given it three more hours." Rewrite that as a named estimate error, then compute one number showing why "more hours" is the wrong fix.

> [!check]- Answer & Why  
> **Rewrite:** "Fit miss: p was 0.25 but the evidence at minute 15 supports 0.05, and no one on the team had the needed number theory."  
> **Number:** at p = 0.05, the whole attempt is worth $0.05 \times 98 = 4.9$ points. Spread over 180 extra minutes that is $4.9 \div 180 \approx 0.03$ points/min, against 0.56 for `basics`. Effort does not move p, because p is set by fit, so extra hours buy almost nothing.  
> **Better fix:** write a handoff note and set the re-queue trigger "hint released, or a solve-count jump."

---

### Retention Anchors

**Decision triggers**

- Attempt ended → write the card within 10 minutes, solved or not.
- Draft names effort → stop and re-triage the draft.
- Two classes tie → apply the one-fix test.
- Hardware-looking files → check for a free equivalent before labelling it D.

**Invariants**

- Copy the plan line unedited; the deltas are only as honest as that copy.
- One outcome never moves p by more than one grid step.
- The card ends in a scored decision: new p, T_est, timebox, checkpoint, and rate.
- The failed-path record names the wrong hypothesis and the killing observation.

**Error traps**

- "Autopsies are only for failures." Card A was a solve and still revealed a 3.2× time error.
- "A miss means I did not try hard enough." Effort is not an estimate. Card B's miss was fit, and hours do not change fit.
