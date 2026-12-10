## Kill, Park, or Hand Off

### Advance Organizer

**Goal.** When a timebox expires, choose one of three exits: **kill**, **park with a trigger**, or **hand off to fresh eyes**. Write a note a teammate can act on cold, in under 3 minutes, and end with a scored decision and a time estimate.

**Prerequisites, one line each.**

- *ch05.it01:* A timebox ($k \times T_{est}$) is a promise made before you start, because the minutes already spent are gone whichever way you decide.
- *ch05.it02:* Progress is a new fact that narrows the hypotheses. Tool-hopping and re-running a step are activity, not progress.

**Terms used in this unit.**

- A **probe** is one cheap command or action whose result tells two hypotheses apart.
- A **claim** is the visible mark on the board that says "I'm on this."
- **Cold-read** means a person who never saw the challenge can run your first probe within 2 minutes of reading your note.

**When it applies.** Apply it at the moment a timebox expires, before you decide anything else. Time-pressure rule: **you do not get to keep going by default.** Continuing is itself a decision, and it needs a new timebox.

> [!question] Entry Prediction  
> Your 45-minute timebox on a challenge just expired with no flag. Sam, a teammate strong at forensics, is free. You say, "I'll tell you what I tried, then I'm moving on."  
> Predict two things before opening the answer:
>
> 1. What will Sam probably do in the first 10 minutes?
> 2. What does the team lose if you instead say nothing and drop the challenge?

> [!check]- Answer & Why
>
> 1. Sam will likely repeat some of your steps. A spoken account is lossy. You remember what you did last and what felt important, not which observation killed which guess, and Sam cannot re-read it while working. The dead ends get re-run.
> 2. A silent drop loses three things: the killed hypotheses (so anyone who restarts pays the 45 minutes again), the artifact locations, and the one probe you now suspect is worth running.
>
> Both failures have one cause: the **note is the asset**. Abandoning a challenge does not mean throwing away the notes, and a handoff is not a conversation. It is a written object.

---

### Conceptual Why + Worked Example

**Why three exits.** A timebox expiry leaves you with only three honest questions. Can you name the next probe? Can someone available beat the queue's best rate on it? Can you name something observable that would change the answer later? The diagram turns those questions into exits.

```mermaid
flowchart TD
    A[Timebox expired] --> B{Next probe writable as one runnable line?}
    B -- No --> K[KILL - write killed hypotheses, keep the note]
    B -- Yes --> C{Anyone available beats the queue best rate on this probe?}
    C -- Yes --> H[HAND OFF - note plus visible claim transfer plus new timebox]
    C -- No --> D{Can you name an observable re-queue trigger?}
    D -- Yes --> P[PARK - note plus trigger written on the board]
    D -- No --> K
```

**The note.** It has five fields. Write them in this order, because the order forces the hard part (the next probe) before you get tired of writing.

| Field | Contents |
| --- | --- |
| ARTIFACTS | File names, where they are, commands that work |
| KILLED | Each hypothesis plus the one observation that killed it. Mark **UNTESTED** if the test could not actually run |
| NEXT PROBE | One runnable line, plus what would confirm and what would refute |
| TIMEBOX or RE-QUEUE WHEN | Hand-off: minutes for the receiver. Park: the observable trigger |
| IF IT EXPIRES | Kill, or park with a trigger |

**A re-queue trigger** is an event you can see on the board or in team chat that puts a parked challenge back in the queue. The three kinds are a **hint is released**, a **solve count jumps** (someone found the path, so it is findable), and a **related challenge appears or gets solved**. "When we have time" is not a trigger.

#### Worked example: picoCTF 2019, "Matryoshka doll"

*Source: picoCTF 2019, challenge "Matryoshka doll," still playable in the picoGym. The statement gives one image file, `dolls.jpg`, and a nesting-doll metaphor. The nesting facts below come from public write-ups and were not re-verified here. [Inference]*

The attempt log below is constructed for teaching. It describes what you are imagined to have done, not real tool output.

**Step 1: Recognise the cue.** One image file, no remote service, and a "dolls inside dolls" metaphor. That matches the **container/stego cue** (a file hidden inside another file), with forensics as the secondary label. *Rejected: crypto (no ciphertext or numbers), misc/OSINT (there is an artifact).*

**Step 2: Compute rates at expiry.** Practice-board facts: 300 points, bucket B, $T_{est}=30$, $k=1.5$, so the timebox is $1.5 \times 30 = 45$ min and 45 min are used. The queue's best open item runs at 4 pts/min. (Board points are set by this exercise. The archived listing may differ, and points are the author's unreliable difficulty guess anyway.)

| Person | $p$ | Points | $T_{est}$ | Rate $= p \times \text{pts} \div T_{est}$ |
| --- | --- | --- | --- | --- |
| You, after 45 min with no new fact | 0.25 | 300 | 30 | $0.25 \times 300 \div 30 = 2.5$ pts/min |
| Sam (forensics fit), with the note | 0.75 | 300 | 10 | $0.75 \times 300 \div 10 = 22.5$ pts/min |
| Queue's best alternative | n/a | n/a | n/a | 4 pts/min |

*Why Sam's $p$ is higher:* the note will name a probe that discriminates, so Sam starts with a fact you lack. Your 45 minutes produced no new fact, so your own $p$ fell.

**Step 3: Walk the diagram.**

- Next probe writable? **Yes**, so it is not a kill.
- Does anyone available beat 4 pts/min? **Yes.** You do not (2.5), but Sam does (22.5).
- Exit: **hand off.** *Rejected: kill, because a probe exists. Park, because a free person beats the queue now. "Five more minutes," because that is the sunk-cost trap, and your rate (2.5) is below the queue's.*

**Step 4: Write the note (3-minute budget).**

```plaintext
CHALLENGE: Matryoshka doll | container/stego, secondary forensics | bucket B
CLAIM: you -> Sam (posted on the board)
ARTIFACTS: dolls.jpg in ~/ctf/doll/ (re-download from the challenge page if missing)
KILLED:
  1. "Flag is plain text in the image or its metadata" - killed by: no flag-shaped
     string in strings output or the metadata dump.
  2. "Flag is in the pixels (LSB stego)" - UNTESTED, NOT dead. The only tool I ran,
     zsteg, documents PNG and BMP support only; this file is a JPEG, so its
     silence proves nothing.
NEXT PROBE: unzip -l dolls.jpg
  Confirms: a file listing appears (possibly with an "extra bytes" warning).
  Refutes: no listing, so fall back to binwalk dolls.jpg for signature offsets.
TIMEBOX FOR YOU: 15 min (k 1.5 x T_est 10)
IF IT EXPIRES: kill, note stays in the team log.
```

**Step 5: Write the order line.** `Sam -> Matryoshka doll -> container/stego, B -> 15 min`. Then **score the decision** (5 points): exit correct (2), next probe runnable (1), return condition named (1), time estimate stated (1). This note scores **5/5**.

#### Commands Sam runs (cold)

```bash
# Base image: kalilinux/kali-rolling (Debian-based)
# Packages:   binwalk, unzip, binutils (provides strings)
# Versions:   record yours with: dpkg -s binwalk unzip binutils | grep -E '^(Package|Version)'
# Free/licensed: all three are free. No hardware needed.
# Run status: NOT executed while writing this unit. No output is pasted rather than
#             invented. Record your own output next to each line.
file dolls.jpg
unzip -l dolls.jpg     # list before extracting. [Inference] unzip tolerates leading bytes with a warning
binwalk dolls.jpg      # fallback: signature scan with offsets
mkdir L1 && unzip -d L1 dolls.jpg   # one fresh directory per level keeps levels separate
```

**The failed path.** The wrong hypothesis is #2, "the flag is in the pixels." The killing evidence is a ZIP signature (bytes `50 4B 03 04`) at an offset after the picture data. A JPEG ends at its end marker (`FF D9`), so bytes after it are a second file, not pixel noise. The misconception it corrects is "a silent tool means the hypothesis is dead." A test that cannot run on the file's format returns nothing for any file, so it kills nothing. The note records it as UNTESTED, and that is why the note survives the exit.

*Stop and re-triage if:* you cannot write the NEXT PROBE line in 3 minutes. Then the exit is **kill**.

---

### Faded Example

Same procedure, a different exit. Steps 1 and 2 are done. You fill in steps 3 to 5.

**Artifact (real, retired):** picoCTF 2019 "Investigative Reversing" series (0 to 4), each a program plus a PNG image. This is the **reversing cue**: a binary, no remote service, asking what it does. Constructed log: you took "Investigative Reversing 1," bucket B, $T_{est}=30$, timebox 45 min, now expired.

- **Step 1 (done).** Killed: "flag is plain text in the PNG or the program," because no flag-shaped string appears in `strings` of either file. Stuck: you can follow Python but cannot yet read the x86 disassembly of the loop.
- **Step 2 (done).** Practice board: 200 points. Your rate is $0.25 \times 200 \div 30 \approx 1.7$ pts/min. The queue's best is 4 pts/min. The only reversing-fit teammate is busy on an A-bucket item that runs far above 4, so nobody available beats the queue. "Investigative Reversing 0," the earlier sibling in the series, is unsolved and unclaimed.

*Free-equivalent label:* IDA Pro is licensed. **Ghidra** is the free equivalent. `objdump -d` (binutils) is a lighter free option.

> [!question] Fill in steps 3 to 5  
> 3. Write the NEXT PROBE line.  
> 4. Choose the exit using the diagram, and say which exits you rejected and why.  
> 5. Write the RE-QUEUE WHEN line.

> [!check]- Answer & Why  
> 3. **NEXT PROBE:** open the program in Ghidra (or `objdump -d`) and find the loop that reads the flag file and writes bytes into the PNG. List what is done to each byte. Confirms: a loop with a per-byte operation. Refutes: no such loop, so the data is not written this way.  
> 4. **Exit: park.** The probe is nameable, so not a kill. Nobody available beats the queue, so not a hand-off. A trigger exists, so park.  
> 5. **RE-QUEUE WHEN:** "Investigative Reversing 0" is solved by a teammate who posts how it hides data, or its solve count rises noticeably. [Inference: a lower-numbered sibling likely shares structure.] On re-queue you set a fresh timebox from $T_{est}$. You do not resume the old clock.
>
> Why this scores: exit (2), probe (1), trigger (1), and a time estimate on the restart (1).

---

### Boundary Conditions & Failure Modes

| Condition | What breaks | Do this |
| --- | --- | --- |
| Next probe cannot be named in 3 min | The note is hollow, so nobody can act on it | Exit is **kill**. Still write KILLED |
| Trigger is vague ("when we have time") | A park with no observable trigger is a kill wearing a disguise | Name something visible on the board or in chat, or kill |
| Receiver has the same blind spot or is busy | The hand-off duplicates effort or steals from an A item | Check rates first. Move the claim visibly: one visible claim per challenge |
| A failed test is logged as a kill | False kills hide live hypotheses | Mark UNTESTED when the tool could not apply |
| Note takes more than 3 min | You are narrating, not writing | Cut to the five fields. The story is not the asset |
| Solo or tiny team | Question 2 always answers "no" | The exit is park or kill |

**Novice timebox for writing the note:** 5 minutes for your first three notes, 3 once the template is familiar. The stop condition is the same either way.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> **Artifact (real, retired):** picoCTF 2019 "like1000," a TAR file nested inside TAR files many levels deep. The name suggests about 1000 levels. [Inference]  
> Practice board: 100 points, bucket B, $T_{est}=30$, timebox expired. You extracted 6 levels by hand at about 1.5 min each (re-running the same step). Probe: write a loop that extracts each level into a fresh directory until a non-TAR file appears. You can read Python but cannot yet write it. Sam can script, is free, and estimates $p=0.75$, $T_{est}=15$. The queue's best rate is 6 pts/min. No hint is on the board and there is no sibling challenge.  
> Choose the exit, write NEXT PROBE and IF IT EXPIRES, and self-score out of 5.

> [!check]- Answer & Why  
> Sam's rate is $0.75 \times 100 \div 15 = 5$ pts/min, below the queue's 6. Your own rate is lower still. Walk the diagram: probe nameable (yes), anyone beats the queue (no), trigger observable (no). The exit is **kill**.
>
> - **Note (still written):** KILLED: "hand extraction is feasible," killed by arithmetic (about 1000 levels × 1.5 min is roughly 1500 min).
> - **NEXT PROBE** (recorded for anyone who revisits): scripted extraction loop.
> - **IF IT EXPIRES:** not applicable. The challenge is dropped from the order.
>
> Score: exit (2), probe (1), no trigger needed and stated (1), time estimate (the 1500-min arithmetic) (1) = 5/5.  
> This also refutes "killing means deleting notes." The note is kept.

> [!question] Novel case  
> Return to the parked "Investigative Reversing 1." Ninety minutes later, a teammate posts that they solved "Investigative Reversing 0" and pasted their notes into team chat. What do you do with the parked challenge?

> [!check]- Answer & Why  
> The trigger fired, so **re-queue it**. Re-read your own note, and run its NEXT PROBE first using the sibling's pattern. Re-triage it as a fresh item ($p$, $T_{est}$, and a new timebox of $k \times T_{est}$). Do not resume the old 45-minute clock, and do not count those 45 minutes as a reason to continue: that is the sunk-cost trap from ch05.it01. Your KILLED list stops you from repeating the `strings` probes. Write a new order line with a person, a bucket, and a timebox.

---

### Retention Anchors

**Decision triggers**

- Timebox expired: write the note first, then choose the exit.
- Can't name the next probe as one runnable line: **kill**.
- Probe named, and someone available beats the queue's best rate: **hand off** and move the claim visibly.
- Probe named, nobody beats the queue, and an observable trigger exists: **park** with the trigger written down.
- Probe named, nobody beats the queue, and no trigger exists: **kill**.

**Invariants**

- Every exit ends in a written note and a time estimate. The note is the asset.
- Hand-off notes are cold-readable: a stranger can run the first probe within 2 minutes.
- Parked challenges re-enter with a fresh timebox, never the old clock.
- Keep every note you write. Chapter 7 reuses them.

**Error traps**

- "Abandon means throw away the notes." No. Kill still writes KILLED.
- "Hand off means explain it out loud." No. A spoken account is lossy and cannot be re-read.
- A silent tool is not a dead hypothesis. Mark it UNTESTED.
- A trigger that cannot be seen on the board or in chat is not a trigger.

Next: Chapter 6 opens with how all these decisions fit together in a repeating cycle.