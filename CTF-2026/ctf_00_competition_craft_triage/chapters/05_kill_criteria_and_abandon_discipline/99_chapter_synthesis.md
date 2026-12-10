## Chapter 5 Synthesis: Kill Criteria and Abandon Discipline

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  L["Write the line first: person, challenge, bucket, box, stop clock time, stop condition"] --> W["Work in checkpoints"]
  W --> Q{"New fact about the artifact since the last checkpoint?"}
  Q -->|"yes"| W
  Q -->|"no, two checkpoints in a row"| R["Pre-committed rule fires: stop and re-triage"]
  W --> S["Solve arrives early: submit and leave"]
  W --> C["Stop clock time hit: compute fresh rate from forward numbers only"]
  R --> N["Write the note first, with a time estimate"]
  C --> N
  N --> P{"Next probe nameable as one runnable line?"}
  P -->|"no"| K["KILL: write KILLED, keep the note"]
  P -->|"yes"| H{"Someone available beats the queue's best rate?"}
  H -->|"yes"| O["HAND OFF: cold-readable note, claim moved visibly"]
  H -->|"no"| T{"Observable trigger on the board or in chat?"}
  T -->|"yes"| PK["PARK: trigger written down"]
  T -->|"no"| K
  PK -.->|"trigger fires: fresh line, fresh clock"| L
  S --> A["Written lines and notes archive"]
  K --> A
  O --> A
  PK --> A
  A --> X["Chapter 7 autopsy reads them back"]
```

How to read the map:

- **The line comes first.** The stop clock time and stop condition are fixed before you open the file, so the clock never gets negotiated later.
- **Progress decides which stop fires.** The checkpoint question uses the definition of progress from the second unit. Real progress keeps you working. Two stalled checkpoints stop you before the clock does.
- **Every stop leads to a note.** The decision tree in the third unit only works because the note exists. It lets you name the next probe, hand the work to a stranger, or set a trigger.
- **Everything feeds forward.** Every line and note, including those from kills and early solves, goes into the archive that Chapter 7 uses.

### Side-by-Side Discrimination Table

| Confusable pair | Use the first when | Use the second when | Typical failure mode |
| --- | --- | --- | --- |
| **Progress** vs **Activity** | You have a new fact about the *artifact* that narrows hypotheses or names a concrete next probe. | You only have effort, tool runs, or reading, with no new fact about the file. | Counting busyness as progress. Tool-hopping, re-running predictable steps, and reading about the topic instead of the file hide a stall. |
| **Timebox as ceiling** vs **Timebox as target** | A solve arrives early: submit and leave. | Never. The box is a maximum. | "I'll use the whole box" burns minutes the queue could have used. |
| **Stop and re-triage** vs **Quit forever** | The clock or the two-checkpoint rule fires. Reclassify, rebucket, reorder. | Only when the exit is KILL, and even then you write the note. | Treating a stop as failure, or treating "just a bit longer" as a free edit. |
| **Hypothesis killed** vs **Tool went silent** | One discriminating observation, tested the way the data could actually be stored, removes the hypothesis. | The tool returned nothing but the test did not cover how the data could be stored. Mark it UNTESTED. | Declaring a hypothesis dead from a narrow test, such as one channel in one order. |
| **Kill** vs **Park** vs **Hand off** | **Kill** when you cannot name the next probe as one runnable line, or when nobody beats the queue and no observable trigger exists. | **Park** when the probe is named, nobody beats the queue, and a trigger visible on the board or in chat is written down. **Hand off** when the probe is named and someone available beats the queue's best rate. | "I'm close" with no evidence of distance, an invisible trigger, or a spoken hand-off that cannot be re-read. |

### Interleaved Practice Set

All numbers below are illustrative. Use your own scoreboard values in a real event.

> [!question] **Problem 1: A stalled image challenge**  
> You open a bucket B challenge with $T_{est} = 20$ minutes at 14:10. Checkpoints are every 10 minutes.
>
> - 14:20: `file` says it is a valid PNG, and `xxd | head` shows a normal header.
> - 14:30: you re-run an extraction tool with different flags. The output is the same.
> - 14:40: you try a second extraction tool because it is the one you usually reach for. The output is the same.
>
> (a) What goes on the line before you open it? (b) Which checkpoints were progress and which were activity? (c) When does the pre-committed rule fire, and what is the first thing you do when it does?

> [!check]- Answer & Why  
> **(a)** Box $= 2 \times 20 = 40$ minutes, so the stop clock time is 14:50. The line records person, challenge, bucket (B), timebox, stop clock time, and stop condition, and it is written before you open the file. Bucket B uses $k = 2$.
>
> **(b)** 14:20 is progress. It is a new fact about the artifact: the file really is a valid PNG, which rules out a mislabeled or corrupted container. 14:30 and 14:40 are activity. They re-run a predictable step and pick a tool by habit, with no cue pointing to it, so no new fact about the file appeared.
>
> **(c)** The rule fires at 14:40, the second consecutive checkpoint with no new fact. That is 10 minutes before the 14:50 clock. The first action is to write the note, then choose an exit. Feeling busy would otherwise have hidden the stall until the clock ran out.

> [!question] **Problem 2: A note that says "dead"**  
> A teammate's note on a stego challenge says: "LSB checked, nothing, dead." You ask how they tested and learn they only looked at the low bit of the red channel in row order. The time box has expired. Nobody is free, the queue's best alternative beats this challenge, and no observable trigger exists. The next probe is "check the low bits of all three channels in both orders", which fits in one runnable line. How should the note read, and which exit applies?

> [!check]- Answer & Why  
> A negative kills a hypothesis only as it was tested. The note should say that "LSB payload in red, row order" is killed as tested. The wider claim, LSB in the other channels or in another order, is **UNTESTED**, because a silent test is not a dead hypothesis.
>
> On the exit: the probe is nameable, so the "can't name it" kill rule does not apply. Nobody available beats the queue, so hand-off is out. No observable trigger exists, so parking is out. The tree ends at **kill**. Kill still writes a note, so the entry reads KILLED, lists the UNTESTED items and the named probe, and includes a time estimate. That note is the asset for the next reader and for Chapter 7.

> [!question] **Problem 3: Choosing a park trigger**  
> You are parking a bucket C challenge. Three candidate triggers are: (i) "when I feel fresh", (ii) "when a teammate posts in chat that they solved something using the same file format", (iii) "when the organizers' hint for this challenge appears on the board". Later, trigger (iii) fires. You re-estimate $T_{est} = 30$ minutes, and 12 minutes were left on the old clock. What counts as a valid trigger, and what do you write when you re-enter?

> [!check]- Answer & Why  
> A trigger must be visible on the board or in chat. (ii) and (iii) both qualify, and (iii) is the stronger one because it is tied directly to this challenge. (i) is a feeling, so it is not a trigger.
>
> On re-entry the old clock is gone, along with its 12 leftover minutes. Bucket C uses $k = 1.5$, so the fresh box is $1.5 \times 30 = 45$ minutes. You write a new line before opening it, with the person, challenge, bucket, timebox, a new stop clock time computed from when you actually open it, and the stop condition. Parked challenges re-enter with a fresh timebox, never the old clock.

> [!question] **Problem 4: Spot the flaw**  
> Four teammates say the following. Name the error trap in each and give the correct action.
>
> 1. "Ten more minutes. I'll just move my stop time later on the line."
> 2. "I ran five tools in 30 minutes, so I'm definitely making progress."
> 3. "I'll tell Kim where I got to on the call. That's faster than writing it."
> 4. "The flag is in at minute 20 of a 45-minute box. I'll spend the rest of the box double-checking."

> [!check]- Answer & Why
>
> 1. This is an edit in disguise ("just a bit longer"). The criterion was fixed before you opened the file. If you catch yourself editing it, re-triage now, using only forward numbers: $p_{now}$, points, $T_{remaining}$, and the best alternative.
> 2. Tool count measures effort, not progress. Progress is a new fact about the artifact that narrows hypotheses or names a concrete next probe. Name the new fact, or treat this as activity.
> 3. A spoken account is lossy and cannot be re-read. Write a cold-readable note that a stranger could use to run the first probe within 2 minutes, and move the claim visibly.
> 4. The box is a ceiling, not a target. Submit and leave, and put the remaining 25 minutes toward the queue. Keep the written line, because Chapter 7 reads it back.

### Novel Transfer Challenge

> [!question] **A network-capture challenge you have never seen**  
> You are working a packet-capture forensics challenge, a category this chapter never covered. It is bucket B, worth 100 points, with $T_{est} = 30$ minutes. You open it at 13:00. Checkpoints are every 15 minutes.
>
> - 13:15: you filter to HTTP and find a ZIP file downloaded in one stream. It is password-protected.
> - 13:30: you read two articles about ZIP encryption formats, then start a wordlist crack with the first tool you found.
> - 13:45: you re-run the crack with different case rules. It uses the same wordlist and finds nothing.
>
> Estimates: teammate Dev is free, and Dev's fresh rate on this challenge is 3.0 points/min. The queue's best alternative is 2.0 points/min. The next probe is "search every captured stream, including non-HTTP, for text near the ZIP transfer that mentions a password", which fits in one runnable line.
>
> (1) What should the line have said? (2) Classify each checkpoint and say when the rule fires. (3) What exactly did the wordlist runs kill? (4) Choose the exit and outline the note.

> [!check]- Answer & Why  
> **(1)** Box $= 2 \times 30 = 60$ minutes, so the stop clock time is 14:00. The line, written before opening, holds person, challenge, bucket (B), timebox, stop time (14:00), and stop condition.
>
> **(2)** 13:15 is **progress**. It gives a new fact about the artifact (a password-protected ZIP in a particular stream) and names a probe. 13:30 is **activity**: reading about the topic is widening scope, and the crack tool was picked because it was the first one found, not because a cue pointed to it. 13:45 is **activity** too: it re-runs a predictable step. Two consecutive checkpoints with no new fact means the rule fires at **13:45**, 15 minutes before the clock.
>
> **(3)** The runs killed only "the password is in this wordlist under these rules", as tested. They did not kill "the password is guessable" or "a hint exists in the capture". Both are **UNTESTED**.
>
> **(4)** Write the note first. The probe is nameable, and Dev's 3.0 points/min beats the queue's 2.0, so the exit is **hand off**, with the claim moved visibly on the board. The note must be cold-readable so Dev can run the first probe within 2 minutes. It should contain:
>
> - what is known: the ZIP is in stream N and is password-protected
> - what was killed as tested: the wordlist and rules used
> - what is UNTESTED: a hint inside the capture, and non-HTTP streams
> - the first probe as one runnable line
> - a time estimate for the remaining work
>
> The unfamiliar category changed nothing about the logic. The same four ideas carried over: a written line, a definition of progress, a rule that fires before the clock, and a tree ending in a note you keep.