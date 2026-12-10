## Capstone Retrospective: Building a Personal Dimension Checklist

### Advance Organizer

**Where this fits.** This is the last unit. In the previous unit (*Novel Transfer Challenge: An Artifact Outside Every Taught Example*), you faced a challenge matching no category you had studied and ran the full hypothesis cycle without help. This unit turns that skill into a tool you own.

**The problem it solves.** On finals day, nobody hands you the course's wording. You have a cold artifact and a clock. A checklist you memorized as words tends to disappear under pressure. One you built in your own terms, and tested against a real case, survives.

**What you will produce (two new ideas):**

- **Personal checklist synthesis:** compressing the five-dimension hypothesis checklist and the cheapest-experiment rule into a short page in your own words.
- **Procedure self-audit:** using that page to explain each dead end you hit during the course, by naming which step of the procedure failed.

**Authorization note.** Everything here runs on a lab machine you own, against retired, publicly archived challenges.

**Timebox for a novice:** 90 minutes total.

- 15 min reading
- 30 min re-deriving the worked case
- 30 min writing your checklist
- 15 min on the dead-end audit

**Stop and re-triage if:** you have spent 20 minutes on the worked case without a decoded result. Skip to the audit using dead ends from your own notes.

### Entry Prediction

> [!question] Entry Prediction  
> You have a one-page checklist the course gave you. You reread it twice the night before the finals. Do you now "have" the skill? Commit to a yes/no and one reason before opening the answer.

> [!check]- Answer & Why  
> **No.** Recognizing the words on a page (recognition) is a different act from producing a hypothesis list from a blank artifact (recall under pressure). Rereading trains the first. Only re-deriving a case, where you generate the hypotheses yourself, trains the second. That is why this unit makes you re-derive before you write.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: a file that looks empty

The case is **picoCTF 2019 "WhitePages"** (retired; archived in the picoCTF practice area). The challenge gives a text file that appears blank. Details below come from public writeups and recollection. **[Unverified]**: confirm each against your own download.

You open it and see nothing. A beginner concludes "nothing is there." An operator concludes "something renders as nothing," so the next question is *what could render as nothing?*

#### Representational: the dimension table

Each dimension asks one question of the artifact and points to one cheap signal.

| Dimension | The question it asks | Cheap signal to look at |
| --- | --- | --- |
| Representation | What symbols is the data physically made of? | `file`, hexdump, character histogram |
| Encoding | What transformation turns symbols into meaning? | Charset, alphabet size, length divisibility |
| State | Does the target remember anything between inputs? | Does it respond differently on repeat? (needs a live target) |
| Timing | Does response *time* carry information? | Repeated trials, averaged |
| Semantics | Is the input treated as code or as a rule to apply? | Syntax fingerprint, restricted-alphabet cue |

Rows 3 and 4 need a running target. A static file has no state or timing, so those two rows are **eliminated for free** by the artifact's nature.

#### Abstract: the invariant

> **Generate at least one hypothesis per dimension. Then run the experiment with the most eliminations per minute.**
>
> $$
> \text{priority} = \frac{\text{hypotheses an outcome would eliminate}}{\text{minutes the experiment costs}}
> $$

This is informal. You are comparing, not computing.

### Worked Example: Re-deriving "WhitePages" Step by Step

**Environment (all tools free, no licensed software):** Debian 12 "bookworm" or Kali rolling. Packages: `file`, `xxd`, `binutils`, `python3`. I did **not** run these commands during authoring, so no output is shown. Your own recorded output is the evidence. Record versions with:

```bash
# Base image: Debian 12 (bookworm) or Kali rolling
apt-cache policy file xxd binutils python3
# Observed output: <paste yours here>
```

**Step 1: Triage the artifact before theorizing.** Run `file whitepages.txt` and `xxd whitepages.txt | head`. *Decision:* artifact-first triage is the cheapest move, costing seconds. It also kills the state and timing rows at once, since a file cannot respond.

**Step 2: Write the hypothesis set, one per live dimension.**

- *Representation:* characters that look identical on screen but differ in bytes.
- *Encoding:* two such characters stand for bits, which decode to ASCII.
- *Semantics:* the file is a program in an esoteric whitespace-only language.

**Step 3: Pick the cheapest discriminating experiment.** A character histogram, about 30 seconds, separates all three hypotheses:

```python
# Base image: Debian 12 | python3 (bookworm default; record yours with python3 --version)
import sys
from collections import Counter
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
for ch, n in Counter(text).most_common():
    print(f"U+{ord(ch):04X}  count={n}")
# Observed output: <paste yours here>
```

Run it as `python3 hist.py whitepages.txt`.

**Predictions, not observations** (compare yours against them):

- Exactly two distinct symbols → the encoding hypothesis survives.
- A space, a tab, and a linefeed all present → the semantics hypothesis (the Whitespace language) comes alive.

Writeups I recall describe the two symbols as an ordinary space and a wider Unicode space. **[Unverified]**: your histogram decides.

### First-Principles Mechanism & Misconceptions

```mermaid
flowchart TD
  A[Cold artifact] --> B[Triage: file, hexdump, histogram]
  B --> C[One hypothesis per dimension]
  C --> D[Rank experiments: eliminations per minute]
  D --> E[Run cheapest one inside its timebox]
  E --> F{Hypothesis killed or confirmed?}
  F -- confirmed --> G[Decode or exploit, then verify]
  F -- killed --> H[Record dead end]
  H --> I{Two dead ends?}
  I -- no --> D
  I -- yes --> J[Re-triage from the artifact]
  J --> B
```

**Why the cycle works.** Each experiment is a question whose answer removes some hypotheses. Cheap experiments that remove many hypotheses shrink the search fastest. The two-dead-end rule exists because a third failure on the same framing usually means your *hypothesis set* is wrong, not your execution.

**The failed path (name it, kill it).**

- **Wrong hypothesis:** "It's an esoteric Whitespace program." It is tempting because "blank-looking file" triggers the syntax-as-fingerprint reflex.
- **Evidence that kills it:** the histogram. Two distinct symbols and no tab or linefeed structure mean the language's instruction set has nothing to work with. **[Inference]**, because a two-symbol file cannot express that language's instructions in any meaningful way.
- **Misconception corrected:** *blank-looking ≠ esoteric language.* A fingerprint needs the *right alphabet*, not just an unusual one.

#### Misconception 1: "The checklist must be reproduced verbatim."

> [!question] Predict → Refute → Repair  
> **Predict:** Two students face a novel artifact. One recites the course's five-dimension wording perfectly. The other wrote his own four-word-per-dimension version and used it on a real case. Who generates a *new* hypothesis faster? Commit, then open the answer.

> [!check]- Answer & Why  
> The second student, usually. **Refute:** verbatim wording is only a retrieval cue, and it fails when the artifact doesn't resemble the examples that anchored it. **Repair:** your words encode *your* examples and *your* mistakes, so they trigger on novel artifacts. Fidelity to the course's text is not the goal. Fidelity to the five *questions* is.

#### Misconception 2: "Reviewing counts as refreshing."

> [!question] Predict → Refute → Repair  
> **Predict:** You skim all 23 earlier units for an hour. Is that equivalent to the 30-minute re-derivation above? Commit, then open the answer.

> [!check]- Answer & Why  
> No. **Refute:** skimming shows you answers already known, so it feels fluent without testing whether you could produce them. **Repair:** re-derive one case from the artifact alone, writing the hypothesis set *before* looking at any notes. Fluency from rereading is the illusion the unaided transfer test was built to expose.

### Building Your Checklist

**Procedure (30 minutes).**

1. Close all notes. From memory, write one question per dimension.
2. Add one line: "cheapest experiment = most eliminations per minute."
3. Add one line: "two dead ends on a framing → re-triage from the artifact."
4. Open the course notes only now, and mark any dimension you forgot. That gap is your weakest row.

**One possible wording, shown only so you can see that wording is personal and not to be copied:**

> *What is it made of? How is meaning encoded? Does it remember? Does time leak? Is it code?* Pick the test that kills most per minute. Two misses → start over at the file.

**Stop and re-triage if** you cannot write a signal for a dimension within 5 minutes. Look for a real example from your own dead ends instead of inventing a signal.

#### Procedure self-audit

For each dead end you remember from the course, classify its *origin* in one of four ways:

| Origin | Meaning | Example symptom |
| --- | --- | --- |
| Dimension skipped | Never generated the hypothesis | The real answer lived in a row you never wrote |
| Bad ordering | Generated it, but ran an expensive test first | Forty minutes in before a 30-second histogram |
| Non-discriminating test | Both live hypotheses predicted the same result | The result "fit everything" |
| Timebox overrun | Right idea, no stop condition | Kept going past the point of re-triage |

Aim for **no more than two dead ends** per challenge. The audit shows which origin your own dead ends cluster in, and that becomes the one line you emphasize in your checklist.

### Contrasting Cases

|  | Case A: WhitePages | Case B: Based | Non-example: pasted checklist |
| --- | --- | --- | --- |
| Artifact | Static, apparently blank file | Interactive prompt that asks you to convert data between bases | Course text copied into your notes |
| Live dimensions | Representation, encoding | Encoding, a semantic transform, state (does the question change each round?) | None generated |
| First experiment | Character histogram | Answer one round, compare against the next | Reread |
| Failure mode it teaches | Esoteric-language misread | Interactive-prompt misread | Fluency illusion |
| Runnable? | Yes, with your download | **No command block.** The original server is likely offline **[Unverified]**; I will not invent its output | n/a |

Case B details (picoCTF 2019 "Based") come from recollection of the public archive. **[Unverified]**: verify against a writeup before relying on specifics.

**Reading across cases.** In A, the artifact had no interactivity, so two dimensions vanished immediately. In B, the prompt *looks* like a jail or a shell, but nothing restricts you. It is an encoding task wearing an interactive costume. The non-example differs in kind: it contains no hypotheses at all.

**Defensive signature.** Whitespace-variant hiding is detectable by counting Unicode "space separator" characters in text that claims to be plain. A defender can flag any document where several distinct space code points appear.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> From memory: name the five dimensions, and state the rule for choosing among experiments.

> [!check]- Answer & Why  
> Representation, encoding, state, timing, semantics. Choose the experiment with the most eliminations per minute of cost. Using your own phrasing is correct and expected. What must survive is the five questions and the ratio.

> [!question] Discrimination  
> A file's histogram shows exactly two distinct symbols. Which of these does it support, and why: (a) a Whitespace-language program, (b) a two-symbol bit encoding, (c) a timing channel?

> [!check]- Answer & Why  
> (b). Two symbols are enough for bits. (a) needs a richer alphabet **[Inference]**. (c) is impossible because a static file has no response time. Matching the alphabet size to the hypothesis is the core of the cheapest-experiment habit.

> [!question] Novel transfer  
> You are given an unfamiliar archived artifact. Write your first three actions, with the dimension each one probes and its timebox.

> [!check]- Answer & Why  
> A strong answer: (1) `file` plus hexdump, about 2 minutes, probes representation and kills inapplicable rows; (2) a symbol histogram, about 5 minutes, probes encoding and semantics; (3) a one-line hypothesis table with a stop condition ("two dead ends → re-triage"). Any answer that reads the artifact *before* theorizing and that states a stop rule earns the point.

> [!question] Spiral link: ranking (ch05.it01) and cold-artifact hypotheses (ch01.it04)  
> Which of your own past dead ends came from *bad ordering* rather than a *skipped dimension*, and how would the ratio rule have changed it?

> [!check]- Answer & Why  
> Your answer is personal. A good one names a specific dead end where a slow test ran before a fast one that would have killed the same hypotheses. The ratio rule would have reordered them. If you cannot name one, redo the audit table above, because that means the classification step was skipped.

### Retention Anchors

**Lean primitives**

- Five dimensions: representation, encoding, state, timing, semantics.
- Artifact first, theory second.
- $\text{priority} = \text{eliminations} / \text{minutes}$.
- Two dead ends on one framing → re-triage from the artifact.

**Causal edges**

- Static artifact → state and timing eliminated for free.
- Alphabet size → which encoding or language hypotheses survive.
- Ordering of experiments → search speed.
- Dead-end origin (skipped, ordered badly, non-discriminating, overran) → which row of your checklist to strengthen.

**Refuted misconceptions**

- Blank-looking ≠ esoteric language: check the alphabet first.
- A verbatim checklist ≠ a usable one: your wording carries your examples.
- Rereading ≠ refreshing: only re-derivation tests production.

**You have reached the end of the curriculum.** Take your one-page checklist into the finals.
