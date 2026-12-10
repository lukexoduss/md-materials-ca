## Difficulty Signals from the Statement and Artifact

### Advance Organizer

**Where you are.** Chapter 3 turns a scoreboard row into numbers you can compare. In ch03.it01 you read the scoreboard's signals: solve fraction as a base rate $p$, and solve velocity. In ch02.it04 you learned to label a challenge with a primary and a secondary category plus a confidence tag (sure, likely, guess).

**The gap.** In a contest's first minutes a challenge may have zero solves, so the scoreboard says nothing. Only two things exist: the **statement** (the author's text) and the **attachment list** (files and links). This unit extracts three kinds of signal from them:

- artifact form and size,
- step-count wording,
- free information (hints and provided source).

Each *named* cue moves $p$ one step on the grid (0.05, 0.1, 0.25, 0.5, 0.75). It also moves $T_{\text{est}}$, your time estimate in minutes, one stop on the ladder 15, 30, 60, 120, 240.

**Terms used below.** A **stripped binary** is a compiled program with its internal names removed. A **polyglot** is one file that is valid as two formats at once. The scored result of every triage is:

$$
\text{rate}=\frac{p\times \text{points}}{T_{\text{est}}}
$$

**Budget.** 25 challenges in 20 minutes is about 48 seconds each, so one 2-minute probe can only be spent on a few challenges. The unit shows which ones.

> [!question] Entry Prediction  
> Three real, retired statements, paraphrased:
>
> - **Garden** (picoCTF 2019, Forensics): one sentence of about 7 words saying a garden holds more than it seems. One image attached.
> - **Polyglot** (picoCTF 2024, Forensics): a story of about 45 words about a network operations team and a suspicious file. One file attached.
> - **Broken image** (picoCTF 2019, Web): about 5 words saying an image link looks broken, plus a URL.
>
> Which do you expect to have the fewest solvers? Write your pick and one reason before opening the answer.

> [!check]- Answer & Why  
> **Broken image**, the *shortest* statement. A public writeup counts roughly 570 solvers for the first Java Script Kiddie challenge (400 points), against more than 21,000 for the easiest challenge in that event. I could not re-check platform counts, so treat that as [Unverified], but the gap is large. Garden carries only 50 points in the archive listing. Polyglot, the *longest* statement, is labelled Easy. So length gave opposite results: the longest statement was easy and the shortest was hard. If you picked the story, you used length as the signal. The rest of this unit replaces it with signals that name something you can do or count. [medium.com/…/picoctf-2019-writeup-for-js-kiddie-7af4f0a20838 +2](https://medium.com/@radekk/picoctf-2019-writeup-for-js-kiddie-7af4f0a20838)

### Concrete-to-Abstract Model

**Concrete: one real attachment list.** Garden has one attachment, `garden.jpg`, 50 points, and a hint asking what a hex editor is. A writeup's metadata dump shows the file is about 2.3 MB. That is big, but it is a photograph, so size says nothing about difficulty here. [github](https://djm89uk.github.io/picogym_f.html)[ithome](https://ithelp.ithome.com.tw/articles/10390533)

**Triage, with the decision shown:**

1. **Category.** Primary Forensics (an image attachment). Secondary Container/stego (data hidden inside another file). Confidence: *likely*, because the statement has no find or recover verb.
2. **Cue.** The hint names a tool, so $+1$ step. Placeholder base rate $p=0.25$ (a real scoreboard supplies this) becomes $p=0.5$, and $T_{\text{est}}$ goes from 60 to 30.
3. **Alternative rejected: metadata first.** One writeup ran a metadata tool first and found nothing that revealed the flag. The hint points at raw bytes, not metadata. [ithome](https://ithelp.ithome.com.tw/articles/10390533)
4. **Probe chosen.** Another writeup solved it with `strings` plus a filter for the flag prefix. I could not download the file in this sandbox, so I did not re-run it. [github](https://djm89uk.github.io/picogym_f.html)
5. **Scored decision.** $0.5\times 50/30\approx 0.83$ points per minute.
6. **Stop and re-triage if** the probe finds no readable text: the hint was a pointer, not an answer.

**Runnable: what "source versus stripped binary" looks like.** This is a demonstrator I compiled, not a challenge. It shows what the attachment-list cue means mechanically.

```bash
# Observed on Ubuntu 24.04.5 LTS (Debian family; the sandbox I had). Packages: file 1:5.45-3build1,
# gcc 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.1), binutils (strip, nm). Same packages exist in Kali;
# [Inference] file 5.x wording matches there.
cat > demo.c <<'EOF'
#include <stdio.h>
int check(int x){ return x == 1337; }
int main(void){ int v; if(scanf("%d",&v)==1 && check(v)) puts("ok"); return 0; }
EOF
gcc -O0 -o demo_unstripped demo.c && cp demo_unstripped demo_stripped && strip demo_stripped
ls -l demo_unstripped demo_stripped | awk '{print $5, $9}'
file demo_unstripped demo_stripped
for f in demo_unstripped demo_stripped; do printf "%s: " $f; nm $f 2>&1 | grep -c ' check$'; done
```

```text
14472 demo_stripped
16088 demo_unstripped
demo_unstripped: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=8829e0893beda135673d4e089e7170c0857953b3, for GNU/Linux 3.2.0, not stripped
demo_stripped:   ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=8829e0893beda135673d4e089e7170c0857953b3, for GNU/Linux 3.2.0, stripped
demo_unstripped: 1
demo_stripped: 0
```

Reading the output: the two files differ by about 10% in size, but the real difference is that the function name `check` exists in one and is gone from the other. The last word of `file`'s output (`stripped` or `not stripped`) tells you this in one second. Size within one file type (a few KB versus many MB of binary) is a weak proxy. Size across types (a 2.3 MB photo versus a 3.3 KB polyglot) means nothing.

**Representational: the reading procedure.**

```mermaid
flowchart TD
  S["Statement: drop backstory, keep the ask (verbs and nouns)"] --> C["Named cues"]
  A["Attachment list: count, names, form (source / binary / stripped)"] --> C
  H["Hint: does it name an action or tool?"] --> C
  C -->|"one grid step per cue"| PT["p on 0.05 to 0.75, T_est on 15 to 240"]
  C -->|"cues push opposite ways"| O["Carry the wider T_est, spend one cheap probe"]
  O --> PT
  PT --> R["rate = p x points / T_est, then write the triage note"]
```

**Which signals earn a step:**

| Signal | Where it lives | Verdict | Step |
| --- | --- | --- | --- |
| Hint names an action or tool | hint text | Reliable: a next move exists | $p$ up 1, $T_{\text{est}}$ shorter 1 |
| Step-count wording (chain, multi-stage, two-part, "part 1 of 3") or numbering in a filename | statement or attachment list | Reliable: every stage must work | $p$ down 1, $T_{\text{est}}$ longer 1 |
| Stripped binary, ask is "what input" | attachment list, `file` | Reliable: names are gone (observed above) | $p$ down 1 |
| Source given, ask is to *use or bypass* what the code does | attachment list | Reliable only here | $p$ up 1 |
| Source given, ask is to *invert* (recover key, input, plaintext) | attachment list | **Looks reliable** | 0 |
| Hint names only a language or area | hint text | Looks reliable | 0 |
| Statement length or backstory | statement | Looks reliable | 0 |
| Points | scoreboard | Author's unreliable estimate (ch03.it01) | 0 |
| File size across different types | attachment list | Looks reliable | 0 |

These are working rules for triage, illustrated by the four cases in this unit. Four cases do not prove them [Inference].

**Invariant.** A cue earns a step only if it tells you something you can *do* or *count*: an action to take next, or a number of stages. Words that only tell you how much the author wrote earn nothing.

### Worked → Faded Practice + Misconception Repair

**Worked example: Secret of the Polyglot (picoCTF 2024).** The statement tells a story about a network team that picked up a suspicious file with conflicting type information, then asks you to extract all the information. The hint says it can be solved by just opening the file in different ways, and the attachment is named `flag2of2-final.pdf`. [github](https://erfanghorbanee.github.io/picoCTF-2024/Forensics/Secret%20of%20the%20Polyglot/solution)

1. **Strip the backstory.** "Brought you in as an external expert" is context. Two parts of the statement carry content: *conflicting type information* (a file-type clue) and *extract all* (container wording). Category: primary Forensics, secondary Container/stego, confidence *likely*.
2. **Read the attachment list.** The filename contains `2of2`, which is step-count wording, so $-1$.
3. **Read the hint.** It names an action (open it differently), so $+1$.
4. **The cues oppose, so re-triage.** Do not net them silently. Carry the wider $T_{\text{est}}$ and spend one cheap probe.

```bash
# Observed on Ubuntu 24.04.5 LTS, Python 3.12.3, standard library only. File: adjust.py
P_GRID = [0.05, 0.1, 0.25, 0.5, 0.75]
T_GRID = [15, 30, 60, 120, 240]

def step(grid, value, n):
    i = grid.index(value) + n
    return grid[max(0, min(len(grid) - 1, i))]

def triage(base_p, points, cues):
    # cues: list of (name, +1 easier | -1 harder)
    up = sum(1 for _, d in cues if d > 0)
    down = sum(1 for _, d in cues if d < 0)
    p = step(P_GRID, base_p, up - down)
    t_easy = step(T_GRID, 60, -up)
    t_hard = step(T_GRID, 60, down)
    t = max(t_easy, t_hard) if (up and down) else (t_easy if up else t_hard)
    return {"p": p, "T_est": t, "rate": round(p * points / t, 3), "opposed": bool(up and down)}

if __name__ == "__main__":
    print(triage(0.25, 50, [("hint names a tool", +1)]))
    print(triage(0.25, 50, [("hint names an action", +1), ("filename says 2of2", -1)]))
    print(triage(0.25, 50, [("hint names an action", +1)]))
    print(triage(0.25, 50, []))
```

```text
{'p': 0.5, 'T_est': 30, 'rate': 0.833, 'opposed': False}
{'p': 0.25, 'T_est': 120, 'rate': 0.104, 'opposed': True}
{'p': 0.5, 'T_est': 30, 'rate': 0.833, 'opposed': False}
{'p': 0.25, 'T_est': 60, 'rate': 0.208, 'opposed': False}
```

Line 2 is Polyglot before the probe. The code uses 50 points as a **stand-in**, because I did not find this challenge's real point value. Rescale with the real number. $p$ nets because it is a probability. $T_{\text{est}}$ takes the wider value because overrunning costs four people's hours, while the probe costs 2 minutes.

5. **Probe: `file` on the attachment.** Alternatives rejected: `strings` shows text, but the open question is the file *type*. `xxd | head` works but takes longer to read than one summary line. Writeups report that `file` calls it PNG image data (50 by 50 pixels) despite the `.pdf` name. The file is 3,362 bytes. Opening it as a PDF shows the second half of the flag, and treating it as a PNG shows the first half. I did not re-run this, because the sandbox cannot fetch the file. [Secret of the Polyglot +2](https://mqcybersec-website.pages.dev/writeups/picoctf-secretofthepolyglot)
6. **Retract the $-1$.** `2of2` meant two *views* of one tiny file, not two stages. Now $p=0.5$, $T_{\text{est}}=30$ (line 3 above).
7. **Scored decision.** With the stand-in 50 points the rate is 0.833 per minute. Do it early.
8. **Stop and re-triage if** `file` reports no second format. Then the $-1$ stands and you are back at $T_{\text{est}}=120$.

**The failed path.** The wrong hypothesis: *the long story means a hard multi-step case, so skip it.* What kills it is the attachment list: one 3.3 KB file, plus a hint naming an action. This corrects the misconception that a longer statement means a harder challenge. Length told you about the author's storytelling, not about the work.

> [!question] Faded step: the shortest statement  
> **Java Script Kiddie (picoCTF 2019, Web, 400 points).** The statement is about 5 words saying the image link looks broken, plus a URL; the hint says it is only a JavaScript problem. The page has a text box and a button, and its readable source shows a 16-character key is needed to rebuild a PNG. Use placeholder base rate $p=0.25$.  
> [gitbook](https://thomasbui.gitbook.io/blog/software-security/ctfs-write-ups/writeups-picoctf-collection/https-github.com-m14ghost-picoctf-2019-writeup/web-exploitation-1/java-script-kiddie)[medium](https://medium.com/@radekk/picoctf-2019-writeup-for-js-kiddie-7af4f0a20838)
>
> 1. Category and confidence: ___
> 2. Does the hint earn a step? ___
> 3. Does the visible source earn a step? ___
> 4. $p$, $T_{\text{est}}$ and rate with 400 points: ___
> 5. Then the scoreboard arrives showing about 3% solved (about 0.05 on the grid). Recompute the rate and say which number you now trust.

> [!check]- Answer & Why
>
> 1. Primary Web (URL, page source is HTTP-visible), secondary Crypto (a key and a scrambled image). Confidence: *likely*.
> 2. **No.** "Only JavaScript" names an area, not a method.
> 3. **No.** The source is fully visible, but the ask is to *find the key*, which is inversion. Source removes the question "what does it do?" It does not remove "what input makes it produce a valid PNG?" The solver in the writeup used the PNG file's fixed opening bytes to cut about $10^{16}$ possible keys down to 24 candidates. That step is not in the source.
> 4. No cue fires, so $p=0.25$ and $T_{\text{est}}=60$. Rate: $0.25\times400/60\approx1.67$ per minute. That beats Garden's 0.83, and it is the trap: the 400 points inflate the number.
> 5. At $p=0.05$ the rate is $0.05\times400/60\approx0.33$, which is below Garden. Trust the scoreboard base rate once it exists. Statement cues adjust *from* it. They never override it. The writeup author's 2019 counts are [Unverified] by me.  
>    [medium](https://medium.com/@radekk/picoctf-2019-writeup-for-js-kiddie-7af4f0a20838)  
>    **Misconception repaired:** provided source code does not always make a challenge easy. It makes discovery cheaper, and only helps when the ask is to use or bypass what the code does.

### Exit Check (Production & Transfer)

> [!question] Causal explanation  
> In 2–3 sentences: (a) why does the filename `flag2of2` move $p$ but the 45-word story does not, and (b) why do we carry the wider $T_{\text{est}}$ when two cues oppose instead of netting them?

> [!check]- Answer & Why  
> (a) `flag2of2` is a *count* of stages, and each stage must succeed, so it changes the work. The story is context and names no action or count. A cue earns a step only if it names something to do or count. (b) $p$ can be netted because it is one probability estimate. Time cannot, because an overrun burns four people's hours while a probe costs about 2 minutes. At about 48 seconds per challenge you can afford a probe only where the cues genuinely disagree.

> [!question] Novel application  
> **Scavenger Hunt (picoCTF 2021, Web, 50 points).** The statement says interesting information is hidden around a site and asks you to find it; there is no attachment and no hint reported. Base rate on your practice board: 0.25. Give category and confidence, named cues, $p$, $T_{\text{est}}$, rate, and a re-triage trigger. [gitbook](https://thomasbui.gitbook.io/blog/software-security/ctfs-write-ups/writeups-picoctf-collection/picoctf-2021/web-exploitation/scavenger-hunt)

> [!check]- Answer & Why  
> Primary Web, confidence *likely*. Named cues: **none**, because there is no step-count wording, no hint, and visible page source is true of every web challenge and distinguishes nothing. So $p=0.25$, $T_{\text{est}}=60$, rate $=0.25\times50/60\approx0.21$ per minute (line 4 of the program output).
>
> **Re-triage trigger:** the first page you open shows a numbered part. That is step-count wording you could not see in advance. In fact the hunt has five parts, and the statement never said so. A missing cue is zero steps, not "single step." Weakness to notice: one-step-per-cue sees the stage *count*, not the cost *per stage*. Here each stage is cheap, so a $-1$ step would overstate the difficulty. [gitbook](https://thomasbui.gitbook.io/blog/software-security/ctfs-write-ups/writeups-picoctf-collection/picoctf-2021/web-exploitation/scavenger-hunt)

### Retention Anchors

- **Primitives.** Statement, attachment list, named cue, one grid step per cue, $T_{\text{est}}$ ladder (15, 30, 60, 120, 240), rate $=p\times\text{points}/T_{\text{est}}$.
- **Causal edges.**
  - Cue names a doable thing or a count → the work changes → $p$ and $T_{\text{est}}$ move.
  - Backstory, length, points, and cross-type size describe the author, not the work → no step.
  - Source removes discovery, not inversion.
  - A stripped binary removes names, which `file` reports and `nm` confirms.
- **Boundary conditions.**
  - A real scoreboard base rate overrides statement-only $p$.
  - Opposed cues → wider $T_{\text{est}}$, one probe, re-triage.
  - A missing cue is not evidence of "easy."
  - The rules are illustrated by four cases and are [Inference]; Polyglot's points and the solver counts were not re-verified.
- **Keep your notes.** Write one line per challenge: *category (confidence) | cue → step | $p$ | $T_{\text{est}}$ | rate*. Chapter 7's autopsy template compares these notes with what actually happened, and an unwritten estimate cannot be audited.