## Timed Mixed-Category Drill: Five Artifacts, One Procedure

*Chapter 6/7 — Integrated Drill and Transfer · Unit 22/24 (ch06.it01)*

### Advance Organizer

**Goal:** given five short, unrelated challenge artifacts back to back, each under a tight timebox, run the same hypothesis-generation-and-elimination cycle on every one of them — and finish each in two dead ends or fewer.

**Prerequisite refresher (one sentence):** in ch05.it04 you ran that full cycle once, slowly, on a single cold artifact — triage, build a hypothesis set, rank by cost-vs-elimination, run the cheapest discriminating experiment, repeat until resolved or two dead ends force a re-triage.

**When this applies:** any time a CTF scoreboard has a "Misc" bucket, a prelim round mixes categories under one clock, or your team wants a warm-up that tests *procedure* rather than *trivia recall* before a finals day.

Two new terms for this unit:

- **Mixed-category drill** — a timed sequence of several short artifacts, each from a different mechanism dimension, solved one after another with the same procedure, used to test whether the procedure itself is fast — not whether you've memorized that specific artifact type.
- **Procedure-under-time-pressure check** — a short post-mortem you run after a drill, or after any single timed miss, that asks *which step of the cycle broke* (skipped hypothesis generation, no ranking, no timebox, ignored the two-dead-end rule) before you ask *what technical fact did I not know*.

> [!question] Entry Prediction  
> You have five artifacts, five minutes each, 25 minutes total. Where do you predict you'll lose the most time: (a) figuring out *what kind* of challenge each artifact is, or (b) doing the technical decode once you already know what kind it is?
>
> > [!check]- Answer & Why  
> > Most novices predict (a) — "I just need to recognize crypto vs. jail vs. esolang faster." The actual bottleneck under time pressure is almost always something else: skipping hypothesis-set generation entirely and lunging at the *first* pattern you recognize, then sinking the whole timebox into one experiment that was never ranked against cheaper alternatives. Two of the five artifacts below are visually near-identical (both are "blank-looking" whitespace files) but need different models — a learner who pattern-matches by *appearance* ("I've seen whitespace stego before") loses more time there than a learner who runs one cheap structural check first. This is the misconception the drill is built to surface: **speed comes from executing the ranking procedure efficiently, not from recognizing the artifact type faster.**

---

### Conceptual Why + Worked Example

**Why the procedure, not the pattern, is the thing you're drilling:** two artifacts can share a surface signal (same charset, same "looks empty" symptom) while needing opposite hypotheses. If your speed depends on "I recognize this," you have no recovery path when recognition is wrong. If your speed depends on "I rank hypotheses by cheapest discriminating experiment," a wrong first guess costs one cheap test, not the whole timebox.

**Dimension-to-signal reminder** (established in prior units, reused here):

| Dimension | Typical signal |
| --- | --- |
| Representation / encoding | restricted alphabet, repeating byte pairs, charset signature |
| State | output changes on reconnect, or stays suspiciously identical |
| Timing | latency varies with input, or "random" output correlates with wall-clock |
| Semantics | syntax looks like code but doesn't run as the language it resembles |

**Worked example — Artifact 1: `whitepages.txt` (picoCTF 2019, Forensics, 250 pts)**

Timebox for this artifact: 5 minutes.

*Step 1 — artifact-first triage.* Base image: Kali 2024.1. Run `file whitepages.txt` → reports plain ASCII text. Run `cat whitepages.txt` → nothing visible prints. This mismatch (file says "text," eyes say "empty") is itself the trigger: invisible-but-nonzero content is a representation-dimension symptom, not a dead file.

*Step 2 — magic-byte/file-signature check.* No image, archive, or executable header anywhere in the file — this rules out "stego inside a carrier format" and "this is actually a binary blob with a disguised extension" before you spend time on either.

*Step 3 — charset signature.* `xxd -g 1 whitepages.txt | head` shows the file is built from exactly two repeating byte sequences: the ordinary space byte `0x20`, and a three-byte UTF-8 sequence for U+2003 EM SPACE.The file contains two types of whitespace: the standard space (0x20) and the Unicode EM SPACE (U+2003, encoded as the three bytes E2 80 83). Exactly two distinct symbols, repeating, with no other structure — that is the textbook charset signature for a binary-as-whitespace nested-encoding chain. [github](https://github.com/Dvd848/CTFs/blob/master/2019_picoCTF/WhitePages.md)

*Step 4 — hypothesis set (ranked, not just listed):*

| # | Hypothesis | Setup cost | Expected elimination power |
| --- | --- | --- | --- |
| H1 | Binary bitstream, two whitespace glyphs = 0/1 | 1 line of Python | High — confirms or kills in one run |
| H2 | This is a Whitespace-the-esolang program | Need an interpreter + opcode knowledge | Medium — only resolves if it parses cleanly |
| H3 | LSB steganography in a hidden carrier | Need to find a carrier file first | Low — no carrier observed in step 2 |

*Step 5 — cheapest-first ordering.* H1 costs almost nothing to test and has the highest elimination power given the step-3 signature, so it goes first — not because "whitespace-as-binary" is a memorized trick, but because it's the cheapest experiment against the evidence you already have.

*Step 6 — run it, polarity unknown.* Mapping space→`1`, em-space→`0` and decoding 7-bit-ASCII gives non-printable garbage. **Dead end #1, logged, not escalated.** The evidence that kills this polarity is simple: decoded bytes fall outside the printable range. That's enough to flip the mapping, not enough to abandon H1 — the charset signature still holds, only the bit assignment was wrong.

*Step 7 — flip polarity.* Space→`0`[Unverified exact bit-order per some writeups; two independent sources agree on which glyph maps to which bit after the swap], em-space→1 decodes cleanly to a printable ASCII header reading `picoCTF`, followed by mock public-records page text and the flag.The decoded output read picoCTF, followed by a mock public-records listing, and the flag picoCTF{not_all_spaces_are_created_equal_f006c045f6b402ce4bc749dc7a262380}. [github](https://github.com/Dvd848/CTFs/blob/master/2019_picoCTF/WhitePages.md)[github](https://tan-junwei.github.io/CTF-Writeups/PicoCTF/Forensics/WhitePages)

One dead end, one confirmed hypothesis, full cycle closed inside the 5-minute box.

---

### Faded Example

**Artifact 2: `whitespace_message.txt` (noxCTF, "Read Between the Lines")**

This file *also* looks blank and *also* contains only two whitespace symbols — which is exactly why it belongs right after Artifact 1 in the drill. Fill in the missing steps.

Given: `file` reports ASCII text; `cat -A` shows every line is built from only spaces and tabs, with ordinary newlines between lines; the challenge title hints at reading structure, not just symbols.

> [!question] Faded Step — Build the hypothesis set and pick the cheapest first test  
> You have the same charset signature as Artifact 1 (two whitespace glyphs, nothing else). List at least two hypotheses beyond "it's the same trick as Artifact 1," rank them by cost, and say what evidence would kill the cheapest one.
>
> > [!check]- Answer & Why  
> > **Hypothesis set:** H1 — one global binary bitstream across the whole file (the Artifact-1 trick, reused blindly); H2 — the *esoteric programming language* Whitespace, since the title explicitly nudges toward "reading structure" and tabs+spaces+newlines are exactly Whitespace's three legal tokens; H3 — per-*line* binary, since the file has visible line breaks that Artifact 1 did not.
> >
> > **Cheapest first:** H1, because it costs nothing more than the script you already wrote. Running it, however, produces a result that *looks* structured but fails — the bytes don't align to a clean printable ASCII message when the whole file is treated as one stream. **That failure is the evidence that kills H1**, not "I should have recognized this was different." The newline structure the title is pointing at was being thrown away by treating the file as one flat stream.
> >
> > **Next cheapest, not H2:** before paying H2's setup cost (installing or finding a Whitespace interpreter, learning its opcode grammar), the cheap structural check is to decode *each line separately*. Doing that — space→`0`, tab→`1` per line, then ASCII-decoding each line — produces readable fragments once the line order is reversed.Each line, read as a binary string with space mapped to 0 and tab mapped to 1, decodes to one character of the flag when the lines are taken in reverse order, giving noxCTF{DaFuckIsWHITESPACE}.
> >
> > **Misconception this corrects:** "it's the same trick as last time" is a recognition shortcut, not a hypothesis. The procedure still requires generating H1/H2/H3 and testing cheapest-first even when an artifact *resembles* one you just solved — resemblance is a prior, not a result. [ctftime](https://ctftime.org/writeup/10978)

---

### Boundary Conditions & Failure Modes

**The esolang/encoding confusion signature, made cheap instead of expensive.** Before ever reaching for a Whitespace interpreter (H2-style hypotheses), there's a near-free structural check: genuine Whitespace programs always open with one of three fixed two-or-three-token prefixes (the IMP — instruction modification parameter — that selects Stack, Arithmetic, or I/O mode). If the first few whitespace tokens of the file don't match any legal IMP prefix, H2 is dead before you've installed anything. Run this check *before* ranking H1 vs. H2, not after — it's cheaper than either.

**Jail-as-one-hypothesis reframing.** A restricted-`eval` jail is not "a bypass you recall," it's one hypothesis in the same dimension table (semantics / sandbox boundary) competing against others (maybe it's not a jail at all, maybe the restriction is cosmetic and the real flag is in an env var). Skipping straight to payload-writing without boundary-probing first — what identifiers are reachable, what's blocklisted by substring vs. by AST — is the jail/semantic-puzzle confusion signature: treating a probe-first problem as a recall-a-payload problem.

**Re-triage trigger.** If breaking through one layer (decoding Artifact 1's binary, or escaping a jail's blocklist) produces *more* encoded-looking output instead of a flag, that is a re-triage trigger: re-run the artifact-first triage checklist on the *new* output. Don't assume the job is done because a hypothesis was confirmed once.

**Procedure failure under time pressure.** The most common drill failure is not a missing fact about Morse code or Python internals — it's skipping the timebox-per-hypothesis entirely once the clock feels tight, which produces tunnel vision on whichever hypothesis was tried first. A **procedure-under-time-pressure check** after any miss should ask, in order: (1) was a hypothesis set generated at all, or did I jump straight to one guess? (2) was it ranked by cost before testing? (3) was the two-dead-end abandonment rule honored, or did I grind a third attempt on the same hypothesis? Only after all three come back "yes" does the miss indicate a genuine knowledge gap in one dimension rather than a broken execution of the procedure.

```mermaid
flowchart TD
    A[New artifact, timebox starts] --> B[Artifact-first triage:
file / strings / hexdump]
    B --> C[Generate hypothesis set
>=2 hypotheses across dimensions]
    C --> D[Rank by cost-vs-elimination]
    D --> E[Run cheapest discriminating experiment]
    E -->|confirmed| F[Resolve artifact
log elimination count]
    E -->|killed| G{Dead ends so far this artifact}
    G -->|1| D
    G -->|2| H[STOP: re-triage from step B
new evidence only]
    F --> I[Next artifact, new timebox]
    H --> I
```

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem — Artifact 3  
> Challenge: `Pyjail`, a retired 0x41414141 CTF misc challenge (author pop_eax & Tango). You connect over netcat to an interactive prompt. The provided source shows input is `eval`'d against a banned-word list before execution, and that the environment does not expose direct access to the builtins module by name.The script checks user input against a list of banned words — import, chr, os, sys, builtin, exec, eval, subprocess, pty, popen, read — before evaluating it, and the interpreter's builtins are not directly exposed in the available namespace. Run the full cycle: triage, hypothesis set, cheapest-first experiment, timebox 6 minutes, two-dead-end limit.  
> [ctftime](https://ctftime.org/writeup/25925)
>
> > [!check]- Answer & Why  
> > **Triage:** this is a restricted-`eval` jail (semantics/sandbox dimension) — a blocklist filters *substrings* in the raw input text, and `__builtins__` is not an identifier sitting in the visible globals dict under that name.
> >
> > **Hypothesis set:** H1 — defeat the blocklist by string-obfuscating the banned words (e.g. building `"os"` from concatenated fragments) so the needed keywords never appear literally in the input. H2 — reach the builtins module *without ever typing a banned substring*, by walking an object attribute chain that a substring blocklist doesn't block. H3 — escape isn't needed at all; the flag is readable through some unrestricted channel the jail forgot to close.
> >
> > **Cheapest first:** H3 costs one probe (`print(open('.').read())`-style directory listing attempt) and gets rejected immediately by the same blocklist — dead end #1, cheap, logged. H1 costs real effort (building obfuscated literals) for uncertain payoff. H2 costs one probe: check whether the bare name `globals` is itself unbanned — it is, since the blocklist targets `import|chr|os|sys|builtin|exec|eval|subprocess|pty|popen|read`, not `globals` or bracket indexing.
> >
> > **Resolve:** since the blocklist is substring-based and `globals` survives it, the builtins module is reachable as `globals['__builtins__']` without ever typing a banned word, and from there `__import__('os').system(...)` reads the flag file.Accessing the builtins module through the globals dictionary — globals['**builtins**'] — bypasses the word filter entirely and exposes **import**, which can then invoke os.system to read the flag. One dead end, one confirmed hypothesis.
> >
> > **Detection/defensive signature for this class of jail:** logging or alerting on bracket-subscript attribute access (`[...]`) and on the literal token `globals` closes this specific path; the durable fix is replacing substring blocklisting with an AST-based allowlist of permitted node types, since any substring filter is provably incomplete against attribute-chain and `getattr`-style access. [ctftime](https://ctftime.org/writeup/25925)

> [!question] Novel Case (Transfer) — Artifact 5  
> Challenge: `Guess` (tjctf, 120 pts). You connect over netcat to a number-guessing game; guess correctly 100 times in a row to get the flag. Nothing about this artifact resembles encoding, whitespace, or Python internals. Run the cycle cold.
>
> > [!check]- Answer & Why  
> > **Triage:** interactive service, output changes each connection, no visible file or encoded blob at all — this pushes the dimension table toward state or timing, not representation/encoding.
> >
> > **Hypothesis set:** H1 — the server has persistent hidden state that leaks through some side channel (e.g., a prior answer echoed back). H2 — "random" guesses are actually generated by a weak PRNG, and the weakness is a fixed/guessable key (pure crypto framing). H3 — the PRNG is seeded from the current wall-clock time, making its output a timing-channel problem: reproducible if you know the server's clock offset, not if you know a secret key.
> >
> > **Cheapest discriminating experiment:** open two connections a few seconds apart and compare whether the sequence of "random" numbers is identical or merely similar — a repeated-trial check that costs two netcat connections and nothing else. This single test discriminates H2 (would need an actual fixed secret) from H3 (would show numbers drifting in lockstep with elapsed time) using non-determinism-vs-hidden-state reasoning: true randomness wouldn't correlate with your local clock at all.
> >
> > **Resolve:** the sequence shifts by small, predictable amounts that track wall-clock time, confirming the generator is seeded by the current time rather than by a fixed secret.The random number generator is seeded with the current time, so the same sequence of numbers can be reproduced locally by seeding with an estimated server time and correcting for the small clock offset between client and server. The resolving move is a batch-send strategy that accounts for network latency by sending the same precomputed guess repeated several times around the expected second boundary, yielding the flag.Sending each guess multiple times across the estimated time window compensates for latency uncertainty and produces the flag tjctf{n0t_so_r4ndom_4nymor3}.
> >
> > **Why this counts as transfer, not recall:** nothing in this artifact looked like the whitespace files, the Morse netcat loop, or the Python jail — but the same four-step cycle (triage → rank hypotheses → cheapest discriminator → resolve) found the right dimension (timing/state, not encoding) in one experiment. [gitbooks](https://bobacadodl.gitbooks.io/tjctf-2016-writeups/content/guess_120_pts.html)[gitbooks](https://bobacadodl.gitbooks.io/tjctf-2016-writeups/content/guess_120_pts.html)

---

### Retention Anchors

- **Invariant:** run the cheapest discriminating experiment first, every time — regardless of how confident pattern-recognition makes you feel about the artifact type.
- **Decision trigger:** exactly two repeating symbols with no other structure → binary-encoding hypothesis goes to the top of the ranking, *but* if the artifact's framing hints at an esoteric language, run the cheap structural/prefix check for that language before committing time to either.
- **Decision trigger:** "random" output that repeats or drifts predictably across repeated trials → treat as a state or timing-channel hypothesis, not a crypto-key hypothesis.
- **Error trap:** "I've seen this before" is a prior on which hypothesis to try first, never a substitute for generating the hypothesis set and testing it.
- **Error trap:** diagnosing a drill miss as "I don't know enough Morse/Python/esolangs" before running a procedure-under-time-pressure check — most misses under the clock are a skipped ranking step or an ignored two-dead-end rule, not a knowledge gap.
- **Default timebox for this drill, novice calibration:** ~5 minutes per artifact; if the hypothesis set is still empty after 90 seconds of triage, that is itself a re-triage trigger — the triage step was too shallow, not the artifact too hard.

**Next unit (ch06.it02):** a single artifact that resembles none of the five taught here, with no worked example to fall back on — the first unaided test of whether the procedure, not the catalog of examples, is what transferred.
