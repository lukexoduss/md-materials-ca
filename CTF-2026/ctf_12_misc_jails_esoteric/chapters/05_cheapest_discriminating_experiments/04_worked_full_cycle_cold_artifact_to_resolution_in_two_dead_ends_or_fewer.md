## Worked Full Cycle: Cold Artifact to Resolution in Two Dead Ends or Fewer

### Advance Organizer

**Goal.** You are handed a file that fits no category. In one sitting you will (1) list structural hypotheses, (2) rank cheap experiments, (3) run them, (4) count dead ends, and (5) re-triage when the count hits two. Then you will resolve the file.

**Refresher on what you already have.**

- **ch05.it03:** a *timebox* caps the time on one hypothesis, and two dead ends on the same lead means stop and re-triage.
- **ch04.it03:** a puzzle that only *looks* like a jail wastes time if you probe it as one.
- **ch03.it03:** non-determinism and hidden state are separate hypotheses.
- **ch02.it04:** an encoding can look like crypto until you test for reversibility without a key.

**Two terms, defined now.**

- **End-to-end hypothesis cycle:** the same loop (generate, rank, test, update) runs from the first minute, not only after a guess fails.
- **Dead-end accounting:** a *dead end* is a lead you committed your timebox to that an observation then killed. An experiment that eliminates hypotheses you were not leading with is not a dead end. That is what an experiment is for.

**The artifact.** Affinity CTF 2019 Quals, task *F-word* (Misc, 200 pts, [ctftime task 9168](https://ctftime.org/task/9168)). The archived writeup is [ctftime writeup 16403](https://ctftime.org/writeup/16403) by zonemix / kernelpoppers. It links the original by BaileyBelisario. The event is over.

**Environment (stated honestly).** Every command below was run on **Ubuntu 24.04.5 LTS** (Debian family) with GNU coreutils 9.4, `file` 5.45 and Python 3.12.3 (stdlib only). I did *not* run on Kali. [Unverified on Kali; these are stock tools.] The writeup used the online copy.sh encoder and emulator. The free offline equivalent is the 50-line `bfk.py` below, which I wrote and ran.

**Realistic timebox for a novice:** 60 minutes total, at most 10 minutes per hypothesis. **Stop and re-triage if** you have spent 2 dead ends, any one experiment passes 10 minutes, or the census contradicts every row of your hypothesis table.

> [!question] Entry Prediction  
> The artifact is 360 characters drawn from `^ ! - ? A & *` and nothing else. The first line looks like `^^^^!^^^^-A?--&-----&&^^^&^!^^^-A?^&!^^^^^-A?`. You suspect "some esoteric language with swapped symbols," so you map symbols one-for-one onto Brainfuck's eight (`+ - > < . , [ ]`) and run the result. Predict what happens, and name one fact in the census that should have warned you.
>
> > [!check]- Answer & Why  
> > It fails. The census has 6 body symbols plus one rare `*`. A program that prints text needs at least 7 distinct Brainfuck operations (`+ - > < . [ ]`; `,` is input and is not needed for output). Six symbols cannot cover seven operations, so one operation is merged into another or absent. A one-for-one swap cannot be complete, which is the pigeonhole principle applied to the alphabet. You still run the swap because it takes 2 minutes. The *place* it fails names which operation is missing.

---

### Conceptual Why + Worked Example

**Why the cycle works.** A "category-less" challenge is not a mystery. It varies along a few *dimensions*, and each dimension leaves a cheap, checkable signal in the artifact.

| Dimension | Hypothesis for this artifact | If true, you would see | Cost |
| --- | --- | --- | --- |
| Encoding / crypto confusion | **H1** substitution cipher onto English text | 20+ distinct symbols, letter-like frequency skew | 1 min |
| Encoding | **H2** positional numeral (base-6/7 digits) | roughly even symbol use, no glued pairs | 1 min |
| Representation | **H3** swapped-token esolang (Brainfuck family) | tiny alphabet, opener/closer pairs, a rare terminator | 1 min |
| State / timing | **H4** live service with hidden state | a host, a port, a prompt | 0 min |
| Semantics (layout) | **H5** a picture or 2-D reading | some wrap width where rows align | 1 min |

You rank these hypotheses by the *elimination count* of the cheapest experiment that tests them. This is informal information gain: how many rows a single outcome removes.

**H4 costs nothing.** `file` reports `ASCII text`. The task offers no host or port, and nothing in it can be interacted with. Per **boundary-probe-before-bypass**, a jail or service hypothesis with zero triggering signals gets *parked*, not tested.

**The cycle as a diagram.**

```mermaid
flowchart TD
  A["Cold artifact"] --> B["Triage: file, size, charset census"]
  B --> C["Generate hypotheses across dimensions"]
  C --> D["Rank by elimination per minute"]
  D --> E["Run cheapest compound experiment"]
  E --> F{"Lead killed?"}
  F -- "no, lead survives" --> G["Refine lead, next experiment"]
  F -- "yes" --> H["Dead-end ledger +1"]
  H --> I{"Ledger = 2?"}
  I -- "no" --> D
  I -- "yes" --> J["Re-triage: change the experiment TYPE"]
  J --> D
  G --> K{"Output checks out?"}
  K -- "no" --> D
  K -- "yes" --> L["Close the ledger: record what bought information"]
```

#### Step 0: Reproduce the artifact with a checksum

The challenge text is the 8-line block in writeup 16403. It wraps at 45 columns, so newlines are display artifacts, not data. Paste it into `artifact.txt`, then check you copied it faithfully:

```bash
# Ubuntu 24.04.5, coreutils 9.4
tr -d '\n' < artifact.txt | sha256sum
# observed: e52fc37d4d2ee688f021c135ca50e590e869396171b57c506829242bef30b9dc  -
```

#### Step 1: Compound experiment E1 (census plus structure)

```bash
# Ubuntu 24.04.5, file 5.45, coreutils 9.4
file artifact.txt
tr -d '\n' < artifact.txt | fold -w1 | sort | uniq -c | sort -rn | awk '{printf "%s:%s  ",$2,$1} END{print ""}'
tr -d '\n' < artifact.txt | grep -o 'A?' | wc -l
tr -d '\n' < artifact.txt | grep -oP 'A(?!\?)' | wc -l
```

```text
artifact.txt: ASCII text
^:141  -:110  &:36  A:24  ?:24  !:24  *:1
24
0
```

**Reading it.**

- `!`, `A` and `?` each occur exactly 24 times.
- `A` is *always* glued to `?`, in 24 of 24 cases.
- `*` occurs once.
- `&` occurs 36 times.

**Verdicts.**

- **H1 is dead:** seven symbols cannot spell a mixed-case, punctuated flag.
- **H2 is dead:** a numeral does not glue symbols into fixed bigrams.
- **H3 is the lead.** It predicts paired loop delimiters (24 `!` against 24 `A?`), and the glued bigram looks like a closing bracket plus a pointer move.
- **A free prediction:** if `&` means "print," the output is 36 characters long.

**None of that cost a dead end.** E1 killed hypotheses I was not leading with.

---

### Faded Example

Mind Boggle (BuckeyeCTF 2025, [writeup 40485](https://ctftime.org/writeup/40485)) gives you a second real artifact to run the same cycle on. The writeup says the file `mystery.txt` contains a long string of symbols that begins `-[----->+<]>++.--.`. Its distinct characters are exactly the eight Brainfuck characters. Running it in an online interpreter outputs a long hexadecimal string, and decoding that as hex gives a Base64 string. Base64 decoding reveals the flag.

Fill in the blanks before you open the answer:

| Step | Your entry |
| --- | --- |
| Alphabet census says | ________ |
| Cheapest experiment | ________ |
| Dead ends consumed | ________ |
| Output charset after layer 1 | ________ |
| Which dimension does layer 2→3 belong to? | ________ |

> [!question] Fill the table  
> Complete the five rows, then write one sentence on why this artifact needed *no* symbol swap, unlike F-word.
>
> > [!check]- Answer & Why
> >
> > - **Census:** 8 symbols, exactly Brainfuck's alphabet, so the alphabet *is* the language and this is the syntax-as-fingerprint case.
> > - **Cheapest experiment:** paste it into an existing interpreter (interpreter-substitution). Writing a solver would cost far more for the same information.
> > - **Dead ends:** 0.
> > - **Output charset:** hex digits (0-9, a-f), a restricted-alphabet fingerprint of an encoding layer.
> > - **Dimension:** encoding, a nested-encoding chain (hex, then Base64).
> >
> > **Sentence:** F-word *lost* an operation (`>`) and merged another (`]>`), so no off-the-shelf interpreter fits. Mind Boggle changed nothing, so an interpreter works at once. The same cycle gave different dead-end counts because the artifacts differ.

---

### Boundary Conditions & Failure Modes

The cycle reduces wasted time. It does not guarantee a solution.

- **Census on a binary blob.** E1 assumes text. For binary, start from a magic-byte or signature check and byte-level differential comparison instead.
- **Too few distinguishing signals.** If every hypothesis predicts the same census, E1 eliminates nothing. Say so, and move to a compound test with overlapping signals.
- **Known-plaintext baselines need the plaintext.** The prefix trick below works only because CTF flags usually have a fixed prefix.
- **The tool lied.** My interpreter fails on a negative pointer. Some online interpreters wrap the tape and print garbage instead. Same bug, different symptom, so read the *location* of a failure, not just its wording.
- **A flag-shaped string is not a verified flag.** The next section shows eight placements that all print plausible text.

**The wrong hypothesis killed in this unit.** DE1 and DE2 below are the *failed path*. The lead "this is Brainfuck with a character swap, so `tr` and run" was wrong. It was not wrong about the language. It was wrong about completeness.

**Misconception corrected.** The cycle is not a fallback for when your first guess fails. Your first guess is simply row 1 of the table, and writing the table takes 5 minutes.

---

### Worked Example, Continued: Two Dead Ends and a Re-triage

#### Dead end 1: one-for-one swap, then run

I rejected "just paste it in an online interpreter" because the symbols are not Brainfuck's. The `tr` mapping below follows the writeup: `^`→`-`, `!`→`[`, `-`→`+`, `?`→`]`, `A`→`<`, `&`→`.`.

```bash
# Ubuntu 24.04.5, Python 3.12.3 (stdlib only); bfk.py is listed in the next section
tr -d '\n*' < artifact.txt | tr '\^!\-?A&' '\-[+]<.' > de1.bf
python3 bfk.py run de1.bf
```

```text
FAIL: pointer left the tape at pc=10
```

Instruction 10 is the first `<`. Brainfuck is a tape of numbered cells with a pointer. `<` moves left. There is no `>` anywhere, so the pointer has nowhere to be but cell 0, and `<` falls off the tape. **Dead ends: 1.** The failure location names the missing operation.

#### Dead end 2: add `>` after every `]`

The writeup notes that `?` stands for `]>`, the idiom generators emit for a multiplication loop. That means `>` follows every closing bracket.

```bash
sed 's/\]/]>/g' de1.bf > de2.bf
python3 bfk.py run de2.bf
```

```text
FAIL: pointer left the tape at pc=10
```

The failure did not move, because pc=10 comes before any `]`. **Zero information gained** is the signal that this experiment type is exhausted. The `]>` patch is true, as the baseline will show, but it is not sufficient: 24 loops each contain a `<` with no `>` inside them. **Dead ends: 2. Re-triage trigger fires** (re-triage count: 1 of a maximum of 2).

#### Re-triage: change the experiment *type*

The lead H3 is still alive. The census still supports it. What is exhausted is *guess-patch-run*. The experiment-ranking table below shows what to try next.

| Experiment | Cost | Eliminates | Verdict |
| --- | --- | --- | --- |
| E3 swap and run | 2 min | tests lead only, one bit | done, spent |
| Guess more patches | 5-10 min each | one placement per try | rejected: 36 slots, no feedback |
| **E4 known-plaintext baseline** | ~10 min | all three `>` placement classes at once | **chosen** |

---

### Resolution

#### E4: baseline construction (a differential comparison)

CTF flags start with a known prefix. This event's writeup types the prefix `AFFCTF{` into a Brainfuck text generator, copy.sh's online encoder. I had no network on the lab machine. So the baseline line is quoted from writeup 16403 (it begins `----[---->+<]>++.` and is one line). Paste it into `prefix.bf` and check it:

```bash
# Ubuntu 24.04.5, coreutils 9.4 / Python 3.12.3
printf '%s' '<paste the one baseline line from writeup 16403>' | sha256sum
# observed: a0d0f75bb2090ceba9c0f7ecf2636d5ec86403f92975efd93429b75de614648c  -
python3 bfk.py run prefix.bf
tr -d '>' < prefix.bf | tr '\-+[]<.' '\^\-!?A&' > base_fwd.txt
tr -d '\n' < artifact.txt > art_flat.txt
wc -c < base_fwd.txt
cmp -n "$(wc -c < base_fwd.txt)" base_fwd.txt art_flat.txt && echo PREFIX_MATCH
```

```text
b'AFFCTF{'
61
PREFIX_MATCH
```

**What it proves.** The artifact is a *pure function* of real Brainfuck. The map is: delete every `>`, then substitute six symbols. The first 61 artifact characters equal the baseline pushed through that map. That is a **reversibility-without-key** result: no secret, only a lossy rewrite.

**What it gives you.** Compare the baseline to the artifact and read off where `>` was dropped:

- **Class 1:** after every `]`.
- **Class 2:** inside each loop, at the single boundary between the `-` run and the `+` run.
- **Class 3:** after a `.` before the next loop. This is not derivable from the baseline.

Classes 1 and 2 give 48 `>` (24 loops × 2). That is rule-derivable, no guessing.

#### The solver (about 50 lines, my own, free equivalent of the online emulator)

```python
# bfk.py: Python 3.12.3 stdlib only
import re, sys
class Fail(Exception): pass
def jumps(p):
    j, st = {}, []
    for i, c in enumerate(p):
        if c == '[': st.append(i)
        elif c == ']': k = st.pop(); j[i] = k; j[k] = i
    return j
def step(p, tape, ptr, limit=20000):            # run p once; return (tape, ptr, printed bytes)
    j, pc, n, out, tape = jumps(p), 0, 0, [], dict(tape)
    while pc < len(p):
        c, v, n = p[pc], tape.get(ptr, 0), n + 1
        if n > limit: raise Fail('step limit at pc=%d' % pc)
        if c == '+': tape[ptr] = (v + 1) % 256
        elif c == '-': tape[ptr] = (v - 1) % 256
        elif c == '>': ptr += 1
        elif c == '<':
            ptr -= 1
            if ptr < 0: raise Fail('pointer left the tape at pc=%d' % pc)
        elif c == '.': out.append(v)
        elif c == '[' and v == 0: pc = j[pc]
        elif c == ']' and v != 0: pc = j[pc]
        pc += 1
    return tape, ptr, out
def rules(s):                                    # baseline-derived rules 1 and 2
    s = s.replace(']', ']>')                     # 1: '>' after every ']'
    def mid(m):                                  # 2: '>' where the loop body switches +/- runs
        b = m[1]; i = next(k for k in range(1, len(b)) if b[k] != b[0])
        return '[' + b[:i] + '>' + b[i:] + '<]'
    return re.sub(r'\[([+-]+)<\]', mid, s)
def search(s):                                   # oracle: every printed byte is printable ASCII
    segs = [x for x in re.split(r'(?<=\.)', rules(s)) if x]
    sols = []
    def dfs(i, tape, ptr, text):
        if i == len(segs): sols.append(text); return
        for pre in ('', '>'):
            try: t, q, o = step(pre + segs[i], tape, ptr)
            except Fail: continue
            if o and 32 <= o[0] <= 126: dfs(i + 1, t, q, text + chr(o[0]))
    dfs(0, {}, 0, '')
    return len(segs), sols
if __name__ == '__main__':
    cmd, src = sys.argv[1], re.sub(r'[^-+<>.\[\]]', '', open(sys.argv[2]).read())
    if cmd == 'run':
        try: print(bytes(step(src, {}, 0)[2]))
        except Fail as e: print('FAIL:', e)
    else:
        n, sols = search(src)
        print('slots:', n, '| surviving placements:', len(sols))
        for t in sorted(set(sols)): print(t)
```

```bash
# Ubuntu 24.04.5, Python 3.12.3; reuses de1.bf from dead end 1
time python3 bfk.py search de1.bf
```

```text
slots: 36 | surviving placements: 8
AFFCTF{J3St_4n0THER_BrainF-w0rd_!!!}
AFFCTF{J3St_4n0theR_BrainF-w0rd_!!!}
AFFCTF{JuSt_4n0THER_BrainF-w0rd_!!!}
AFFCTF{JuSt_4n0theR_BrainF-w0rd_!!!}
real	0m0.105s
```

#### Reading the result

Class 3 is the only unknown. It has 36 binary choices, or $2^{36}$ = 68,719,476,736 placements. The oracle "every printed byte must be printable ASCII" cuts that to 8, which is 33 bits of information. The 8 collapse to 4 distinct texts (the other factor of 2 is a harmless leading `>`). The 36 candidates matched the `&` count of 36 predicted in E1.

**The tie-break is semantic.** The four readings differ only at "u/3" and "the/THE". `JuSt_4n0theR_BrainF-w0rd` reads as "Just another BrainF-word", which matches the task name. [Inference: this is the author's intent.] The writeup reports exactly this text as the flag and as accepted. I cannot check the archived scoreboard, so treat acceptance as [Unverified].

**Closing the ledger.**

| Event | Dead end? | Information bought |
| --- | --- | --- |
| E1 census | no | killed H1, H2; made H3 the lead |
| DE1 swap and run | yes (1) | named the missing operation |
| DE2 patch `]>` | yes (2) | none; proved the experiment type was spent |
| E4 baseline | no | mapped classes 1-2 exactly |
| search | no | 36 binary choices down to 4 texts |

**Misconception corrected.** Reaching the flag does not end the work. The ledger shows that DE2 bought nothing and that E1 had already predicted both the missing `>` and the length 36. Next time, skip the second guess and go from E1 straight to E4. That is the only reason to keep the ledger.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (same artifact, one number changed)  
> Suppose your E1 census had shown `!`:24, `A`:24, `?`:23 instead. Which of your hypotheses does this threaten, what are two possible causes, and what one command distinguishes them?
>
> > [!check]- Answer & Why  
> > It threatens H3's pairing prediction: a mismatched opener count is not a loop structure. Two causes: (1) a transcription error, since you copied a wrapped block by hand; (2) the artifact is truncated or one `?` is doing double duty. Command: recompute the checksum from Step 0 (`tr -d '\n' < artifact.txt | sha256sum`). A mismatch means you mis-copied (cause 1, cheap fix). A match means the artifact really is unbalanced, and you widen the hypothesis set. Do not tune the interpreter first.

> [!question] Novel case  
> In grepCTF's *esoF*ck 2* ([writeup 36688](https://ctftime.org/writeup/36688)), the writeup says the supplied file turned out to be written in the Ook language, and it decoded the file on dcode.fr's Ook page. Ook is a documented Brainfuck dialect in which each instruction is a *pair* of words, each word being "Ook" followed by `.`, `?` or `!`. Predict the census result, the dead-end count you would expect, and why the F-word detour (DE1, DE2, E4) is not needed here.
>
> > [!check]- Answer & Why  
> > The census shows three distinct whitespace-separated words (`Ook.`, `Ook?`, `Ook!`), and the word count should be even because instructions come in pairs. That is the alphabet fingerprint for a *named* language, not a swap of one. Expect 0 dead ends: use an existing Ook interpreter (interpreter-substitution), as the writeup did. F-word needed the detour because its mapping was lossy (`>` deleted) and so matched no interpreter. Ook's alphabet *is* its language.

---

### Retention Anchors

**Decision triggers.**

- Cold file, no category: run the census (E1) **first**, before any guess.
- A language-looking alphabet matches a named esolang exactly: paste it into an interpreter.
- A language-looking alphabet does *not* match (fewer symbols than the language needs): expect a lossy map, so build a known-plaintext baseline.
- Two dead ends: stop, re-triage, and change the experiment *type*.

**Invariants.**

- A dead end is a *committed lead* killed. An experiment that kills non-lead hypotheses is not one.
- A failure that does not move is zero information. Switch experiments.
- The ledger is closed after the solve, not skipped. A matched flag does not mean the route was efficient.

**Common error traps.**

- Treating the cycle as a fallback for when the first guess fails.
- Trusting the first flag-shaped output without a tie-break.
- Forgetting that display wrapping is not data.
- Reading an interpreter's error *wording* instead of its *location*.

**Spiral links.**

- **ch05.it01:** the ranking table and the cheapest-experiment heuristic above are the same tool applied end to end.
- **ch04.it02:** H4 (jail/service) was parked, not tested, because no signal triggered it.
- **ch03.it01:** a stateful puzzle would have shown a host and prompt; its absence is why H4 cost nothing.
- **ch02.it01:** Mind Boggle's hex-then-Base64 layers are a nested-encoding chain read by charset.
