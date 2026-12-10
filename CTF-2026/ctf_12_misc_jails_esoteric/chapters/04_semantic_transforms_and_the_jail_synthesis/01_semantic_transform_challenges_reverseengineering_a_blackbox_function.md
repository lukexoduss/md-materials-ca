## Semantic Transform Challenges: Reverse-Engineering a Black-Box Function

### Advance Organizer

**Goal.** You are given a function you can call but cannot read. You feed it inputs, see outputs, and must work out the rule it applies. You will do this by designing a few inputs that differ in exactly one place and reading what changed in the output, instead of guessing a rule from one example.

**Terms used in this unit.**

- **Black box:** something you can run but not open. You see what goes in and what comes out, nothing else.
- **Semantic transform:** a function that changes the *meaning-carrying structure* of data (which character goes where, how characters are paired, what gets counted) rather than just re-spelling it in another alphabet. Base64 re-spells. A transform that merges two characters into one is a semantic transform.
- **Minimal pair:** two inputs that differ in exactly one position. If the outputs differ, that one position is responsible for the difference.
- **Code point:** the number a character is stored as. `a` is 97 (hex `0x61`). Python's `ord()` shows it and `chr()` reverses it.

**Prerequisites, one line each.**

- *Three behavioral dimensions (ch01.it03):* a mystery challenge can vary in state, timing, or semantics, and each leaves a different signature.
- *Differential analysis (ch02.it03):* you learn an unknown format by comparing it against a known-good sample, changing one thing at a time.

**When this applies.** The challenge is a service, script, or function that answers your input, the answer is clearly *related* to your input, and no category label fits. Typical opening symptom: you type `ab`, get one odd character back, and nothing in your tool kit names it.

**Realistic novice timebox for this procedure:** 20 minutes from first probe to a confirmed rule. **Stop and go back to the artifact checklist if** you have run 10 probes and cannot say what one input position controls, or if the same input gives different outputs (that points at state or timing, not semantics, so you are on the wrong dimension).

---

### Entry Prediction

> [!question] Entry Prediction  
> A black box takes the string `ab` and returns a single character, `慢`. A teammate says, "Looks like encoding. Throw it at base64 and see." Before reading on, predict: (1) what does base64 do to a 2-character input, and why does that already contradict the output you see? (2) If you wanted to learn the rule, what *second* input would you send first, and why that one?
>
> > [!check]- Answer & Why  
> > (1) Base64 turns 3 input bytes into 4 ASCII characters, and pads the tail with `=`. For `ab` it produces `YWI=`, four ASCII characters, so the output *grows*. The box returned *one* character, so the output *shrank*. A re-spelling tool cannot make two characters into one. That is evidence against "encoding" before you have run a single tool.  
> > (2) Send `aa` or `ac`, a **minimal pair** with `ab` that changes only the second character. One changed position means any change in the output is attributable to that position. Sending a totally different input like `hello` changes many things at once and teaches you almost nothing about which one mattered.

---

### Conceptual Why + Worked Example

#### Why the procedure works

A single input/output pair is consistent with *many* rules. `ab → 慢` could be a lookup table, a hash, a pairing of characters, a sum, or a random pick. Each additional **minimal pair** removes whole families of rules, because every rule family makes a different prediction about what changes when one position changes. This is the same logic as differential analysis against a known-good sample (ch02.it03), except the "known-good sample" is the box's answer to your own previous input.

The procedure has four moves:

1. **Baseline:** call the box twice with the same input. If answers differ, stop; this is not a pure semantic transform (see Boundary Conditions).
2. **Vary position 1 only**, then **position 2 only**, and record what moves.
3. **Vary length** (shorter, longer, odd, even) to find the unit the box works in.
4. **Write the rule, predict a new output, and test the prediction.** A rule you have not used to predict something you have not seen is still a guess.

```mermaid
flowchart TD
    A[Baseline: same input twice] -->|outputs equal| B[Vary position 1 only]
    A -->|outputs differ| X[Wrong dimension: check state / timing]
    B --> C[Vary position 2 only]
    C --> D[Vary length: odd, even, longer]
    D --> E[Write rule as a formula]
    E --> F[Predict an unseen input]
    F -->|prediction matches| G[Rule confirmed]
    F -->|prediction fails| H[Hypothesis killed: revise rule, keep probe log]
```

#### Worked example: picoCTF 2021 "Transformation"

**Real artifact.** picoCTF 2021, challenge **"Transformation"** (retired, publicly archived in picoCTF's challenge archive). The challenge ships a file `enc` containing a short string of non-Latin characters and a one-line description of the encoder that produced it. `[Unverified]` I am reproducing the encoder from the challenge description from memory and cannot check it against the archive from this environment; before you rely on this unit, download the challenge from the archive and diff the one-liner against the `f` function below. This unit does **not** reproduce the challenge's `enc` contents or its flag. Fetch them yourself from the archive; the point here is the method.

**How we turn it into a black box.** The real challenge hands you the encoder. For practice, we put the function in a file and agree not to read it while probing, only to call it. At the end we open the file and check our inferred rule. That check is the part you do not get on a true black-box challenge, which is why step 4 above (predict, then test) matters.

**Environment and exact commands.**

- Base: the commands below were **observed on Ubuntu 24.04.5 LTS with Python 3.12.3** (the authoring sandbox). They use only the Python standard library and the `base64` tool from coreutils, both present on Debian and Kali, but I did not run them on Kali itself. **Re-run on your Kali lab and compare.**
- No extra packages are needed. No licensed tool or hardware is involved.

Setup (the black box, saved as `oracle.py`; do not read it until step 5):

```bash
cat > oracle.py << 'EOF'
import sys
def f(flag):
    return ''.join([chr((ord(flag[i]) << 8) + ord(flag[i + 1])) for i in range(0, len(flag), 2)])
if __name__ == "__main__":
    print(f(sys.argv[1]))
EOF
```

**Step 1. Baseline (is it deterministic?).**

```bash
python3 oracle.py "ab"; python3 oracle.py "ab"
```

Observed:

```
慢
慢
```

*Rationale:* same input, same output. That rules out a random component, hidden state that changes between calls, and a timing-dependent answer for this input. We are on the semantics dimension and can proceed. (One agreeing pair is not proof of no state, but it is enough to proceed; if later probes disagree with each other, come back here.)

**Step 2. Minimal pairs, varying one position at a time.**

```bash
for s in aa ab ba bb ac ad; do printf '%s -> ' "$s"; python3 oracle.py "$s"; done
```

Observed:

```
aa -> 慡
ab -> 慢
ba -> 扡
bb -> 扢
ac -> 慣
ad -> 慤
```

*Reading the deltas:*

- `aa → ab → ac → ad` changes only the **second** input character, and the output moves to a *neighboring* character each time (慡, 慢, 慣, 慤). Consecutive input letters give consecutive output characters. That is **order-preserving and local**, not a hash (a hash would scatter them) and not a random lookup.
- `aa → ba` changes only the **first** input character, and the output jumps to a *different* character (慡 → 扡). So the first character matters too, and it moves the output by a larger step than the second does.
- `ab → bb` (first position varied, second held at `b`) gives 慢 → 扢, a large jump again, and `ba → bb` (second position varied) gives 扡 → 扢, a small step again. Position 1 is "big steps," position 2 is "small steps."

*Why this is information gain:* "big step" vs "small step" is exactly what you see when a number is built from two digits, the first in a higher place than the second. That one observation eliminated hashes, per-character substitution (which would give *two* output characters), and random lookups.

**Step 3. Read the numbers instead of the glyphs.**

Looking at glyphs is useless here; we need code points.

```bash
python3 - << 'EOF'
from oracle import f
for s in ["aa","ab","ba","ac","bb"]:
    o=f(s); print(s, "->", o, "U+%04X"%ord(o), "bytes(in)=%s"%s.encode().hex())
EOF
```

Observed:

```
aa -> 慡 U+6161 bytes(in)=6161
ab -> 慢 U+6162 bytes(in)=6162
ba -> 扡 U+6261 bytes(in)=6261
ac -> 慣 U+6163 bytes(in)=6163
bb -> 扢 U+6262 bytes(in)=6262
```

*Rationale:* the output code point is `U+6162` when the input bytes are `61 62`. The output number is literally the two input bytes **written side by side**. The first byte lands in the high half (`0x61xx`), the second in the low half (`0xxx62`). This explains Step 2 exactly: raising the first byte by 1 moves the output by 256, raising the second by 1 moves it by 1.

**Step 4. Vary length to find the working unit.**

```bash
for s in a abcd abcdef; do printf '%s (len %s) -> ' "$s" "${#s}"; python3 oracle.py "$s" 2>&1 | tail -1; done
```

Observed:

```
a (len 1) -> IndexError: string index out of range
abcd (len 4) -> 慢捤
abcdef (len 6) -> 慢捤敦
```

*Rationale:* even lengths work and output length is half of input length (4 in, 2 out; 6 in, 3 out). Odd length *crashes*. A crash is evidence, not an obstacle: the function reads characters in **pairs** and reaches past the end when a pair is incomplete. This also tells you how to build any test input for the real challenge: it is an even-length text.

**Step 5. Write the rule, predict, test, then open the box.**

Rule (stated as a formula): for each consecutive pair $(c_1, c_2)$ of input characters, output the single character with code point

$$
\text{out} = 256 \cdot \text{ord}(c_1) + \text{ord}(c_2)
$$

Prediction on an input we have not sent: `hello!` is `68 65 | 6c 6c | 6f 21`, so the output code points should be `U+6865`, `U+6C6C`, `U+6F21`. Test by running the inverse of the rule (split each output code point back into high and low byte):

```bash
python3 - << 'EOF'
from oracle import f
def inv(t): return ''.join(chr(ord(c)>>8)+chr(ord(c)&0xFF) for c in t)
o=f("hello!"); print("hello! ->", o, "-> inverse:", inv(o))
EOF
```

Observed:

```
hello! -> 桥汬漡 -> inverse: hello!
```

*Rationale:* the inverse recovered the original, which confirms the rule on an input we never used to build it. Only now is it safe to `cat oracle.py` and compare: the code shifts the first character left by 8 bits (that is the $256\times$) and adds the second. On the real challenge, applying `inv` to the contents of `enc` is the whole solve.

**Alternatives we rejected, and the evidence for each.**

| Hypothesis | Prediction | What killed it |
| --- | --- | --- |
| Encoding (base64 and friends) | ASCII output, longer than input | Output is 1 non-ASCII character for 2 inputs (Entry Prediction; `YWI=` is 4 ASCII characters) |
| Per-character substitution | Changing position 2 changes *only* a second output character | There is only one output character, and it moves with *both* positions |
| Hash or randomizing function | Neighbor inputs give scattered outputs | `aa, ab, ac, ad` give adjacent characters |
| Nondeterministic or stateful | Repeat call differs | Step 1 gave identical output |

---

### The Failed Path (the misconception this unit corrects)

**Wrong hypothesis: "It's encoding, so reach for base64 and friends first."** The reasoning feels natural because the output *looks* like gibberish. What kills it is a property you can read off the artifact in seconds: **output length and character set**. Base64 and hex expand the data and stay in ASCII; this box *shrinks* it and leaves ASCII entirely. Run one comparison to see it:

```bash
printf 'ab' | base64; printf 'abcd' | base64
```

Observed:

```
YWI=
YWJjZA==
```

Two input bytes became four output characters, and four became eight. The transform under study goes the opposite direction.

**Second misconception: "One example is enough to infer the rule."** From `ab → 慢` alone you cannot distinguish pairing, lookup, hashing, or sum. Step 2 showed it took six inputs, each differing from another by one position, to separate them.

---

### Faded Example

Now you do part of it. The box below is a *different* function (not from the example above), run in the same lab. Probe results are given as a log; fill in the missing steps.

```bash
for s in aaaa aaab aaba abaa baaa; do printf '%s -> ' "$s"; python3 mystery.py "$s"; done
```

Observed log (given):

```
aaaa -> 4
aaab -> 4
aaba -> 4
abaa -> 4
baaa -> 4
```

```bash
for s in a ab abc; do printf '%s -> ' "$s"; python3 mystery.py "$s"; done
```

Observed log (given):

```
a -> 1
ab -> 2
abc -> 3
```

> [!question] Faded Step 1 (done for you, then you continue)  
> *Done for you:* The first batch changes one position at a time, and the output never changes. The second batch changes length, and the output tracks length exactly.
>
> **Your turn.** (a) Which single hypothesis about the rule do both logs support? (b) Name one input that would **distinguish** your hypothesis from a competing one, "output is the number of distinct characters," and say what each hypothesis predicts for it. (c) Is a single new probe enough to *confirm* your rule?
>
> > [!check]- Answer & Why  
> > (a) The output is the **length** of the input: it ignores which characters are in each position (first batch) and counts up one per character (second batch).  
> > (b) Use `aaaa`. The "length" hypothesis predicts `4`; the "distinct characters" hypothesis predicts `1`. The log already contains `aaaa -> 4`, which kills "distinct characters". The earlier probes `aaab` and `abaa` could not separate them from each other by themselves, because with 2 distinct letters the "distinct" count would be 2, not 4, so those also kill it; the reading to take away is that you want an input where the two hypotheses *disagree*, which is exactly what makes a probe informative.  
> > (c) No. One probe can kill a hypothesis but cannot confirm one. Confirmation is a prediction on a **fresh** input (say `xyzzy`, predicted `5`), including an edge case such as an empty string, since a length rule and, for example, "count of non-space characters" disagree on `a b`.

---

### Boundary Conditions & Failure Modes

- **The box is not a pure function.** If Step 1 gives different outputs for the same input, minimal pairs stop working, because a difference could come from your edit *or* from the box changing underneath you. Go back to the three behavioral dimensions (ch01.it03): repeat the identical input many times and look for a pattern in output or latency (state, timing) before probing semantics.
- **The input space is too narrow to vary one position.** Some boxes only accept words from a list or fixed-length numbers. Vary within the allowed set and note the restriction as evidence: a restricted alphabet is itself a fingerprint.
- **Your minimal pair changed two things.** Changing `ab` to `ba` swaps *both* positions. It is a legal probe but a poor one, because you cannot say which swap caused the delta. Prefer `ab → aa` or `ab → bb`.
- **Output looks like gibberish but is not meaningless.** Glyphs mislead (慢 vs 慡 look unrelated). Always convert outputs to numbers (`ord`, hex) before concluding there is no pattern.
- **The rule is stated but never tested.** A rule that has not predicted an unseen output is still a hypothesis.
- **Stop and go back to the artifact checklist if** 10 probes pass with no position-to-output relationship, or the box rejects most inputs (you may be talking to a validator, not a transform).

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Exit Problem  
> A box returns these results (all observed, same function, run twice each with identical results):
>
> 
>
```
a   -> b
b   -> c
z   -> a
ab  -> bc
za  -> ab
```
>
> (1) State the rule as precisely as you can. (2) Which *one* probe would you send next to check the wrap-around behavior, and what does your rule predict? (3) Name the hypothesis from this unit's table that a single pair like `a -> b` cannot rule out.
>
> > [!check]- Answer & Why  
> > (1) Each character is replaced by the next one in the alphabet, and `z` wraps to `a` (a Caesar-style shift of 1, applied per character with no interaction between positions: `za → ab` shows each position transforms independently of its neighbor).  
> > (2) Send `Z` or `zz`. If the rule is lowercase-only wrap, `zz` should give `aa`; sending uppercase `Z` tests whether case is preserved or shifted differently, which is a path your logs do not cover. Pick the probe where your rule and the plausible competitor disagree.  
> > (3) "Next character by code point" (`ord(c)+1`) would also give `a -> b` and `ab -> bc`. Only `z -> a` kills it, since code-point `+1` would give `{`. This is why the wrap-around probe is the discriminating one.

> [!question] Transfer Problem  
> A challenge service accepts any lowercase word and returns a string of digits. You send `a`, `b`, `c` and get `1`, `2`, `3`. You send `ab` and get `12`. A teammate declares "it's A1Z26, done." Describe two minimal pairs that could *refute* them, and say what each result would mean.
>
> > [!check]- Answer & Why  
> > Send `j` and `ab`-style joins such as `aj`. Under A1Z26 with simple concatenation, `j` gives `10` and `aj` gives `110`, which is ambiguous with `k` followed by `a`? No: `k` is `11`, so `11` + `0`... which shows the real issue: plain concatenation makes `aj` (`1`,`10`) and `ka` (`11`,`1`) collide as `110` vs `111`, so test `aj` and `ka` directly. If the box separates them (a delimiter, fixed width like `0110`), the teammate's rule is incomplete and the *separator* is a hidden part of the format; if it returns colliding strings, the teammate is right but the output is not uniquely reversible, which matters for how you would decode a captured value. The lesson: your first three probes confirmed the easy cases; the informative probes are the ones where two plausible rules *disagree*.

---

### Retention Anchors

**Decision triggers**

- Output is *shorter* than input and not ASCII → suspect a semantic transform (pairing, packing, counting), not an encoding.
- A one-position change moves the output by a *large* step in one position and a *small* step in another → positions carry different weights, so look for a number built from digits or bytes.
- Same input, different outputs → leave this unit's procedure; you are on state or timing.

**Invariants**

- Minimal pairs change exactly one thing. If you changed two, you do not know which one mattered.
- A rule is only real after it predicts an input you have not sent.
- Convert glyphs to numbers before deciding something has no pattern.

**Common error traps**

- Running base64 or hex tools on output that is *shorter* than the input.
- Treating a crash on an odd-length input as a dead end; it tells you the working unit.
- Declaring victory from the easy cases (`a`, `b`, `c`) and never probing the edge where two candidate rules diverge.
